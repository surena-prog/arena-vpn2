#include "engine.h"
#include "probe.h"
#include "platform.h"
#include "proto.h"
#include "strategy.h"
#include "desync.h"
#include "doh.h"
#include "fake.h"
#include "learnmem.h"
#include "quicpol.h"
#include "cutmem.h"
#include "tcpdpi.h"
#include "socksudp.h"
#include "adblock.h"
#include "udpdpi.h"
#include "conns.h"
#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>

#define RELAY_BUF   32768
#define FIRST_WAIT  4000   /* ms to gather the client's first payload */
#define QUIET_WAIT   400   /* ms to decide nobody is going to speak first */
#define MAX_CONNS   2048   /* hard cap on concurrent connections (loopback) */

/* ── attempt ladder ──────────────────────────────────────────────────────
 * A censored connection must never reach the browser as an error page. The
 * client's first payload is buffered, so when the filter kills an attempt we
 * can open a fresh connection and replay it with a different desync — the
 * browser only ever sees the attempt that worked. This is what removes the
 * "failed once, works when I reload" behaviour.
 *
 * The first attempt for an unknown host is deliberately PLAIN: a site that is
 * not blocked answers immediately and is then relayed untouched, so ordinary
 * browsing carries no desync, no risk and no added latency. Only when that
 * attempt is refused do we start trying desync strategies, and the one that
 * works is remembered per host, so the cost is paid once.
 *
 * What is remembered is only ever what the network showed: a technique is
 * learned when the untouched request was refused, or was still unanswered
 * while the technique got through on a connection of its own (see
 * ladder_won). A server that is slow, or down for a while, shows neither. */
#define ATT_PLAIN      (-2)    /* send the payload unmodified */
#define ATT_RAW_BASE   1000    /* raw technique i (see "streams that are not TLS or HTTP") */
/* Room for every preset plus an untouched attempt at either end. It used to
 * be 12, which silently cut the last few presets off the ladder; the time
 * budget, not this count, is what bounds a connection. */
#define ATT_MAX         (STRATEGY_MAX_PRESETS + 2)
#define ATT_BUDGET_MS   15000
/* An attempt given less than this to be answered is not an attempt: it is not
 * started, and not counted. */
#define ATT_MIN_WAIT_MS  500
/* Less budget than this left after an attempt: no room for a re-dial and then
 * ATT_MIN_WAIT_MS of waiting, so the ladder ends there. */
#define ATT_MIN_LEFT_MS 1000
#define VERIFY_PLAIN_MS 5000
#define VERIFY_DESYNC_MS 3500
/* Once an attempt has gone unanswered and nothing has been refused, the next
 * one starts sooner: a technique that gets through is usually answered within
 * a round trip or two, and the shorter wait is what lets several of them fit
 * in the budget. Starting the next one does not end the last: every attempt's
 * connection stays open and is listened to until one of them answers (see
 * "legs" below), so an answer that takes longer than this — a slow server, a
 * slow or lossy path — is still used, however many attempts went out since. */
#define VERIFY_SILENT_MS 2500
/* An untouched request raced against a technique (a ladder resuming a silent
 * search, or checking a technique learned long ago) has this long to itself
 * before the technique goes out beside it: two of the first connect's round
 * trips and some, which a server that is not filtered needs to answer it
 * first, held between these bounds. A silent network pays at most this. */
#define RACE_HEAD_MIN_MS 250
#define RACE_HEAD_MAX_MS 1000
/* A ladder keeps at most this many connections open. Past it, the oldest
 * technique's goes; the untouched request's never does (see legs_add). */
#define LEG_MAX 6
/* After the ladder is over with nothing answered, its connections are still
 * listened to for this long; then the oldest is simply relayed. */
#define RACE_MAX_MS 30000
/* How many re-dialled connections all ladders together may hold open at once.
 * A ladder's first connection is the client's own and is not counted. Many
 * computers behind one small router (an internet cafe, a school) share its
 * table of connections, and an endpoint that takes connections and never
 * answers — a dead server, a black-holed tracker its app retries all day —
 * would otherwise cost up to five more per connection made to it. A ladder
 * that finds no room listens to what it has open until there is (see
 * wait_room). Enough for a dozen silent ladders in full at once. */
#define EXTRA_LEGS_MAX 48
/* A host whose last ladder came to nothing (nothing answered) in this long
 * keeps at most LEG_COOL_MAX connections open on its next ladders: the
 * untouched request and the newest technique. The search goes on at the same
 * pace, so a site behind a silent filter still gets every technique its turn;
 * it just stops piling connections up on what is most likely a dead endpoint.
 * Anything answering for the host ends it. */
#define COOL_MS      60000
#define LEG_COOL_MAX 2

/* Outcome of one attempt. */
#define ATT_OK      1   /* server answered */
#define ATT_REFUSED 0   /* reset or closed: the connection was refused */
#define ATT_SILENT  2   /* nothing came back at all: could be a slow server */
#define ATT_LOCAL  (-1) /* our own send failed */
#define ATT_ALERT   3   /* (TLS) the far end answered with an alert: refused, but by a TLS speaker */

/* One owned, pointer-free configuration for the serialized engine lifecycle.
 * It may be overwritten only after ALL engine workers and the async probe have
 * drained. Worker ownership includes the accept loop and DNS helper threads.
 * Retaining every old copy used to grow memory (and retain old credentials)
 * on each successful OR failed start; worker fencing makes that unnecessary.
 * Live router-safe updates use their separate atomic, never mutate this copy. */
static engine_config g_cfg;
static engine_stats   g_stats;
static sock_t         g_listener = SOCK_INVALID;
static _Atomic int    g_running  = 0;
static _Atomic int    g_router_safe_live = 0;
/* Which start the accept loop running now belongs to: a loop left from an
 * earlier start in the same process (embedded) sees it changed and ends. */
static _Atomic unsigned g_generation = 0;

/* Reserve worker ownership BEFORE spawning, including DNS helper threads.
 * A timeout may end the control loop, but cannot make these workers disappear. */
static _Atomic unsigned g_workers = 0;
typedef struct { thread_fn fn; void *arg; } engine_work;
static void *engine_work_run(void *arg) {
  engine_work work = *(engine_work *)arg;
  free(arg);
  work.fn(work.arg);
  atomic_fetch_sub(&g_workers, 1);
  return NULL;
}
static int engine_worker_spawn(thread_fn fn, void *arg, size_t stack_size) {
  engine_work *work = malloc(sizeof(*work));
  if (!work) return -1;
  work->fn = fn; work->arg = arg;
  atomic_fetch_add(&g_workers, 1);
  if (thread_spawn(engine_work_run, work, stack_size) != 0) {
    atomic_fetch_sub(&g_workers, 1);
    free(work);
    return -1;
  }
  return 0;
}
int engine_has_workers(void) { return atomic_load(&g_workers) != 0 || doh_worker_count() != 0; }
unsigned engine_worker_count(void) { return atomic_load(&g_workers) + doh_worker_count(); }

typedef struct engine_conn {
  sock_t client, relay_up;
  char   host[256];
  int    route;
  struct engine_conn *next;
} engine_conn;
static mutex_t g_conn_mx;
static engine_conn *g_connections;
static unsigned g_connection_count;

/* Runtime selective detour state (`--detour-socks` / live `DETOUR-SOCKS` cmd). */
static mutex_t g_detour_mx;
static char    g_detour_host[64];
static int     g_detour_port;
static char    g_detour_user[128];
static char    g_detour_pass[128];
static int     g_detour_blackhole;
static _Atomic int g_detour_active_fast;

/* Only shutdown under this lock; the owner closes after removing its entry.
 * This avoids shutdown/close racing descriptor reuse in another subsystem. */
static void conn_relay_up(engine_conn *conn, sock_t up) {
  mutex_lock(&g_conn_mx);
  conn->relay_up = up;
  if (up != SOCK_INVALID && !atomic_load(&g_running)) shutdown(up, SHUT_RDWR_C);
  mutex_unlock(&g_conn_mx);
}
static void conn_set_meta(engine_conn *conn, const char *host, int route) {
  if (!conn) return;
  mutex_lock(&g_conn_mx);
  if (host && host[0]) {
    size_t k = 0;
    while (*host == '.') host++;
    for (size_t i = 0; host[i] && k + 1 < sizeof(conn->host); i++) {
      char c = host[i];
      if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
      conn->host[k++] = c;
    }
    while (k > 0 && conn->host[k - 1] == '.') k--;
    conn->host[k] = 0;
  }
  if (route >= 0) conn->route = route;
  mutex_unlock(&g_conn_mx);
}
static void conn_release(engine_conn *conn) {
  mutex_lock(&g_conn_mx);
  engine_conn **slot = &g_connections;
  while (*slot && *slot != conn) slot = &(*slot)->next;
  if (*slot) { *slot = conn->next; g_connection_count--; }
  mutex_unlock(&g_conn_mx);
  sock_close_graceful(conn->client);
  free(conn);
}

void engine_set_router_safe(int router_safe) {
  int on = router_safe ? 1 : 0;
  atomic_store_explicit(&g_router_safe_live, on, memory_order_relaxed);
  plat_set_router_safe(on);
}

int engine_is_router_safe(void) {
  return atomic_load_explicit(&g_router_safe_live, memory_order_relaxed);
}

/* ── output ─────────────────────────────────────────────────────────────
 * Every JSON line goes through engine_printf. NULL is stdout. g_out_mx is
 * made once, before the first engine starts (engine_init_once); until then
 * (the tests, an error before the start) lines are written without it, as
 * nothing else can be writing yet. */
static FILE       *g_out = NULL;
static int         g_out_off = 0;
static mutex_t     g_out_mx;
static _Atomic int g_out_mx_ready = 0;

void engine_set_output(FILE *out) {
  int locked = atomic_load_explicit(&g_out_mx_ready, memory_order_acquire);
  if (locked) mutex_lock(&g_out_mx);
  g_out = out;
  g_out_off = 0;
  if (locked) mutex_unlock(&g_out_mx);
}

void engine_output_off(void) {
  int locked = atomic_load_explicit(&g_out_mx_ready, memory_order_acquire);
  if (locked) mutex_lock(&g_out_mx);
  g_out_off = 1;
  g_out = NULL;
  if (locked) mutex_unlock(&g_out_mx);
}

void engine_printf(const char *fmt, ...) {
  int locked = atomic_load_explicit(&g_out_mx_ready, memory_order_acquire);
  if (locked) mutex_lock(&g_out_mx);
  FILE *f = g_out_off ? NULL : (g_out ? g_out : stdout);
  if (f) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fflush(f);
  }
  if (locked) mutex_unlock(&g_out_mx);
}

static int ip_literal(const char *h) {
  struct in_addr a4; struct in6_addr a6;
  return inet_pton(AF_INET, h, &a4) == 1 || inet_pton(AF_INET6, h, &a6) == 1;
}

/* ── one site, many names ────────────────────────────────────────────────
 * A site is reached under many names — www., api., cdn., gateway-us-east1-b.
 * — and a filter almost always treats them alike. So what one name teaches is
 * kept for its site as well, and a name with nothing of its own starts from
 * the site's, instead of paying the whole ladder again: a refusal for every
 * new name, or five seconds each on a network that drops silently. A name's
 * own entry always wins.
 *
 * The site is the registrable domain, by a deliberately small rule: the last
 * two labels, or three under a second level that is itself a public suffix
 * (example.co.uk, example.com.tr, ankara.bel.tr, example.uk.com). Where
 * unrelated people own the names under one parent — hosting and blog
 * platforms, shops, CDN customer names, dynamic DNS — there is no site to
 * share, and neither is there for an address. A list can never be complete,
 * so it leans one way: grouping strangers would give one of them another's
 * technique, while not grouping a real site only costs its names a ladder
 * each. When unsure, a name is left out of any group. Writes the site to out
 * and returns 1, or returns 0 when the host stands alone. */

/* Nothing under these is grouped. */
static const char *const SHARED_SUFFIX[] = {
  /* code, app and static-site hosting */
  "github.io", "githubusercontent.com", "gitlab.io", "bitbucket.io", "codeberg.page",
  "pages.dev", "vercel.app", "netlify.app", "surge.sh", "glitch.me", "neocities.org",
  "replit.app", "repl.co", "onrender.com", "fly.dev", "railway.app", "deno.dev",
  "herokuapp.com", "appspot.com", "run.app", "cloudfunctions.net", "firebaseapp.com",
  "web.app", "workers.dev", "r2.dev", "azurewebsites.net", "azureedge.net", "azurefd.net",
  "azurestaticapps.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net",
  "core.windows.net", "amazonaws.com", "elasticbeanstalk.com", "cloudfront.net",
  "googleusercontent.com", "storage.googleapis.com", "webflow.io",
  /* blogs, shops and personal pages */
  "blogspot.com", "wordpress.com", "tumblr.com", "wixsite.com", "weebly.com",
  "myshopify.com", "substack.com", "itch.io", "livejournal.com", "carrd.co",
  "ucoz.ru", "narod.ru",
  /* CDN customer names */
  "akamaized.net", "akamaihd.net", "akamaiedge.net", "edgekey.net", "edgesuite.net",
  "fastly.net", "fastlylb.net", "b-cdn.net", "kxcdn.com",
  /* dynamic DNS and tunnels */
  "duckdns.org", "ddns.net", "no-ip.org", "hopto.org", "zapto.org", "sytes.net",
  "dyndns.org", "ngrok.io", "ngrok.app", "ngrok-free.app", "trycloudflare.com",
  /* a public suffix a level deeper than the rule below sees: every name right
   * under it is a suffix of its own (a local education authority) */
  "sch.uk",
  NULL
};

/* Second levels under which people register their own names, under any
 * two-letter country domain (co.uk, com.tr, ac.ir, gob.mx, k12.tr). */
static const char *const GENERIC_SLD[] = {
  "co", "com", "net", "org", "gov", "edu", "ac", "gen", "biz", "info", "or", "ne", "go",
  "mil", "int", "nom", "ltd", "plc", "sch", "k12", "gob", "gouv", "govt", NULL
};

/* And these particular ones (the generic ones above, under one country only,
 * would split real sites such as web.de or ad.nl). */
static const char *const PUBLIC_2LD[] = {
  /* Turkey */
  "av.tr", "bbs.tr", "bel.tr", "dr.tr", "kep.tr", "name.tr", "nc.tr", "pol.tr",
  "tel.tr", "tsk.tr", "tv.tr", "web.tr",
  /* United Kingdom, Japan, Iran */
  "me.uk", "nhs.uk", "police.uk", "ad.jp", "ed.jp", "gr.jp", "lg.jp", "id.ir",
  /* Russia, Ukraine */
  "msk.ru", "spb.ru", "nov.ru", "msk.su", "spb.su", "kiev.ua", "kyiv.ua", "in.ua", "pp.ua",
  /* elsewhere */
  "id.au", "asn.au", "firm.in", "ind.in", "my.id", "web.id", "blog.br", "eti.br",
  "muni.il", "school.nz", "geek.nz", "kiwi.nz",
  /* second levels sold under generic domains (CentralNic and others) */
  "uk.com", "us.com", "eu.com", "gb.com", "de.com", "br.com", "cn.com", "jpn.com",
  "ru.com", "sa.com", "za.com", "kr.com", "hu.com", "no.com", "se.com", "qc.com",
  "uy.com", "gr.com", "ae.org", "us.org", "uk.net", "gb.net", "se.net", "hu.net",
  "in.net", "jp.net",
  NULL
};

/* h (n characters) is suf, or ends in "." + suf. */
static int under(const char *h, size_t n, const char *suf) {
  size_t m = strlen(suf);
  return n >= m && strcmp(h + n - m, suf) == 0 && (n == m || h[n - m - 1] == '.');
}

static int site_of(const char *h, char *out, size_t cap) {
  char low[256] = {0};
  size_t n = 0;
  out[0] = 0;
  for (; h[n] && n + 1 < sizeof(low); n++)
    low[n] = (h[n] >= 'A' && h[n] <= 'Z') ? (char)(h[n] + 32) : h[n];
  if (h[n]) return 0;                          /* longer than a name can be */
  if (n && low[n - 1] == '.') n--;             /* "example.com." */
  low[n] = 0;
  if (n == 0 || ip_literal(low)) return 0;
  for (int i = 0; SHARED_SUFFIX[i]; i++)
    if (under(low, n, SHARED_SUFFIX[i])) return 0;
  /* Where the last three labels start: dot[0] is the last dot, dot[1] the one
   * before it, dot[2] the one before that (-1 when there is none). */
  int dot[3] = { -1, -1, -1 }, nd = 0;
  for (int i = (int)n - 1; i >= 0 && nd < 3; i--) if (low[i] == '.') dot[nd++] = i;
  if (nd == 0) return 0;                       /* one label: "localhost" */
  int keep = 2;
  const char *sld = low + (dot[1] + 1);        /* the second-level label (dot[1] may be -1) */
  size_t sld_len = (size_t)(dot[0] - (dot[1] + 1));
  if (n - (size_t)dot[0] - 1 == 2) {           /* a two-letter country domain */
    for (int i = 0; GENERIC_SLD[i]; i++)
      if (strlen(GENERIC_SLD[i]) == sld_len && strncmp(sld, GENERIC_SLD[i], sld_len) == 0) keep = 3;
    /* Every two-letter name right under .us is a state, and the names under
     * a state are towns, schools and libraries: nobody's one site. */
    if (sld_len == 2 && strcmp(low + dot[0] + 1, "us") == 0) return 0;
  }
  for (int i = 0; PUBLIC_2LD[i]; i++)
    if (strcmp(sld, PUBLIC_2LD[i]) == 0) keep = 3;
  if (nd < keep - 1) return 0;                 /* "co.uk" itself is no one's site */
  int start = nd >= keep ? dot[keep - 1] + 1 : 0;
  /* example.blogspot.de, example.blogspot.com.tr: Blogger's country names */
  if (strncmp(low + start, "blogspot.", 9) == 0) return 0;
  if (n - (size_t)start + 1 > cap) return 0;
  memcpy(out, low + start, n - (size_t)start);
  out[n - (size_t)start] = 0;
  return 1;
}

/* The site to keep alongside h, if it is not h itself. */
static int site_key(const char *h, char *out, size_t cap) {
  return site_of(h, out, cap) && strcmp(out, h) != 0;
}

/* age_ms, used before its definition below. */
static uint64_t age_ms(uint64_t now, uint64_t t);

/* ── hosts the network cut ───────────────────────────────────────────────
 * A filter that lets the handshake through and then stops the transfer (see
 * "cut detection" further down) does it to every connection to that host, and
 * the browser opens another one a second later. Two costs follow; this table
 * ends both:
 *
 *   - the next connection's handshake succeeds again, so the log claims a
 *     bypass for a page that never loaded. A cut within CUT_RECENT_MS is what
 *     the log is about, and it says `[CUT]` instead (BUG-2026-059);
 *   - hs_on_cut() cycles onto the next handshake technique, but a byte cap on
 *     the download stream is not a property of the ClientHello: every
 *     technique is cut in the same place. After CUT_QUIET_HITS cuts in a row
 *     the host is held for CUT_QUIET_MS and no technique is cycled onto it.
 *
 * A connection that answers a request ends the hold (cut_clear, from ok_put).
 */
#define CUT_RECENT_MS  (2 * 60 * 1000)
#define CUT_QUIET_MS   (5 * 60 * 1000)
#define CUT_QUIET_HITS 2
#define BYPASS_SAME_MS 10000   /* one [DPI Bypass] line per host per 10 s */

static cutmem_slot g_cut[CUTMEM_SLOTS];
static mutex_t    g_cut_mx;
/* Not the cuts: the bypass lines already written. Connections to one name
 * race before the first learn lands, and each writes the same line — four for
 * cloudflare-dns.com in one second on a device capture. */
static cutmem_slot g_bypass_told[CUTMEM_SLOTS];
static mutex_t    g_bypass_mx;

/* One more cut for the host (see above). */
static void cut_note(const char *h) {
  uint64_t now = now_ms();
  mutex_lock(&g_cut_mx);
  cutmem_hit(g_cut, CUTMEM_SLOTS, h, now, CUT_RECENT_MS, CUT_QUIET_HITS, CUT_QUIET_MS);
  mutex_unlock(&g_cut_mx);
}

static int cut_recent(const char *h) {
  int yes;
  mutex_lock(&g_cut_mx);
  yes = cutmem_recent(g_cut, CUTMEM_SLOTS, h, now_ms(), CUT_RECENT_MS);
  mutex_unlock(&g_cut_mx);
  return yes;
}

static int cut_quiet(const char *h) {
  int yes;
  mutex_lock(&g_cut_mx);
  yes = cutmem_quiet(g_cut, CUTMEM_SLOTS, h, now_ms());
  mutex_unlock(&g_cut_mx);
  return yes;
}

/* The host answered a request: not cut, and nothing to hold. */
static void cut_clear(const char *h) {
  mutex_lock(&g_cut_mx);
  cutmem_clear(g_cut, CUTMEM_SLOTS, h);
  mutex_unlock(&g_cut_mx);
}

/* 1 while this is the first bypass line for the host in BYPASS_SAME_MS. */
static int bypass_news(const char *h) {
  int first;
  mutex_lock(&g_bypass_mx);
  first = cutmem_once(g_bypass_told, CUTMEM_SLOTS, h, now_ms(), BYPASS_SAME_MS);
  mutex_unlock(&g_bypass_mx);
  return first;
}

/* ── sites seen working ─────────────────────────────────────────────────
 * A connection to some name of a site that answered a request and was never
 * cut shows the site works through Shroudly. A ladder that gives up on
 * another of its names soon after is about that name alone (an API, a
 * tracker or a WebSocket that turns this client away): not the network
 * blocking the site, and the report says so, so the app does not raise an
 * alarm over a page that loads. Keyed by site, or by the name itself where it
 * has none (an address, a name under a shared suffix). */
#define OK_SLOTS     128
#define OK_RECENT_MS (10 * 60 * 1000)
static struct { char site[256]; uint64_t t; } g_ok[OK_SLOTS];
static mutex_t g_ok_mx;

static void ok_key(const char *h, char *out, size_t cap) {
  if (!site_of(h, out, cap)) { strncpy(out, h, cap - 1); out[cap - 1] = 0; }
}

static void ok_put(const char *h) {
  char k[256];
  ok_key(h, k, sizeof(k));
  if (!k[0]) return;
  uint64_t now = now_ms();
  mutex_lock(&g_ok_mx);
  int slot = 0;
  for (int i = 0; i < OK_SLOTS; i++) {
    if (g_ok[i].site[0] && strcmp(g_ok[i].site, k) == 0) { slot = i; break; }
    if (g_ok[i].t < g_ok[slot].t) slot = i;   /* else the oldest (or an empty one) */
  }
  memcpy(g_ok[slot].site, k, strlen(k) + 1);
  g_ok[slot].t = now;
  mutex_unlock(&g_ok_mx);
  /* It answers: whatever was cut before is over, and a held host is free. */
  cut_clear(h);
}

static int ok_recent(const char *h) {
  char k[256];
  ok_key(h, k, sizeof(k));
  if (!k[0]) return 0;
  int yes = 0;
  mutex_lock(&g_ok_mx);
  uint64_t now = now_ms();
  for (int i = 0; i < OK_SLOTS; i++)
    if (g_ok[i].site[0] && strcmp(g_ok[i].site, k) == 0) { yes = age_ms(now, g_ok[i].t) < OK_RECENT_MS; break; }
  mutex_unlock(&g_ok_mx);
  return yes;
}

/* ── names whose real ClientHello carried ECH ────────────────────────────
 * A probe cannot send ECH: a real Encrypted ClientHello needs a config from
 * the name's HTTPS RR and HPKE to seal the inner hello, neither of which the
 * probe has. So BlockCheck measures a ClientHello the browser never sends for
 * these names, and what it finds is not comparable to the traffic that is
 * actually filtered (BUG-2026-058). The engine sees the real hellos, so it
 * remembers which names had ECH, and the probe is told: its result is marked
 * in the log, and it does not overwrite what real traffic taught.
 * Short-lived, since a CDN answers per name and per config. */
#define ECH_SLOTS   64
#define ECH_SEEN_MS (10 * 60 * 1000)
static struct { char host[256]; uint64_t t; } g_ech[ECH_SLOTS];
static mutex_t g_ech_mx;

/* A real ClientHello with an ECH extension went out for this name. */
void engine_note_ech(const char *h) {
  if (!h || !h[0]) return;
  uint64_t now = now_ms();
  mutex_lock(&g_ech_mx);
  int slot = 0;
  for (int i = 0; i < ECH_SLOTS; i++) {
    if (g_ech[i].host[0] && strcmp(g_ech[i].host, h) == 0) { slot = i; break; }
    if (g_ech[i].t < g_ech[slot].t) slot = i;   /* else the oldest (or an empty one) */
  }
  snprintf(g_ech[slot].host, sizeof(g_ech[slot].host), "%s", h);
  g_ech[slot].t = now;
  mutex_unlock(&g_ech_mx);
}

/* 1 when the browser's own traffic to this name carried ECH not long ago. */
int engine_ech_seen(const char *h) {
  int yes = 0;
  if (!h || !h[0]) return 0;
  mutex_lock(&g_ech_mx);
  uint64_t now = now_ms();   /* under the lock: see age_ms */
  for (int i = 0; i < ECH_SLOTS; i++)
    if (g_ech[i].host[0] && strcmp(g_ech[i].host, h) == 0) { yes = age_ms(now, g_ech[i].t) < ECH_SEEN_MS; break; }
  mutex_unlock(&g_ech_mx);
  return yes;
}

/* ── hosts that came to nothing ──────────────────────────────────────────
 * The names whose last ladder ended with nothing answered, and when (see
 * COOL_MS). Keyed by the name itself: one dead endpoint says nothing about
 * the other names of its site. */
#define COOL_SLOTS 64
static struct { char host[256]; uint64_t t; } g_cool[COOL_SLOTS];
static mutex_t g_cool_mx;

static void cool_put(const char *h) {
  if (!h[0]) return;
  mutex_lock(&g_cool_mx);
  int slot = 0;
  for (int i = 0; i < COOL_SLOTS; i++) {
    if (g_cool[i].host[0] && strcmp(g_cool[i].host, h) == 0) { slot = i; break; }
    if (g_cool[i].t < g_cool[slot].t) slot = i;   /* else the oldest (or an empty one) */
  }
  snprintf(g_cool[slot].host, sizeof(g_cool[slot].host), "%s", h);
  g_cool[slot].t = now_ms();
  mutex_unlock(&g_cool_mx);
}

static int cool_is(const char *h) {
  int yes = 0;
  mutex_lock(&g_cool_mx);
  uint64_t now = now_ms();   /* under the lock: see age_ms */
  for (int i = 0; i < COOL_SLOTS; i++)
    if (g_cool[i].host[0] && strcmp(g_cool[i].host, h) == 0) { yes = age_ms(now, g_cool[i].t) < COOL_MS; break; }
  mutex_unlock(&g_cool_mx);
  return yes;
}

/* Something answered for the host. */
static void cool_drop(const char *h) {
  mutex_lock(&g_cool_mx);
  for (int i = 0; i < COOL_SLOTS; i++)
    if (g_cool[i].host[0] && strcmp(g_cool[i].host, h) == 0) { g_cool[i].host[0] = 0; g_cool[i].t = 0; break; }
  mutex_unlock(&g_cool_mx);
}

/* Room for one more re-dialled connection (see EXTRA_LEGS_MAX): 1 with it
 * taken, to be given back with room_give once that connection is closed or
 * becomes the one relayed. */
static _Atomic int g_extra_legs = 0;

#define MAX_CONNS_ROUTER_SAFE         256
#define EXTRA_LEGS_ROUTER_SAFE_MAX     16
#define LEG_ROUTER_SAFE_MAX             2
#define RACE_ROUTER_SAFE_MAX_MS      7500
#define DIAL_ROUTER_SAFE_MAX_TRIES      2
#define ROUTER_SAFE_INFLIGHT_DIALS_MAX  8
#define ROUTER_SAFE_DIAL_PACE_MS       12

static _Atomic int g_inflight_dials = 0;
static mutex_t     g_dial_pace_mx;
static uint64_t    g_next_dial_ms = 0;

static int room_take(void) {
  int cap = engine_is_router_safe() ? EXTRA_LEGS_ROUTER_SAFE_MAX : EXTRA_LEGS_MAX;
  if (atomic_fetch_add(&g_extra_legs, 1) < cap) return 1;
  atomic_fetch_sub(&g_extra_legs, 1);
  return 0;
}
static void room_give(void) { atomic_fetch_sub(&g_extra_legs, 1); }

/* ── per-host learned strategy, and where a silent ladder left off ─────────
 * The rules live in learnmem.c: which entry wins (the network's own before the
 * unscoped ones, the name before its site), when a technique is old enough to
 * be re-checked, when a resume point expires, and what a full table evicts.
 * They are asserted by the host-side tests, with the clock passed in, so none
 * of it needs a socket or a device to verify.
 *
 * What stays here is the engine's side of the contract: one table per process,
 * the lock that serialises it, which site a host belongs to (site_of), and the
 * scope the app says this connection is on.
 *
 * Before L4 both tables were keyed by the host name alone, so a technique
 * learned on one operator was replayed on the next one — and on a network that
 * drops a blocked handshake without a word there is no unlearn signal, so every
 * connection kept paying for it (docs/08 §21). With a scope, an entry learned
 * on network A is used on network A, and any other network falls back to the
 * unscoped entries: exactly what a build that never sends a scope keeps using,
 * so nothing changes for it. */
static learnmem g_lm;
static mutex_t  g_hs_mx;
static char     g_scope[LM_SCOPE_MAX] = LM_SCOPE_GLOBAL;
static unsigned g_scope_generation;
typedef engine_net_context raw_context;
/* Defined further down with the UDP path, which reads it under its own lock
 * (`L6`): the QUIC decision is per network, and this function must not make
 * that path take the learned memory's lock. */
static mutex_t  g_udp_mx;
static char     g_scope_udp[LM_SCOPE_MAX];
/* The lock only exists once engine_init_once() has run, and the command line
 * is parsed before engine_start(): a scope given there is stored without it,
 * which is safe because nothing else is running yet. */
static int      g_locks_ready;
static void winner_clear(void);
static void reachability_clear(void);

void engine_set_net_scope(const char *scope) {
  char n[LM_SCOPE_MAX];
  learnmem_scope(scope, n, sizeof(n));
  if (!g_locks_ready) {
    /* Called from the command line, before engine_start(): no other thread is
     * running, so there is no lock to take yet. */
    if (strcmp(g_scope, n)) g_scope_generation++;
    memcpy(g_scope, n, sizeof(g_scope));
    memcpy(g_scope_udp, n, sizeof(g_scope_udp));
    return;
  }
  mutex_lock(&g_hs_mx);
  if (strcmp(g_scope, n)) {
    g_scope_generation++;
    /* Scope -> DNS cache lock; resolver code never takes the scope lock. */
    doh_clear_cache();
    fake_ttl_learn_reset();
    winner_clear();
    reachability_clear();
    mutex_lock(&g_cut_mx); memset(g_cut, 0, sizeof(g_cut)); mutex_unlock(&g_cut_mx);
    mutex_lock(&g_bypass_mx); memset(g_bypass_told, 0, sizeof(g_bypass_told)); mutex_unlock(&g_bypass_mx);
    mutex_lock(&g_ok_mx); memset(g_ok, 0, sizeof(g_ok)); mutex_unlock(&g_ok_mx);
    mutex_lock(&g_cool_mx); memset(g_cool, 0, sizeof(g_cool)); mutex_unlock(&g_cool_mx);
  }
  memcpy(g_scope, n, sizeof(g_scope));
  mutex_unlock(&g_hs_mx);
  /* The UDP path decides QUIC per network too, and must not take the learned
   * memory's lock to read it (`L6`). */
  mutex_lock(&g_udp_mx);
  memcpy(g_scope_udp, n, sizeof(g_scope_udp));
  mutex_unlock(&g_udp_mx);
}

/* Caller holds g_hs_mx. The scope every lookup and store from now on uses. */
static void scope_copy(char *out) { memcpy(out, g_scope, LM_SCOPE_MAX); }
static int context_current_locked(const engine_net_context *ctx) {
  return ctx && ctx->generation == g_scope_generation && !strcmp(ctx->scope, g_scope);
}


engine_net_context engine_network_snapshot(void) {
  engine_net_context ctx;
  mutex_lock(&g_hs_mx);
  scope_copy(ctx.scope);
  ctx.generation = g_scope_generation;
  ctx.ttl_generation = fake_ttl_generation();
  mutex_unlock(&g_hs_mx);
  return ctx;
}


/* How long ago t was. Another thread may have stored t after the caller read
 * the clock, which makes t the later of the two: that is no time at all, not
 * an unsigned wrap to half a billion years. */
static uint64_t age_ms(uint64_t now, uint64_t t) { return t > now ? 0 : now - t; }

/* Caller holds g_hs_mx. The host, and its site when it has one. */
static void hs_learn_locked(const char *sc, const char *h, int preset, uint64_t t) {
  char site[256];
  int in_site = site_of(h, site, sizeof(site));   /* its site, perhaps h itself */
  learnmem_learn(&g_lm, sc, h, in_site ? site : NULL, preset, t);
}

/* The technique a ladder should open this host with, or -1. *inherited says
 * whether it came from the site's entry (may be NULL). */
/* Caller holds the scope lock. */
static int hs_get_locked(const char *h, int *inherited, const char *scope) {
  char site[256];
  int has_site = site_key(h, site, sizeof(site));
  return learnmem_recall(&g_lm, scope, h, has_site ? site : NULL, now_ms(), inherited, NULL);
}

/* What an earlier run learned, in the scope its line named: NULL or anything
 * that is not a scope token is the unscoped memory, which is every entry a
 * pre-L4 build wrote. */
static void hs_learn_scoped(const char *scope, const char *h, int preset, uint64_t t) {
  char sc[LM_SCOPE_MAX];
  learnmem_scope(scope, sc, sizeof(sc));
  mutex_lock(&g_hs_mx);
  hs_learn_locked(sc, h, preset, t);
  mutex_unlock(&g_hs_mx);
}

/* The technique a ladder started with failed and the untouched request then
 * got through: forget it where it came from — the host's own entry, or the
 * site's, in the scope that supplied it — so a stale entry does not go on
 * costing every other name of the site a failed attempt. */
static void hs_unlearn(const engine_net_context *ctx, const char *h, int inherited) {
  char site[256];
  int has_site = site_key(h, site, sizeof(site));
  mutex_lock(&g_hs_mx);
  if (context_current_locked(ctx)) learnmem_unlearn(&g_lm, ctx->scope, h, has_site ? site : NULL, inherited);
  mutex_unlock(&g_hs_mx);
}

/* Where a host's ladder starts: *from >= 0 to carry on its own silent search
 * from there, else *learned >= 0 to open with a known technique (*inherited
 * when it is the site's; *stale when it was learned so long ago that it is to
 * be checked again), else neither. A resume point comes before a learned
 * technique: it means the last ladder, that technique included, came to
 * nothing. resume: 0 to ignore resume points (only TLS ladders keep going
 * through silence). With nothing of its own and nothing learned, a name
 * carries on where its site's last name left off (*site_from). The rules are
 * learnmem_open()'s; this is the lock, the scope and the site around it. */
static void ladder_start(const engine_net_context *ctx, const char *h, int resume,
                         int *from, int *learned, int *inherited, int *stale, int *site_from) {
  char site[256];
  int has_site = site_key(h, site, sizeof(site));
  *from = -1; *learned = -1; *inherited = 0; *stale = 0; *site_from = 0;
  mutex_lock(&g_hs_mx);
  if (context_current_locked(ctx))
    learnmem_open(&g_lm, ctx->scope, h, has_site ? site : NULL, resume, now_ms(),
                  from, learned, inherited, stale, site_from);
  mutex_unlock(&g_hs_mx);
}

static void rs_put(const engine_net_context *ctx, const char *h, int next) {
  char site[256];
  int in_site = site_of(h, site, sizeof(site));
  mutex_lock(&g_hs_mx);
  if (context_current_locked(ctx))
    learnmem_note_resume(&g_lm, ctx->scope, h, in_site ? site : NULL, next, now_ms());
  mutex_unlock(&g_hs_mx);
}

static void rs_drop(const engine_net_context *ctx, const char *h) {
  mutex_lock(&g_hs_mx);
  if (context_current_locked(ctx)) learnmem_drop_resume_scoped(&g_lm, ctx->scope, h);
  mutex_unlock(&g_hs_mx);
}

static void scoped_cool(const engine_net_context *ctx, const char *h, int good) {
  mutex_lock(&g_hs_mx);
  if (context_current_locked(ctx)) { if (good) cool_drop(h); else cool_put(h); }
  mutex_unlock(&g_hs_mx);
}

static void scoped_ok(const engine_net_context *ctx, const char *h) {
  mutex_lock(&g_hs_mx);
  if (context_current_locked(ctx)) ok_put(h);
  mutex_unlock(&g_hs_mx);
}

/* A preset that can do nothing on this platform (a decoy where decoys are not
 * built, see fake.h) would only send the payload untouched under another
 * name: a wasted attempt, and a false "opened with" if it ever got through. */
static int preset_usable(const strategy *st) {
  for (int i = 0; i < st->n_ops; i++)
    if (st->ops[i].kind != OP_FAKE || fake_available()) return 1;
  return 0;
}

static int usable_presets(void) {
  int n = 0;
  for (int i = 0; i < strategy_preset_count(); i++) n += preset_usable(strategy_preset(i));
  return n;
}

/* The network let a connection to this host start and then cut it. Whatever
 * opened it is not enough here, so the next connection starts with the next
 * technique. Cycling is cheap — every technique still has to produce a real
 * handshake before it is used — and it settles on the first one that is not
 * cut. This is what keeps working when a filter changes what it looks at.
 * Only techniques that can do something here are cycled onto: one that cannot
 * would send the request untouched, and be remembered as what works. */
static void hs_on_cut_locked(const engine_net_context *ctx, const char *h, int ech) {
  int np = strategy_preset_count();
  if (np <= 0 || !g_cfg.auto_probe) return;
  /* Cut twice in a row, moments apart: what is being filtered is not the
   * handshake. Every technique produces the same ServerHello and the same
   * stream after it, so the next one is cut in the same place — and cycling
   * onto it costs a full ladder per connection to learn that again
   * (BUG-2026-059). Hold the technique the host already opens with until
   * cut_clear() says something answered. */
  if (cut_quiet(h)) return;
  int cur = hs_get_locked(h, NULL, ctx->scope);
  /* Fix-25 (MCI AUTO): walk the *ladder's* order, not the table's.
   *
   * `next = (cur + k) % np` was a rotation of the raw preset table, which is a
   * completely different sequence from the order strategy_ladder_order()
   * builds. The two only agreed by accident at index 0. So a host that had
   * learned the last technique of the ladder -- `oob-mci`, index 36, the one
   * that actually works on a silently-dropping network -- had its next cut
   * rotate onto index 0, `tlsrec-midsld`, the most SNI-anchored preset in the
   * table. That is the same class of preset the ladder had just spent its
   * budget learning *not* to use here, so every cut walked the host straight
   * back into a technique known to fail on this network, and the host looked
   * unreachable while a working technique sat in memory.
   *
   * The ladder order is asked for the same ECH answer the ladder itself uses,
   * and the walk starts just after `cur` in *that* sequence. One consequence
   * is worth stating: the ECH-agnostic transport front (`oob-mci`,
   * `multioob-merge`) is now reached first from anywhere in the list, which is
   * what makes a cut recoverable on MCI instead of terminal. */
  int ord[STRATEGY_MAX_PRESETS];
  /* The ECH answer this connection was built with, not a fresh lookup: the
   * caller already holds g_hs_mx (see tls_cut), and asking engine_ech_seen()
   * here would take a second lock under it for a value the caller has. */
  int nord = strategy_ladder_order(ord, STRATEGY_MAX_PRESETS, ech);
  if (nord <= 0 || nord > np) {
    for (int i = 0; i < np; i++) ord[i] = i;
    nord = np;
  }
  /* Walk the order from just after `cur` and take the first preset this
   * platform can actually use (a build without decoys cannot run `fake`).
   * Because the ECH-agnostic front is at the head of the order, this reaches
   * `oob-mci` from anywhere: on a silently-dropping network a cut becomes
   * recoverable instead of terminal. */
  int start = 0;
  if (cur >= 0) {
    start = -1;
    for (int k = 0; k < nord; k++)
      if (ord[k] == cur) {
        start = k;
        break;
      }
    if (start < 0) start = nord - 1;   /* not in this order: begin at the front */
  }
  int next = -1;
  for (int k = 1; k <= nord; k++) {
    int cand = ord[((start + k) % nord + nord) % nord];
    if (cand == cur) continue;
    if (!preset_usable(strategy_preset(cand))) continue;
    next = cand;
    break;
  }
  if (next < 0) return;
  /* For this name only: a cut is one connection's word, a guess to try next
   * rather than enough evidence to move the whole site. Only this scope's
   * host resume state is superseded. */
  learnmem_learn(&g_lm, ctx->scope, h, NULL, next, now_ms());
}

const engine_stats *engine_get_stats(void) { return &g_stats; }
int engine_is_running(void) { return atomic_load(&g_running); }

void engine_emit_stats(void) {
  engine_printf("{\"type\":\"stats\",\"conns_total\":%llu,\"conns_active\":%llu,"
         "\"bytes_up\":%llu,\"bytes_down\":%llu,\"desync\":%llu,"
         "\"tls\":%llu,\"http\":%llu,\"probe_ok\":%llu,\"probe_fail\":%llu,\"blocked\":%llu,"
         "\"udp_desync\":%llu,\"domestic_bypass\":%llu,"
         "\"kernel_stalls\":%llu,\"forged_rst\":%llu,\"remote_rst\":%llu,"
         "\"half_open_throttled\":%llu,\"detour_routed\":%llu,\"user_blocked\":%llu}\n",
         (unsigned long long)atomic_load(&g_stats.conns_total),
         (unsigned long long)atomic_load(&g_stats.conns_active),
         (unsigned long long)atomic_load(&g_stats.bytes_up),
         (unsigned long long)atomic_load(&g_stats.bytes_down),
         (unsigned long long)atomic_load(&g_stats.desync_applied),
         (unsigned long long)atomic_load(&g_stats.tls_seen),
         (unsigned long long)atomic_load(&g_stats.http_seen),
         (unsigned long long)atomic_load(&g_stats.probe_success),
         (unsigned long long)atomic_load(&g_stats.probe_fail),
         (unsigned long long)adblock_total(),
         (unsigned long long)atomic_load(&g_stats.udp_desync_applied),
         (unsigned long long)atomic_load(&g_stats.domestic_bypassed),
         (unsigned long long)atomic_load(&g_stats.kernel_stalls),
         (unsigned long long)atomic_load(&g_stats.forged_rsts),
         (unsigned long long)atomic_load(&g_stats.remote_rst_shortcircuits),
         (unsigned long long)atomic_load(&g_stats.half_open_throttled),
         (unsigned long long)atomic_load(&g_stats.detour_routed),
         (unsigned long long)atomic_load(&g_stats.user_blocked));
}

static void conns_out_line(const char *line) {
  if (line && line[0]) engine_printf("%s", line);
}

void engine_emit_conns(void) {
  conns_emit(conns_out_line);
}

int engine_parse_detour_socks(engine_config *cfg, const char *spec) {
  if (!cfg || !spec || !spec[0]) return -1;
  while (*spec == ' ' || *spec == '\t') spec++;
  if (!strcmp(spec, "off") || !strcmp(spec, "none") || !strcmp(spec, "0")) {
    cfg->detour_host[0] = 0;
    cfg->detour_port = 0;
    cfg->detour_blackhole = 0;
    return 0;
  }
  const char *colon = strrchr(spec, ':');
  if (!colon || colon == spec || colon[1] == 0) return -1;
  char *endp = NULL;
  long p = strtol(colon + 1, &endp, 10);
  if (!endp || *endp != 0 || p < 1 || p > 65535) return -1;
  const char *hs = spec;
  size_t hl = (size_t)(colon - spec);
  if (hl >= 2 && hs[0] == '[' && hs[hl - 1] == ']') { hs++; hl -= 2; }
  if (hl == 0 || hl >= sizeof(cfg->detour_host)) return -1;
  memcpy(cfg->detour_host, hs, hl);
  cfg->detour_host[hl] = 0;
  cfg->detour_port = (int)p;
  cfg->detour_blackhole = 1;
  return 0;
}

int engine_parse_detour_auth(engine_config *cfg, const char *spec) {
  if (!cfg || !spec) return -1;
  if (!spec[0]) {
    cfg->detour_user[0] = 0;
    cfg->detour_pass[0] = 0;
    return 0;
  }
  const char *colon = strchr(spec, ':');
  if (!colon || colon == spec || colon[1] == 0) return -1;
  size_t ul = (size_t)(colon - spec);
  size_t pl = strlen(colon + 1);
  if (ul >= sizeof(cfg->detour_user) || pl >= sizeof(cfg->detour_pass)) return -1;
  memcpy(cfg->detour_user, spec, ul);
  cfg->detour_user[ul] = 0;
  memcpy(cfg->detour_pass, colon + 1, pl + 1);
  return 0;
}

/* ── SOCKS handshake (client side) ──────────────────────────────────────── */
/* Reads the greeting and the CONNECT (or SOCKS5 UDP ASSOCIATE) request, fills
 * in what the client asked for.
 * Does NOT send the final reply — the caller dials upstream first and then
 * calls socks_reply(), per RFC 1928, so the client learns the true connect
 * result.
 *
 * SOCKS4 and SOCKS4a are accepted as well as SOCKS5 (unless --auth-file asks
 * for a password, which they cannot give). Plenty of clients fall back to
 * them: Firefox's system "SOCKS" setting, WinINet's "socks=" (what a Windows
 * program reading the system proxy gets), a PAC file's "SOCKS". */
typedef struct {
  char     host[256];
  uint16_t port;
  int      ver;        /* 4 or 5, or 1 for HTTP CONNECT: decides the reply format */
  /* 0x01 CONNECT, or (SOCKS5 only) 0x03 UDP ASSOCIATE: host and port are
   * then where the client says it will send its datagrams from; see
   * udp_associate() for when that is used. */
  int      cmd;
  uint8_t  atyp;       /* SOCKS5: 1 IPv4, 3 name, 4 IPv6 */
  uint8_t  addr[16];   /* SOCKS5 ATYP 1 (first 4 bytes) or 4: the address as sent */
  /* A SOCKS4 client resolved the name itself, through the system's DNS, and
   * asks for a known block page: that DNS was poisoned. The real name is in
   * the first payload; see handle(). 0.0.0.0 and loopback do not count — a
   * hosts file, an ad blocker or the user's own filtering DNS answers with
   * those on purpose, and they are connected to as asked. */
  int      blockpage;
} socks_req;

static int recv_exact(sock_t c, uint8_t *b, int n) {
  int got = 0;
  while (got < n) {
    int r = recv(c, (char *)b + got, n - got, 0);
    if (r <= 0) return -1;
    got += r;
  }
  return 0;
}

/* A NUL-terminated SOCKS4 field (user id, SOCKS4a host name). out may be NULL
 * to skip it. Anything longer than a host name can be is refused. */
static int recv_cstr(sock_t c, char *out, size_t cap) {
  size_t n = 0;
  for (;;) {
    uint8_t ch;
    if (recv_exact(c, &ch, 1) != 0) return -1;
    if (ch == 0) break;
    if (++n > 255) return -1;
    if (out && n < cap) out[n - 1] = (char)ch;
  }
  if (out) out[n < cap ? n : cap - 1] = 0;
  return 0;
}

/* rep: 0x5A granted, 0x5B rejected or failed. */
static int socks4_reply(sock_t c, uint8_t rep) {
  uint8_t r[8] = { 0x00, rep, 0,0, 0,0,0,0 };
  return sock_send_all(c, r, 8, 0);
}

/* rep: 0x00 success, 0x05 refused, 0x04 host unreachable, 0x01 general. */
static int socks5_reply(sock_t c, uint8_t rep) {
  uint8_t r[10] = { 0x05, rep, 0, 0x01, 0,0,0,0, 0,0 };
  return sock_send_all(c, r, 10, 0);
}

static int send_str(sock_t c, const char *s) { return sock_send_all(c, (const uint8_t *)s, strlen(s), 0); }

/* Tell the client whether its connection is up, in its own protocol. */
static int socks_reply(sock_t c, const socks_req *rq, int ok) {
  if (rq->ver == 1) {
    static const char yes[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    static const char no[]  = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    return ok ? send_str(c, yes) : send_str(c, no);
  }
  if (rq->ver == 4) return socks4_reply(c, ok ? 0x5A : 0x5B);
  return socks5_reply(c, ok ? 0x00 : 0x04);
}

/* SOCKS4: VN CD DSTPORT DSTIP USERID\0, and for SOCKS4a (DSTIP 0.0.0.x, x
 * not 0) the host name\0 after that. VN and CD are already read. */
static int socks4_accept(sock_t c, int cmd, socks_req *rq) {
  uint8_t h[6];
  if (recv_exact(c, h, 6) != 0) return -1;
  rq->ver = 4;
  rq->cmd = cmd;
  rq->port = (uint16_t)((h[0] << 8) | h[1]);
  if (recv_cstr(c, NULL, 0) != 0) return -1;            /* user id: unused */
  if (cmd != 0x01) { socks4_reply(c, 0x5B); return -1; } /* only CONNECT */
  if (h[2] == 0 && h[3] == 0 && h[4] == 0 && h[5] != 0) {
    /* SOCKS4a: the client left the name to us, so it goes through our own
     * resolver like any SOCKS5 name. */
    if (recv_cstr(c, rq->host, sizeof(rq->host)) != 0 || !rq->host[0]) {
      socks4_reply(c, 0x5B); return -1;
    }
    return 0;
  }
  snprintf(rq->host, sizeof(rq->host), "%u.%u.%u.%u", h[2], h[3], h[4], h[5]);
  uint32_t ip = ((uint32_t)h[2] << 24) | ((uint32_t)h[3] << 16) | ((uint32_t)h[4] << 8) | h[5];
  rq->blockpage = doh_ipv4_is_blockpage(ip);
  return 0;
}

/* ── authentication (optional) ───────────────────────────────────────────
 * With --auth-file the port is not open to everything on this machine: a
 * SOCKS5 client must offer username/password (method 0x02, RFC 1929) and
 * give the ones in the file; SOCKS4, which has no password, is refused.
 * Without it nothing changes. */
int engine_load_auth(engine_config *cfg, const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) return -1;
  char line[600];
  size_t n = fread(line, 1, sizeof(line) - 1, f);
  fclose(f);
  line[n] = 0;
  if (strlen(line) != n) return -1;                   /* a NUL byte inside */
  while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = 0;
  if (strpbrk(line, "\r\n")) return -1;               /* more than one line */
  char *colon = strchr(line, ':');
  if (!colon) return -1;
  size_t ul = (size_t)(colon - line), pl = n - ul - 1;
  if (ul < 1 || ul > 255 || pl < 1 || pl > 255) return -1;
  memcpy(cfg->auth_user, line, ul); cfg->auth_user[ul] = 0;
  memcpy(cfg->auth_pass, colon + 1, pl); cfg->auth_pass[pl] = 0;
  memset(line, 0, sizeof(line));
  return 0;
}

/* ── stand-in addresses (--fake-net) ─────────────────────────────────────
 * A tunnel that answers names with made-up addresses from a pool of its own
 * (Android's: 198.18.0.0/15) maps them back to names before they get here.
 * One that does arrive outlived its mapping and leads nowhere, so it is
 * refused at once rather than dialled until the connect times out. */
int engine_add_fake_net(engine_config *cfg, const char *spec) {
  char buf[512];
  if (!spec || strlen(spec) >= sizeof(buf)) return -1;
  strcpy(buf, spec);
  int any = 0;
  for (char *next = buf; next; ) {
    char *tok = next, *comma = strchr(tok, ',');
    if (comma) { *comma = 0; next = comma + 1; } else next = NULL;
    while (*tok == ' ') tok++;
    for (char *e = tok + strlen(tok); e > tok && e[-1] == ' '; ) *--e = 0;
    if (!*tok) continue;
    if (cfg->fake_net_n >= ENGINE_FAKE_NET_MAX) return -1;
    char *slash = strchr(tok, '/');
    long bits = -1;
    if (slash) {
      char *end = NULL;
      *slash = 0;
      if (!slash[1]) return -1;
      bits = strtol(slash + 1, &end, 10);
      if (!end || *end) return -1;
    }
    struct in_addr a4; struct in6_addr a6;
    int fam, max;
    uint8_t addr[16] = { 0 };
    if (inet_pton(AF_INET, tok, &a4) == 1) { fam = AF_INET; max = 32; memcpy(addr, &a4, 4); }
    else if (inet_pton(AF_INET6, tok, &a6) == 1) { fam = AF_INET6; max = 128; memcpy(addr, &a6, 16); }
    else return -1;
    if (bits < 0) bits = max;
    if (bits > max) return -1;
    int k = cfg->fake_net_n++;
    cfg->fake_net[k].fam = fam;
    cfg->fake_net[k].bits = (int)bits;
    memcpy(cfg->fake_net[k].addr, addr, 16);
    any = 1;
  }
  return any ? 0 : -1;
}

/* ── names the app watches (--watch) ─────────────────────────────────────
 * See engine.h. A small table of the names told lately, so a page or a call
 * that opens many connections to one name is one event every
 * ENGINE_WATCH_EVERY_MS, not one per connection. A full table reuses its
 * oldest slot. */
#define WATCH_SLOTS 64
static struct { char host[256]; uint64_t t; } g_seen[WATCH_SLOTS];
static mutex_t g_seen_mx;

int engine_add_watch(engine_config *cfg, const char *domain) {
  if (!cfg || !domain || cfg->watch_n >= ENGINE_WATCH_MAX) return -1;
  size_t n = strlen(domain);
  if (n && domain[n - 1] == '.') n--;
  if (n < 3 || n >= sizeof(cfg->watch[0]) || domain[0] == '.' || !memchr(domain, '.', n)) return -1;
  char *d = cfg->watch[cfg->watch_n];
  for (size_t i = 0; i < n; i++) {
    char c = (char)tolower((unsigned char)domain[i]);
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) return -1;
    d[i] = c;
  }
  d[n] = 0;
  cfg->watch_n++;
  return 0;
}

int engine_add_direct(engine_config *cfg, const char *spec) {
  if (!cfg || !spec) return -1;
  int added = 0;
  const char *p = spec;
  while (*p && cfg->direct_n < ENGINE_DIRECT_MAX) {
    while (*p == ',' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (!*p) break;
    const char *start = p;
    while (*p && *p != ',' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
    size_t len = (size_t)(p - start);
    if (len > 0 && start[0] == '.') { start++; len--; }
    if (len > 0 && start[len - 1] == '.') len--;
    if (len < 2 || len >= sizeof(cfg->direct_domains[0])) continue;
    char *dst = cfg->direct_domains[cfg->direct_n];
    int ok = 1;
    for (size_t i = 0; i < len; i++) {
      char c = (char)tolower((unsigned char)start[i]);
      if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) { ok = 0; break; }
      dst[i] = c;
    }
    if (!ok) continue;
    dst[len] = 0;
    cfg->direct_n++;
    added++;
  }
  return added > 0 ? 0 : -1;
}

static const char *const DOMESTIC_IR_DEFAULTS[] = {
  "ir", "shaparak.ir", "zarinpal.com", "digikala.com", "aparat.com",
  "snapp.cab", "tapsi.cab", "bale.ai", "eitaa.com", "filimo.com",
  "torob.com", NULL
};

static int is_direct_bypass_host(const char *host) {
  if (!host || !host[0] || ip_literal(host)) return 0;
  if (!g_cfg.bypass_ir && g_cfg.direct_n <= 0) return 0;
  char low[256] = {0};
  size_t n = 0;
  for (; host[n] && n + 1 < sizeof(low); n++)
    low[n] = (char)tolower((unsigned char)host[n]);
  if (host[n]) return 0;
  if (n && low[n - 1] == '.') n--;
  low[n] = 0;
  if (n < 2) return 0;

  if (g_cfg.bypass_ir) {
    for (int i = 0; DOMESTIC_IR_DEFAULTS[i]; i++) {
      if (under(low, n, DOMESTIC_IR_DEFAULTS[i])) return 1;
    }
  }
  for (int i = 0; i < g_cfg.direct_n; i++) {
    if (g_cfg.direct_domains[i][0] && under(low, n, g_cfg.direct_domains[i])) return 1;
  }
  return 0;
}

/* a and b are the same name, whatever the case of their letters. */
static int name_eq(const char *a, const char *b) {
  for (; *a && *b; a++, b++)
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
  return *a == *b;
}

/* host is one of the watched domains or a name under one. */
static int watched(const char *host) {
  size_t hl = strlen(host);
  for (int i = 0; i < g_cfg.watch_n; i++) {
    const char *d = g_cfg.watch[i];
    size_t dl = strlen(d);
    if (hl == dl && name_eq(host, d)) return 1;
    if (hl > dl && host[hl - dl - 1] == '.' && name_eq(host + hl - dl, d)) return 1;
  }
  return 0;
}

/* Whether a connection to host is news to tell now; noted as told. */
static int watch_due(const char *host, uint64_t now) {
  if (!g_cfg.watch_n || !host || !host[0] || strlen(host) >= sizeof(g_seen[0].host) || !watched(host)) return 0;
  int due = 1, slot = 0;
  mutex_lock(&g_seen_mx);
  for (int i = 0; i < WATCH_SLOTS; i++) {
    if (g_seen[i].host[0] && name_eq(g_seen[i].host, host)) {
      slot = i;
      due = age_ms(now, g_seen[i].t) >= ENGINE_WATCH_EVERY_MS;
      break;
    }
    if (!g_seen[i].host[0] || g_seen[i].t < g_seen[slot].t) slot = i;
  }
  if (due) { snprintf(g_seen[slot].host, sizeof(g_seen[slot].host), "%s", host); g_seen[slot].t = now; }
  mutex_unlock(&g_seen_mx);
  return due;
}

static void json_host(char *out, size_t cap, const char *in);

static void watch_note(const char *host) {
  if (!watch_due(host, now_ms())) return;
  char h[256];
  json_host(h, sizeof(h), host);
  printf("{\"type\":\"seen\",\"host\":\"%s\"}\n", h);
  fflush(stdout);
}

/* The first bits of a and b (byte strings) are the same. */
static int prefix_eq(const uint8_t *a, const uint8_t *b, int bits) {
  int whole = bits / 8, rest = bits % 8;
  if (memcmp(a, b, (size_t)whole) != 0) return 0;
  if (!rest) return 1;
  uint8_t m = (uint8_t)(0xff << (8 - rest));
  return (a[whole] & m) == (b[whole] & m);
}

/* Is this address (raw bytes of family fam; an IPv4-mapped IPv6 one counts
 * as IPv4) inside one of the --fake-net ranges? */
static int in_fake_net(int fam, const uint8_t *addr) {
  static const uint8_t mapped[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff };
  if (fam == AF_INET6 && memcmp(addr, mapped, 12) == 0) { fam = AF_INET; addr += 12; }
  for (int i = 0; i < g_cfg.fake_net_n; i++)
    if (g_cfg.fake_net[i].fam == fam && prefix_eq(addr, g_cfg.fake_net[i].addr, g_cfg.fake_net[i].bits))
      return 1;
  return 0;
}

static int sa_in_fake_net(const struct sockaddr_storage *ss) {
  if (ss->ss_family == AF_INET)
    return in_fake_net(AF_INET, (const uint8_t *)&((const struct sockaddr_in *)ss)->sin_addr);
  if (ss->ss_family == AF_INET6)
    return in_fake_net(AF_INET6, (const uint8_t *)&((const struct sockaddr_in6 *)ss)->sin6_addr);
  return 0;
}

/* A literal address (as a SOCKS request carries it) inside a --fake-net range. */
static int host_in_fake_net(const char *h) {
  struct in_addr a4; struct in6_addr a6;
  if (!g_cfg.fake_net_n) return 0;
  if (inet_pton(AF_INET, h, &a4) == 1) return in_fake_net(AF_INET, (const uint8_t *)&a4);
  if (inet_pton(AF_INET6, h, &a6) == 1) return in_fake_net(AF_INET6, (const uint8_t *)&a6);
  return 0;
}

/* Equal, in a time that does not depend on where they differ. Both are at
 * most 255 bytes; the whole field is always compared. */
static int same_secret(const uint8_t *a, size_t al, const char *b) {
  size_t bl = strlen(b);
  unsigned diff = (unsigned)(al ^ bl);
  for (size_t i = 0; i < 255; i++) {
    uint8_t x = i < al ? a[i] : 0, y = i < bl ? (uint8_t)b[i] : 0;
    diff |= (unsigned)(x ^ y);
  }
  return diff == 0;
}

/* RFC 1929: VER(1) ULEN(1) UNAME PLEN(1) PASSWD, answered 01 00 or 01 01. */
static int socks5_auth(sock_t c) {
  uint8_t h[2], u[255], p[255], pl;
  if (recv_exact(c, h, 2) != 0 || h[0] != 0x01 || h[1] == 0) return -1;
  if (recv_exact(c, u, h[1]) != 0) return -1;
  if (recv_exact(c, &pl, 1) != 0 || pl == 0) return -1;
  if (recv_exact(c, p, pl) != 0) return -1;
  /* Both are checked whatever the first gives. */
  int ok = same_secret(u, h[1], g_cfg.auth_user) & same_secret(p, pl, g_cfg.auth_pass);
  uint8_t rep[2] = { 0x01, ok ? 0x00 : 0x01 };
  sock_send_all(c, rep, 2, 0);
  return ok ? 0 : -1;
}

/* HTTP CONNECT, for the programs that can be given only an HTTP proxy.
 * Windows' WinHTTP drops a PAC's SOCKS entries (it answers "no proxy"), so a
 * program that asks it for the system proxy (Qt programs such as Telegram
 * Desktop, .NET) would otherwise go around Shroudly; the PAC offers it this
 * port as a "PROXY" for https:// as well (system-proxy.js). Only a tunnel:
 * "CONNECT host:port HTTP/1.x", headers to the blank line (read to the byte,
 * so nothing of the tunnel is taken with them), then the same connection as
 * a SOCKS one. Never with --auth-file (Android), which no HTTP client here
 * would answer; and a web page cannot send CONNECT. The two bytes "CO" are
 * already read. */
static int http_connect_accept(sock_t c, socks_req *rq) {
  char h[2048];
  int n = 2;
  h[0] = 'C'; h[1] = 'O';
  while (n < (int)sizeof(h) - 1) {
    if (recv_exact(c, (uint8_t *)h + n, 1) != 0) return -1;
    n++;
    if (n >= 4 && memcmp(h + n - 4, "\r\n\r\n", 4) == 0) break;
  }
  h[n] = 0;
  static const char bad[] = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  if (n < 4 || memcmp(h + n - 4, "\r\n\r\n", 4) != 0 || strncmp(h, "CONNECT ", 8) != 0) {
    send_str(c, bad); return -1;
  }
  const char *t = h + 8, *sp = strchr(t, ' ');
  if (!sp || strncmp(sp, " HTTP/1.", 8) != 0 || sp - t <= 0 || sp - t > 262) {
    send_str(c, bad); return -1;
  }
  char target[264];
  memcpy(target, t, (size_t)(sp - t)); target[sp - t] = 0;
  char *colon = strrchr(target, ':');
  long port = colon ? strtol(colon + 1, NULL, 10) : 0;
  if (!colon || port <= 0 || port > 65535) { send_str(c, bad); return -1; }
  *colon = 0;
  char *host = target;
  if (host[0] == '[') {
    size_t l = strlen(host);
    if (l < 3 || host[l - 1] != ']') { send_str(c, bad); return -1; }
    host[l - 1] = 0; host++;
    struct in6_addr a6;
    if (inet_pton(AF_INET6, host, &a6) != 1) { send_str(c, bad); return -1; }
  }
  size_t hlen = strlen(host);
  if (!hlen || hlen > 253) { send_str(c, bad); return -1; }
  for (const char *q = host; *q; q++) {
    char ch = *q;
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '-' || ch == ':' || ch == '_')) {
      send_str(c, bad); return -1;
    }
  }
  rq->ver = 1;
  rq->cmd = 0x01;
  memcpy(rq->host, host, hlen + 1);
  rq->port = (uint16_t)port;
  return 0;
}

static int socks_accept(sock_t c, socks_req *rq) {
  uint8_t b[300];
  memset(rq, 0, sizeof(*rq));
  int auth = g_cfg.auth_user[0] != 0;
  if (sock_wait_readable(c, 5000) != 1) return -1;
  if (recv_exact(c, b, 2) != 0) return -1;
  if (b[0] == 'C' && b[1] == 'O') {
    if (auth) {
      static const char no[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
      send_str(c, no);
      return -1;
    }
    return http_connect_accept(c, rq);
  }
  if (b[0] == 0x04) {
    if (auth) { socks4_reply(c, 0x5B); return -1; }
    return socks4_accept(c, b[1], rq);
  }
  if (b[0] != 0x05) return -1;
  rq->ver = 5;
  int nm = b[1];
  if (nm > 0) { if (recv_exact(c, b, nm) != 0) return -1; }
  uint8_t want = auth ? 0x02 : 0x00;
  int offered = !auth;   /* without authentication every client is taken, as always */
  for (int i = 0; i < nm; i++) if (b[i] == want) offered = 1;
  uint8_t rep[2] = { 0x05, offered ? want : 0xFF };
  if (sock_send_all(c, rep, 2, 0) != 0 || !offered) return -1;
  if (auth && socks5_auth(c) != 0) return -1;

  if (recv_exact(c, b, 4) != 0) return -1;
  if (b[0] != 0x05 || (b[1] != 0x01 && b[1] != 0x03)) {   /* CONNECT, UDP ASSOCIATE */
    uint8_t f[10] = { 0x05, 0x07, 0, 0x01, 0,0,0,0, 0,0 };
    sock_send_all(c, f, 10, 0); return -1;
  }
  rq->cmd = b[1];
  int atyp = b[3];
  rq->atyp = (uint8_t)atyp;
  if (atyp == 0x01) {
    uint8_t a[4]; if (recv_exact(c, a, 4) != 0) return -1;
    memcpy(rq->addr, a, 4);
    snprintf(rq->host, sizeof(rq->host), "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    if (rq->cmd == 0x01) {
      uint32_t ip = ((uint32_t)a[0] << 24) | ((uint32_t)a[1] << 16) |
                    ((uint32_t)a[2] << 8)  | (uint32_t)a[3];
      rq->blockpage = doh_ipv4_is_blockpage(ip);
    }
  } else if (atyp == 0x03) {
    uint8_t l; if (recv_exact(c, &l, 1) != 0) return -1;
    if (l == 0) return -1;                      /* 255 at most: always fits */
    if (recv_exact(c, (uint8_t *)rq->host, l) != 0) return -1;
    rq->host[l] = 0;
  } else if (atyp == 0x04) {
    uint8_t a[16]; if (recv_exact(c, a, 16) != 0) return -1;
    memcpy(rq->addr, a, 16);
    char tmp[64]; inet_ntop(AF_INET6, a, tmp, sizeof(tmp));
    snprintf(rq->host, sizeof(rq->host), "%s", tmp);
    if (rq->cmd == 0x01) {
      rq->blockpage = doh_ipv6_is_blockpage(a);
    }
  } else {
    uint8_t f[10] = { 0x05, 0x08, 0, 0x01, 0,0,0,0, 0,0 };
    sock_send_all(c, f, 10, 0); return -1;
  }
  uint8_t pb[2]; if (recv_exact(c, pb, 2) != 0) return -1;
  rq->port = (uint16_t)((pb[0] << 8) | pb[1]);
  return 0;
}

/* ── dialling ────────────────────────────────────────────────────────────
 * Connect to the first address that answers. A name often has both IPv4 and
 * IPv6 addresses while the network only routes one of them (AAAA records
 * handed out right after Wi-Fi comes up with no IPv6 route; a site's IPv4
 * addresses blocked by address while its IPv6 ones are not), so the families
 * take turns, the preferred one first (IPv4 unless --ipv6): its first
 * address, the other family's first, its second, and so on (RFC 8305). An
 * address that has not connected after DIAL_STAGGER_MS does not hold up the
 * next one: that starts beside it, and whichever connects first is used. On a
 * working path the first connect is done long before, so nothing changes
 * there; a dead address now costs a second rather than eight, and a dead
 * family can no longer use up the time the other one needed.
 *
 * With our own resolver the other family is looked up only once it may be
 * needed — the first try is slow, or has failed — and then on a thread of its
 * own: a lookup can take seconds when a resolver does not answer, and a
 * connect that completes meanwhile must not wait for it. An address that
 * failed is dropped from the resolver's cache, so the next connection does not
 * wait on it again; one that was merely overtaken is kept.
 *
 * Every dial has a time limit. budget_ms > 0 is what the attempt ladder has
 * left, counted from now. 0 is a connection's first dial, made before the
 * client has its SOCKS reply: it gets DIAL_FIRST_MS, so a name whose every
 * address is dead fails in about as long as the old two tries took, however
 * many addresses it has — not the half minute after which a browser gives up
 * on the proxy, and pays again on every new connection. */
#define DIAL_MAX_TRIES   6
#define DIAL_FIRST_MS    14000
#define DIAL_TRY_MS      8000   /* each address, from when it was started */
/* Longer than the 250 ms RFC 8305 suggests: a connect over satellite or a
 * congested mobile link can take most of a second, and racing it there would
 * only double the connections. */
#define DIAL_STAGGER_MS  1000
typedef struct {
  int resolved;   /* addresses the name has */
  int tried;      /* how many of them were tried */
  /* The time ran out before every address had its full try: a failure then
   * says nothing about the host, only that the budget was spent. */
  int cut;
  int rtt_ms;     /* how long the connect that won took: about one round trip */
  int local;      /* how many of those tried are on this computer or its network */
  int noroute;    /* how many of those failed for want of a route from here */
} dial_info;
static int udp_dst_forbidden(const struct sockaddr_storage *ss);
static int udp_dst_private(const struct sockaddr_storage *ss);
static int has_route(const struct sockaddr_storage *sa);

typedef struct { struct sockaddr_storage sa; socklen_t sl; } dial_addr;

/* The other family's addresses, looked up beside the connects. Shared by the
 * dial and the lookup thread; whichever is done with it last frees it. */
typedef struct {
  char host[256];
  uint16_t port;
  int want6;
  struct sockaddr_storage sa[DOH_MAX_ADDRS];
  socklen_t sl[DOH_MAX_ADDRS];
  _Atomic int n;      /* -1 while looking, then how many addresses */
  _Atomic int refs;
} other_lookup;

static void lookup_release(other_lookup *j) {
  if (atomic_fetch_sub(&j->refs, 1) == 1) free(j);
}

static void *lookup_thread(void *p) {
  other_lookup *j = (other_lookup *)p;
  int n = doh_resolve_all(j->host, j->port, j->want6, j->sa, j->sl, DOH_MAX_ADDRS);
  atomic_store(&j->n, n > 0 ? n : 0);
  lookup_release(j);
  return NULL;
}

/* The address that last won a dial for a name when it was not the first one
 * tried: the next dial tries it first, so a dead address ahead of it in the
 * answer costs nothing more — not on the next connection, and not on each
 * re-dial of a ladder, whose budget a second per dial would eat. Its family
 * goes first for that name too. Let go once it fails, or after a while. */
#define WINNER_SLOTS  128
#define WINNER_TTL_MS (10 * 60 * 1000)
static struct { char host[256]; struct sockaddr_storage sa; uint64_t t; int used; } g_win[WINNER_SLOTS];
static mutex_t g_win_mx;
static void winner_clear(void) {
  mutex_lock(&g_win_mx);
  memset(g_win, 0, sizeof(g_win));
  mutex_unlock(&g_win_mx);
}

static int same_addr(const struct sockaddr_storage *a, const struct sockaddr_storage *b) {
  if (a->ss_family != b->ss_family) return 0;
  if (a->ss_family == AF_INET)
    return memcmp(&((const struct sockaddr_in *)a)->sin_addr, &((const struct sockaddr_in *)b)->sin_addr, 4) == 0;
  if (a->ss_family == AF_INET6)
    return memcmp(&((const struct sockaddr_in6 *)a)->sin6_addr, &((const struct sockaddr_in6 *)b)->sin6_addr, 16) == 0;
  return 0;
}

/* Caller holds g_win_mx. */
static int winner_find(const char *host) {
  for (int i = 0; i < WINNER_SLOTS; i++)
    if (g_win[i].used && strcmp(g_win[i].host, host) == 0) return i;
  return -1;
}

static int winner_get(const engine_net_context *ctx, const char *host, struct sockaddr_storage *out) {
  mutex_lock(&g_hs_mx);
  if (!context_current_locked(ctx)) { mutex_unlock(&g_hs_mx); return 0; }
  mutex_lock(&g_win_mx);
  int i = winner_find(host);
  if (i >= 0 && age_ms(now_ms(), g_win[i].t) >= WINNER_TTL_MS) { g_win[i].used = 0; i = -1; }
  if (i >= 0) *out = g_win[i].sa;
  mutex_unlock(&g_win_mx);
  mutex_unlock(&g_hs_mx);
  return i >= 0;
}

static void winner_put(const engine_net_context *ctx, const char *host, const struct sockaddr_storage *sa) {
  mutex_lock(&g_hs_mx);
  if (!context_current_locked(ctx)) { mutex_unlock(&g_hs_mx); return; }
  mutex_lock(&g_win_mx);
  int slot = winner_find(host);
  uint64_t old = (uint64_t)-1;
  for (int i = 0; slot < 0 && i < WINNER_SLOTS; i++) {   /* else free, else the oldest */
    if (!g_win[i].used) { slot = i; break; }
    if (g_win[i].t < old) { old = g_win[i].t; slot = i; }
  }
  if (slot < 0) slot = 0;
  snprintf(g_win[slot].host, sizeof(g_win[slot].host), "%s", host);
  g_win[slot].sa = *sa; g_win[slot].t = now_ms(); g_win[slot].used = 1;
  mutex_unlock(&g_win_mx);
  mutex_unlock(&g_hs_mx);
}

/* sa failed: if it is the address remembered for host, it is no longer. */
static void winner_drop(const engine_net_context *ctx, const char *host, const struct sockaddr_storage *sa) {
  mutex_lock(&g_hs_mx);
  if (!context_current_locked(ctx)) { mutex_unlock(&g_hs_mx); return; }
  mutex_lock(&g_win_mx);
  int i = winner_find(host);
  if (i >= 0 && same_addr(&g_win[i].sa, sa)) g_win[i].used = 0;
  mutex_unlock(&g_win_mx);
  mutex_unlock(&g_hs_mx);
}

/* Move the address equal to hint, if list has it, to the front. */
static void hint_first(dial_addr *list, int n, const struct sockaddr_storage *hint) {
  for (int i = 1; i < n; i++) {
    if (!same_addr(&list[i].sa, hint)) continue;
    dial_addr d = list[i];
    memmove(&list[1], &list[0], (size_t)i * sizeof(dial_addr));
    list[0] = d;
    return;
  }
}

/* Our own resolver's addresses of one family into list; how many. */
static int resolve_family(const char *host, uint16_t port, int want6, dial_addr *list) {
  struct sockaddr_storage sa[DOH_MAX_ADDRS]; socklen_t sl[DOH_MAX_ADDRS];
  int n = doh_resolve_all(host, port, want6, sa, sl, DOH_MAX_ADDRS);
  for (int i = 0; i < n; i++) { list[i].sa = sa[i]; list[i].sl = sl[i]; }
  return n > 0 ? n : 0;
}

static sock_t dial_ex(const char *host, uint16_t port, int prefer6, int use_doh,
                      int budget_ms, int *out_family, dial_info *di, int tcp_mss) {
  engine_net_context dial_ctx = engine_network_snapshot();
  uint64_t dns_generation = use_doh ? doh_generation() : 0;
  dial_info local;
  if (!di) di = &local;
  memset(di, 0, sizeof(*di));
  uint64_t t0 = now_ms();
  uint64_t end = t0 + (uint64_t)(budget_ms > 0 ? budget_ms : DIAL_FIRST_MS);
  struct sockaddr_storage hint;
  int has_hint = winner_get(&dial_ctx, host, &hint);
  if (has_hint && g_cfg.ipv4_only && hint.ss_family == AF_INET6) has_hint = 0;
  if (has_hint) prefer6 = hint.ss_family == AF_INET6;   /* the family that worked last */
  if (g_cfg.ipv4_only) prefer6 = 0;
  dial_addr ad[2][DOH_MAX_ADDRS];   /* [0] the preferred family, [1] the other */
  int cnt[2] = { 0, 0 }, nxt[2] = { 0, 0 };
  int other = 2;                    /* the other family: 0 not looked up, 1 being looked up, 2 known */
  other_lookup *job = NULL;

  if (use_doh) {
    cnt[0] = resolve_family(host, port, prefer6, ad[0]);
    /* An address literal is all there is; IPv4 only: no other family. */
    other = ip_literal(host) || g_cfg.ipv4_only ? 2 : 0;
  } else {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = g_cfg.ipv4_only ? AF_INET : AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_ADDRCONFIG; /* no AAAA answers on an IPv4-only machine */
    char ps[8]; snprintf(ps, sizeof(ps), "%u", port);
    if (plat_getaddrinfo(host, ps, &hints, &res) != 0 || !res) { if (res) freeaddrinfo(res); return SOCK_INVALID; }
    for (struct addrinfo *p = res; p; p = p->ai_next) {
      if (p->ai_family != AF_INET && p->ai_family != AF_INET6) continue;
      if ((size_t)p->ai_addrlen > sizeof(struct sockaddr_storage)) continue;
      int k = (p->ai_family == AF_INET6) == !!prefer6 ? 0 : 1;
      if (cnt[k] >= DOH_MAX_ADDRS) continue;
      memset(&ad[k][cnt[k]].sa, 0, sizeof(ad[k][cnt[k]].sa));
      memcpy(&ad[k][cnt[k]].sa, p->ai_addr, p->ai_addrlen);
      ad[k][cnt[k]].sl = (socklen_t)p->ai_addrlen;
      cnt[k]++;
    }
    freeaddrinfo(res);
  }
  di->resolved = cnt[0] + cnt[1];
  if (has_hint) hint_first(ad[0], cnt[0], &hint);

  /* The connects under way, oldest first. */
  sock_t ps[DIAL_MAX_TRIES]; uint64_t pstart[DIAL_MAX_TRIES]; dial_addr *pa[DIAL_MAX_TRIES];
  int np = 0, tries = 0, turn = 0, failed = 0, won_fam = 0;
  int max_tries = engine_is_router_safe() ? DIAL_ROUTER_SAFE_MAX_TRIES : DIAL_MAX_TRIES;
  int held_dial_slot = 0;
  sock_t won = SOCK_INVALID;
  dial_addr *first_try = NULL, *won_addr = NULL;
  uint64_t next_at = t0;
  for (;;) {
    if (!atomic_load(&g_running)) break;
    uint64_t t = now_ms();
    if (other == 1 && atomic_load(&job->n) >= 0) {
      int n = atomic_load(&job->n);
      for (int i = 0; i < n; i++) { ad[1][i].sa = job->sa[i]; ad[1][i].sl = job->sl[i]; }
      cnt[1] = n; di->resolved += n;
      lookup_release(job); job = NULL;
      other = 2;
      /* The family that was missing goes next, without waiting its turn. */
      if (n > 0) { turn = 1; next_at = t; }
    }
    int can_more = tries < max_tries;
    /* The other family may be needed: a try has failed or is slow, or the
     * preferred family has nothing at all left to try. */
    if (other == 0 && can_more &&
        (failed || t >= t0 + DIAL_STAGGER_MS || (np == 0 && nxt[0] >= cnt[0]))) {
      if (np == 0 && nxt[0] >= cnt[0]) {
        /* Nothing else to do meanwhile: look it up here. */
        cnt[1] = resolve_family(host, port, !prefer6, ad[1]);
        di->resolved += cnt[1];
        other = 2;
        continue;
      }
      job = (other_lookup *)calloc(1, sizeof(*job));
      if (job) {
        snprintf(job->host, sizeof(job->host), "%s", host);
        job->port = port; job->want6 = !prefer6;
        atomic_store(&job->n, -1); atomic_store(&job->refs, 2);
        if (engine_worker_spawn(lookup_thread, job, 256 * 1024) == 0) { other = 1; continue; }
        free(job); job = NULL;
      }
      cnt[1] = resolve_family(host, port, !prefer6, ad[1]);   /* no thread: here, then */
      di->resolved += cnt[1];
      other = 2;
      continue;
    }

    int left_to_try = can_more && (nxt[0] < cnt[0] || nxt[1] < cnt[1]);
    int more_coming = can_more && other < 2;   /* the other family's lookup is still out */
    if (t >= end) {
      /* Out of time with addresses still connecting or untried: no verdict. */
      if (np > 0 || left_to_try || more_coming) di->cut = 1;
      break;
    }
    if (left_to_try && t >= next_at) {
      int k = nxt[turn] < cnt[turn] ? turn : !turn;
      dial_addr *d = &ad[k][nxt[k]];
      int is_loop = (d->sa.ss_family == AF_INET &&
                     (ntohl(((const struct sockaddr_in *)&d->sa)->sin_addr.s_addr) >> 24) == 127) ||
                    (d->sa.ss_family == AF_INET6 &&
                     IN6_IS_ADDR_LOOPBACK(&((const struct sockaddr_in6 *)&d->sa)->sin6_addr));
      if (!is_loop && !held_dial_slot) {
        int rs = engine_is_router_safe();
        int inflight_cap = rs ? PLAT_HALF_OPEN_ROUTER_INFLIGHT_MAX : PLAT_HALF_OPEN_WAN_INFLIGHT_MAX;
        uint64_t queue_cap_ms = rs ? PLAT_HALF_OPEN_ROUTER_MAX_QUEUE_MS : PLAT_HALF_OPEN_WAN_MAX_QUEUE_MS;
        uint64_t slot_deadline = t + queue_cap_ms;
        if (slot_deadline > end) slot_deadline = end;
        while (!held_dial_slot && atomic_load(&g_running)) {
          if (atomic_fetch_add(&g_inflight_dials, 1) < inflight_cap) {
            held_dial_slot = 1;
            break;
          }
          atomic_fetch_sub(&g_inflight_dials, 1);
          if (now_ms() >= slot_deadline) {
            atomic_fetch_add(&g_stats.half_open_throttled, 1);
            di->cut = 1;
            break;
          }
          sleep_ms(10);
        }
        if (!held_dial_slot || !atomic_load(&g_running)) break;

        uint64_t wait_ms = 0;
        mutex_lock(&g_dial_pace_mx);
        uint64_t now_p = now_ms();
        int pace_rc = plat_half_open_schedule(now_p, rs, &g_next_dial_ms, &wait_ms);
        mutex_unlock(&g_dial_pace_mx);
        if (pace_rc < 0) {
          atomic_fetch_add(&g_stats.half_open_throttled, 1);
          di->cut = 1;
          break;
        }
        if (wait_ms > 0) {
          atomic_fetch_add(&g_stats.half_open_throttled, 1);
          uint64_t slept_ms = 0;
          while (slept_ms < wait_ms && atomic_load(&g_running)) {
            uint64_t cur = now_ms();
            if (cur >= now_p + wait_ms || cur >= end) break;
            uint64_t rem = wait_ms - slept_ms;
            int step = rem > 12 ? 12 : (int)rem;
            sleep_ms(step);
            slept_ms += (uint64_t)step;
          }
        }
        if (!atomic_load(&g_running)) break;
        if (now_ms() >= end) { di->cut = 1; break; }
      }
      nxt[k]++;
      turn = !k;
      tries++;
      t = now_ms();
      if (udp_dst_forbidden(&d->sa) || udp_dst_private(&d->sa)) di->local++;
      if (!first_try) first_try = d;
      sock_t s = socket(d->sa.ss_family, SOCK_STREAM, IPPROTO_TCP);
      if (s != SOCK_INVALID && tcp_mss > 0) (void)sock_set_maxseg(s, tcp_mss);
      int r = s == SOCK_INVALID ? -1 : sock_connect_start(s, (struct sockaddr *)&d->sa, (int)d->sl);
      if (r == 0) { won = s; won_fam = d->sa.ss_family; won_addr = d; break; }
      if (r < 0) {
        /* Refused or unreachable before it started: the next one goes now. */
        sock_close(s);
        if (!has_route(&d->sa)) di->noroute++;
        if (use_doh) doh_forget_generation(host, &d->sa, dns_generation);
        winner_drop(&dial_ctx, host, &d->sa);
        failed = 1;
        next_at = t;
        continue;
      }
      ps[np] = s; pstart[np] = t; pa[np] = d; np++;
      next_at = t + DIAL_STAGGER_MS;
      continue;
    }
    if (np == 0 && !left_to_try && !more_coming) break;   /* every address failed */

    /* Wait for a connect, for the next one to be due, for the lookup. */
    uint64_t until = end;
    for (int i = 0; i < np; i++) if (pstart[i] + DIAL_TRY_MS < until) until = pstart[i] + DIAL_TRY_MS;
    if (left_to_try && next_at < until) until = next_at;
    if (other == 0 && can_more && t < t0 + DIAL_STAGGER_MS && t0 + DIAL_STAGGER_MS < until)
      until = t0 + DIAL_STAGGER_MS;
    if (other == 1 && t + 20 < until) until = t + 20;   /* look in on the lookup */
    int ms = until > t ? (int)(until - t) : 0;
    if (ms > 100) ms = 100; /* bounded cancellation observation */
    if (np == 0) { sleep_ms(ms > 0 ? ms : 1); continue; }
    int done[DIAL_MAX_TRIES];
    if (sock_connect_wait(ps, np, ms, done) < 0) break;
    t = now_ms();
    int w = -1;
    for (int i = 0; i < np && w < 0; i++) if (done[i] == 1) w = i;   /* the oldest that made it */
    if (w >= 0) {
      won = ps[w]; won_fam = pa[w]->sa.ss_family; won_addr = pa[w];
      di->rtt_ms = (int)age_ms(t, pstart[w]);
      ps[w] = SOCK_INVALID;
      break;
    }
    for (int i = np - 1; i >= 0; i--) {
      /* Refused, unreachable, or silent for its whole try (not merely cut
       * short by the dial's own time): the address's own doing. */
      int timed_out = pstart[i] + DIAL_TRY_MS <= t && pstart[i] + DIAL_TRY_MS <= end;
      if (done[i] != -1 && !timed_out) continue;
      sock_close(ps[i]);
      if (!has_route(&pa[i]->sa)) di->noroute++;
      if (use_doh) doh_forget_generation(host, &pa[i]->sa, dns_generation);
      winner_drop(&dial_ctx, host, &pa[i]->sa);
      failed = 1;
      next_at = t;
      memmove(&ps[i], &ps[i + 1], (size_t)(np - i - 1) * sizeof(ps[0]));
      memmove(&pstart[i], &pstart[i + 1], (size_t)(np - i - 1) * sizeof(pstart[0]));
      memmove(&pa[i], &pa[i + 1], (size_t)(np - i - 1) * sizeof(pa[0]));
      np--;
    }
  }
  for (int i = 0; i < np; i++) sock_close(ps[i]);   /* overtaken, or out of time */
  if (held_dial_slot) atomic_fetch_sub(&g_inflight_dials, 1);
  if (job) lookup_release(job);
  if (won != SOCK_INVALID) {
    sock_set_nodelay(won, 1);
    sock_set_keepalive(won);
    if (out_family) *out_family = won_fam;
    /* Something ahead of it failed or was overtaken, or it is the one
     * remembered: remember it (again). */
    if (won_addr != first_try || has_hint) winner_put(&dial_ctx, host, &won_addr->sa);
  }
  di->tried = tries;
  return won;
}

static sock_t dial(const char *host, uint16_t port, int prefer6, int use_doh,
                   int budget_ms, int *out_family, dial_info *di) {
  return dial_ex(host, port, prefer6, use_doh, budget_ms, out_family, di, 0);
}

/* ── cut detection ───────────────────────────────────────────────────────
 * Some filters let a connection start and then stop it: the handshake goes
 * through, the page never arrives (Iran's stateful filtering, Russia's 16 KB
 * freeze). From the browser that looks like a blank page, and from the
 * handshake check like success. Three signs, watched on TLS connections only,
 * while fewer than CUT_MAX_BYTES have come back:
 *   stall   — the server goes silent halfway through a TLS record. A real
 *             server does not pause mid-record for seconds; a filter that
 *             drops the rest of the flow does exactly that.
 *   reset   — "the server" resets the connection.
 *   noreply — the browser sent a request and nothing at all came back.
 *             Weakest of the three (a long-poll looks the same); the app
 *             needs more of these before it believes them.
 * A filter acts on a connection's first request: it lets the handshake through
 * and stops what follows. Once the server has answered a request on the
 * connection (application data back after the client's own), the connection
 * is past that point, and what a long-lived one does later is its own
 * business: a WebSocket or a long-poll sends and waits as long as it likes,
 * and its server closes it when idle. From then on only a stall mid-record
 * counts (a filter that freezes a transfer after so many bytes).
 * Each connection reports at most once; the app decides from several. */
#define CUT_MAX_BYTES      (64 * 1024)
#define CUT_16K_MIN_BYTES  14336
#define CUT_16K_MAX_BYTES  36864
#define CUT_STALL_MS       5500

/* A host may ask for a shorter or longer no-answer threshold than the default
 * (--cut-noreply-ms). Anything outside the range, and 0, means the default: a
 * host cannot turn this cut off, because a connection nothing ever answers is
 * the one case where the app has no other sign that it died. */
int engine_effective_cut_noreply_ms(int requested) {
  if (requested <= 0) return ENGINE_CUT_NOREPLY_DEFAULT_MS;
  if (requested < ENGINE_CUT_NOREPLY_MIN_MS) return ENGINE_CUT_NOREPLY_MIN_MS;
  if (requested > ENGINE_CUT_NOREPLY_MAX_MS) return ENGINE_CUT_NOREPLY_MAX_MS;
  return requested;
}

typedef struct { int have; uint8_t hdr[5]; uint32_t left; int lost; uint32_t apps; } tls_track;

/* Follow the server's TLS record boundaries. */
static void tls_follow(tls_track *t, const uint8_t *p, int n) {
  while (n > 0 && !t->lost) {
    if (t->left == 0) {
      int take = 5 - t->have; if (take > n) take = n;
      memcpy(t->hdr + t->have, p, (size_t)take);
      t->have += take; p += take; n -= take;
      if (t->have == 5) {
        t->have = 0;
        if (t->hdr[0] < 20 || t->hdr[0] > 24 || t->hdr[1] != 3) { t->lost = 1; return; }
        if (t->hdr[0] == 23) t->apps++;          /* application data */
        t->left = ((uint32_t)t->hdr[3] << 8) | t->hdr[4];
      }
    } else {
      uint32_t take = t->left < (uint32_t)n ? t->left : (uint32_t)n;
      t->left -= take; p += take; n -= (int)take;
    }
  }
}
static int tls_mid_record(const tls_track *t) { return !t->lost && (t->left > 0 || t->have > 0); }

typedef struct {
  engine_net_context ctx;
  const char *host;   /* for the report; NULL = not watched */
  /* The technique the connection went out with, so a cut can say which one
   * was cut (NULL: the untouched request, or one that was not a ladder's). */
  const char *strat;
  int fam;
  uint64_t down;      /* bytes from the server so far, handshake included */
  /* When the request that is still unanswered went out. The relay sets it for
   * what it forwards; the first payload went out before the relay started, so
   * the caller sets it when that one is still waiting for its answer —
   * otherwise a ClientHello nobody ever answers is never reported. */
  uint64_t waiting;
  /* The ladder gave up on this connection and relays it only in case it is
   * answered late. Until it is, nothing that happens to it is a cut: no byte
   * of an answer ever came, so there is nothing to have been cut, and a
   * filter that resets a connection it has been swallowing for a while would
   * otherwise be taken for one that cuts working ones. */
  int gave_up;
  tls_track tt;       /* the server's records */
  tls_track ct;       /* the client's records */
  int answered;       /* the server has answered a request after the handshake */
  int ech;            /* this connection's ClientHello carried ECH (see ladder order) */
  int site_marked;    /* ok_put done for it */
  int ended;          /* who ended the relay: 1 the server (closed or reset), 2 the client */
} cut_watch;

static void report(const char *ev, const char *host, const char *strat, int attempts, int fam,
                   const char *note, const char *scope);
static void report_cut(const cut_watch *cw, const char *why);
static void tls_cut(const cut_watch *cw, const char *why) {
  mutex_lock(&g_hs_mx);
  if (context_current_locked(&cw->ctx)) {
    cut_note(cw->host);
    report_cut(cw, why);
    hs_on_cut_locked(&cw->ctx, cw->host, cw->ech);
  }
  mutex_unlock(&g_hs_mx);
}


/* Bidirectional relay until either side closes. a = client, b = server. */
static void relay(sock_t a, sock_t b, cut_watch *cw, int conn_slot) {
  uint8_t *buf = (uint8_t *)malloc(RELAY_BUF);
  if (!buf) return;
  int reported = 0;
  int last_chunk = 0;
  uint64_t t = now_ms(), last_down = t, last_stall_poll = t;
  uint64_t waiting_since = cw ? cw->waiting : 0;   /* client sent something the server has not answered */
  const uint64_t noreply_ms = (uint64_t)engine_effective_cut_noreply_ms(g_cfg.cut_noreply_ms);
  sock_tcp_stall_tracker stall_tr;
  sock_tcp_stall_reset(&stall_tr);
  while (atomic_load(&g_running)) {
    int w = sock_wait_either(a, b, 1000);
    if (w < 0) break;
    t = now_ms();
    if (t - last_stall_poll >= 500) {
      last_stall_poll = t;
      sock_tcp_health th;
      if (sock_tcp_health_sample(b, &th) == 0 && sock_tcp_stall_step(&stall_tr, &th, t)) {
        atomic_fetch_add(&g_stats.kernel_stalls, 1);
        if (cw && cw->host && !reported) {
          tls_cut(cw, "kernel_stall");
          reported = 1;
        }
      }
    }
    if (cw && cw->host && !reported && cw->down < CUT_MAX_BYTES && (cw->down > 0 || !cw->gave_up)) {
      int in_16k_cap_zone = cw->down >= CUT_16K_MIN_BYTES && cw->down <= CUT_16K_MAX_BYTES && last_chunk >= 1200;
      if ((tls_mid_record(&cw->tt) || in_16k_cap_zone) && t - last_down >= CUT_STALL_MS) {
        tls_cut(cw, in_16k_cap_zone ? "stall16k" : "stall");
        reported = 1;
      } else if (waiting_since && !cw->answered && t - waiting_since >= noreply_ms) {
        tls_cut(cw, "noreply");
        reported = 1;
      }
    }
    if (w == 0) continue;
    if (w & 1) {
      int n = recv(a, (char *)buf, RELAY_BUF, 0);
      if (n <= 0) { if (cw) cw->ended = 2; break; }
      if (sock_send_all(b, buf, (size_t)n, 0) != 0) break;
      atomic_fetch_add(&g_stats.bytes_up, (uint64_t)n);
      conns_bytes(conn_slot, (uint64_t)n, 0);
      if (!waiting_since) waiting_since = t;   /* oldest request still unanswered */
      if (cw) tls_follow(&cw->ct, buf, n);
    }
    if (w & 2) {
      int n = recv(b, (char *)buf, RELAY_BUF, 0);
      if (n <= 0) {
        int in_16k_cap_zone = cw && cw->down >= CUT_16K_MIN_BYTES && cw->down <= CUT_16K_MAX_BYTES && last_chunk >= 1200;
        if (n < 0 && sock_errno() == SE_CONNRESET && cw && cw->host && !reported &&
            cw->down < CUT_MAX_BYTES && (cw->down > 0 || !cw->gave_up) &&
            ((waiting_since && !cw->answered) || tls_mid_record(&cw->tt) || in_16k_cap_zone || cw->down == 0))
        {
          tls_cut(cw, in_16k_cap_zone ? "reset16k" : "reset");
          reported = 1;
        }
        if (cw) cw->ended = 1;
        break;
      }
      if (sock_send_all(a, buf, (size_t)n, 0) != 0) break;
      atomic_fetch_add(&g_stats.bytes_down, (uint64_t)n);
      conns_bytes(conn_slot, 0, (uint64_t)n);
      last_down = t;
      last_chunk = n;
      waiting_since = 0;
      if (cw) {
        uint32_t apps = cw->tt.apps;
        cw->down += (uint64_t)n;
        tls_follow(&cw->tt, buf, n);
        if (cw->ct.apps > 0 && cw->tt.apps > apps) cw->answered = 1;
        /* Past the size a filter freezes a transfer at: this one got through. */
        if (cw->host && cw->answered && !reported && cw->down >= CUT_MAX_BYTES && !cw->site_marked) {
          scoped_ok(&cw->ctx, cw->host); cw->site_marked = 1;
        }
      }
    }
  }
  /* A connection that answered a request and was never cut: the site works. */
  if (cw && cw->host && cw->answered && !reported && !cw->site_marked) scoped_ok(&cw->ctx, cw->host);
  free(buf);
}

static int http_headers_incomplete(const uint8_t *b, int n) {
  if (n < 4) return 0;
  static const char *const verbs[] = {
    "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT "
  };
  int matched = 0;
  for (size_t i = 0; i < sizeof(verbs) / sizeof(verbs[0]); i++) {
    size_t vl = strlen(verbs[i]);
    if ((size_t)n >= vl && memcmp(b, verbs[i], vl) == 0) { matched = 1; break; }
  }
  if (!matched) return 0;
  for (int i = 0; i + 3 < n; i++) {
    if (b[i] == '\r' && b[i + 1] == '\n' && b[i + 2] == '\r' && b[i + 3] == '\n')
      return 0;
  }
  return 1;
}

/* Read the first client payload (ClientHello / HTTP request). For TLS we wait
 * until the whole first record has arrived so multi-segment ClientHellos are
 * handled correctly; for fragmented HTTP requests or OP_MERGE strategies
 * (LN-16 TCP Merge), we coalesce immediate follow-up writes up to cap (16 KB)
 * within a bounded 30ms..120ms merge window before slicing. */
static int read_first(sock_t c, sock_t up, uint8_t *buf, int cap) {
  int total = 0;
  uint64_t deadline = now_ms() + FIRST_WAIT;
  uint64_t merge_until = 0;
  int want = 0;
  while (total < cap) {
    uint64_t t = now_ms();
    uint64_t lim = merge_until > 0 && merge_until < deadline ? merge_until : deadline;
    if (t >= lim) break;
    int left = (int)(lim - t);
    int w;
    if (total == 0) {
      /* Nothing from the client yet. In plenty of protocols the server speaks
       * first — SMTP, IMAP, SSH, game clients — and a browser also opens
       * connections it never sends anything on. Waiting out the whole window
       * for a payload that is never coming stalls those connections for four
       * seconds each and pins a thread while it happens, so watch both sides
       * and stop as soon as it is clear the client is not the one talking. */
      int quiet = left < QUIET_WAIT ? left : QUIET_WAIT;
      /* No upstream yet (a SOCKS4 block page, see handle): only the client. */
      w = up == SOCK_INVALID ? sock_wait_readable(c, quiet) : sock_wait_either(c, up, quiet);
      if (w <= 0) break;            /* neither spoke: hand over to the relay */
      if (!(w & 1)) break;          /* the server spoke first */
    } else {
      w = sock_wait_readable(c, left);
      if (w <= 0) break;
    }
    int n = recv(c, (char *)buf + total, cap - total, 0);
    if (n <= 0) break;
    total += n;
    /* tls_expected_len answers 5 while it has only part of the header, so keep
     * asking until it knows the real record length — otherwise a ClientHello
     * that arrives in pieces is cut off after five bytes. */
    if (want == 0 || want == 5) {
      want = tls_expected_len(buf, (size_t)total);
      if (want == 0) {
        int cfg_merge = !g_cfg.auto_probe ? strategy_merge_delay_ms(&g_cfg.strat) : 0;
        int need_http = http_headers_incomplete(buf, total);
        if (!need_http && cfg_merge <= 0) break;
        if (merge_until == 0) {
          int win_ms = cfg_merge > 30 ? cfg_merge : 30;
          merge_until = now_ms() + (uint64_t)win_ms;
        }
        continue;
      }
    }
    if (want > 5 && total >= want) break;
  }
  return total > 0 ? total : -1;
}


/* Replaying a payload must be harmless. A TLS ClientHello always is; for HTTP
 * only idempotent methods qualify, so a POST is never sent twice. */
static int retry_safe(const proto_info *pi, const uint8_t *b, int len) {
  if (pi->kind == PROTO_TLS) return 1;
  if (pi->kind == PROTO_HTTP && len >= 5)
    return memcmp(b, "GET ", 4) == 0 || memcmp(b, "HEAD ", 5) == 0;
  return 0;
}

/* One line of JSON per interesting event, read by the app and written to the
 * log the user can send us. Hosts are reported because the user asked for the
 * site, but nothing is sent anywhere: it only reaches the local log file. */
/* The host comes from whatever asked us to connect, so it cannot be pasted
 * into JSON as-is: one quote would corrupt this line and every line after it,
 * and the app parses these. Keep it to characters a host name may contain. */
static void json_host(char *out, size_t cap, const char *in) {
  size_t j = 0;
  for (size_t i = 0; in && in[i] && j + 1 < cap; i++) {
    unsigned char c = (unsigned char)in[i];
    int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
             (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':' || c == '_';
    out[j++] = ok ? (char)c : '?';
  }
  out[j] = 0;
}

/* Add one comma-separated token to a note in a fixed buffer. The tokens a
 * line carries are short and few, but this must never write past the end. */
static int note_add(char *b, size_t cap, int n, const char *s) {
  if (!s || !s[0] || n < 0) return n;
  if ((size_t)n + 1 >= cap) return n;
  size_t left = cap - (size_t)n;
  int w = snprintf(b + n, left, "%s%s", n ? "," : "", s);
  if (w < 0 || (size_t)w >= left) return n;   /* would not fit: keep what is there */
  return n + w;
}

/* note: NULL, or "silent" when the network dropped the attempts without a
 * word rather than refusing them — worth knowing when reading a report, since
 * it is a different kind of filter. */
static void report(const char *ev, const char *host, const char *strat,
                   int attempts, int fam, const char *note, const char *scope) {
  if (host && host[0]) {
    if (strcmp(ev, "bypass") == 0) conns_err(host, "");
    else conns_err(host, (note && note[0]) ? note : ev);
  }
  char h[256];
  json_host(h, sizeof(h), host);
  engine_printf("{\"type\":\"%s\",\"host\":\"%s\",\"strategy\":\"%s\","
                "\"attempts\":%d,\"family\":\"%s\",\"scope\":\"%s\"%s%s%s}\n",
                ev, h, strat ? strat : "", attempts, fam == AF_INET6 ? "ipv6" : "ipv4", scope ? scope : "",
                note ? ",\"note\":\"" : "", note ? note : "", note ? "\"" : "");
}

/* A connection that was opened and then cut. `why` is the sign the relay saw
 * (stall, stall16k, reset, reset16k, noreply); the note carries the technique
 * the connection went out with — the app shows both, `[CUT] <host> (<why>,
 * <technique>)`, because "which technique" is what tells a reader that the
 * filter is not looking at the handshake at all — and, when another name of
 * the site answered recently, site_ok, as every other report does. */
static void report_cut(const cut_watch *cw, const char *why) {
  if (cw->host && cw->host[0]) conns_err(cw->host, why ? why : "cut");
  char h[256], note[96];
  int n = 0;
  note[0] = 0;
  json_host(h, sizeof(h), cw->host);
  if (cw->strat && cw->strat[0]) n = note_add(note, sizeof(note), n, cw->strat);
  if (ok_recent(cw->host)) n = note_add(note, sizeof(note), n, "site_ok");
  engine_printf("{\"type\":\"cut\",\"host\":\"%s\",\"strategy\":\"%s\","
                "\"attempts\":%d,\"family\":\"%s\",\"scope\":\"%s\"%s%s%s}\n",
                h, why, (int)(cw->down / 1024), cw->fam == AF_INET6 ? "ipv6" : "ipv4", cw->ctx.scope,
                n ? ",\"note\":\"" : "", n ? note : "", n ? "\"" : "");
}

/* A host we could not connect to at all: its name did not resolve, or none of
 * its addresses answered. Without this the browser just shows its own error
 * and the log has nothing to say about why. A dead host is retried by the
 * browser over and over, so each one is told at most once a minute.
 *
 * Only a site name on the web ports is told. Peer-to-peer and game clients
 * that follow the system proxy try dead addresses on every sort of port all
 * day, and a bare address says nothing a reader of the log could act on;
 * reporting those would bury the lines that matter. */
#define UNREACH_SLOTS     64
#define UNREACH_REPEAT_MS 60000
static struct { char host[256]; uint64_t t; } g_unreach[UNREACH_SLOTS];
static mutex_t g_unreach_mx;

static void report_unreachable_current(const char *scope, const char *host, uint16_t port, const dial_info *di) {
  if (host && host[0]) conns_err(host, (di && di->resolved > 0) ? "unreachable" : "dns_failed");
  if (!host || !host[0] || ip_literal(host) || (port != 80 && port != 443)) return;
  char h[256];
  json_host(h, sizeof(h), host);
  int slot = -1, oldest = 0;
  mutex_lock(&g_unreach_mx);
  uint64_t t = now_ms();   /* under the lock: see age_ms */
  for (int i = 0; i < UNREACH_SLOTS; i++) {
    if (g_unreach[i].host[0] && strcmp(g_unreach[i].host, h) == 0) { slot = i; break; }
    if (g_unreach[i].t < g_unreach[oldest].t) oldest = i;
  }
  if (slot >= 0 && age_ms(t, g_unreach[slot].t) < UNREACH_REPEAT_MS) { mutex_unlock(&g_unreach_mx); return; }
  if (slot < 0) { slot = oldest; snprintf(g_unreach[slot].host, sizeof(g_unreach[slot].host), "%s", h); }
  g_unreach[slot].t = t;
  mutex_unlock(&g_unreach_mx);
  engine_printf("{\"type\":\"unreachable\",\"host\":\"%s\",\"stage\":\"%s\",\"ips\":%d,\"scope\":\"%s\"}\n",
                h, di && di->resolved > 0 ? "connect" : "dns", di ? di->tried : 0, scope);
}

/* Hold scope through dedup and event publication, never across network I/O. */
static void report_unreachable(const engine_net_context *ctx, const char *host,
                               uint16_t port, const dial_info *di) {
  mutex_lock(&g_hs_mx);
  if (context_current_locked(ctx)) report_unreachable_current(ctx->scope, host, port, di);
  mutex_unlock(&g_hs_mx);
}

/* The filter can answer *instead* of the server: an injected block page, a
 * forged handshake, or a plaintext redirect. So bytes arriving is not proof
 * that an attempt worked — when we sent a ClientHello the reply has to be a
 * real TLS handshake record, and a ServerHello if it is a handshake at all.
 * Without this check a block page counts as success and gets cached.
 *
 * BUG-2026-134 rejected 3..5-byte TLS prefixes, but a follow-up audit found
 * that a plausible nine-byte record/handshake header could still be mistaken
 * for a reply even when the peer closed before sending any ServerHello body.
 * Require the fixed ServerHello fields through the cipher-suite and compression
 * bytes (plus the complete legacy_session_id_echo) to be present. The entire
 * ServerHello is deliberately NOT required -- a hybrid X25519MLKEM768
 * key_share makes it ~1.3 KB, and `read_reply_ex` only tops up to 80 bytes. */
static int tls_reply_ok(const uint8_t *b, int n) {
  if (n < 9) return 0;                           /* record header + handshake header */
  /* Only a handshake counts. An alert (0x15) is the server saying the
   * handshake failed — which is exactly what a technique that corrupts the
   * request produces, so accepting it would cache the corruption and keep
   * using it for that site. */
  if (b[0] != 0x16) return 0;
  if (b[1] != 0x03) return 0;                    /* legacy record version */
  int rlen = (b[3] << 8) | b[4];
  if (rlen < 4 || rlen > 16384 + 2048) return 0; /* not a plausible record */
  if (b[5] != 0x02) return 0;                    /* a handshake, and ServerHello */
  int hlen = (b[6] << 16) | (b[7] << 8) | b[8];
  if (hlen < 38) return 0;                       /* minimum ServerHello body */
  if (hlen > rlen - 4) return 0;                 /* the SH cannot outgrow its record */
  if (n < 44) return 0;                          /* through legacy_session_id length */
  int sid_len = b[43];
  if (sid_len > 32) return 0;                    /* RFC 8446 legacy_session_id limit */
  if (hlen < 38 + sid_len) return 0;              /* declared body must contain fixed fields */
  if (n < 47 + sid_len) return 0;                 /* version, random, SID, cipher, compression */
  return 1;
}

/* One upstream connection of the ladder: the socket, its address family, how
 * much of the client's payload it carries, when that went out, with which
 * technique, as which attempt (0: the ladder's first), whether it holds room
 * among the re-dialled connections (see room_take), and its clean SYN->SYN-ACK
 * RTT in ms for LN-24 rootless RTT-Delta forged-RST forensics. */
typedef struct { sock_t s; int fam; int sent; uint64_t at; int cand; int idx; int room; int syn_rtt_ms; } leg;

/* Send the first payload using `preset` (or unmodified for ATT_PLAIN).
 * Returns 0; ATT_REFUSED when the connection was reset or closed under us
 * while the payload went out — a filter that resets a handshake after its
 * first piece makes a technique's later writes fail exactly so, and that is
 * the network refusing, not us failing; ATT_LOCAL for any other failure of
 * our own send. */
static int attempt_send_ex(const engine_net_context *ctx, sock_t up, int fam, uint8_t *payload, int pcap, int len,
                           const proto_info *pi, int preset, int *was_rst) {
  if (was_rst) *was_rst = 0;
  int rc;
  if (preset >= ATT_RAW_BASE) {
    /* A raw technique: cuts at fixed places, for a payload of any kind. */
    rc = desync_send_first(up, fam, payload, len, pcap, pi, strategy_raw(preset - ATT_RAW_BASE),
                           &g_stats.desync_applied, ctx->ttl_generation);
  } else if (preset == ATT_PLAIN || pi->kind == PROTO_UNKNOWN) {
    rc = sock_send_all(up, payload, (size_t)len, 0);
  } else {
    const strategy *st = (preset >= 0) ? strategy_preset(preset) : &g_cfg.strat;
    rc = desync_send_first(up, fam, payload, len, pcap, pi, st, &g_stats.desync_applied, ctx->ttl_generation);
  }
  /* Read straight away: the failing call is the last socket call made. */
  if (rc != 0) {
    int err = sock_errno();
    if (was_rst && err == SE_CONNRESET) *was_rst = 1;
    return sock_err_peer_gone(err) ? ATT_REFUSED : ATT_LOCAL;
  }
  atomic_fetch_add(&g_stats.bytes_up, (uint64_t)len);
  return 0;
}

static int attempt_send(const engine_net_context *ctx, sock_t up, int fam, uint8_t *payload, int pcap, int len,
                        const proto_info *pi, int preset) {
  return attempt_send_ex(ctx, up, fam, payload, pcap, len, pi, preset, NULL);
}

/* Read the server's first bytes from a socket that has become readable: ATT_OK
 * with them left in `rbuf` and their length in `*rlen`, or ATT_REFUSED —
 * ATT_ALERT when (TLS) what came back was a well-formed alert: a refusal all
 * the same, but one made by something that speaks TLS. */
static int read_reply_ex(const engine_net_context *ctx, sock_t up, const proto_info *pi, uint8_t *rbuf, int rcap, int *rlen, int preset, int *was_rst) {
  *rlen = 0;
  if (was_rst) *was_rst = 0;
  int n = recv(up, (char *)rbuf, rcap, 0);
  if (n <= 0) {
    if (n < 0 && was_rst && sock_errno() == SE_CONNRESET) *was_rst = 1;
    return ATT_REFUSED;        /* RST or FIN injected by the filter */
  }

  if (pi->kind == PROTO_TLS) {
    /* Collect enough of a ServerHello to verify its fixed fields and echoed
     * SessionID; allow a bounded 400ms for fragmented delivery, then top up to
     * 80 bytes opportunistically for supported_versions / SessionID checks. */
    while (n < 9 && n < rcap && sock_wait_readable(up, 400) == 1) {
      int m = recv(up, (char *)rbuf + n, rcap - n, 0);
      if (m <= 0) break;
      n += m;
    }
    uint64_t server_hello_deadline = now_ms() + 400;
    while (n >= 6 && rbuf[0] == 0x16 && rbuf[5] == 0x02 && n < 80 && n < rcap) {
      int required = 47; /* minimum ServerHello through compression */
      if (n >= 44 && rbuf[43] <= 32) required += rbuf[43];
      int wait_ms = 120; /* opportunistically collect more for SessionID / TLS 1.3 checks */
      if (n < required) {
        uint64_t t = now_ms();
        if (t >= server_hello_deadline) break;
        uint64_t left = server_hello_deadline - t;
        wait_ms = left > 400 ? 400 : (int)left;
        if (wait_ms < 1) break;
      }
      if (sock_wait_readable(up, wait_ms) != 1) break;
      int m = recv(up, (char *)rbuf + n, rcap - n, 0);
      if (m <= 0) break;
      n += m;
    }
    if (!tls_reply_ok(rbuf, n))
      return (n >= 7 && rbuf[0] == 0x15 && rbuf[1] == 0x03 && rbuf[3] == 0 && rbuf[4] == 2) ? ATT_ALERT : ATT_REFUSED;
    if (tls_server_hello_sid_mismatch(pi, rbuf, n)) {
      /* A ServerHello that echoes the decoy SessionID can only mean the low-TTL
       * decoy itself reached the server: the TTL was too high for this
       * destination, so learn a lower one before failing this attempt. The
       * spoofed-ServerHello case is deliberately excluded from the oracle. */
      if (tls_server_hello_echoes_decoy(pi, rbuf, n)) {
        const strategy *used = preset == ATT_PLAIN ? NULL :
            preset >= ATT_RAW_BASE ? strategy_raw(preset - ATT_RAW_BASE) :
            preset >= 0 ? strategy_preset(preset) : &g_cfg.strat;
        fake_note_decoy_leak_socket_generation(up, strategy_fake_ttl(used), ctx->ttl_generation);
      }
      return ATT_REFUSED;
    }
  } else if (pi->kind == PROTO_HTTP) {
    /* Reject ISP / national firewall HTTP block pages and filter redirects
     * (e.g. 10.10.34.34..36, peyvandha.ir, RFC1918 302/307 redirects) so the
     * attempt ladder advances to httpcase/domcase/split(midsld). */
    if (http_reply_is_dpi_block(rbuf, (size_t)n, pi->host))
      return ATT_REFUSED;
  }
  *rlen = n;
  return ATT_OK;
}

static int read_reply(const engine_net_context *ctx, sock_t up, const proto_info *pi, uint8_t *rbuf, int rcap, int *rlen, int preset) {
  return read_reply_ex(ctx, up, pi, rbuf, rcap, rlen, preset, NULL);
}

/* ── legs ────────────────────────────────────────────────────────────────
 * Every connection a ladder opens stays open until one of them answers: an
 * attempt that went unanswered may only be slow, and moving on to the next
 * must not throw its answer away. So the ladder listens to all of them at
 * once and uses whichever answers first (the oldest, when several do at
 * once) — and which one that was, set against the untouched request, is what
 * it learns from. */
typedef struct { leg l[LEG_MAX]; int n; int max; /* at most this many open, <= LEG_MAX */ } legset;

static void legs_drop(legset *L, int i) {
  sock_close(L->l[i].s);
  if (L->l[i].room) room_give();
  memmove(&L->l[i], &L->l[i + 1], (size_t)(L->n - i - 1) * sizeof(leg));
  L->n--;
}

/* Take connection i out of the set, still open: the one to relay, no longer
 * one of the ladder's extra connections. */
static leg legs_take(legset *L, int i) {
  leg g = L->l[i];
  if (g.room) { room_give(); g.room = 0; }
  memmove(&L->l[i], &L->l[i + 1], (size_t)(L->n - i - 1) * sizeof(leg));
  L->n--;
  return g;
}

static void legs_close(legset *L) { while (L->n > 0) legs_drop(L, L->n - 1); }

/* Make room for one more connection, before it is dialled, so the set never
 * has more than L->max open even for a moment. With none left, the oldest
 * technique's connection goes: a later one is as likely to be answered, while
 * the untouched request is never let go — it is what tells a slow server from
 * a filter. */
static void legs_make_room(legset *L) {
  while (L->n > 0 && L->n >= L->max) {
    int k = 0;
    while (k < L->n - 1 && L->l[k].cand == ATT_PLAIN) k++;
    legs_drop(L, k);
  }
}

/* Add the attempt just made. */
static void legs_add(legset *L, leg g) {
  legs_make_room(L);
  L->l[L->n++] = g;
}

/* What a ladder started from, and what it has seen so far. */
typedef struct {
  engine_net_context ctx;
  const char *key;
  const proto_info *pi;
  int tls;
  int learned, inherited;  /* the technique known for the host (-1: none), and whether it is the site's */
  int opened_learned;      /* the ladder opened with that technique */
  int race;                /* the ladder raced the untouched request against a technique */
  int saw_refusal;         /* some attempt was refused */
  int plain_refused;       /* the untouched request was */
  int plain_alert;         /* ... with a TLS alert */
  int hard_refusals;       /* refusals that were not alerts: resets, closes, anything else */
  int forged_rsts;         /* LN-24: ECONNRESET arriving in < 0.45 * syn_rtt_ms */
  int remote_rsts;         /* LN-24: ECONNRESET arriving in >= 0.90 * syn_rtt_ms */
  int first_failed;        /* the technique it opened with was refused, or (TLS) went unanswered */
  int first_silent;        /* ... or simply never answered it (any protocol): see ladder_won */
  int made;                /* attempts that went out */
  int silent;              /* attempts whose wait ran out unanswered */
  legset L;
} ladder_st;

static void note_refused(ladder_st *st, const leg *g, int alert, int was_rst) {
  st->saw_refusal = 1;
  if (g->cand == ATT_PLAIN) { st->plain_refused = 1; if (alert) st->plain_alert = 1; }
  if (!alert) st->hard_refusals++;
  if (g->idx == 0 && st->opened_learned) st->first_failed = 1;
  if (was_rst && !alert && g->at > 0) {
    int rst_ms = (int)age_ms(now_ms(), g->at);
    int cls = tcpdpi_classify_rst_rtt(g->syn_rtt_ms, rst_ms);
    if (cls == TCPDPI_RST_FORGED_DPI) {
      st->forged_rsts++;
      atomic_fetch_add(&g_stats.forged_rsts, 1);
    } else if (cls == TCPDPI_RST_GENUINE_REMOTE) {
      st->remote_rsts++;
    }
  }
}

/* Read whatever is ready on the ladder's connections (ready[] from
 * sock_wait_any): ATT_OK with *win set at the first, oldest, that answered;
 * otherwise each that was refused is noted and closed, and *newest_gone says
 * whether the attempt made last was among them. */
static int read_legs(ladder_st *st, const int *ready, uint8_t *rbuf, int rcap, int *rlen,
                     int *win, int *newest_gone) {
  legset *L = &st->L;
  int n = L->n, newest = n > 0 ? L->l[n - 1].idx : -1, gone[LEG_MAX];
  *newest_gone = 0;
  for (int i = 0; i < n; i++) {
    gone[i] = 0;
    if (!ready[i]) continue;
    int was_rst = 0;
    int r = read_reply_ex(&st->ctx, L->l[i].s, st->pi, rbuf, rcap, rlen, L->l[i].cand, &was_rst);
    if (r == ATT_OK) { *win = i; return ATT_OK; }
    note_refused(st, &L->l[i], r == ATT_ALERT, was_rst);
    gone[i] = 1;
  }
  for (int i = n - 1; i >= 0; i--) {
    if (!gone[i]) continue;
    if (L->l[i].idx == newest) *newest_gone = 1;
    legs_drop(L, i);
  }
  return ATT_REFUSED;
}

/* Wait up to wait_ms for an answer on any of the ladder's connections.
 * ATT_OK with *win set (its first bytes in rbuf); ATT_REFUSED when the newest
 * — the attempt just made — was refused, and is closed; ATT_SILENT when the
 * time ran out with it still unanswered. An older one refused meanwhile is
 * closed and noted, and the wait goes on. */
static int await_legs(ladder_st *st, int wait_ms, uint8_t *rbuf, int rcap, int *rlen, int *win) {
  legset *L = &st->L;
  uint64_t end = now_ms() + (uint64_t)(wait_ms > 0 ? wait_ms : 0);
  *rlen = 0;
  for (;;) {
    if (!atomic_load(&g_running)) return ATT_REFUSED;
    if (L->n == 0) return ATT_REFUSED;
    uint64_t t = now_ms();
    if (t >= end) return ATT_SILENT;
    sock_t s[LEG_MAX]; int ready[LEG_MAX], gone = 0;
    for (int i = 0; i < L->n; i++) s[i] = L->l[i].s;
    int slice = (int)(end - t);
    if (slice > 250) slice = 250;
    int w = sock_wait_any(s, L->n, slice, ready);
    if (w < 0) { legs_drop(L, L->n - 1); return ATT_REFUSED; }
    if (w == 0) {
      if (now_ms() >= end) return ATT_SILENT; /* blackholed, or merely slow */
      continue;
    }
    if (read_legs(st, ready, rbuf, rcap, rlen, win, &gone) == ATT_OK) return ATT_OK;
    if (gone) return ATT_REFUSED;
  }
}

/* Room for the next attempt's connection (see EXTRA_LEGS_MAX). While there is
 * none, the ladder's open connections are listened to, a little at a time,
 * so an answer on one of them is not kept waiting. 1 with room taken; 2 when
 * one of them answered meanwhile (*win set, as in await_legs); 0 when there
 * is no longer budget enough for another attempt. */
#define ROOM_POLL_MS 200
static int wait_room(ladder_st *st, uint64_t deadline, uint8_t *rbuf, int rcap, int *rlen, int *win) {
  legset *L = &st->L;
  for (;;) {
    if (!atomic_load(&g_running)) return 0;
    if (room_take()) return 1;
    if (now_ms() + ATT_MIN_LEFT_MS > deadline) return 0;
    if (L->n == 0) { sleep_ms(ROOM_POLL_MS); continue; }
    sock_t s[LEG_MAX]; int ready[LEG_MAX], gone = 0;
    for (int i = 0; i < L->n; i++) s[i] = L->l[i].s;
    int w = sock_wait_any(s, L->n, ROOM_POLL_MS, ready);
    if (w < 0) sleep_ms(ROOM_POLL_MS);
    else if (w > 0 && read_legs(st, ready, rbuf, rcap, rlen, win, &gone) == ATT_OK) return 2;
  }
}

/* The ladder is over with nothing answered, but its connections are still
 * open and one may yet be: a server that is only slow, a path that takes
 * longer than the ladder waited. Go on listening to all of them, and to the
 * client, until one answers (1, *win set), all are gone or the client has
 * left (0), or (2) the oldest should simply be relayed: the client has sent
 * more than can be held meanwhile, or RACE_MAX_MS went by. */
static int race_legs(ladder_st *st, sock_t client, uint8_t *rbuf, int rcap, int *rlen, int *win,
                     uint8_t *first, int *flen) {
  legset *L = &st->L;
  uint64_t max_race = (uint64_t)(engine_is_router_safe() ? RACE_ROUTER_SAFE_MAX_MS : RACE_MAX_MS);
  uint64_t end = now_ms() + max_race;
  *rlen = 0;
  for (;;) {
    if (!atomic_load(&g_running)) return 0;
    if (L->n == 0) return 0;
    uint64_t t = now_ms();
    if (t >= end) return 2;
    sock_t s[LEG_MAX + 1]; int ready[LEG_MAX + 1], gone = 0, n = L->n;
    for (int i = 0; i < n; i++) s[i] = L->l[i].s;
    s[n] = client;
    int slice = (int)(end - t);
    if (slice > 250) slice = 250;
    int w = sock_wait_any(s, n + 1, slice, ready);
    if (w < 0) return 2;
    if (w == 0) continue;
    if (read_legs(st, ready, rbuf, rcap, rlen, win, &gone) == ATT_OK) return 1;
    if (ready[n]) {
      if (*flen >= RELAY_BUF) return 2;
      int m = recv(client, (char *)first + *flen, RELAY_BUF - *flen, 0);
      if (m <= 0) return 0;
      *flen += m;
    }
  }
}

/* Connection w (still in the set) answered. What does that teach? Only what
 * the network showed. A technique is learned — for this name and its site —
 * when the untouched request was refused, or (TLS, where only a real
 * handshake counts as an answer) was still unanswered on its own connection
 * while the technique got through on another; or when the ladder opened with
 * a technique learned like that before, and this one replaced it after it
 * failed here. Anything else teaches nothing: the known technique answering
 * at once, or the untouched request answering, however late. */
static void ladder_won(ladder_st *st, const leg *w) {
  atomic_fetch_add(&g_stats.probe_success, 1);
  scoped_cool(&st->ctx, st->key, 1);   /* it answers: whatever came to nothing before is over */
  if (w->cand == ATT_PLAIN) {
    /* The untouched request got through: whatever technique this ladder had
     * to go on — one that failed first, or one it was checking — is not
     * needed here, and a silent search is over. */
    if (st->learned >= 0) hs_unlearn(&st->ctx, st->key, st->inherited);
    if (st->tls) rs_drop(&st->ctx, st->key);
    return;
  }
  if (w->cand < 0) return;
  int plain_open = 0;
  for (int i = 0; i < st->L.n; i++) if (st->L.l[i].cand == ATT_PLAIN) plain_open = 1;
  int untouched_blocked = st->plain_refused || (st->tls && plain_open);
  /* The ladder opened with a technique learned earlier and that technique did not answer
   * this time -- refused (any protocol) or simply silent (any protocol). Something else got
   * through on another attempt, so the note is wrong here and should be replaced rather than
   * confirmed. Before this, a silent learned technique was only noticed for TLS ladders
   * (first_failed), so on a plain-HTTP name a blackholed filter kept the dead entry: every
   * later connection to that host opened with it, waited it out, and only then fell through
   * to the same worked technique -- the cost the memory exists to avoid, paid on every
   * request, forever. */
  int replaces = st->opened_learned && (st->first_failed || st->first_silent) && w->idx != 0;
  if (untouched_blocked || replaces) {
    if (!engine_learn_context(&st->ctx, st->key, w->cand)) return;
    /* News only when it is new, not when a known technique is confirmed. And
     * "silent" when nothing was ever refused: a different kind of filter, and
     * worth telling apart when reading a report. */
    /* News only when it is new, not when a known technique is confirmed, and
     * at most one line per host per BYPASS_SAME_MS: connections to one name
     * race before the first learn lands, and each would write the same line. */
    mutex_lock(&g_hs_mx);
    if (context_current_locked(&st->ctx) && w->cand != st->learned && bypass_news(st->key)) {
      /* The note says what the reader of a device log cannot otherwise know:
       * whether anything was ever refused (a silently-dropping filter behaves
       * differently from one that resets), whether the ClientHello that got
       * through carried ECH — the only way to see from outside that the `ech`
       * anchors and the reordered ladder of FIX-15/FIX-18/FIX-23 were in play
       * — and whether the host was cut moments ago, in which case the app
       * writes `[CUT]` and not `[DPI Bypass]`: a handshake that opens again on
       * a host the network is cutting is not a page that loaded. */
      char note[64];
      int n = 0;
      note[0] = 0;
      if (!st->saw_refusal) n = note_add(note, sizeof(note), n, "silent");
      if (st->pi && st->pi->ech_ext_off >= 0) n = note_add(note, sizeof(note), n, "ech");
      if (cut_recent(st->key)) n = note_add(note, sizeof(note), n, "after_cut");
      report("bypass", st->key, strategy_preset(w->cand)->name, st->made, w->fam,
             n ? note : NULL, st->ctx.scope);
    }
    mutex_unlock(&g_hs_mx);
  } else if (st->tls) {
    rs_drop(&st->ctx, st->key);
  }
}

/* How long a raced untouched request has to itself (see RACE_HEAD_MIN_MS),
 * from how long the first connect took. */
static int race_head_ms(int rtt_ms) {
  int h = 2 * rtt_ms + RACE_HEAD_MIN_MS;
  return h > RACE_HEAD_MAX_MS ? RACE_HEAD_MAX_MS : h;
}

/* The ladder's last word when nothing got through: "blocked" — unless every
 * attempt made failed in our own send, which says nothing about the network,
 * and is reported as that instead. st->made: the attempts that actually went
 * out. Two things the app needs to judge it come with it:
 *   site_ok — another name of the same site answered requests through
 *             Shroudly in the last OK_RECENT_MS: the site itself is not
 *             blocked, this one name does not answer this client;
 *   alert   — the untouched request was answered with a TLS alert and nothing
 *             was ever reset or closed: the server turned the handshake down
 *             itself (a client it does not accept, a name it does not serve). */
static void report_gave_up(const ladder_st *st, int local_fails, int fam) {
  if (st->made > 0 && local_fails == st->made) { report("send_failed", st->key, "", st->made, fam, NULL, st->ctx.scope); return; }
  char h[256];
  json_host(h, sizeof(h), st->key);
  int alert = st->plain_alert && st->hard_refusals == 0;
  engine_printf("{\"type\":\"blocked\",\"host\":\"%s\",\"strategy\":\"\",\"attempts\":%d,\"family\":\"%s\"%s%s%s}\n",
                h, st->made, fam == AF_INET6 ? "ipv6" : "ipv4",
                st->saw_refusal ? "" : ",\"note\":\"silent\"",
                ok_recent(st->key) ? ",\"site_ok\":true" : "",
                alert ? ",\"alert\":true" : "");
}

/* ── UDP ASSOCIATE (RFC 1928 section 7) ──────────────────────────────────
 * Games, voice calls and an app's own DNS go over UDP, which a CONNECT can
 * not carry: on Android every packet of the phone reaches us through a
 * tun2socks, and its UDP arrives here as associations. Each one is a plain
 * relay, no desync — a datagram has no handshake to hide and nothing to
 * replay — run on the connection's own thread like a CONNECT:
 *
 *   - the client's TCP control connection asks for it and gets a relay port,
 *     a UDP socket on 127.0.0.1 of its own, on an ephemeral port the system
 *     picks; the association lives exactly as long as that connection, or
 *     until UDP_IDLE_MS pass with no datagram either way, and everything it
 *     holds is closed with it;
 *   - only a loopback client may ask, and the association belongs to one
 *     client endpoint, address and port: the one the request names (when it
 *     gives a port, and as address 0.0.0.0 or the control connection's own),
 *     else the one the first well-formed datagram comes from. It is fixed
 *     from then on; a datagram from any other port is dropped, so another
 *     program on this machine can neither send through the association nor
 *     take its replies. A fragment (FRAG != 0) or a malformed header is
 *     dropped too. hev-socks5-tunnel (the Android app's tun2socks) asks with
 *     0.0.0.0:0, so there it is always the first well-formed datagram that
 *     pins it. That leaves a window, from our reply to the client's first
 *     datagram, in which another local program that found the new relay
 *     port could send first and take the association; the port is
 *     ephemeral, on loopback, and only told to the client that asked, and
 *     with --auth-file only a client that gave the password can create an
 *     association at all. That residual race is accepted;
 *   - each datagram goes out, without its header, from an outbound socket of
 *     the association's own (one per address family, opened when first
 *     needed) to the address or name in its header — a name through our own
 *     resolver, as CONNECT does. Never to a loopback or unspecified address:
 *     nothing a tunnelled app sends needs one, and it would let one relay
 *     feed another, or itself. Nor to a --fake-net address: dropped;
 *   - plain DNS (a query to port 53) goes to our encrypted-DNS forwarder
 *     instead, when the engine has one (--doh with --doh-port), so an app
 *     with a resolver of its own still gets answers nobody on the path can
 *     read or forge. Only a well-formed standard query (QR clear, opcode 0,
 *     one question), and not one for a resolver at a private or link-local
 *     address nor about a name only the LAN knows (doh_local_name): those go
 *     where they were sent, as does anything else on port 53. Each one
 *     carries an id of its own to the forwarder; the answer gets the app's
 *     id back and is headed with the address the app asked, as if that one
 *     had answered. One not answered within UDP_DNS_PLAIN_MS is also sent
 *     where it was headed, in plaintext, as before there was a forwarder,
 *     and that answer is relayed like any datagram. An answer longer than
 *     512 bytes to a query without EDNS comes back as the question with TC
 *     set, so the app asks again over TCP;
 *   - whatever comes back to an outbound socket goes to the client, headed
 *     with where it came from: nothing is sent anywhere that did not send
 *     first, so the relay cannot be used to amplify.
 * At most UDP_ASSOC_MAX associations at once; one more is refused, and the
 * log is told (at most once a minute, "udp_full"). The tun2socks opens one
 * per flow, every QUIC connection and every app's own DNS socket a flow of
 * its own, and each one lives on for UDP_IDLE_MS: 256 was reached on a busy
 * phone, and then a game, a call or a page's QUIC got no answer at all. An
 * association that only ever carried DNS (port 53) ends after
 * UDP_DNS_IDLE_MS instead: an app's lookup is answered within a second, and
 * its next one opens another. */
#if UINTPTR_MAX > 0xffffffffu
#define UDP_ASSOC_MAX    1024
#else
#define UDP_ASSOC_MAX    256    /* a 32-bit process: a thread and a buffer each */
#endif
#define UDP_IDLE_MS      120000
#define UDP_DNS_IDLE_MS  15000
#define UDP_MAX_PAYLOAD  65507   /* the most an IPv4 datagram can carry */
#define UDP_DRAIN        64      /* datagrams read from one socket per wake-up */
#define UDP_SOCK_BUF     (256 * 1024)
#define UDP_NAME_OK_MS   30000   /* how long a name's address is reused */
#define UDP_NAME_BAD_MS  5000    /* and how long a name that did not resolve is not asked again */
#define UDP_DNS_SLOTS    32      /* DNS queries waiting for the forwarder, per association */
#define UDP_DNS_WAIT_MS  10000   /* and how long one waits before its slot is let go */
#define UDP_DNS_PLAIN_MS 2500    /* unanswered by then: also sent where the app sent it */
#define UDP_DNS_Q_MAX    1232    /* the longest query redirected (a common EDNS size) */

static _Atomic int g_udp_assocs = 0;
static _Atomic uint64_t g_udp_full_told = 0;   /* when the log was last told it was full */

static void sa_set_port(struct sockaddr_storage *ss, uint16_t port) {
  if (ss->ss_family == AF_INET) ((struct sockaddr_in *)ss)->sin_port = htons(port);
  else if (ss->ss_family == AF_INET6) ((struct sockaddr_in6 *)ss)->sin6_port = htons(port);
}

static int is_loopback4(const struct sockaddr_storage *ss) {
  return ss->ss_family == AF_INET &&
         (ntohl(((const struct sockaddr_in *)ss)->sin_addr.s_addr) >> 24) == 127;
}

/* An IPv4 address (host order) a datagram must not go to: 0.0.0.0/8 and
 * loopback. */
static int udp_v4_forbidden(uint32_t a) {
  return (a >> 24) == 0 || (a >> 24) == 127;
}

/* A destination the relay refuses: loopback or unspecified, in either family,
 * IPv4-mapped IPv6 included, and anything that is neither family. */
static int udp_dst_forbidden(const struct sockaddr_storage *ss) {
  if (ss->ss_family == AF_INET)
    return udp_v4_forbidden(ntohl(((const struct sockaddr_in *)ss)->sin_addr.s_addr));
  if (ss->ss_family != AF_INET6) return 1;
  const uint8_t *a = (const uint8_t *)&((const struct sockaddr_in6 *)ss)->sin6_addr;
  static const uint8_t zero[16] = { 0 };
  if (memcmp(a, zero, 15) == 0 && (a[15] == 0 || a[15] == 1)) return 1;   /* ::, ::1 */
  if (memcmp(a, zero, 10) == 0 && a[10] == 0xff && a[11] == 0xff)           /* ::ffff:a.b.c.d */
    return udp_v4_forbidden(((uint32_t)a[12] << 24) | ((uint32_t)a[13] << 16) |
                            ((uint32_t)a[14] << 8) | a[15]);
  return 0;
}

/* A non-blocking UDP socket of family fam, with room for a burst. */
static sock_t udp_socket(int fam) {
  sock_t s = socket(fam, SOCK_DGRAM, IPPROTO_UDP);
  if (s == SOCK_INVALID) return SOCK_INVALID;
  int v = UDP_SOCK_BUF;
  /* Besides the room: macOS will not send a datagram larger than the send
   * buffer, 9216 bytes by default. */
  setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&v, sizeof(v));
  setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&v, sizeof(v));
  if (fam == AF_INET6) {
    int one = 1;
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&one, sizeof(one));
  }
  if (sock_set_nonblock(s, 1) != 0) { sock_close(s); return SOCK_INVALID; }
  return s;
}

/* A name's address for a datagram, the preferred family first: our own
 * resolver when the engine uses it (as a CONNECT would), else the system's.
 * 0 on success. */
static int udp_resolve(const char *host, uint16_t port, struct sockaddr_storage *out, socklen_t *ol) {
  int pref6 = g_cfg.prefer_ipv6 && !g_cfg.ipv4_only;
  if (g_cfg.use_doh) {
    if (doh_resolve(host, port, pref6, out, ol) == 0) return 0;
    return g_cfg.ipv4_only ? -1 : doh_resolve(host, port, !pref6, out, ol);
  }
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = g_cfg.ipv4_only ? AF_INET : AF_UNSPEC; hints.ai_socktype = SOCK_DGRAM;
  hints.ai_flags = AI_ADDRCONFIG;
  char ps[8]; snprintf(ps, sizeof(ps), "%u", port);
  if (plat_getaddrinfo(host, ps, &hints, &res) != 0 || !res) { if (res) freeaddrinfo(res); return -1; }
  const struct addrinfo *pick = NULL;
  for (const struct addrinfo *p = res; p; p = p->ai_next) {
    if ((p->ai_family != AF_INET && p->ai_family != AF_INET6) ||
        (size_t)p->ai_addrlen > sizeof(struct sockaddr_storage)) continue;
    if (!pick) pick = p;
    if ((p->ai_family == AF_INET6) == !!pref6) { pick = p; break; }
  }
  if (pick) {
    memset(out, 0, sizeof(*out));
    memcpy(out, pick->ai_addr, pick->ai_addrlen);
    *ol = (socklen_t)pick->ai_addrlen;
  }
  freeaddrinfo(res);
  return pick ? 0 : -1;
}

/* SOCKS5 reply carrying an IPv4 BND.ADDR / BND.PORT (network order). */
static int socks5_reply_bnd(sock_t c, uint8_t rep, uint32_t addr_n, uint16_t port_n) {
  uint8_t r[10] = { 0x05, rep, 0, 0x01 };
  memcpy(r + 4, &addr_n, 4);
  memcpy(r + 8, &port_n, 2);
  return sock_send_all(c, r, 10, 0);
}

/* A DNS query sent on to the forwarder. It carries an id of its own there,
 * unique among the queries waiting, so two apps (or one app's two resolvers)
 * that picked the same id cannot get each other's answers; the app's id and
 * the header it gave (where it sent the query) head the answer on the way
 * back. The query itself is kept for the plaintext fallback. */
typedef struct {
  uint16_t fid;                          /* the id it carries to the forwarder */
  uint16_t aid;                          /* the app's own id */
  uint16_t hl;                           /* header length */
  uint16_t ql;                           /* query length */
  uint16_t qend;                         /* where its question ends */
  uint8_t  edns;                         /* it has an OPT record: answers over 512 bytes are fine */
  uint8_t  plain;                        /* also sent where it was headed */
  uint8_t  used;
  uint64_t t;
  uint8_t  hdr[SUDP_HDR_MAX];
  uint8_t  q[UDP_DNS_Q_MAX];             /* as the app sent it, its own id included */
} udp_dns_q;

/* The association's state: its sockets, the client's endpoint, and the last
 * name it sent to. Lives on the connection thread's stack; buf on the heap. */
typedef struct {
  sock_t relay, out4, out6;
  sock_t dns;                            /* to the encrypted-DNS forwarder, once used */
  struct sockaddr_in self;               /* the relay port's own address */
  struct sockaddr_storage peer;          /* the control connection's client */
  struct sockaddr_in client;             /* the one endpoint datagrams are taken from */
  int have_client;                       /* client is set, for good */
  struct { char host[256]; struct sockaddr_storage sa; socklen_t sl; int ok; uint64_t t; } name;
  udp_dns_q *dq;                         /* UDP_DNS_SLOTS of them, once used */
  uint32_t idseq;                        /* where the next forwarder id comes from */
  uint8_t *buf;
  uint64_t last;                         /* last datagram either way */
  int other;                             /* a datagram went to a port other than 53 */
  int relayed;                           /* at least one valid datagram was relayed/answered */
  int fast_close;                        /* dedicated dropped-QUIC association: tear down <1ms */
  char last_target[256];                 /* last non-DNS UDP destination for `conns.c` */
} udp_assoc;

/* Private and link-local ranges (a LAN's own resolver lives there): IPv4
 * 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10; IPv6 fc00::/7,
 * fe80::/10, and the IPv4 ones mapped. */
static int udp_v4_private(uint32_t a) {
  return (a >> 24) == 10 || (a >> 20) == 0xac1 || (a >> 16) == 0xc0a8 ||
         (a >> 16) == 0xa9fe || (a >> 22) == (0x64400000u >> 22);
}
static int udp_dst_private(const struct sockaddr_storage *ss) {
  if (ss->ss_family == AF_INET)
    return udp_v4_private(ntohl(((const struct sockaddr_in *)ss)->sin_addr.s_addr));
  if (ss->ss_family != AF_INET6) return 0;
  const uint8_t *a = (const uint8_t *)&((const struct sockaddr_in6 *)ss)->sin6_addr;
  static const uint8_t mapped[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff };
  if (memcmp(a, mapped, 12) == 0)
    return udp_v4_private(((uint32_t)a[12] << 24) | ((uint32_t)a[13] << 16) |
                          ((uint32_t)a[14] << 8) | a[15]);
  return (a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80);
}

/* Is q (n bytes) a well-formed standard query: QR clear, opcode 0 (QUERY),
 * exactly one question, and every record after it whole? Then 0, with the
 * question's name (dotted; "" for the root) in name, where the question ends
 * in *qend, and whether an OPT record (EDNS) is among the additional ones in
 * *edns. -1 for anything else. A name in the question is plain labels; a
 * label holding a NUL or a dot is refused, as it would read as another name. */
static int dns_query_parse(const uint8_t *q, size_t n, char *name, size_t cap,
                           size_t *qend, int *edns) {
  if (n < 12 + 5 || cap < 256) return -1;
  if ((q[2] & 0x80) || ((q[2] >> 3) & 0x0f) != 0) return -1;
  if (q[4] != 0 || q[5] != 1) return -1;
  unsigned an = (unsigned)((q[6] << 8) | q[7]), ns = (unsigned)((q[8] << 8) | q[9]),
           ar = (unsigned)((q[10] << 8) | q[11]);
  size_t p = 12, k = 0;
  for (;;) {
    if (p >= n) return -1;
    uint8_t l = q[p++];
    if (l == 0) break;
    if (l > 63 || p + l > n || k + l + 1 > 254) return -1;
    if (k) name[k++] = '.';
    for (uint8_t i = 0; i < l; i++) {
      uint8_t c = q[p + i];
      if (c == 0 || c == '.') return -1;
      name[k++] = (char)c;
    }
    p += l;
  }
  name[k] = 0;
  if (p + 4 > n) return -1;
  p += 4;
  *qend = p;
  *edns = 0;
  for (unsigned r = 0; r < an + ns + ar; r++) {
    /* The owner name: labels, ended by a zero or by a pointer. */
    for (;;) {
      if (p >= n) return -1;
      uint8_t l = q[p];
      if ((l & 0xc0) == 0xc0) { if (p + 2 > n) return -1; p += 2; break; }
      if (l & 0xc0) return -1;
      p += 1 + (size_t)l;
      if (l == 0) break;
    }
    if (p + 10 > n) return -1;
    uint16_t type = (uint16_t)((q[p] << 8) | q[p + 1]);
    size_t rdlen = (size_t)((q[p + 8] << 8) | q[p + 9]);
    p += 10;
    if (p + rdlen > n) return -1;
    p += rdlen;
    if (r >= an + ns && type == 41) *edns = 1;
  }
  return 0;
}

/* ── Phase SH-03 userspace UDP anti-DPI & smart QUIC blackhole tracking ───
 * Works 100% unprivileged on Android VpnService / Linux / desktop sockets:
 * 1. For STUN / Discord Voice / DTLS / QUIC Initial datagrams on a new UDP
 *    5-tuple, sends 1..6 low-TTL padded decoy datagrams (`IP_TTL` /
 *    `IPV6_UNICAST_HOPS`) synchronously before restoring TTL=64 and sending the
 *    real datagram. On Linux `SOCK_DGRAM`, `sendto()` constructs the IP header
 *    synchronously before returning, so zero sleep is incurred.
 * 2. When `--smart-quic` is active (instead of blanket `--drop-quic`), tracks
 *    outbound vs inbound UDP:443 packets per destination IP. Servers whose
 *    HTTP/3 works run at full QUIC speed; destinations that swallow >= 5 QUIC
 *    packets over >= 1.2s with 0 replies are cached as QUIC-blackholed for
 *    10 minutes so browsers fall back immediately to TCP + Multi-TLSRec.
 * 3. The network is learned as well (`L6`, quicpol.c): when three distinct
 *    destinations on the same scope are judged dead inside one window, UDP/443
 *    is dropped at once on that network instead of every new site paying the
 *    same five-packet detection; one inbound UDP/443 packet clears it, so a
 *    wrong judgement costs a packet rather than a session. */

static mutex_t        g_udp_mx;
static udp_flow_table g_udp_flows;
static quicpol        g_qp;                     /* the rules live in quicpol.c */
static char           g_scope_udp[LM_SCOPE_MAX] = LM_SCOPE_GLOBAL;

static int sa_addr_bytes(const struct sockaddr_storage *sa, uint8_t out[16], uint16_t *port_n) {
  memset(out, 0, 16);
  if (sa->ss_family == AF_INET) {
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)sa;
    memcpy(out, &s4->sin_addr, 4);
    if (port_n) *port_n = s4->sin_port;
    return AF_INET;
  }
  if (sa->ss_family == AF_INET6) {
    const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)sa;
    memcpy(out, &s6->sin6_addr, 16);
    if (port_n) *port_n = s6->sin6_port;
    return AF_INET6;
  }
  return 0;
}

/* quicpol works in 4/6, the socket API in AF_INET/AF_INET6. */
static int quic_fam(const struct sockaddr_storage *sa, uint8_t out[16], uint16_t *port_n) {
  int af = sa_addr_bytes(sa, out, port_n);
  return af == AF_INET ? 4 : af == AF_INET6 ? 6 : 0;
}

static void quic_note_inbound(const struct sockaddr_storage *from) {
  if (!g_cfg.smart_quic || g_cfg.drop_quic) return;
  uint8_t a[16]; uint16_t p_n = 0;
  int fam = quic_fam(from, a, &p_n);
  if (!fam || ntohs(p_n) != 443) return;
  mutex_lock(&g_udp_mx);
  quicpol_note_inbound(&g_qp, fam, a, now_ms());
  mutex_unlock(&g_udp_mx);
}

static int quic_should_drop(const struct sockaddr_storage *to, uint64_t now) {
  uint8_t a[16]; uint16_t p_n = 0;
  int fam = quic_fam(to, a, &p_n);
  if (!fam) return 0;
  int drop;
  mutex_lock(&g_udp_mx);
  drop = quicpol_should_drop(&g_qp, g_scope_udp, fam, a, now);
  mutex_unlock(&g_udp_mx);
  return drop;
}

static int udp_payload_needs_decoy(uint16_t dport, const uint8_t *p, int len) {
  if (len < 4 || dport == 53) return 0;
  if (stun_is_binding_request(p, len)) return 1;
  if (discord_is_ip_discovery(p, len)) return 1;
  if (dtls_is_client_hello(p, len)) return 1;
  if (dport == 443 && quic_is_initial(p, len)) return 1;
  if (discord_voice_port(dport)) return 1;
  return 0;
}

static void udp_maybe_send_decoys(sock_t os, const struct sockaddr_storage *to, socklen_t tl,
                                  uint16_t dport, const uint8_t *payload, size_t plen) {
  if (!g_cfg.udp_desync || plen < 4 || plen > 1400) return;
  if (!udp_payload_needs_decoy(dport, payload, (int)plen)) return;

  uint8_t a[16]; uint16_t p_n = 0;
  int fam = sa_addr_bytes(to, a, &p_n);
  if (!fam) return;
  uint32_t dhash = 0x811c9dc5u;
  for (int i = 0; i < 16; i++) dhash = (dhash ^ a[i]) * 16777619u;

  uint32_t now32 = (uint32_t)now_ms();
  int fire = 0;
  mutex_lock(&g_udp_mx);
  fire = udp_flow_note(&g_udp_flows, (uint32_t)(uintptr_t)os, 0, dhash, p_n, now32);
  mutex_unlock(&g_udp_mx);
  if (!fire) return;

  int saved_ttl = sock_get_ttl(os, to->ss_family);
  if (saved_ttl <= 0) saved_ttl = 64;
  int fttl = g_cfg.udp_fake_ttl;
  if (fttl < 1 || fttl > 8) fttl = 3;
  int reps = g_cfg.udp_fake_repeats;
  if (reps < 1) reps = 2;
  if (reps > 6) reps = 6;

  /* Only inject decoys when the kernel accepts the low per-socket hop limit so
   * decoy bytes expire at an early ISP router and NEVER reach the destination! */
  if (sock_set_ttl(os, to->ss_family, fttl) != 0) return;

  if (dport == 443 && quic_is_initial(payload, (int)plen)) {
    /* LN-25: Rootless 1200-byte RFC 9000 §14.1 Fake QUIC Initial on SOCK_DGRAM.
     * Spoofed DCID + low socket hop limit (`fttl`) poisons stateful QUIC DPI
     * reassemblers while expiring at an early ISP hop before the origin edge. */
    int qreps = reps > 2 ? 2 : reps;
    uint8_t qdecoy[QUIC_FAKE_INITIAL_LEN];
    for (int k = 0; k < qreps; k++) {
      int qlen = quic_build_fake_initial(
          qdecoy, (int)sizeof(qdecoy), payload, (int)plen,
          now32 ^ dhash ^ ((uint32_t)(k + 1) * 0x9e3779b9u));
      if (qlen > 0) {
        (void)sendto(os, (const char *)qdecoy, qlen, 0,
                     (const struct sockaddr *)to, tl);
      }
    }
  } else {
    uint8_t decoy[160];
    /* zapret2 udplen-style offset: size differs from 74B Discord / 20B STUN
     * fingerprinted lengths and carries zeroed non-matching header magic. */
    int dlen = (plen < 96) ? ((int)plen + 18) : 64;
    if (dlen > (int)sizeof(decoy)) dlen = (int)sizeof(decoy);
    memset(decoy, 0, 12);
    uint32_t x = now32 ^ dhash ^ 0x9e3779b9u;
    for (int k = 0; k < reps; k++) {
      for (int i = 12; i < dlen; i++) {
        x ^= x << 13; x ^= x >> 17; x ^= x << 5;
        decoy[i] = (uint8_t)(x & 0xff);
      }
      (void)sendto(os, (const char *)decoy, dlen, 0, (const struct sockaddr *)to, tl);
    }
  }
  sock_set_ttl(os, to->ss_family, saved_ttl);
  atomic_fetch_add(&g_stats.udp_desync_applied, 1);
}

/* A datagram from the client, without its header, to where the header says:
 * a name through our resolver (the last one is remembered), never into this
 * machine nor to a stand-in address. 0 when it went. */
static int udp_send_out(udp_assoc *u, const sudp_dst *d, const uint8_t *payload, size_t plen) {
  /* Strict applies to every SOCKS UDP/53 datagram, including malformed queries,
   * full redirect queues and failed local-forwarder sends. Never fail open. */
  if (d->port == 53 && doh_strict()) return -1;
  struct sockaddr_storage to; socklen_t tl;
  if (sudp_dst_addr(d, &to, &tl) != 0) {
    uint64_t t = now_ms();
    if (!(u->name.host[0] && strcmp(u->name.host, d->host) == 0 &&
          age_ms(t, u->name.t) < (u->name.ok ? UDP_NAME_OK_MS : UDP_NAME_BAD_MS))) {
      snprintf(u->name.host, sizeof(u->name.host), "%s", d->host);
      u->name.ok = udp_resolve(d->host, d->port, &u->name.sa, &u->name.sl) == 0;
      u->name.t = now_ms();
    }
    if (!u->name.ok) return -1;
    to = u->name.sa; tl = u->name.sl;
    sa_set_port(&to, d->port);
  }
  /* Not into this machine: not into the relay port itself, nor into
   * another association's. */
  if (udp_dst_forbidden(&to) || sa_in_fake_net(&to)) return -1;
  if (g_cfg.smart_quic && !g_cfg.drop_quic && d->port == 443 && quic_should_drop(&to, now_ms())) {
    if (!u->relayed) u->fast_close = 1;
    return 0;
  }
  sock_t *os = to.ss_family == AF_INET6 ? &u->out6 : &u->out4;
  if (*os == SOCK_INVALID) *os = udp_socket(to.ss_family);
  if (*os == SOCK_INVALID) return -1;
  udp_maybe_send_decoys(*os, &to, tl, d->port, payload, plen);
  /* A datagram the network cannot take now is dropped, as UDP would. */
  if (sendto(*os, (const char *)payload, (int)plen, 0, (struct sockaddr *)&to, tl) < 0) return -1;
  u->relayed = 1;
  if (d->port != 53) u->other = 1;
  u->last = now_ms();
  atomic_fetch_add(&g_stats.bytes_up, (uint64_t)plen);
  if (d->port != 53) {
    if (d->atyp == 3 && d->host[0]) {
      snprintf(u->last_target, sizeof(u->last_target), "%s", d->host);
    } else if (to.ss_family == AF_INET) {
      inet_ntop(AF_INET, &((const struct sockaddr_in *)&to)->sin_addr, u->last_target, sizeof(u->last_target));
    } else if (to.ss_family == AF_INET6) {
      inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)&to)->sin6_addr, u->last_target, sizeof(u->last_target));
    }
    if (u->last_target[0]) conns_udp_note(u->last_target, (uint64_t)plen, 0);
  }
  return 0;
}

/* The next id towards the forwarder: not one a waiting query has. Only the
 * forwarder (on loopback, the socket is connected to it) can answer, so the
 * ids need to be distinct more than unguessable. */
static uint16_t udp_dns_fid(udp_assoc *u) {
  for (;;) {
    uint32_t x = u->idseq;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    u->idseq = x ? x : 0x9e3779b9u;
    uint16_t id = (uint16_t)(x ^ (x >> 16));
    int taken = 0;
    for (int i = 0; i < UDP_DNS_SLOTS && !taken; i++) taken = u->dq[i].used && u->dq[i].fid == id;
    if (!taken) return id;
  }
}

/* Plain DNS from the client, sent to the forwarder instead of where it was
 * headed. 1 when it went (it is done with), 0 when it should go out as any
 * other datagram: the engine has no forwarder, the datagram is not a
 * well-formed standard query, it is for a resolver on the LAN or about a name
 * only the LAN knows, it is too long to keep, or every slot is waiting on a
 * query that has not been answered at all yet. */
static int udp_dns_redirect(udp_assoc *u, const sudp_dst *d, const uint8_t *hdr,
                            const uint8_t *q, size_t ql) {
  if (!g_cfg.use_doh || ql > UDP_DNS_Q_MAX) return 0;
  struct sockaddr_in fwd;
  if (doh_local_addr(&fwd) != 0) return 0;
  char name[256]; size_t qend; int edns;
  if (dns_query_parse(q, ql, name, sizeof(name), &qend, &edns) != 0) return 0;
  /* In strict mode even LAN-addressed queries use the selected forwarder.
   * Non-strict keeps the existing local-name/LAN resolver exceptions. */
  if (!doh_strict()) {
    if (doh_local_name(name)) return 0;
    struct sockaddr_storage to; socklen_t tl;
    if (sudp_dst_addr(d, &to, &tl) == 0) { if (udp_dst_private(&to)) return 0; }
    else if (doh_local_name(d->host)) return 0;
  }
  if (!u->dq) {
    u->dq = (udp_dns_q *)calloc(UDP_DNS_SLOTS, sizeof(udp_dns_q));
    if (!u->dq) return 0;
    u->idseq = (uint32_t)now_ms() ^ (uint32_t)(uintptr_t)u ^ 0x5bd1e995u;
  }
  if (u->dns == SOCK_INVALID) {
    u->dns = udp_socket(AF_INET);
    if (u->dns == SOCK_INVALID) return 0;
    /* Bound to the forwarder: nothing else can answer on this socket. */
    if (connect(u->dns, (struct sockaddr *)&fwd, sizeof(fwd)) != 0) {
      sock_close(u->dns); u->dns = SOCK_INVALID; return 0;
    }
  }
  uint64_t t = now_ms();
  /* A free or expired slot, else the oldest one already sent in plaintext
   * too (it has had its answer, or soon will), else none. */
  int slot = -1, oldest = -1;
  for (int i = 0; i < UDP_DNS_SLOTS && slot < 0; i++) {
    udp_dns_q *e = &u->dq[i];
    if (!e->used || age_ms(t, e->t) >= UDP_DNS_WAIT_MS) slot = i;
    else if (e->plain && (oldest < 0 || e->t < u->dq[oldest].t)) oldest = i;
  }
  if (slot < 0) slot = oldest;
  if (slot < 0) return 0;
  udp_dns_q *e = &u->dq[slot];
  e->used = 0;
  e->fid = udp_dns_fid(u);
  e->aid = (uint16_t)((q[0] << 8) | q[1]);
  e->hl = (uint16_t)d->hdr_len; e->ql = (uint16_t)ql; e->qend = (uint16_t)qend;
  e->edns = (uint8_t)edns; e->plain = 0; e->t = t;
  memcpy(e->hdr, hdr, d->hdr_len);
  e->hdr[0] = e->hdr[1] = e->hdr[2] = 0;                 /* RSV, FRAG */
  memcpy(e->q, q, ql);
  uint8_t out[UDP_DNS_Q_MAX];
  memcpy(out, q, ql);
  out[0] = (uint8_t)(e->fid >> 8); out[1] = (uint8_t)e->fid;
  if (send(u->dns, (const char *)out, (int)ql, 0) < 0) return 0;
  e->used = 1;
  u->last = t;
  atomic_fetch_add(&g_stats.bytes_up, (uint64_t)ql);
  return 1;
}

/* Queries the forwarder has not answered within UDP_DNS_PLAIN_MS go where
 * the app sent them, in plaintext, as they would have without the
 * forwarder; the answer comes back like any other datagram's. A late answer
 * from the forwarder is still passed on: the app takes whichever is first.
 * Returns how long until the next one is due (ms), at most max. */
static int udp_dns_tick(udp_assoc *u, int max) {
  if (!u->dq) return max;
  uint64_t t = now_ms();
  int next = max;
  for (int i = 0; i < UDP_DNS_SLOTS; i++) {
    udp_dns_q *e = &u->dq[i];
    if (!e->used) continue;
    uint64_t age = age_ms(t, e->t);
    if (age >= UDP_DNS_WAIT_MS) { e->used = 0; continue; }
    /* Keep awaiting the selected resolver until expiry; no plaintext retry. */
    if (doh_strict() || e->plain) continue;
    if (age < UDP_DNS_PLAIN_MS) {
      int left = (int)(UDP_DNS_PLAIN_MS - age);
      if (left < next) next = left;
      continue;
    }
    e->plain = 1;
    sudp_dst d;
    if (sudp_parse(e->hdr, e->hl, &d) == SUDP_OK) udp_send_out(u, &d, e->q, e->ql);
  }
  return next;
}

/* Answers from the forwarder: to the client, with the app's id and headed
 * with the address its query was sent to. An app that did not say it takes
 * more than 512 bytes (no EDNS) and would get more gets the question with TC
 * set instead, and asks again over TCP, which the engine carries. */
static void udp_dns_answers(udp_assoc *u) {
  for (int i = 0; i < UDP_DRAIN; i++) {
    int n = (int)recv(u->dns, (char *)u->buf + SUDP_HDR_MAX, 65536 - SUDP_HDR_MAX, 0);
    if (n < 0) break;
    if (n < 12 || !u->have_client || !u->dq) continue;
    uint8_t *a = u->buf + SUDP_HDR_MAX;
    if (!(a[2] & 0x80)) continue;                         /* not an answer */
    uint16_t fid = (uint16_t)((a[0] << 8) | a[1]);
    uint64_t t = now_ms();
    udp_dns_q *e = NULL;
    for (int k = 0; k < UDP_DNS_SLOTS && !e; k++)
      if (u->dq[k].used && u->dq[k].fid == fid && age_ms(t, u->dq[k].t) < UDP_DNS_WAIT_MS) e = &u->dq[k];
    if (!e) continue;
    e->used = 0;
    a[0] = (uint8_t)(e->aid >> 8); a[1] = (uint8_t)e->aid;
    if (!e->edns && n > 512) {
      a[2] |= 0x02;                                       /* TC */
      a[4] = 0; a[5] = 1;
      memset(a + 6, 0, 6);
      memcpy(a + 12, e->q + 12, (size_t)e->qend - 12);
      n = e->qend;
    }
    uint8_t *start = a - e->hl;
    memcpy(start, e->hdr, e->hl);
    if (sendto(u->relay, (const char *)start, (int)e->hl + n, 0,
               (struct sockaddr *)&u->client, sizeof(u->client)) < 0) continue;
    u->last = t;
    atomic_fetch_add(&g_stats.bytes_down, (uint64_t)n);
  }
}

/* Plain DNS from the client asking for a name on the ad and tracker list:
 * answered here, as if the resolver it asked had answered, with 0.0.0.0 or
 * :: (adb_dns_answer). Not NXDOMAIN: "no such name" sends some resolvers on
 * to the next server or the LAN's search domain, and is cached the longer;
 * an address that leads nowhere ends the attempt on the spot, which is what
 * AdGuard and Pi-hole answer too. 1 when it was answered. */
static int udp_dns_blocked(udp_assoc *u, const sudp_dst *d, const uint8_t *hdr,
                           const uint8_t *q, size_t ql) {
  if (!adblock_on() || !u->have_client) return 0;
  char name[256]; size_t qend; int edns;
  if (dns_query_parse(q, ql, name, sizeof(name), &qend, &edns) != 0) return 0;
  if (!adblock_blocked(name)) return 0;
  uint8_t out[SUDP_HDR_MAX + 512];
  memcpy(out, hdr, d->hdr_len);
  out[0] = out[1] = out[2] = 0;                           /* RSV, FRAG */
  int n = adb_dns_answer(q, qend, out + d->hdr_len, sizeof(out) - d->hdr_len);
  if (n < 0) return 0;
  adblock_count();
  sendto(u->relay, (const char *)out, (int)d->hdr_len + n, 0,
         (struct sockaddr *)&u->client, sizeof(u->client));
  u->last = now_ms();
  return 1;
}

/* Datagrams from the client: each one, unwrapped, goes to its destination. */
static void udp_from_client(udp_assoc *u) {
  for (int i = 0; i < UDP_DRAIN; i++) {
    struct sockaddr_storage from; socklen_t fl = sizeof(from);
    int n = (int)recvfrom(u->relay, (char *)u->buf, 65536, 0, (struct sockaddr *)&from, &fl);
    if (n < 0) break;   /* nothing more (or an error report): back to waiting */
    /* Only the client: its address, over IPv4 loopback, and once known its
     * port. */
    const struct sockaddr_in *f4 = (const struct sockaddr_in *)&from;
    if (from.ss_family != AF_INET ||
        f4->sin_addr.s_addr != ((struct sockaddr_in *)&u->peer)->sin_addr.s_addr)
      continue;
    if (u->have_client && f4->sin_port != u->client.sin_port) continue;
    sudp_dst d;
    if (sudp_parse(u->buf, (size_t)n, &d) != SUDP_OK) continue;
    if (!u->have_client) {
      /* The first well-formed datagram names the client, for good: junk
       * cannot claim the association. */
      memcpy(&u->client, f4, sizeof(u->client));
      u->have_client = 1;
    }
    size_t plen = (size_t)n - d.hdr_len;
    if (plen > UDP_MAX_PAYLOAD) continue;
    const uint8_t *payload = u->buf + d.hdr_len;
    /* A stand-in address leads nowhere: dropped, DNS to it included. */
    struct sockaddr_storage to; socklen_t tl;
    if (sudp_dst_addr(&d, &to, &tl) == 0 && sa_in_fake_net(&to)) continue;
    /* To a name on the ad and tracker list: dropped (an app then tries TCP,
     * which ends the same way). A lookup of one is answered here. */
    if (d.atyp == 3 && (adblock_blocked(d.host) || conns_blocked(d.host))) continue;
    /* QUIC turned off (--drop-quic): the app falls back to TCP immediately;
     * close dedicated QUIC associations (<1ms) instead of lingering 15-120s. */
    if (g_cfg.drop_quic && (d.port == 443 || d.port == 80)) {
      if (!u->relayed) { u->fast_close = 1; break; }
      continue;
    }
    if (g_cfg.ipv4_only && d.atyp == 4) continue;
    if (d.port == 53 && udp_dns_blocked(u, &d, u->buf, payload, plen)) { u->relayed = 1; continue; }
    /* Plain DNS: to the encrypted forwarder, when it is a query for it. */
    if (d.port == 53 && udp_dns_redirect(u, &d, u->buf, payload, plen)) { u->relayed = 1; continue; }
    udp_send_out(u, &d, payload, plen);
    if (u->fast_close) break;
  }
}

/* Datagrams back from the far side: headed with their source, to the client. */
static void udp_to_client(udp_assoc *u, sock_t s) {
  uint8_t *data = u->buf + SUDP_REPLY_HDR_MAX;
  for (int i = 0; i < UDP_DRAIN; i++) {
    struct sockaddr_storage from; socklen_t fl = sizeof(from);
    int n = (int)recvfrom(s, (char *)data, 65536, 0, (struct sockaddr *)&from, &fl);
    if (n < 0) break;
    if (!u->have_client || n > UDP_MAX_PAYLOAD) continue;
    quic_note_inbound(&from);
    uint8_t h[SUDP_REPLY_HDR_MAX];
    int hl = sudp_build((struct sockaddr *)&from, h, sizeof(h));
    if (hl < 0) continue;
    memcpy(data - hl, h, (size_t)hl);
    if (sendto(u->relay, (const char *)data - hl, hl + n, 0,
               (struct sockaddr *)&u->client, sizeof(u->client)) < 0) continue;
    u->last = now_ms();
    atomic_fetch_add(&g_stats.bytes_down, (uint64_t)n);
    if (u->last_target[0]) conns_udp_note(u->last_target, 0, (uint64_t)n);
  }
}

/* The request names the client's endpoint when it gives a port and, as the
 * address, 0.0.0.0 (or ::) or the control connection's own address (plain
 * or IPv4-mapped). 1 and the endpoint in out when it does. */
static int udp_request_endpoint(const socks_req *rq, const struct sockaddr_storage *peer,
                                struct sockaddr_in *out) {
  if (rq->port == 0) return 0;
  uint32_t peer_n = ((const struct sockaddr_in *)peer)->sin_addr.s_addr, a_n;
  static const uint8_t mapped[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff };
  static const uint8_t zero[16] = { 0 };
  if (rq->atyp == 0x01) memcpy(&a_n, rq->addr, 4);
  else if (rq->atyp == 0x04 && memcmp(rq->addr, zero, 16) == 0) a_n = 0;
  else if (rq->atyp == 0x04 && memcmp(rq->addr, mapped, 12) == 0) memcpy(&a_n, rq->addr + 12, 4);
  else return 0;
  if (a_n != 0 && a_n != peer_n) return 0;
  memset(out, 0, sizeof(*out));
  out->sin_family = AF_INET;
  out->sin_addr.s_addr = peer_n;
  out->sin_port = htons(rq->port);
  return 1;
}

static void udp_associate(sock_t client, const socks_req *rq) {
  udp_assoc u;
  memset(&u, 0, sizeof(u));
  u.relay = u.out4 = u.out6 = u.dns = SOCK_INVALID;
  socklen_t pl = sizeof(u.peer);
  if (getpeername(client, (struct sockaddr *)&u.peer, &pl) != 0 || !is_loopback4(&u.peer)) {
    socks5_reply(client, 0x02);   /* not allowed: datagrams are for this machine only */
    return;
  }
  if (atomic_fetch_add(&g_udp_assocs, 1) >= UDP_ASSOC_MAX) {
    atomic_fetch_sub(&g_udp_assocs, 1);
    socks5_reply(client, 0x01);
    uint64_t t = now_ms(), told = atomic_load(&g_udp_full_told);
    if ((told == 0 || t - told >= 60000) && atomic_compare_exchange_strong(&g_udp_full_told, &told, t))
      engine_printf("{\"type\":\"udp_full\",\"max\":%d}\n", UDP_ASSOC_MAX);
    return;
  }
  u.have_client = udp_request_endpoint(rq, &u.peer, &u.client);
  u.buf = (uint8_t *)malloc(65536 + SUDP_HDR_MAX);
  u.relay = udp_socket(AF_INET);
  socklen_t sl = sizeof(u.self);
  u.self.sin_family = AF_INET;
  u.self.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  u.self.sin_port = 0;
  if (!u.buf || u.relay == SOCK_INVALID ||
      bind(u.relay, (struct sockaddr *)&u.self, sizeof(u.self)) != 0 ||
      getsockname(u.relay, (struct sockaddr *)&u.self, &sl) != 0) {
    socks5_reply(client, 0x01);
    goto out;
  }
  if (socks5_reply_bnd(client, 0x00, u.self.sin_addr.s_addr, u.self.sin_port) != 0) goto out;

  u.last = now_ms();
  while (atomic_load(&g_running)) {
    /* First: a plaintext fallback it sends may open an outbound socket,
     * which must be in the set waited on below. */
    int wait_ms = udp_dns_tick(&u, 1000);
    sock_t s[5]; int ready[5], n = 0, i4 = -1, i6 = -1, id = -1;
    s[n++] = client; s[n++] = u.relay;
    if (u.out4 != SOCK_INVALID) { i4 = n; s[n++] = u.out4; }
    if (u.out6 != SOCK_INVALID) { i6 = n; s[n++] = u.out6; }
    if (u.dns != SOCK_INVALID) { id = n; s[n++] = u.dns; }
    int r = sock_wait_any(s, n, wait_ms, ready);
    if (r < 0) break;
    if (r > 0 && ready[0]) {
      /* The control connection says nothing more after the request: anything
       * it sends is let go, and its end is the association's. */
      char tmp[512];
      int k = (int)recv(client, tmp, sizeof(tmp), 0);
      if (k == 0) break;
      if (k < 0 && sock_errno() != SE_INTR && sock_errno() != SE_WOULDBLOCK) break;
    }
    if (r > 0 && ready[1]) {
      udp_from_client(&u);
      if (u.fast_close) break;
    }
    if (r > 0 && i4 >= 0 && ready[i4]) udp_to_client(&u, u.out4);
    if (r > 0 && i6 >= 0 && ready[i6]) udp_to_client(&u, u.out6);
    if (r > 0 && id >= 0 && ready[id]) udp_dns_answers(&u);
    if (age_ms(now_ms(), u.last) >= (u.other ? UDP_IDLE_MS : UDP_DNS_IDLE_MS)) break;
  }

out:
  sock_close(u.relay); sock_close(u.out4); sock_close(u.out6); sock_close(u.dns);
  free(u.dq);
  free(u.buf);
  atomic_fetch_sub(&g_udp_assocs, 1);
}

/* ── streams that are not TLS or HTTP ────────────────────────────────────
 * Messengers (Telegram's MTProto), games, and anything else that opens with
 * bytes of its own rather than a ClientHello or a request line: there is no
 * name to cut around, and the first payload cannot be replayed on a second
 * connection, because nothing says doing it twice is harmless for a protocol
 * we do not know. So the search for a technique runs across the app's own
 * connections instead of inside one: a destination whose untouched
 * connection gets no answer (refused, or silent until the app gives up) has
 * its next connection cut with the first technique of the raw list, the one
 * after that with the next, and so on. Apps whose servers stop answering
 * reconnect by themselves within seconds, so the first technique that gets
 * an answer is found after a few of their retries, and it is learned for
 * that destination (and tried first for its neighbours: the rest of its /24,
 * or /48 in IPv6, where a service's servers sit together).
 *
 * Safe for any protocol: every raw technique only changes how the bytes are
 * cut into segments, never the bytes the server receives (see strategy.h).
 *
 * Bounded: once every technique has failed for a destination, that is said
 * once (a "blocked" line marked raw) and its connections go out untouched
 * for RAW_REST_MS before another round may start. Never a search forever.
 *
 * What it cannot change: a destination whose address itself is blocked (its
 * connection never opens). That is told too (an "unreachable" line marked
 * raw), since an app the user is waiting on cannot say it — but only when it
 * is the network's doing: never when this computer has no route there (no
 * IPv6, offline), never for a name that did not resolve, and never while
 * the same address or its neighbours (/24, /48) took a connection lately.
 *
 * Careful with what is not evidence:
 *  - one failed connection is not a block (a server restarting): the search
 *    starts at the second failure, RAW_SECOND_FAIL_MS or more after the
 *    first;
 *  - an app that leaves before RAW_SILENT_MS with nothing back (a protocol
 *    that only sends: syslog, metrics, printing) told nothing;
 *  - this computer, its network (LAN, loopback, link-local, unique-local)
 *    are never searched: no filter sits there, and a decoy could reach a
 *    device that does not honour RFC 2385;
 *  - a learned technique is set aside for one connection every
 *    RAW_RECHECK_MS, so one learned from a fluke, or no longer needed, goes. */
#define RAW_SLOTS      256
#define RAW_REST_MS    (10 * 60 * 1000)
/* With nothing back after this long, an attempt the app then closed was
 * not answered: a slow server answers well within it. */
#define RAW_SILENT_MS  4000
/* Each raw destination's unreachable line at most once a minute (an app
 * retrying one address all along says so again, which is what tells a
 * blocked address from one that failed once), and no more than
 * RAW_UNREACH_BURST of them a minute in all: peer-to-peer and game clients
 * try dead addresses all day. */
#define RAW_UNREACH_REPEAT_MS 60000
#define RAW_UNREACH_BURST     20
/* After a raw line about a connection whose app is still connected to us,
 * that connection stays open this long before it is answered, so the app
 * reading the line can still see which program holds it (desktop). */
#define RAW_HOLD_MS    1200
#define RAW_SECOND_FAIL_MS 1000
#define RAW_RECHECK_MS (30 * 60 * 1000)
/* An address (or its /24, /48) that took a connection this recently is not
 * told unreachable: the network reaches it. */
#define RAW_SEEN_MS    (10 * 60 * 1000)
#define RAW_SEEN_SLOTS 256

typedef struct {
  char key[256];
  char scope[LM_SCOPE_MAX];
  int used;
  int learned;      /* raw technique that works here, or -1 */
  int next;         /* raw technique the next connection uses, or -1 */
  int start;        /* where this round of the search began */
  int round;        /* techniques failed in this round */
  int tries;        /* connections that failed before one got through */
  int refused;      /* any of them refused (else they all went unanswered) */
  int plain_fails;  /* untouched connections that failed, before a search */
  uint64_t first_fail;
  uint64_t checked; /* when the learned technique was last set aside for a check */
  int rechecking;   /* one untouched connection is out to check it */
  int recheck_due;  /* restored age can exceed this process monotonic uptime */
  uint64_t rest_until;
  uint64_t t;
} raw_ent;

static raw_ent g_raw[RAW_SLOTS];
static mutex_t g_raw_mx;
static char g_raw_good_scope[LM_SCOPE_MAX];
static int g_raw_good = -1;      /* the raw technique that last opened something */
static struct { char host[256]; uint64_t t; } g_raw_unreach[UNREACH_SLOTS];
static uint64_t g_raw_unreach_win;   /* the minute the burst count is for */
static int g_raw_unreach_n;
/* Addresses that took a connection lately (any connection, any protocol). */
static struct { int fam; uint8_t a[16]; uint64_t t; } g_raw_seen[RAW_SEEN_SLOTS];
static int g_raw_seen_at;

/* Called with scope lock held. No per-network history is retained. */
static void reachability_clear(void) {
  mutex_lock(&g_unreach_mx);
  memset(g_unreach, 0, sizeof(g_unreach));
  mutex_unlock(&g_unreach_mx);
  mutex_lock(&g_raw_mx);
  memset(g_raw_seen, 0, sizeof(g_raw_seen)); g_raw_seen_at = 0;
  memset(g_raw_unreach, 0, sizeof(g_raw_unreach));
  g_raw_unreach_win = 0; g_raw_unreach_n = 0;
  mutex_unlock(&g_raw_mx);
}

/* A connection to `sa` opened: the network reaches it and its neighbours. */
static void raw_seen_put(const engine_net_context *ctx, const struct sockaddr_storage *sa) {
  if (sa->ss_family != AF_INET && sa->ss_family != AF_INET6) return;
  mutex_lock(&g_hs_mx);
  if (!context_current_locked(ctx)) { mutex_unlock(&g_hs_mx); return; }
  mutex_lock(&g_raw_mx);
  int i = g_raw_seen_at;
  g_raw_seen_at = (g_raw_seen_at + 1) % RAW_SEEN_SLOTS;
  g_raw_seen[i].fam = sa->ss_family;
  memset(g_raw_seen[i].a, 0, 16);
  if (sa->ss_family == AF_INET) memcpy(g_raw_seen[i].a, &((const struct sockaddr_in *)sa)->sin_addr, 4);
  else memcpy(g_raw_seen[i].a, &((const struct sockaddr_in6 *)sa)->sin6_addr, 16);
  g_raw_seen[i].t = now_ms();
  mutex_unlock(&g_raw_mx);
  mutex_unlock(&g_hs_mx);
}

/* Caller holds g_raw_mx. Did the address literal h, or a neighbour, take a
 * connection lately? */
static int raw_seen_near(const char *h, uint64_t now) {
  uint8_t x[16]; int fam = 0, bits = 0;
  memset(x, 0, sizeof(x));
  if (inet_pton(AF_INET, h, x) == 1) { fam = AF_INET; bits = 24; }
  else if (inet_pton(AF_INET6, h, x) == 1) { fam = AF_INET6; bits = 48; }
  else return 0;
  for (int i = 0; i < RAW_SEEN_SLOTS; i++)
    if (g_raw_seen[i].t && g_raw_seen[i].fam == fam && age_ms(now, g_raw_seen[i].t) < RAW_SEEN_MS &&
        prefix_eq(x, g_raw_seen[i].a, bits)) return 1;
  return 0;
}

/* This computer has a route to sa (asked of the routing table with a UDP
 * connect, which sends nothing). No route — no IPv6 on this network, or no
 * network at all — is not a block. */
static int has_route(const struct sockaddr_storage *sa) {
  sock_t u = socket(sa->ss_family, SOCK_DGRAM, IPPROTO_UDP);
  if (u == SOCK_INVALID) return 1;   /* cannot tell: assume yes */
  socklen_t l = sa->ss_family == AF_INET6 ? (socklen_t)sizeof(struct sockaddr_in6) : (socklen_t)sizeof(struct sockaddr_in);
  int r = connect(u, (const struct sockaddr *)sa, l);
  sock_close(u);
  return r == 0;
}

/* The far end of a connection is this computer or its network. */
static int sock_peer_local(sock_t s) {
  struct sockaddr_storage ss;
  socklen_t l = sizeof(ss);
  if (getpeername(s, (struct sockaddr *)&ss, &l) != 0) return 0;
  return udp_dst_forbidden(&ss) || udp_dst_private(&ss);
}

static int raw_usable(int i) { return preset_usable(strategy_raw(i)); }

/* Caller holds g_raw_mx. */
static int raw_find(const char *k, const char *scope) {
  for (int i = 0; i < RAW_SLOTS; i++)
    if (g_raw[i].used && !strcmp(g_raw[i].scope, scope) && strcmp(g_raw[i].key, k) == 0) return i;
  return -1;
}

/* Caller holds g_raw_mx. The key's entry, made (in a free slot, else the
 * one left alone longest) when there is none. */
static int raw_add(const char *k, const char *scope) {
  int slot = raw_find(k, scope);
  if (slot >= 0) return slot;
  uint64_t old = (uint64_t)-1;
  for (int i = 0; i < RAW_SLOTS; i++) {
    if (!g_raw[i].used) { slot = i; break; }
    if (g_raw[i].t < old) { old = g_raw[i].t; slot = i; }
  }
  if (slot < 0) slot = 0;
  memset(&g_raw[slot], 0, sizeof(g_raw[slot]));
  snprintf(g_raw[slot].key, sizeof(g_raw[slot].key), "%s", k);
  snprintf(g_raw[slot].scope, sizeof(g_raw[slot].scope), "%s", scope);
  g_raw[slot].used = 1;
  g_raw[slot].learned = -1;
  g_raw[slot].next = -1;
  g_raw[slot].t = now_ms();
  return slot;
}

/* The usable raw technique after i (from the top when i < 0), wrapping. */
static int raw_after(int i) {
  int n = strategy_raw_count();
  for (int k = 1; k <= n; k++) {
    int j = ((i < 0 ? -1 : i) + k) % n;
    if (raw_usable(j)) return j;
  }
  return -1;
}

static int raw_usable_count(void) {
  int n = 0;
  for (int i = 0; i < strategy_raw_count(); i++) n += raw_usable(i);
  return n;
}

/* Two address literals in the same /24 (IPv4) or /48 (IPv6). */
static int raw_neighbours(const char *a, const char *b) {
  uint8_t x[16], y[16];
  if (inet_pton(AF_INET, a, x) == 1 && inet_pton(AF_INET, b, y) == 1) return prefix_eq(x, y, 24);
  if (inet_pton(AF_INET6, a, x) == 1 && inet_pton(AF_INET6, b, y) == 1) return prefix_eq(x, y, 48);
  return 0;
}

/* What this destination's next connection goes out with: ATT_PLAIN, or
 * ATT_RAW_BASE + a raw technique. *inherited when it is a neighbour's. */
static int raw_pick(const char *k, int *inherited, const char *scope) {
  *inherited = 0;
  int c = ATT_PLAIN;
  mutex_lock(&g_raw_mx);
  int i = raw_find(k, scope);
  /* Legacy unscoped knowledge is a fallback, never another network's entry.
   * Copy it into this scope so recheck/failure state cannot mutate the global rule. */
  if (i < 0 && strcmp(scope, LM_SCOPE_GLOBAL)) {
    int global = raw_find(k, LM_SCOPE_GLOBAL);
    if (global >= 0 && g_raw[global].learned >= 0) {
      raw_ent saved = g_raw[global];
      i = raw_add(k, scope);
      g_raw[i].learned = saved.learned;
      g_raw[i].checked = saved.checked;
      g_raw[i].recheck_due = saved.recheck_due;
    }
  }
  if (i >= 0) {
    uint64_t now = now_ms();
    if (g_raw[i].learned >= 0) {
      c = ATT_RAW_BASE + g_raw[i].learned;
      /* Now and then one connection goes untouched, to see whether the
       * technique is still needed (see raw_result). */
      if (!g_raw[i].rechecking && (g_raw[i].recheck_due || age_ms(now, g_raw[i].checked) >= RAW_RECHECK_MS)) {
        g_raw[i].rechecking = 1;
        g_raw[i].recheck_due = 0;
        g_raw[i].checked = now;
        c = ATT_PLAIN;
      }
    }
    else if (g_raw[i].next >= 0) c = ATT_RAW_BASE + g_raw[i].next;
  } else if (ip_literal(k)) {
    for (int pass = 0; pass < 2 && c == ATT_PLAIN; pass++) {
      const char *wanted = pass == 0 ? scope : LM_SCOPE_GLOBAL;
      for (int j = 0; j < RAW_SLOTS; j++)
        if (g_raw[j].used && !strcmp(g_raw[j].scope, wanted) && g_raw[j].learned >= 0 &&
            !g_raw[j].recheck_due && age_ms(now_ms(), g_raw[j].checked) < RAW_RECHECK_MS && raw_neighbours(k, g_raw[j].key)) {
          c = ATT_RAW_BASE + g_raw[j].learned; *inherited = 1; break;
        }
    }
  }
  mutex_unlock(&g_raw_mx);
  return c;
}

/* The client's own port on its connection to us: what a desktop app looks
 * up to name the program behind a line. 0 when it cannot be had. */
static int peer_port(sock_t c) {
  struct sockaddr_storage ss;
  socklen_t l = sizeof(ss);
  if (getpeername(c, (struct sockaddr *)&ss, &l) != 0) return 0;
  if (ss.ss_family == AF_INET) return ntohs(((struct sockaddr_in *)&ss)->sin_port);
  if (ss.ss_family == AF_INET6) return ntohs(((struct sockaddr_in6 *)&ss)->sin6_port);
  return 0;
}

#define RAW_FAIL_REFUSED 0
#define RAW_FAIL_SILENT  1

/* What one connection to a raw destination showed: ok (the server answered),
 * or a failure of kind how. Only the attempt the destination is currently
 * on counts: several connections are often open to one server at once, and
 * the late word of one that went out with an earlier technique must not move
 * the search twice. Returns 1 when it printed a line (the caller may hold
 * the client a moment, see RAW_HOLD_MS). */
static int raw_result_current(const char *scope, const char *k, uint16_t port, int cand, int inherited, int ok, int how,
                      int fam, int cport) {
  char h[256];
  int printed = 0, tech = cand >= ATT_RAW_BASE ? cand - ATT_RAW_BASE : -1;
  json_host(h, sizeof(h), k);
  mutex_lock(&g_raw_mx);
  uint64_t now = now_ms();
  int i = raw_find(k, scope);
  if (ok) {
    if (tech < 0) {
      /* Untouched and answered: whatever this destination was searching for
       * is over (a block lifted, or a server that was only down), and a
       * learned technique that an untouched check got past is not needed. */
      if (i >= 0 && (g_raw[i].learned < 0 || g_raw[i].rechecking)) g_raw[i].used = 0;
    } else if (i < 0 ? inherited : (g_raw[i].learned != tech && g_raw[i].next == tech)) {
      if (i < 0) i = raw_add(k, scope);
      int tries = g_raw[i].tries + 1;
      g_raw[i].learned = tech; g_raw[i].next = -1; g_raw[i].round = 0;
      g_raw[i].tries = 0; g_raw[i].refused = 0; g_raw[i].rest_until = 0; g_raw[i].t = now;
      g_raw[i].plain_fails = 0; g_raw[i].checked = now; g_raw[i].rechecking = 0; g_raw[i].recheck_due = 0;
      g_raw_good = tech;
      snprintf(g_raw_good_scope, sizeof(g_raw_good_scope), "%s", scope);
      engine_printf("{\"type\":\"bypass\",\"host\":\"%s\",\"strategy\":\"%s\",\"attempts\":%d,"
                    "\"family\":\"%s\",\"raw\":true,\"scope\":\"%s\",\"port\":%u,\"cport\":%d%s}\n",
                    h, strategy_raw(tech)->name, tries, fam == AF_INET6 ? "ipv6" : "ipv4",
                    scope, (unsigned)port, cport, inherited ? ",\"note\":\"neighbour\"" : "");
    } else if (i >= 0 && g_raw[i].learned == tech) {
      g_raw[i].t = now;
    }
    mutex_unlock(&g_raw_mx);
    return printed;
  }

  int from = -2;   /* where the search goes on from; -2: this result moves nothing */
  if (tech < 0) {
    if (i >= 0 && g_raw[i].learned >= 0) {
      /* The untouched check of a learned technique failed: still needed. */
      g_raw[i].rechecking = 0;
      mutex_unlock(&g_raw_mx);
      return 0;
    }
    /* Untouched, and not answered: start a search, unless one is under
     * way or the destination is resting — and only at the second such
     * failure, a moment after the first: one is a server restarting as
     * often as a filter, and connections that went out together and
     * failed together are one failure. */
    if (i < 0 || (g_raw[i].next < 0 && now >= g_raw[i].rest_until)) {
      if (i < 0 || g_raw[i].plain_fails == 0 || age_ms(now, g_raw[i].first_fail) >= RAW_REST_MS) {
        if (i < 0) i = raw_add(k, scope);
        g_raw[i].plain_fails = 1; g_raw[i].first_fail = now; g_raw[i].t = now;
        if (how == RAW_FAIL_REFUSED) g_raw[i].refused = 1;
        g_raw[i].tries = 1;
        mutex_unlock(&g_raw_mx);
        return 0;
      }
      if (age_ms(now, g_raw[i].first_fail) < RAW_SECOND_FAIL_MS) { mutex_unlock(&g_raw_mx); return 0; }
      from = -1;
    }
  } else if (i < 0) {
    if (inherited) from = tech;                         /* a neighbour's technique: not this one's */
  } else if (g_raw[i].learned == tech) {
    from = tech;                                        /* what worked here does not any more */
  } else if (g_raw[i].learned < 0 && g_raw[i].next == tech) {
    from = tech;
  }
  if (from == -2) { mutex_unlock(&g_raw_mx); return 0; }
  if (i < 0) i = raw_add(k, scope);
  raw_ent *e = &g_raw[i];
  e->t = now;
  e->tries++;
  e->plain_fails = 0;
  if (how == RAW_FAIL_REFUSED) e->refused = 1;
  if (tech < 0 || e->learned == tech || (inherited && e->next < 0)) {
    /* A new round: from the technique that last opened something here or
     * nearby, else from the top. */
    e->learned = -1;
    e->round = tech >= 0 ? 1 : 0;
    int s = tech >= 0 ? raw_after(tech) : (g_raw_good >= 0 && !strcmp(g_raw_good_scope, scope) && raw_usable(g_raw_good) ? g_raw_good : raw_after(-1));
    e->start = s; e->next = s;
  } else {
    e->round++;
    e->next = raw_after(tech);
  }
  if (e->next < 0 || e->round >= raw_usable_count()) {
    /* Every technique has had its turn: say so once, and leave the
     * destination untouched for a while. */
    engine_printf("{\"type\":\"blocked\",\"host\":\"%s\",\"strategy\":\"\",\"attempts\":%d,"
                  "\"family\":\"%s\",\"raw\":true,\"scope\":\"%s\",\"port\":%u,\"cport\":%d%s}\n",
                  h, e->tries, fam == AF_INET6 ? "ipv6" : "ipv4", scope, (unsigned)port, cport,
                  e->refused ? "" : ",\"note\":\"silent\"");
    printed = 1;
    e->next = -1; e->round = 0; e->tries = 0; e->refused = 0;
    e->rest_until = now + RAW_REST_MS;
  }
  mutex_unlock(&g_raw_mx);
  return printed;
}

/* Lock order is scope -> raw. NET cannot cross result validation/publication.
 * The generation rejects even A -> B -> A results from an older connection. */
static int raw_result(const raw_context *ctx, const char *k, uint16_t port, int cand,
                      int inherited, int ok, int how, int fam, int cport) {
  mutex_lock(&g_hs_mx);
  int result = 0;
  if (ctx->generation == g_scope_generation)
    result = raw_result_current(ctx->scope, k, port, cand, inherited, ok, how, fam, cport);
  mutex_unlock(&g_hs_mx);
  return result;
}

/* Not worth a line: this computer, its network, or a stand-in address. */
static int raw_local_dest(const char *h) {
  struct in_addr a4; struct in6_addr a6;
  if (inet_pton(AF_INET, h, &a4) == 1) {
    uint32_t a = ntohl(a4.s_addr);
    return (a >> 24) == 0 || (a >> 24) == 127 || udp_v4_private(a) || (a >> 28) >= 14 || host_in_fake_net(h);
  }
  if (inet_pton(AF_INET6, h, &a6) == 1) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    ss.ss_family = AF_INET6;
    memcpy(&((struct sockaddr_in6 *)&ss)->sin6_addr, &a6, 16);
    return udp_dst_forbidden(&ss) || udp_dst_private(&ss) || host_in_fake_net(h) || a6.s6_addr[0] == 0xff;
  }
  return 0;
}

/* A connection that could not be opened at all, to an address or to a name
 * on a port that is not the web's (those are report_unreachable's): the
 * address itself is blocked, or the server is gone. Returns 1 when it
 * printed a line. */
static int report_raw_unreachable_current(const char *scope, const char *host, uint16_t port, const dial_info *di, int cport) {
  if (!host || !host[0] || raw_local_dest(host)) return 0;
  if (!ip_literal(host) && (port == 80 || port == 443)) return 0;
  if (di && di->cut) return 0;   /* the dial's own time ran out, not the address's */
  if (di && di->tried > 0 && di->local == di->tried) return 0;   /* a name for a local address */
  if (!di || di->resolved <= 0) return 0;   /* the name did not resolve: DNS, not this address */
  if (di->noroute > 0) return 0;            /* no route from this computer: no IPv6, offline */
  char h[256];
  json_host(h, sizeof(h), host);
  int slot = -1, oldest = 0;
  mutex_lock(&g_raw_mx);
  uint64_t t = now_ms();
  for (int i = 0; i < UNREACH_SLOTS; i++) {
    if (g_raw_unreach[i].host[0] && strcmp(g_raw_unreach[i].host, h) == 0) { slot = i; break; }
    if (g_raw_unreach[i].t < g_raw_unreach[oldest].t) oldest = i;
  }
  if (slot >= 0 && age_ms(t, g_raw_unreach[slot].t) < RAW_UNREACH_REPEAT_MS) { mutex_unlock(&g_raw_mx); return 0; }
  if (raw_seen_near(host, t)) { mutex_unlock(&g_raw_mx); return 0; }   /* it, or its neighbours, answer */
  if (age_ms(t, g_raw_unreach_win) >= 60000) { g_raw_unreach_win = t; g_raw_unreach_n = 0; }
  if (g_raw_unreach_n >= RAW_UNREACH_BURST) { mutex_unlock(&g_raw_mx); return 0; }
  g_raw_unreach_n++;
  if (slot < 0) { slot = oldest; snprintf(g_raw_unreach[slot].host, sizeof(g_raw_unreach[slot].host), "%s", h); }
  g_raw_unreach[slot].t = t;
  mutex_unlock(&g_raw_mx);
  engine_printf("{\"type\":\"unreachable\",\"host\":\"%s\",\"stage\":\"%s\",\"ips\":%d,"
                "\"raw\":true,\"port\":%u,\"cport\":%d,\"scope\":\"%s\"}\n",
                h, "connect", di->tried, (unsigned)port, cport, scope);
  return 1;
}

static int report_raw_unreachable(const engine_net_context *ctx, const char *host,
                                  uint16_t port, const dial_info *di, int cport) {
  mutex_lock(&g_hs_mx);
  int emitted = context_current_locked(ctx) ?
      report_raw_unreachable_current(ctx->scope, host, port, di, cport) : 0;
  mutex_unlock(&g_hs_mx);
  return emitted;
}

/* A raw technique learned by an earlier run (see engine_restore). */
static int raw_restore(const char *k, const char *technique, uint64_t age, const char *scope) {
  int p = -1;
  for (int i = 0; i < strategy_raw_count(); i++) if (strcmp(strategy_raw(i)->name, technique) == 0) { p = i; break; }
  if (p < 0 || !raw_usable(p)) return -1;
  mutex_lock(&g_raw_mx);
  int i = raw_add(k, scope);
  g_raw[i].learned = p; g_raw[i].next = -1; g_raw[i].round = 0; g_raw[i].tries = 0;
  uint64_t now = now_ms();
  g_raw[i].checked = now > age ? now - age : 0;
  g_raw[i].rechecking = 0;
  g_raw[i].recheck_due = age >= RAW_RECHECK_MS;
  mutex_unlock(&g_raw_mx);
  return 0;
}

/* ── names only this computer's own DNS knows ───────────────────────────
 * A company's intranet, a VPN's split DNS, a hosts-file entry: the system's
 * resolver answers them with a private address, and public DNS does not know
 * them at all, so asking only our own resolver would fail the connection.
 * The connection is made with our own resolver (encrypted DNS, or the user's
 * own server) first; only a name it has no address for (it does not know it,
 * or knows it only by a private or loopback address) is asked of the system,
 * so the system's DNS, which is the network's and in plain text, is never
 * shown a public name (issue #34; it was asked about every name before).
 * Then, as the program proxy does (electron/app-proxy.js), a name the system
 * resolves to private addresses only, none of them a known block page, or to
 * loopback or 0.0.0.0 (a hosts file, an ad blocker), is connected to where
 * the system says. A hosts-file entry for a name public DNS knows is not
 * followed. Decided once a minute per name; the system is given
 * OSDNS_WAIT_MS to answer (it may be the one that is broken). */
#define OSDNS_SLOTS   128
#define OSDNS_TTL_MS  60000
#define OSDNS_WAIT_MS 1500
static struct { char host[256]; int follow; uint64_t t; } g_osdns[OSDNS_SLOTS];
static mutex_t g_osdns_mx;
/* The system's resolver did not answer in time: not asked again for a
 * while, so a broken one costs one wait, not one per name. */
static uint64_t g_osdns_slow_until;

typedef struct { char host[256]; _Atomic int state; /* 0 asking, 1 private, 2 loopback, 3 other */ _Atomic int refs; } osdns_job;

static void osdns_release(osdns_job *j) { if (atomic_fetch_sub(&j->refs, 1) == 1) free(j); }

/* 1: every address private (RFC 1918, CGNAT, link-local, unique-local) and
 * none a known block page; 2: every address private or loopback/unspecified,
 * at least one of the latter; 3: anything else (a public address, none). */
static int osdns_classify(const char *host) {
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
  if (plat_getaddrinfo(host, NULL, &hints, &res) != 0 || !res) { if (res) freeaddrinfo(res); return 3; }
  int n = 0, priv = 0, loop = 0, other = 0;
  for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    if ((size_t)ai->ai_addrlen > sizeof(struct sockaddr_storage)) continue;
    struct sockaddr_storage ss; memset(&ss, 0, sizeof(ss));
    memcpy(&ss, ai->ai_addr, ai->ai_addrlen);
    n++;
    if (ss.ss_family == AF_INET) {
      uint32_t ip = ntohl(((struct sockaddr_in *)&ss)->sin_addr.s_addr);
      if (doh_ipv4_is_blockpage(ip)) other++;
      else if ((ip >> 24) == 0 || (ip >> 24) == 127) loop++;
      else if (udp_v4_private(ip)) priv++;
      else other++;
    } else if (ss.ss_family == AF_INET6) {
      const uint8_t *a6 = ((struct sockaddr_in6 *)&ss)->sin6_addr.s6_addr;
      if (doh_ipv6_is_blockpage(a6)) other++;
      else if (udp_dst_forbidden(&ss)) loop++;
      else if (udp_dst_private(&ss)) priv++;
      else other++;
    }
  }
  freeaddrinfo(res);
  if (!n || other || !(priv || loop)) return 3;
  return loop ? 2 : 1;
}

static void *osdns_thread(void *p) {
  osdns_job *j = (osdns_job *)p;
  atomic_store(&j->state, osdns_classify(j->host));
  osdns_release(j);
  return NULL;
}

/* Connect to host where the system's resolver says, rather than ask ours? */
static int osdns_follow(const char *host) {
  if (!g_cfg.use_doh || doh_strict() || engine_is_router_safe() || !host[0] || ip_literal(host) || doh_local_name(host)) return 0;
  mutex_lock(&g_osdns_mx);
  uint64_t now = now_ms();
  int slot = -1, oldest = 0;
  for (int i = 0; i < OSDNS_SLOTS; i++) {
    if (g_osdns[i].host[0] && strcmp(g_osdns[i].host, host) == 0) { slot = i; break; }
    if (g_osdns[i].t < g_osdns[oldest].t) oldest = i;
  }
  if (slot >= 0 && age_ms(now, g_osdns[slot].t) < OSDNS_TTL_MS) { int f = g_osdns[slot].follow; mutex_unlock(&g_osdns_mx); return f; }
  if (now < g_osdns_slow_until) { mutex_unlock(&g_osdns_mx); return 0; }
  mutex_unlock(&g_osdns_mx);

  /* Asked only once our own resolver had no address for the name (the
   * caller), so a loopback or 0.0.0.0 answer is followed as well. */
  osdns_job *j = (osdns_job *)calloc(1, sizeof(*j));
  if (!j) return 0;
  snprintf(j->host, sizeof(j->host), "%s", host);
  atomic_store(&j->refs, 2);
  if (engine_worker_spawn(osdns_thread, j, 256 * 1024) != 0) { free(j); return 0; }
  uint64_t end = now + OSDNS_WAIT_MS;
  int st;
  while ((st = atomic_load(&j->state)) == 0 && atomic_load(&g_running) && now_ms() < end) sleep_ms(5);
  osdns_release(j);
  int follow = st == 1 || st == 2;
  mutex_lock(&g_osdns_mx);
  if (st == 0) g_osdns_slow_until = now_ms() + OSDNS_TTL_MS;   /* decided: ours, for a while */
  if (slot < 0) slot = oldest;
  snprintf(g_osdns[slot].host, sizeof(g_osdns[slot].host), "%s", host);
  g_osdns[slot].follow = follow;
  g_osdns[slot].t = now_ms();
  mutex_unlock(&g_osdns_mx);
  return follow;
}

/* ── the network's own DNS, for a site encrypted DNS's addresses fail ────
 * In some countries a site's servers get through only at the addresses the
 * network's own DNS gives: a CDN's cache inside the country (Google's caches,
 * which serve YouTube's videos in Iran, issue #37), while the addresses
 * encrypted DNS gives are abroad, blocked by address or filtered past every
 * technique. ByeByeDPI with the country's DNS plays the videos; with a
 * foreign one it does not.
 * So once every technique failed on a name of a site, or none of its
 * addresses answered, the site's next names are also asked of the system's
 * resolver (the network's DNS, in plain text: it learns only of a site that
 * is failing anyway) and connected to where it says, when that is a public
 * address our own resolver did not give: never a private, loopback or
 * block-page address, which is what a censor answers with. Kept for the site
 * while it works (NETDNS_TTL_MS from its last success); left alone for as
 * long when that address does not get through either. Not with "Only this
 * server" (doh_strict): the user wants that server's answers and no other. */
#define NETDNS_SLOTS   64
#define NETDNS_TTL_MS  (30 * 60 * 1000)
#define NETDNS_WAIT_MS 1500
/* After our own addresses have just failed, the connection is waiting for
 * an answer anyway: the system's resolver gets longer (a slow network's DNS
 * took more than 1.5 s, issue #43, and the site was then given up on). */
#define NETDNS_FALLBACK_WAIT_MS 5000
enum { ND_NONE = 0, ND_TRY, ND_GOOD, ND_BAD };
static struct { char site[256]; int state; uint64_t t; } g_nd[NETDNS_SLOTS];
static mutex_t g_nd_mx;

/* host's state: its site's, or its own where it has none. */
static int nd_state(const char *host) {
  char k[256];
  ok_key(host, k, sizeof(k));
  int st = ND_NONE;
  mutex_lock(&g_nd_mx);
  uint64_t t = now_ms();
  for (int i = 0; i < NETDNS_SLOTS; i++)
    if (g_nd[i].site[0] && strcmp(g_nd[i].site, k) == 0) { if (age_ms(t, g_nd[i].t) < NETDNS_TTL_MS) st = g_nd[i].state; break; }
  mutex_unlock(&g_nd_mx);
  return st;
}

static void nd_put(const char *host, int st) {
  char k[256];
  ok_key(host, k, sizeof(k));
  mutex_lock(&g_nd_mx);
  uint64_t t = now_ms();
  int slot = -1, oldest = 0;
  for (int i = 0; i < NETDNS_SLOTS; i++) {
    if (g_nd[i].site[0] && strcmp(g_nd[i].site, k) == 0) { slot = i; break; }
    if (g_nd[i].t < g_nd[oldest].t) oldest = i;
  }
  if (slot < 0) { slot = oldest; snprintf(g_nd[slot].site, sizeof(g_nd[slot].site), "%s", k); }
  g_nd[slot].state = st;
  g_nd[slot].t = t;
  mutex_unlock(&g_nd_mx);
}

/* Our own resolver's addresses for host got nowhere: its site's next names
 * try the network's DNS too, unless that was found no better lately. 1 when
 * that starts now. */
static int nd_failed(const char *host) {
  if (!g_cfg.use_doh || doh_strict() || engine_is_router_safe() || !host[0] || ip_literal(host) || doh_local_name(host)) return 0;
  if (nd_state(host) != ND_NONE) return 0;
  nd_put(host, ND_TRY);
  return 1;
}

static void nd_tell(const char *host, const char *addr, const char *stage) {
  char h[256], k[256], a[80];
  ok_key(host, k, sizeof(k));
  json_host(h, sizeof(h), k);
  json_host(a, sizeof(a), addr);
  engine_printf("{\"type\":\"netdns\",\"host\":\"%s\",\"addr\":\"%s\",\"stage\":\"%s\"}\n", h, a, stage);
}

/* An address the network's DNS may send a connection to: public, and not a
 * known block page (loopback too under --raw-local, for the tests). */
static int nd_usable(const struct sockaddr_storage *ss) {
  if (ss->ss_family == AF_INET) {
    uint32_t ip = ntohl(((const struct sockaddr_in *)ss)->sin_addr.s_addr);
    if ((ip >> 24) == 127) return g_cfg.raw_local;
    if (doh_ipv4_is_blockpage(ip) || (ip >> 24) == 0 || (ip >> 24) >= 224 || udp_v4_private(ip)) return 0;
    return 1;
  }
  if (ss->ss_family == AF_INET6) {
    const uint8_t *a6 = ((const struct sockaddr_in6 *)ss)->sin6_addr.s6_addr;
    return !doh_ipv6_is_blockpage(a6) && !udp_dst_forbidden(ss) && !udp_dst_private(ss);
  }
  return 0;
}

typedef struct { char host[256]; char addr[64]; char first[64]; _Atomic int done; _Atomic int refs; } nd_job;
static void nd_release(nd_job *j) { if (atomic_fetch_sub(&j->refs, 1) == 1) free(j); }

/* The first usable address the system's resolver gives for the job's host
 * that our own resolver did not (IPv4 first), as text; "" when none. */
static void *nd_thread(void *p) {
  nd_job *j = (nd_job *)p;
  if (!atomic_load(&g_running)) {
    atomic_store(&j->done, 1);
    nd_release(j);
    return NULL;
  }
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
  /* Only the families this machine has an address of: on a network without
   * IPv6, its AAAA answers were tried and "got nowhere" (a phone's log). */
  hints.ai_flags = AI_ADDRCONFIG;
  if (g_cfg.ipv4_only) hints.ai_family = AF_INET;
  if (plat_getaddrinfo(j->host, NULL, &hints, &res) == 0 && res && atomic_load(&g_running)) {
    struct sockaddr_storage ours[DOH_MAX_ADDRS * 2]; socklen_t ol[DOH_MAX_ADDRS * 2];
    int no = 0, k = doh_resolve_all(j->host, 443, 0, ours, ol, DOH_MAX_ADDRS);
    if (k > 0) no += k;
    k = doh_resolve_all(j->host, 443, 1, ours + no, ol + no, DOH_MAX_ADDRS);
    if (k > 0) no += k;
    for (int pass = 0; pass < 2 && !j->addr[0]; pass++) {
      for (struct addrinfo *ai = res; ai && !j->addr[0]; ai = ai->ai_next) {
        if ((ai->ai_family == AF_INET) != (pass == 0) || (ai->ai_family != AF_INET && ai->ai_family != AF_INET6)) continue;
        if ((size_t)ai->ai_addrlen > sizeof(struct sockaddr_storage)) continue;
        struct sockaddr_storage ss; memset(&ss, 0, sizeof(ss));
        memcpy(&ss, ai->ai_addr, ai->ai_addrlen);
        if (!nd_usable(&ss)) continue;
        const void *src = ss.ss_family == AF_INET ? (const void *)&((struct sockaddr_in *)&ss)->sin_addr
                                                  : (const void *)&((struct sockaddr_in6 *)&ss)->sin6_addr;
        /* The first usable one, for the log when there is no other. */
        if (!j->first[0] && !inet_ntop(ss.ss_family, src, j->first, sizeof(j->first))) j->first[0] = 0;
        int known = 0;
        for (int i = 0; i < no && !known; i++) known = same_addr(&ours[i], &ss);
        if (known) continue;
        if (!inet_ntop(ss.ss_family, src, j->addr, sizeof(j->addr))) j->addr[0] = 0;
      }
    }
  }
  if (res) freeaddrinfo(res);
  atomic_store(&j->done, 1);
  nd_release(j);
  return NULL;
}

/* The network's DNS's answer for host, within wait_ms. 1: an address our
 * own resolver did not give, in out. 0: none (out: the first usable one it
 * gave, the same as ours, or "" when it gave none). -1: no answer in time,
 * which says nothing about the site (a slow resolver, issue #43). */
static int nd_lookup(const char *host, char *out, size_t cap, int wait_ms) {
  out[0] = 0;
  nd_job *j = (nd_job *)calloc(1, sizeof(*j));
  if (!j) return -1;
  snprintf(j->host, sizeof(j->host), "%s", host);
  atomic_store(&j->refs, 2);
  if (engine_worker_spawn(nd_thread, j, 256 * 1024) != 0) { free(j); return -1; }
  uint64_t end = now_ms() + (uint64_t)wait_ms;
  while (!atomic_load(&j->done) && atomic_load(&g_running) && now_ms() < end) sleep_ms(5);
  int r = -1;
  if (atomic_load(&j->done)) {
    r = j->addr[0] ? 1 : 0;
    snprintf(out, cap, "%s", r ? j->addr : j->first);
  }
  nd_release(j);
  return r;
}

/* ── names on the ad and tracker list (adblock.h) ────────────────────────
 * A connection to a listed name is accepted and then ended inside it, never
 * refused at the proxy step. A browser takes a refusal there for a broken
 * proxy: Chromium falls over to the next entry of the PAC (the plain "SOCKS"
 * one, for which it looks names up through the system's DNS) and avoids this
 * one for five minutes, and on a desktop whose PAC ends in DIRECT it goes
 * around Shroudly altogether. So the proxy step succeeds, and then a TLS
 * client gets a fatal unrecognized_name alert (Chromium shows
 * ERR_SSL_UNRECOGNIZED_NAME_ALERT, not a proxy failure), an HTTP one
 * "403 Forbidden", anything else the end of the connection. Nothing goes to
 * the network for it: no lookup, no connection. buf holds the client's first
 * payload (flen bytes), or flen < 0 when the proxy step is still to be
 * answered and nothing has been read. */
static void adblock_refuse(sock_t client, const socks_req *rq, uint8_t *buf, int flen) {
  adblock_count();
  if (flen < 0) {
    if (socks_reply(client, rq, 1) != 0) return;
    flen = read_first(client, SOCK_INVALID, buf, RELAY_BUF);
  }
  if (flen <= 0) return;
  if (buf[0] == 0x16) {
    static const uint8_t alert[] = { 0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x70 };
    sock_send_all(client, alert, sizeof(alert), 0);
  } else if (http_is_request(buf, (size_t)flen)) {
    send_str(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
  }
}

static void user_refuse(sock_t client, const socks_req *rq, uint8_t *buf, int flen, const char *host) {
  atomic_fetch_add(&g_stats.user_blocked, 1);
  if (host && host[0]) conns_err(host, "blocked");
  if (flen < 0) {
    if (socks_reply(client, rq, 1) != 0) return;
    flen = read_first(client, SOCK_INVALID, buf, RELAY_BUF);
  }
  if (flen <= 0) return;
  if (buf[0] == 0x16) {
    static const uint8_t alert[] = { 0x15, 0x03, 0x01, 0x00, 0x02, 0x02, 0x70 };
    sock_send_all(client, alert, sizeof(alert), 0);
  } else if (http_is_request(buf, (size_t)flen)) {
    send_str(client, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
  }
}

static void engine_init_once(void);

int engine_set_detour_socks(const char *host, int port,
                            const char *user, const char *pass,
                            int detour_blackhole) {
  engine_init_once();
  mutex_lock(&g_detour_mx);
  if (!host || !host[0] || port <= 0 || port > 65535) {
    g_detour_host[0] = 0;
    g_detour_port = 0;
    g_detour_user[0] = 0;
    g_detour_pass[0] = 0;
    g_detour_blackhole = 0;
    atomic_store_explicit(&g_detour_active_fast, 0, memory_order_release);
    mutex_unlock(&g_detour_mx);
    return 0;
  }
  snprintf(g_detour_host, sizeof(g_detour_host), "%s", host);
  g_detour_port = port;
  snprintf(g_detour_user, sizeof(g_detour_user), "%s", user ? user : "");
  snprintf(g_detour_pass, sizeof(g_detour_pass), "%s", pass ? pass : "");
  g_detour_blackhole = detour_blackhole ? 1 : 0;
  atomic_store_explicit(&g_detour_active_fast, 1, memory_order_release);
  mutex_unlock(&g_detour_mx);
  return 0;
}

static int detour_host_suffix_match(const char *host, const char *dom) {
  if (!host || !dom || !host[0] || !dom[0]) return 0;
  size_t hl = strlen(host), dl = strlen(dom);
  if (hl == dl) return memcmp(host, dom, dl) == 0;
  if (hl > dl && host[hl - dl - 1] == '.') return memcmp(host + (hl - dl), dom, dl) == 0;
  return 0;
}

void engine_on_rule_change(const char *domain, int keep_route) {
  engine_init_once();
  char norm[256];
  norm[0] = 0;
  if (domain && domain[0]) {
    while (*domain == ' ' || *domain == '\t' || *domain == '.') domain++;
    size_t k = 0;
    for (size_t i = 0; domain[i] && k + 1 < sizeof(norm); i++) {
      char c = domain[i];
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') break;
      if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
      norm[k++] = c;
    }
    while (k > 0 && norm[k - 1] == '.') k--;
    norm[k] = 0;
  }

  mutex_lock(&g_nd_mx);
  if (!norm[0]) {
    memset(g_nd, 0, sizeof(g_nd));
  } else {
    char sk[264];
    ok_key(norm, sk, sizeof(sk));
    for (int i = 0; i < NETDNS_SLOTS; i++) {
      if (g_nd[i].site[0] &&
          (strcmp(g_nd[i].site, sk) == 0 || detour_host_suffix_match(g_nd[i].site, norm))) {
        g_nd[i].site[0] = 0;
      }
    }
  }
  mutex_unlock(&g_nd_mx);

  mutex_lock(&g_conn_mx);
  for (engine_conn *c = g_connections; c != NULL; c = c->next) {
    int match = !norm[0] ? 1 : detour_host_suffix_match(c->host, norm);
    if (!match) continue;
    if (keep_route >= 0 && c->route == keep_route) continue;
    if (c->client != SOCK_INVALID) shutdown(c->client, SHUT_RDWR_C);
    if (c->relay_up != SOCK_INVALID) shutdown(c->relay_up, SHUT_RDWR_C);
  }
  mutex_unlock(&g_conn_mx);
}

static int detour_active(void) {
  return atomic_load_explicit(&g_detour_active_fast, memory_order_acquire) != 0;
}

static int detour_blackhole_on(void) {
  if (!detour_active()) return 0;
  int bh = 0;
  mutex_lock(&g_detour_mx);
  bh = g_detour_blackhole;
  mutex_unlock(&g_detour_mx);
  return bh;
}

static int detour_target_allowed(const char *host) {
  if (!host || !host[0]) return 0;
  if (!g_cfg.raw_local) {
    if (raw_local_dest(host)) return 0;
    struct in_addr a4;
    if (inet_pton(AF_INET, host, &a4) == 1) {
      uint32_t v = ntohl(a4.s_addr);
      if ((v >> 24) == 127 || v == 0 || udp_v4_private(v)) return 0;
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, host, &a6) == 1) {
      struct sockaddr_storage ss;
      memset(&ss, 0, sizeof(ss));
      struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
      s6->sin6_family = AF_INET6;
      s6->sin6_addr = a6;
      if (IN6_IS_ADDR_LOOPBACK(&a6) || udp_dst_private(&ss)) return 0;
    }
  }
  if (!ip_literal(host) && is_direct_bypass_host(host) && !conns_detour_explicit_domain(host)) {
    return 0;
  }
  return 1;
}

static sock_t detour_open(const char *target_host, uint16_t target_port) {
  if (!target_host || !target_host[0] || target_port == 0) return SOCK_INVALID;
  size_t hl = strlen(target_host);
  if (hl > 255) return SOCK_INVALID;

  char dh[64], du[128], dp_pass[128];
  int dp = 0;
  mutex_lock(&g_detour_mx);
  snprintf(dh, sizeof(dh), "%s", g_detour_host);
  dp = g_detour_port;
  snprintf(du, sizeof(du), "%s", g_detour_user);
  snprintf(dp_pass, sizeof(dp_pass), "%s", g_detour_pass);
  mutex_unlock(&g_detour_mx);
  if (!dh[0] || dp <= 0) return SOCK_INVALID;

  int fam = 0;
  dial_info di;
  sock_t s = dial(dh, (uint16_t)dp, 0, 0, 0, &fam, &di);
  if (s == SOCK_INVALID) return SOCK_INVALID;

  sock_set_timeouts(s, 30000);
  sock_set_nodelay(s, 1);

  uint8_t b[600];
  int auth = du[0] != 0;
  uint8_t hello[4] = { 0x05, (uint8_t)(auth ? 2 : 1), 0x00, 0x02 };
  if (sock_send_all(s, hello, auth ? 4 : 3, 0) != 0 ||
      recv_exact(s, b, 2) != 0 || b[0] != 0x05) {
    sock_close(s);
    return SOCK_INVALID;
  }
  if (b[1] == 0x02 && auth) {
    size_t ul = strlen(du), pl = strlen(dp_pass), k = 0;
    if (ul == 0 || ul > 255 || pl == 0 || pl > 255) { sock_close(s); return SOCK_INVALID; }
    b[k++] = 0x01;
    b[k++] = (uint8_t)ul; memcpy(b + k, du, ul); k += ul;
    b[k++] = (uint8_t)pl; memcpy(b + k, dp_pass, pl); k += pl;
    int sent = sock_send_all(s, b, k, 0);
    memset(b, 0, sizeof(b));
    if (sent != 0 || recv_exact(s, b, 2) != 0 || b[1] != 0x00) {
      sock_close(s);
      return SOCK_INVALID;
    }
  } else if (b[1] != 0x00) {
    sock_close(s);
    return SOCK_INVALID;
  }

  size_t k = 0;
  b[k++] = 0x05; b[k++] = 0x01; b[k++] = 0x00;
  struct in_addr a4;
  struct in6_addr a6;
  if (inet_pton(AF_INET, target_host, &a4) == 1) {
    b[k++] = 0x01; memcpy(b + k, &a4, 4); k += 4;
  } else if (inet_pton(AF_INET6, target_host, &a6) == 1) {
    b[k++] = 0x04; memcpy(b + k, &a6, 16); k += 16;
  } else {
    b[k++] = 0x03; b[k++] = (uint8_t)hl; memcpy(b + k, target_host, hl); k += hl;
  }
  b[k++] = (uint8_t)(target_port >> 8);
  b[k++] = (uint8_t)(target_port & 0xff);
  if (sock_send_all(s, b, k, 0) != 0 || recv_exact(s, b, 4) != 0 || b[0] != 0x05 || b[1] != 0x00) {
    sock_close(s);
    return SOCK_INVALID;
  }
  int rest = (b[3] == 0x01) ? 4 : (b[3] == 0x04) ? 16 : -1;
  if (rest < 0 && b[3] == 0x03) {
    if (recv_exact(s, b, 1) != 0) { sock_close(s); return SOCK_INVALID; }
    rest = b[0];
  }
  if (rest < 0 || recv_exact(s, b, rest + 2) != 0) {
    sock_close(s);
    return SOCK_INVALID;
  }
  return s;
}

static void handle(engine_conn *conn) {
  sock_t client = conn->client;
  engine_net_context net_ctx = engine_network_snapshot();
  atomic_fetch_add(&g_stats.conns_total, 1);
  atomic_fetch_add(&g_stats.conns_active, 1);

  socks_req rq;
  uint8_t *first = NULL, *work = NULL, *rbuf = NULL;
  sock_t up = SOCK_INVALID;
  int conn_slot = -1;
  int fam = 0, flen = -1, rlen = 0;
  /* What every attempt dials, and whether through our own resolver. */
  char dial_host[256];
  int dial_doh = g_cfg.use_doh;
  int nd = 0;   /* connected where the network's own DNS says (see netdns) */
  dial_info di;
  memset(&di, 0, sizeof(di));
  uint64_t waiting = 0;   /* the first payload went out and is still unanswered */

  sock_set_timeouts(client, 30000);
  sock_set_nodelay(client, 1);

  if (socks_accept(client, &rq) != 0 || !atomic_load(&g_running)) goto done;
  if (rq.cmd == 0x03) { udp_associate(client, &rq); goto done; }
  /* A stand-in address that outlived its mapping: "not allowed", at once. */
  if (host_in_fake_net(rq.host)) {
    if (rq.ver == 4) socks4_reply(client, 0x5B); else if (rq.ver == 1) socks_reply(client, &rq, 0); else socks5_reply(client, 0x02);
    goto done;
  }
  snprintf(dial_host, sizeof(dial_host), "%s", rq.host);
  conn_slot = conns_open(rq.host, CONN_DIRECT);
  conn_set_meta(conn, rq.host, CONN_DIRECT);

  first = (uint8_t *)malloc(RELAY_BUF);
  work  = (uint8_t *)malloc(RELAY_BUF);
  rbuf  = (uint8_t *)malloc(RELAY_BUF);
  if (!first || !work || !rbuf) { socks_reply(client, &rq, 0); goto done; }

  /* A name on the ad and tracker list: not looked up, not connected to. */
  if (!ip_literal(rq.host) && adblock_blocked(rq.host)) {
    conns_err(rq.host, "adblock");
    adblock_refuse(client, &rq, first, -1);
    goto done;
  }
  if (conns_blocked(rq.host)) {
    user_refuse(client, &rq, first, -1, rq.host);
    goto done;
  }

  /* Path 1 (LN-02): Pre-dial Selective Detour for matching domain or CIDR rule. */
  if (detour_active() && detour_target_allowed(rq.host) && conns_detour(rq.host)) {
    up = detour_open(rq.host, rq.port);
    if (up == SOCK_INVALID) {
      conns_err(rq.host, "detour_failed");
      socks_reply(client, &rq, 0);
      goto done;
    }
    if (socks_reply(client, &rq, 1) != 0) goto done;
    flen = read_first(client, up, first, RELAY_BUF);
    const char *eff_host = rq.host;
    proto_info dpi;
    memset(&dpi, 0, sizeof(dpi));
    if (flen > 0) {
      proto_inspect(first, (size_t)flen, &dpi);
      if (dpi.host[0]) {
        conns_name(conn_slot, dpi.host);
        eff_host = dpi.host;
      }
      if (sock_send_all(up, first, (size_t)flen, 0) != 0) {
        conns_err(eff_host, "send_failed");
        goto done;
      }
      atomic_fetch_add(&g_stats.bytes_up, (uint64_t)flen);
      conns_bytes(conn_slot, (uint64_t)flen, 0);
    }
    conns_route(conn_slot, CONN_DETOUR);
    conns_err(eff_host, "");
    conn_set_meta(conn, eff_host, CONN_DETOUR);
    atomic_fetch_add(&g_stats.detour_routed, 1);
    conn_relay_up(conn, up);
    relay(client, up, NULL, conn_slot);
    conn_relay_up(conn, SOCK_INVALID);
    goto done;
  }

  /* Phase SH-03 Direct Domestic Bypass + LN-17 `ONLY-MODE` skip: */
  int direct_bypass = !ip_literal(rq.host) && is_direct_bypass_host(rq.host);
  int only_skip = !ip_literal(rq.host) && conns_only_skip(rq.host);
  if (direct_bypass) dial_doh = 0;

  if (rq.blockpage) {
    /* The client looked the name up itself and the system's DNS answered with
     * a known block page, so connecting where it asks only shows the block
     * page. The name it meant is in its first payload (the TLS server name, or
     * the HTTP Host), so accept now, read that, and look the name up with our
     * own resolver — always ours, since the system's is the one that lied. */
    if (socks_reply(client, &rq, 1) != 0) goto done;
    flen = read_first(client, SOCK_INVALID, first, RELAY_BUF);
    proto_info pi0;
    memset(&pi0, 0, sizeof(pi0));
    if (flen > 0) proto_inspect(first, (size_t)flen, &pi0);
    if (pi0.host[0]) {
      conns_name(conn_slot, pi0.host);
      conn_set_meta(conn, pi0.host, CONN_DIRECT);
    }
    if (pi0.host[0] && adblock_blocked(pi0.host)) {
      conns_err(pi0.host, "adblock");
      adblock_refuse(client, &rq, first, flen);
      goto done;
    }
    if (pi0.host[0] && conns_blocked(pi0.host)) {
      user_refuse(client, &rq, first, flen, pi0.host);
      goto done;
    }
    if (pi0.host[0] && detour_active() && detour_target_allowed(pi0.host) && conns_detour(pi0.host)) {
      up = detour_open(pi0.host, rq.port);
      if (up == SOCK_INVALID) { conns_err(pi0.host, "detour_failed"); goto done; }
      if (flen > 0) {
        if (sock_send_all(up, first, (size_t)flen, 0) != 0) goto done;
        atomic_fetch_add(&g_stats.bytes_up, (uint64_t)flen);
        conns_bytes(conn_slot, (uint64_t)flen, 0);
      }
      conns_route(conn_slot, CONN_DETOUR);
      conns_err(pi0.host, "");
      conn_set_meta(conn, pi0.host, CONN_DETOUR);
      atomic_fetch_add(&g_stats.detour_routed, 1);
      conn_relay_up(conn, up);
      relay(client, up, NULL, conn_slot);
      conn_relay_up(conn, SOCK_INVALID);
      goto done;
    }
    if (pi0.host[0] && !doh_local_name(pi0.host)) {
      up = dial(pi0.host, rq.port, g_cfg.prefer_ipv6, 1, 0, &fam, &di);
      if (up != SOCK_INVALID) { snprintf(dial_host, sizeof(dial_host), "%s", pi0.host); dial_doh = 1; }
      else report_unreachable(&net_ctx, pi0.host, rq.port, &di);   /* the site meant, not the block page */
    }
    /* No name, or it does not resolve: go where the client asked, which is
     * exactly what would have happened without us. */
    if (up == SOCK_INVALID) up = dial(rq.host, rq.port, g_cfg.prefer_ipv6, g_cfg.use_doh, 0, &fam, &di);
    if (up == SOCK_INVALID) goto done;
  } else {
    /* A site whose addresses from our own resolver got nowhere lately: where
     * the network's own DNS says, when that is another public address (see
     * "the network's own DNS"). */
    if (dial_doh && !ip_literal(rq.host) && !doh_strict() && !doh_local_name(rq.host)) {
      int st = nd_state(rq.host);
      if (st == ND_TRY || st == ND_GOOD) {
        char alt[64];
        int r = nd_lookup(rq.host, alt, sizeof(alt), NETDNS_WAIT_MS);
        if (r == 1) up = dial(alt, rq.port, g_cfg.prefer_ipv6, 0, 0, &fam, &di);
        if (up != SOCK_INVALID) {
          nd = 1; dial_doh = 0;
          snprintf(dial_host, sizeof(dial_host), "%s", alt);
          if (st == ND_TRY) nd_tell(rq.host, alt, "try");
        } else if (r >= 0) {
          /* No other address, or it does not answer either: our own again.
           * (No answer in time: nothing learned, asked again next time.) */
          nd_put(rq.host, ND_BAD);
          if (st == ND_TRY && alt[0]) nd_tell(rq.host, alt, r == 1 ? "bad" : "same");
        }
      }
    }
    int init_mss = !g_cfg.auto_probe ? strategy_desired_mss(&g_cfg.strat) : 0;
    if (!nd) up = dial_ex(rq.host, rq.port, g_cfg.prefer_ipv6, dial_doh, 0, &fam, &di, init_mss);
    /* A name our resolver has no address for, which only this computer's DNS
     * knows (an intranet, a VPN's split DNS, a hosts file): where the system
     * says (see osdns_follow). A public name never gets here, so the
     * network's DNS is not shown it. */
    if (up == SOCK_INVALID && dial_doh && di.resolved == 0 && osdns_follow(rq.host)) {
      dial_doh = 0;
      snprintf(dial_host, sizeof(dial_host), "%s", rq.host);
      up = dial(rq.host, rq.port, g_cfg.prefer_ipv6, 0, 0, &fam, &di);
    }
    /* Addresses, and none of them answered: the network's DNS may know
     * others (see "the network's own DNS"). Tried on this very connection,
     * so the page loads now rather than at the user's next try (issue #40). */
    if (up == SOCK_INVALID && dial_doh && di.resolved > 0 && nd_failed(rq.host)) {
      char alt[64];
      dial_info di2;
      memset(&di2, 0, sizeof(di2));
      int r = nd_lookup(rq.host, alt, sizeof(alt), NETDNS_FALLBACK_WAIT_MS);
      if (r == 1) up = dial(alt, rq.port, g_cfg.prefer_ipv6, 0, 0, &fam, &di2);
      if (up != SOCK_INVALID) {
        nd = 1; dial_doh = 0; di = di2;
        snprintf(dial_host, sizeof(dial_host), "%s", alt);
        nd_tell(rq.host, alt, "try");
      } else if (r >= 0) {
        nd_put(rq.host, ND_BAD);
        if (alt[0]) nd_tell(rq.host, alt, r == 1 ? "bad" : "same");
      }
      /* No answer in time: still ND_TRY, so the next connection asks again. */
    }
    if (up == SOCK_INVALID) {
      /* Path 2 (LN-02): Auto-fallback to selective detour helper when direct
       * TCP SYN fails/blackholes (`--detour-blackhole` in `HYBRID_SMART`). */
      if (detour_blackhole_on() && detour_target_allowed(rq.host)) {
        int proven_blackhole = (di.tried > 0 && di.local == 0 && di.noroute < di.tried);
        if (!ip_literal(rq.host)) {
          up = detour_open(rq.host, rq.port);
          if (up != SOCK_INVALID && socks_reply(client, &rq, 1) == 0) {
            if (proven_blackhole) conns_detour_autolearn(rq.host);
            conns_route(conn_slot, CONN_DETOUR);
            conns_err(rq.host, "");
            conn_set_meta(conn, rq.host, CONN_DETOUR);
            atomic_fetch_add(&g_stats.detour_routed, 1);
            conn_relay_up(conn, up);
            relay(client, up, NULL, conn_slot);
            conn_relay_up(conn, SOCK_INVALID);
            goto done;
          }
          if (up != SOCK_INVALID) goto done;
        } else {
          if (socks_reply(client, &rq, 1) != 0) goto done;
          flen = read_first(client, SOCK_INVALID, first, RELAY_BUF);
          proto_info bpi;
          memset(&bpi, 0, sizeof(bpi));
          if (flen > 0) proto_inspect(first, (size_t)flen, &bpi);
          const char *btarget = bpi.host[0] ? bpi.host : rq.host;
          if (bpi.host[0]) {
            conns_name(conn_slot, bpi.host);
            conn_set_meta(conn, bpi.host, CONN_DIRECT);
            if (adblock_blocked(bpi.host)) { conns_err(bpi.host, "adblock"); adblock_refuse(client, &rq, first, flen); goto done; }
            if (conns_blocked(bpi.host))   { user_refuse(client, &rq, first, flen, bpi.host); goto done; }
          }
          if (!detour_target_allowed(btarget)) goto done;
          up = detour_open(btarget, rq.port);
          if (up == SOCK_INVALID) {
            conns_err(btarget, "detour_failed");
            report_unreachable(&net_ctx, btarget, rq.port, &di);
            goto done;
          }
          if (proven_blackhole) {
            conns_detour_autolearn(rq.host);
            if (bpi.host[0] && detour_target_allowed(bpi.host)) {
              conns_detour_autolearn(bpi.host);
            }
          }
          if (flen > 0) {
            if (sock_send_all(up, first, (size_t)flen, 0) != 0) goto done;
            atomic_fetch_add(&g_stats.bytes_up, (uint64_t)flen);
            conns_bytes(conn_slot, (uint64_t)flen, 0);
          }
          conns_route(conn_slot, CONN_DETOUR);
          conns_err(btarget, "");
          conn_set_meta(conn, btarget, CONN_DETOUR);
          atomic_fetch_add(&g_stats.detour_routed, 1);
          conn_relay_up(conn, up);
          relay(client, up, NULL, conn_slot);
          conn_relay_up(conn, SOCK_INVALID);
          goto done;
        }
      }
      /* Told while the app is still connected to us (see RAW_HOLD_MS); not
       * where nobody could look (--auth-file: the tunnel on Android). */
      if (report_raw_unreachable(&net_ctx, rq.host, rq.port, &di, peer_port(client)) && !g_cfg.auth_user[0]) sleep_ms(RAW_HOLD_MS);
      socks_reply(client, &rq, 0); report_unreachable(&net_ctx, rq.host, rq.port, &di); goto done;
    }
    {
      /* The network reaches this address (see raw_seen_near). */
      struct sockaddr_storage pa; socklen_t pl = sizeof(pa);
      if (getpeername(up, (struct sockaddr *)&pa, &pl) == 0 && !udp_dst_forbidden(&pa) && !udp_dst_private(&pa))
        raw_seen_put(&net_ctx, &pa);
    }
    if (socks_reply(client, &rq, 1) != 0) goto done;
    flen = read_first(client, up, first, RELAY_BUF);
  }

  int watch_tls = 0;
  int watch_ech = 0;                /* this ClientHello carried ECH, for the cut rotation */
  const char *relay_strat = NULL;   /* what opened the relayed connection, if known */
  char cut_key[256]; cut_key[0] = 0;
  /* A stream that is neither TLS nor HTTP: the technique it went out with
   * (raw_cand), and when, for raw_result once its fate is known. */
  int raw_cand = 0, raw_inh = 0, raw_done = 1;
  uint64_t raw_at = 0;
  int told = 0;      /* the connection's fate is already in the log */
  int gave_up = 0;   /* the ladder ended with nothing answered: blocked, or unreachable */
  int race_head = race_head_ms(di.rtt_ms);

  if (flen > 0) {
    proto_info pi;
    proto_inspect(first, (size_t)flen, &pi);
    const char *key = pi.host[0] ? pi.host : rq.host;
    if (pi.host[0]) conns_name(conn_slot, pi.host);
    conn_set_meta(conn, key, CONN_DIRECT);

    /* Asked for by address (the app looked the name up itself): the name it
     * means is in the payload, and a listed one ends here. */
    if (ip_literal(rq.host) && pi.host[0] && adblock_blocked(pi.host)) {
      conns_err(pi.host, "adblock");
      adblock_refuse(client, &rq, first, flen);
      goto done;
    }
    if (ip_literal(rq.host) && pi.host[0] && conns_blocked(pi.host)) {
      user_refuse(client, &rq, first, flen, pi.host);
      goto done;
    }

    /* Path 3 (LN-02 Android `TUN_VPN` SNI Detour): `rq.host` arrived as an IP
     * literal from `hev-socks5-tunnel`, `up` has received ZERO payload bytes so
     * far, and `pi.host` (e.g. `chatgpt.com` on a shared Cloudflare Anycast IP)
     * matches our sanctions/user `DETOUR` list! Close `up` before sending a
     * single byte of `ClientHello` and forward `pi.host:rq.port` via SOCKS5h! */
    if (ip_literal(rq.host) && pi.host[0] &&
        detour_active() && detour_target_allowed(pi.host) && conns_detour(pi.host)) {
      sock_close(up);
      up = detour_open(pi.host, rq.port);
      if (up == SOCK_INVALID) {
        conns_err(pi.host, "detour_failed");
        goto done;
      }
      if (sock_send_all(up, first, (size_t)flen, 0) != 0) {
        conns_err(pi.host, "send_failed");
        goto done;
      }
      atomic_fetch_add(&g_stats.bytes_up, (uint64_t)flen);
      conns_bytes(conn_slot, (uint64_t)flen, 0);
      conns_route(conn_slot, CONN_DETOUR);
      conns_err(pi.host, "");
      conn_set_meta(conn, pi.host, CONN_DETOUR);
      atomic_fetch_add(&g_stats.detour_routed, 1);
      conn_relay_up(conn, up);
      relay(client, up, NULL, conn_slot);
      conn_relay_up(conn, SOCK_INVALID);
      goto done;
    }

    if (pi.kind == PROTO_TLS)  atomic_fetch_add(&g_stats.tls_seen, 1);
    if (pi.kind == PROTO_HTTP) atomic_fetch_add(&g_stats.http_seen, 1);

    /* The browser's own ClientHello for this name carried ECH; the probe's
     * cannot (see engine_ech_seen), so BlockCheck has to say so. */
    if (pi.ech_ext_off >= 0) engine_note_ech(key);
    if (!direct_bypass && is_direct_bypass_host(key)) direct_bypass = 1;
    if (!only_skip && conns_only_skip(key)) only_skip = 1;
    int plain_untouched = direct_bypass || only_skip;
    watch_note(key);
    watch_tls = !plain_untouched && (pi.kind == PROTO_TLS);
    watch_ech = pi.ech_ext_off >= 0;
    /* Same array bound as `key`, so this never truncates today; `snprintf` says so
     * without the `-Wstringop-truncation` warning the capped `strncpy` raised, and
     * still terminates if either bound ever changes. */
    snprintf(cut_key, sizeof(cut_key), "%s", key);

    int ladder = !plain_untouched && g_cfg.auto_probe && pi.kind != PROTO_UNKNOWN &&
                 retry_safe(&pi, first, flen);
    if (plain_untouched) {
      /* Zero-touch direct relay for `.ir` domestic/banking domains or domains
       * excluded by `ONLY-MODE`: never fragment TLS records or inject decoys. */
      conns_route(conn_slot, CONN_DIRECT);
      conn_set_meta(conn, key, CONN_DIRECT);
      if (sock_send_all(up, first, (size_t)flen, 0) == 0) {
        atomic_fetch_add(&g_stats.bytes_up, (uint64_t)flen);
        conns_bytes(conn_slot, (uint64_t)flen, 0);
        if (direct_bypass) atomic_fetch_add(&g_stats.domestic_bypassed, 1);
      } else {
        report("send_failed", key, "direct", 1, fam, NULL, net_ctx.scope); told = 1;
      }
    } else if (!ladder) {
      /* One attempt, as asked (the configured strategy, or untouched), and
       * the relay takes it from there. A stream that is not TLS or HTTP goes
       * out with what its destination's search is on (see raw_pick). */
      /* Never on this computer or its network (see "streams that are not
       * TLS or HTTP"); --raw-local lets the tests use loopback. */
      int raw = g_cfg.auto_probe && pi.kind == PROTO_UNKNOWN &&
                (g_cfg.raw_local || (!raw_local_dest(key) && !sock_peer_local(up)));
      int hold_ok = !g_cfg.auth_user[0];
      int c = raw ? raw_pick(key, &raw_inh, net_ctx.scope) : g_cfg.auto_probe ? ATT_PLAIN : -1;   /* -1 = configured */
      /* What this connection went out with, for a cut to name it. A stream
       * that is not TLS or HTTP is not watched for cuts, so its raw preset
       * needs no name here. */
      if (raw || c == ATT_PLAIN) relay_strat = NULL;
      else if (c >= 0) relay_strat = strategy_preset(c)->name;
      else relay_strat = g_cfg.strat.name[0] ? g_cfg.strat.name : NULL;
      int eff_route = (c == ATT_PLAIN) ? CONN_DIRECT : CONN_TECHNIQUE;
      conns_route(conn_slot, eff_route);
      conn_set_meta(conn, key, eff_route);
      uint64_t at = now_ms();
      memcpy(work, first, (size_t)flen);   /* strategies may rewrite in place */
      int sr = attempt_send(&net_ctx, up, fam, work, RELAY_BUF, flen, &pi, c);
      if (sr != 0) {
        report("send_failed", key, "", 1, fam, NULL, net_ctx.scope); told = 1;
        if (raw && sr == ATT_REFUSED &&
            raw_result(&net_ctx, key, rq.port, c, raw_inh, 0, RAW_FAIL_REFUSED, fam, peer_port(client)) && hold_ok)
          sleep_ms(RAW_HOLD_MS);
      } else {
        conns_bytes(conn_slot, (uint64_t)flen, 0);
        /* The answer, or the client: one that sends more, or leaves, before
         * the server says anything is the relay's from here — its next bytes
         * are not held back, and one that left early is no evidence. */
        int w = sock_wait_either(client, up, VERIFY_PLAIN_MS);
        if (w > 0 && (w & 2)) {
          int rr = read_reply(&net_ctx, up, &pi, rbuf, RELAY_BUF, &rlen, c);
          if (rr == ATT_OK) atomic_fetch_add(&g_stats.probe_success, 1);
          if (raw && raw_result(&net_ctx, key, rq.port, c, raw_inh, rr == ATT_OK, RAW_FAIL_REFUSED, fam, peer_port(client)) && hold_ok)
            sleep_ms(RAW_HOLD_MS);
        } else if (raw) {
          /* Not answered yet: the relay finds out. */
          raw_cand = c; raw_at = at; raw_done = 0;
        }
      }
      if (rlen == 0 && !told) waiting = at;
    } else {
      /* Build the ladder. */
      int cand[ATT_MAX]; int ncand = 0;
      int np = strategy_preset_count();
      /* With an Encrypted ClientHello the SNI is a cover name, so the presets
       * that anchor on the ECH extension itself go first: appending them
       * (FIX-18) kept every index stable, but left them at the end of a
       * ladder that had already paid for every SNI-anchored attempt. Without
       * ECH the order is the table's, unchanged. */
      int ord[STRATEGY_MAX_PRESETS];
      int nord = strategy_ladder_order(ord, STRATEGY_MAX_PRESETS, pi.ech_ext_off >= 0);
      if (nord <= 0 || nord > np) {
        for (int i = 0; i < np; i++) ord[i] = i;
        nord = np;
      }
      int from = -1, learned = -1, inherited = 0, stale = 0, site_from = 0;
      ladder_start(&net_ctx, key, watch_tls, &from, &learned, &inherited, &stale, &site_from);
      if (learned >= np) learned = -1;
      int resumed = from >= 0 && from < np;
      ladder_st st;
      memset(&st, 0, sizeof(st));
      st.ctx = net_ctx; st.key = key; st.pi = &pi; st.tls = watch_tls;
      st.learned = learned; st.inherited = inherited;
      int def_legs = engine_is_router_safe() ? LEG_ROUTER_SAFE_MAX : LEG_MAX;
      st.L.max = cool_is(key) ? LEG_COOL_MAX : def_legs;
      if (resumed || (learned >= 0 && stale && watch_tls)) {
        /* A race: the untouched request goes first and has a moment to itself
         * (race_head), then the technique goes out beside it on a connection
         * of its own, and the first to answer is used. Whatever it is the
         * ladder goes on — where a silent search left off, or a technique
         * learned long ago — it is only a place to start, not evidence, and
         * the race is what turns it into evidence or lets it go: if the
         * untouched request answers, nothing is learned and that is dropped;
         * if the technique answers while it is still unanswered, it is
         * learned (again). On a network that drops silently this costs the
         * head start at most; on one that refuses, a round trip. */
        st.race = 1;
        cand[ncand++] = ATT_PLAIN;
        if (resumed) {
          /* Carry on from the same technique, then wrap around in the order
           * this ladder uses. */
          int fpos = 0;
          for (int k = 0; k < nord; k++)
            if (ord[k] == from) {
              fpos = k;
              break;
            }
          for (int k = 0; k < nord && ncand < ATT_MAX; k++) {
            int i = ord[(fpos + k) % nord];
            if (preset_usable(strategy_preset(i))) cand[ncand++] = i;
          }
        } else {
          cand[ncand++] = learned;
          for (int k = 0; k < nord && ncand < ATT_MAX; k++) {
            int i = ord[k];
            if (i != learned && preset_usable(strategy_preset(i))) cand[ncand++] = i;
          }
        }
        /* The last connection was dropped from start to end: the techniques
         * get the shorter wait from the start (not known for another name). */
        st.silent = resumed && !site_from;
      } else {
        st.opened_learned = learned >= 0;
        if (learned >= 0) cand[ncand++] = learned;           /* known to work */
        else              cand[ncand++] = ATT_PLAIN;         /* untouched first */
        for (int k = 0; k < nord && ncand < ATT_MAX; k++) {
          int i = ord[k];
          if (i == learned || !preset_usable(strategy_preset(i))) continue;
          cand[ncand++] = i;
        }
        /* If a strategy was learned, still allow an untouched attempt last: the
         * block may have been lifted, or the host may have changed. */
        if (learned >= 0 && ncand < ATT_MAX) cand[ncand++] = ATT_PLAIN;
      }

      uint64_t deadline = now_ms() + ATT_BUDGET_MS;
      int last_preset = -1;     /* the last technique that actually went out */
      int local_fails = 0;      /* attempts our own send failed for a reason of ours */
      int win = -1, rep_fam = fam;
      for (int a = 0; a < ncand && win < 0; a++) {
        int c = cand[a];
        int head = st.race && a == 0;
        int wait_ms = c == ATT_PLAIN ? (head ? race_head : VERIFY_PLAIN_MS)
                    : (st.silent && !st.saw_refusal) ? VERIFY_SILENT_MS : VERIFY_DESYNC_MS;
        leg cur = { SOCK_INVALID, fam, 0, 0, c, a, 0, di.rtt_ms };
        if (a == 0) {
          cur.s = up; up = SOCK_INVALID;   /* owned by the ladder from here on */
        } else {
          /* Anything the client sent meanwhile belongs in the replay. */
          while (flen < RELAY_BUF && sock_wait_readable(client, 0) == 1) {
            int n = recv(client, (char *)first + flen, RELAY_BUF - flen, 0);
            if (n <= 0) break;
            flen += n;
          }
          /* The re-dial may spend what is left of the budget except the least
           * an attempt needs to be answered in. */
          uint64_t t = now_ms();
          int left = t < deadline ? (int)(deadline - t) : 0;
          int spent = left <= ATT_MIN_WAIT_MS;
          if (!spent) {
            /* Room for one more connection, in this ladder's set and among
             * all ladders' (waited for if need be). */
            legs_make_room(&st.L);
            int room = wait_room(&st, deadline, rbuf, RELAY_BUF, &rlen, &win);
            if (room == 2) break;                     /* one already open answered */
            t = now_ms();
            left = t < deadline ? (int)(deadline - t) : 0;
            spent = !room || left <= ATT_MIN_WAIT_MS;
            if (room && spent) room_give();
          }
          if (!spent) {
            int cand_mss = c >= 0 ? strategy_desired_mss(strategy_preset(c)) : 0;
            cur.room = 1;
            cur.s = dial_ex(dial_host, rq.port, g_cfg.prefer_ipv6, dial_doh, left - ATT_MIN_WAIT_MS,
                            &cur.fam, &di, cand_mss);
            cur.syn_rtt_ms = di.rtt_ms;
            if (cur.s == SOCK_INVALID) { room_give(); cur.room = 0; }
            /* Fix-24 (H1): a re-dial that fails is *one failed attempt*, not
             * the end of the ladder. Both shapes happen on MCI: the SYN is
             * silently dropped (`di.cut`), or the address refuses outright.
             * The old code treated either as "the host is unreachable" and
             * broke out of the whole search at attempt #2 — with attempt #1
             * already sent and still unanswered, so no evidence at all about
             * the remaining techniques. That is exactly the "manual OOB_MCI
             * opens, AUTO dies at ech-tlsrec" symptom in the field log. Keep
             * walking while the budget allows; report only when nothing of
             * this ladder ever went out, the case an operator needs to see. */
            if (cur.s == SOCK_INVALID) {
              if (st.L.n <= 0) {
                report_unreachable(&net_ctx, dial_host, rq.port, &di);
                told = 1; gave_up = 1;
                break;
              }
              if (now_ms() + ATT_MIN_LEFT_MS > deadline) {
                gave_up = 1;
                report_gave_up(&st, local_fails, rep_fam);
                told = 1;
                break;
              }
              continue;
            }
            t = now_ms();
            left = t < deadline ? (int)(deadline - t) : 0;
            if (cur.s != SOCK_INVALID && left < ATT_MIN_WAIT_MS) {
              sock_close(cur.s); cur.s = SOCK_INVALID;
              room_give(); cur.room = 0;
            }
            spent = cur.s == SOCK_INVALID;
          }
          if (spent) {
            /* The budget ran out before this attempt could be made. The host
             * took a connection earlier in this same ladder, so it is not
             * unreachable: the ladder is simply over, the site is blocked, and
             * the attempt that never went out is not counted. */
            report_gave_up(&st, local_fails, rep_fam);
            told = 1; gave_up = 1;
            break;
          }
          /* The budget bounds the whole ladder, so the last wait gets what is left. */
          if (wait_ms > left) wait_ms = left;
        }
        rep_fam = cur.fam;
        memcpy(work, first, (size_t)flen);   /* strategies may rewrite in place */
        cur.sent = flen; cur.at = now_ms();
        if (c >= 0) last_preset = c;
        int send_rst = 0;
        int r = attempt_send_ex(&net_ctx, cur.s, cur.fam, work, RELAY_BUF, flen, &pi, c, &send_rst);
        st.made++;
        if (r != 0) {
          /* A send that failed is one more failed attempt, never the end of
           * the ladder. Reset in the middle of going out is the network
           * refusing, like a reset in reply; any other failure is ours and
           * says nothing about the network either way. */
          if (r == ATT_REFUSED) note_refused(&st, &cur, 0, send_rst);
          else local_fails++;
          sock_close(cur.s);
          if (cur.room) room_give();
        } else {
          legs_add(&st.L, cur);
          r = await_legs(&st, wait_ms, rbuf, RELAY_BUF, &rlen, &win);
          if (r == ATT_OK) break;
          if (r == ATT_SILENT && !head) {
            if (a == 0 && st.opened_learned && watch_tls) st.first_failed = 1;
            /* The same observation without the TLS restriction. A learned technique that
             * gets no answer at all -- not a refusal, just silence -- is the shape a
             * blackholed filter takes, and `ladder_won` needs to know it so the entry can
             * be dropped instead of being re-tried forever. */
            if (a == 0 && st.opened_learned) st.first_silent = 1;
            if (++st.silent >= 2 && !st.saw_refusal && !watch_tls) {
              /* Twice now the far end simply said nothing to a plain HTTP
               * request, and nothing has ever been refused. That is a slow or
               * unreachable server far more often than a censored one, and
               * working through ten more techniques would only make an already
               * slow page slower. Wait on what is open. (A TLS handshake keeps
               * going: a silent drop is how some filters work, Turkcell
               * Superonline's for one.) */
              break;
            }
          }
        }
        if (!head || r != ATT_SILENT) atomic_fetch_add(&g_stats.probe_fail, 1);
        /* LN-24: When two independent connections receive ECONNRESET at full
         * origin RTT (>= 0.90 * syn_rtt_ms) with zero fast middlebox resets
         * and no TLS alerts, the remote server itself is rejecting the stream;
         * stop churning through remaining presets and save conntrack budget. */
        if (st.remote_rsts >= 2 && st.forged_rsts == 0 && !st.plain_alert) {
          atomic_fetch_add(&g_stats.remote_rst_shortcircuits, 1);
          report_gave_up(&st, local_fails, rep_fam);
          told = 1; gave_up = 1;
          break;
        }
        if (a + 1 >= ncand || now_ms() + ATT_MIN_LEFT_MS > deadline) {
          /* Nothing got through. This line is what a support log needs: the
           * host, how many techniques were tried, which address family was
           * used, and whether the network refused them or dropped them. */
          report_gave_up(&st, local_fails, rep_fam);
          told = 1; gave_up = 1;
          break;
        }
      }

      /* Where this host's next ladder starts (see ladder_start). TLS only: the other
       * ladders stop at the second silence instead of walking the list. One
       * that met a refusal walks it quickly enough, and starts from the top. */
      /* BUG-2026-135: the memory was additive on full-ladder failure.
       *
       * `hs_unlearn()` had only one caller -- the branch where the *untouched*
       * request answered -- so a technique learned here was only ever forgotten
       * because it had become unnecessary, or replaced when another attempt won.
       * If the learned technique was actively refused on its own connection and
       * nothing in the ladder got through, every later ladder still opened with
       * the stale technique and paid a full attempt for it.
       *
       * Silence is not evidence (a slow server says nothing), so this fires only
       * when the technique was actually refused on its own connection in this
       * ladder and nothing at all got through. */
      if (win < 0 && gave_up && st.learned >= 0 && st.opened_learned &&
          st.first_failed && st.saw_refusal)
        hs_unlearn(&net_ctx, key, st.inherited);
      if (win < 0 && watch_tls) {
        if (gave_up && !st.saw_refusal && st.silent > 0 && last_preset >= 0)
          rs_put(&net_ctx, key, (last_preset + 1) % np);
        else if (gave_up) rs_drop(&net_ctx, key);
        /* The site's next name carries on after the last technique tried here
         * (see ladder_start), refused or dropped alike: the point is to reach
         * the techniques this ladder had no time for. */
        char site[256];
        if (gave_up && last_preset >= 0 && site_key(key, site, sizeof(site))) rs_put(&net_ctx, site, (last_preset + 1) % np);
      }
      /* Nothing answered: for a while, its next ladders keep fewer connections
       * open (see COOL_MS). One that answers late, in the race below, ends
       * that again. */
      if (win < 0 && gave_up) scoped_cool(&net_ctx, key, 0);

      int pick = win;   /* the connection to relay */
      if (win < 0 && st.L.n > 0) {
        int rr = race_legs(&st, client, rbuf, RELAY_BUF, &rlen, &win, first, &flen);
        if (rr == 1) pick = win;
        else if (rr == 2) pick = 0;   /* the oldest: on a fresh ladder, the untouched request */
      }
      if (win >= 0) ladder_won(&st, &st.L.l[win]);
      /* The network's own DNS (see there): its address got through, or did
       * not; or every technique failed at our own resolver's addresses. */
      if (watch_tls && nd) {
        if (win >= 0) { if (nd_state(rq.host) != ND_GOOD) nd_tell(rq.host, dial_host, "ok"); nd_put(rq.host, ND_GOOD); }
        else if (gave_up) {
          /* Found no better: left alone for a while. One that worked before
           * (a node of a CDN gone, say) starts over instead. */
          int was = nd_state(rq.host);
          nd_put(rq.host, was == ND_GOOD ? ND_NONE : ND_BAD);
          if (was != ND_GOOD) nd_tell(rq.host, dial_host, "bad");
        }
      } else if (watch_tls && gave_up && win < 0 && dial_doh) {
        nd_failed(rq.host);
      }
      leg cur = { SOCK_INVALID, fam, 0, 0, ATT_PLAIN, 0, 0, 0 };
      if (pick >= 0) cur = legs_take(&st.L, pick);
      legs_close(&st.L);
      /* The technique this connection went out with (cand is ATT_PLAIN or an
       * index into the preset table), so a cut can say which one was cut. */
      relay_strat = (cur.cand >= 0 && cur.cand < strategy_preset_count())
                        ? strategy_preset(cur.cand)->name : NULL;
      if (cur.s != SOCK_INVALID) {
        int eff_route = (cur.cand == ATT_PLAIN) ? CONN_DIRECT : CONN_TECHNIQUE;
        conns_route(conn_slot, eff_route);
        conn_set_meta(conn, key, eff_route);
        if (cur.sent > 0) conns_bytes(conn_slot, (uint64_t)cur.sent, 0);
      }
      /* A connection that went out before the client sent more has not been
       * given those bytes yet. */
      if (cur.s != SOCK_INVALID && flen > cur.sent) {
        if (sock_send_all(cur.s, first + cur.sent, (size_t)(flen - cur.sent), 0) == 0) {
          atomic_fetch_add(&g_stats.bytes_up, (uint64_t)(flen - cur.sent));
          conns_bytes(conn_slot, (uint64_t)(flen - cur.sent), 0);
        }
      }
      up = cur.s; fam = cur.fam;
      /* Still unanswered, and nothing has been said about it yet: let the relay
       * report it if it stays that way. */
      if (rlen == 0 && !told) waiting = cur.at;
    }
  }

  if (up == SOCK_INVALID) goto done;
  if (rlen > 0) {
    if (sock_send_all(client, rbuf, (size_t)rlen, 0) != 0) goto done;
    atomic_fetch_add(&g_stats.bytes_down, (uint64_t)rlen);
    conns_bytes(conn_slot, 0, (uint64_t)rlen);
    if (cut_key[0]) conns_err(cut_key, "");
  }
  {
    cut_watch cw;
    memset(&cw, 0, sizeof(cw));
    cw.ctx = net_ctx;
    cw.host = (watch_tls && cut_key[0]) ? cut_key : NULL;
    cw.strat = cw.host ? relay_strat : NULL;
    cw.fam = fam;
    cw.ech = watch_ech;
    cw.down = (uint64_t)rlen;
    cw.waiting = waiting;
    cw.gave_up = gave_up;
    if (rlen > 0) tls_follow(&cw.tt, rbuf, rlen);
    conn_relay_up(conn, up);
    relay(client, up, &cw, conn_slot);
    conn_relay_up(conn, SOCK_INVALID);
    if (!raw_done) {
      /* Any answer at all: it got through. Nothing, and the server ended it:
       * refused. Nothing, and the app gave up after a while: unanswered. An
       * app that left sooner than that says nothing either way. */
      if (cw.down > 0)
        raw_result(&net_ctx, cut_key, rq.port, raw_cand, raw_inh, 1, 0, fam, 0);
      else if (cw.ended == 1) {
        /* The app is still connected: held a moment if this was told. */
        if (raw_result(&net_ctx, cut_key, rq.port, raw_cand, raw_inh, 0, RAW_FAIL_REFUSED, fam, peer_port(client)) &&
            !g_cfg.auth_user[0])
          sleep_ms(RAW_HOLD_MS);
      } else if (cw.ended == 2 && age_ms(now_ms(), raw_at) >= RAW_SILENT_MS)
        raw_result(&net_ctx, cut_key, rq.port, raw_cand, raw_inh, 0, RAW_FAIL_SILENT, fam, 0);
    }
  }

done:
  conns_close(conn_slot);
  if (up != SOCK_INVALID) sock_close(up);
  free(first); free(work); free(rbuf);
  atomic_fetch_sub(&g_stats.conns_active, 1);
}

/* The registry owns the accepted descriptor until its worker has finished. */
static void *conn_thread(void *p) {
  engine_conn *conn = p;
  handle(conn);
  conn_release(conn);
  return NULL;
}

/* What one accept loop serves: its listening socket, and the start it
 * belongs to (g_generation). */
typedef struct { sock_t l; unsigned gen; } accept_arg;

static int accept_current(unsigned gen) {
  return atomic_load(&g_running) && atomic_load(&g_generation) == gen;
}

static void *accept_loop(void *p) {
  accept_arg a = *(accept_arg *)p;
  free(p);
  while (accept_current(a.gen)) {
    struct sockaddr_storage ca; socklen_t cl = sizeof(ca);
    sock_t c = accept(a.l, (struct sockaddr *)&ca, &cl);
    if (c == SOCK_INVALID) {
      if (!accept_current(a.gen)) break;
      sleep_ms(5);
      continue;
    }
    /* Stopped while it waited: the connection is for no engine. */
    if (!accept_current(a.gen)) { sock_close(c); break; }
    engine_conn *conn = calloc(1, sizeof(*conn));
    if (!conn) { sock_close(c); continue; }
    conn->client = c; conn->relay_up = SOCK_INVALID;
    mutex_lock(&g_conn_mx);
    /* Reserve a slot before spawning; not a racy check of handler statistics. */
    unsigned max_conns = engine_is_router_safe() ? MAX_CONNS_ROUTER_SAFE : MAX_CONNS;
    if (!accept_current(a.gen) || g_connection_count >= max_conns) {
      mutex_unlock(&g_conn_mx);
      free(conn); sock_close(c); continue;
    }
    conn->next = g_connections; g_connections = conn; g_connection_count++;
    mutex_unlock(&g_conn_mx);
    if (engine_worker_spawn(conn_thread, conn, 256 * 1024) != 0) conn_release(conn);
  }
#if defined(__linux__)
  /* engine_stop only shut it down (see there): the loop closes it. */
  sock_close(a.l);
#endif
  return NULL;
}

/* The tables' locks and the output's, made once per process: a start after a
 * stop in the same process (embedded) must not make a lock anew while a
 * connection of the earlier engine may hold it. */
static void engine_init_once(void) {
  static int done = 0;
  if (done) return;
  done = 1;
  mutex_init(&g_conn_mx);
  mutex_init(&g_hs_mx);
  learnmem_init(&g_lm);
  g_locks_ready = 1;
  mutex_init(&g_unreach_mx);
  mutex_init(&g_ok_mx);
  mutex_init(&g_win_mx);
  mutex_init(&g_cool_mx);
  mutex_init(&g_cut_mx);
  mutex_init(&g_bypass_mx);
  mutex_init(&g_ech_mx);
  mutex_init(&g_seen_mx);
  mutex_init(&g_raw_mx);
  mutex_init(&g_osdns_mx);
  mutex_init(&g_nd_mx);
  mutex_init(&g_udp_mx);
  mutex_init(&g_dial_pace_mx);
  mutex_init(&g_detour_mx);
  conns_init();
  udp_flow_init(&g_udp_flows);
  strategy_preset_count(); /* preset & raw lists built before any thread reads them */
  strategy_raw_count();
  mutex_init(&g_out_mx);
  atomic_store_explicit(&g_out_mx_ready, 1, memory_order_release);
}

/* Everything an engine has learned about hosts and resolvers: a start is a
 * fresh engine, as a new process was (the app sends back what it keeps
 * itself, see LEARN). In a process that has just started it is all empty
 * already. */
static void engine_forget(void) {
  conns_reset_session();
  mutex_lock(&g_hs_mx);
  learnmem_init(&g_lm);
  mutex_unlock(&g_hs_mx);
  mutex_lock(&g_ok_mx);
  memset(g_ok, 0, sizeof(g_ok));
  mutex_unlock(&g_ok_mx);
  mutex_lock(&g_cool_mx);
  memset(g_cool, 0, sizeof(g_cool));
  mutex_unlock(&g_cool_mx);
  mutex_lock(&g_win_mx);
  memset(g_win, 0, sizeof(g_win));
  mutex_unlock(&g_win_mx);
  mutex_lock(&g_unreach_mx);
  memset(g_unreach, 0, sizeof(g_unreach));
  mutex_unlock(&g_unreach_mx);
  mutex_lock(&g_seen_mx);
  memset(g_seen, 0, sizeof(g_seen));
  mutex_unlock(&g_seen_mx);
  mutex_lock(&g_raw_mx);
  memset(g_raw, 0, sizeof(g_raw));
  memset(g_raw_unreach, 0, sizeof(g_raw_unreach));
  g_raw_unreach_win = 0; g_raw_unreach_n = 0; g_raw_good = -1;
  memset(g_raw_seen, 0, sizeof(g_raw_seen)); g_raw_seen_at = 0;
  mutex_unlock(&g_raw_mx);
  mutex_lock(&g_osdns_mx);
  memset(g_osdns, 0, sizeof(g_osdns));
  g_osdns_slow_until = 0;
  mutex_unlock(&g_osdns_mx);
  mutex_lock(&g_nd_mx);
  memset(g_nd, 0, sizeof(g_nd));
  mutex_unlock(&g_nd_mx);
  mutex_lock(&g_udp_mx);
  udp_flow_init(&g_udp_flows);
  quicpol_reset(&g_qp);
  mutex_unlock(&g_udp_mx);
  mutex_lock(&g_dial_pace_mx);
  g_next_dial_ms = 0;
  mutex_unlock(&g_dial_pace_mx);
  doh_resume();   /* fresh resolver epoch; allow queries after the prior STOP */
}

int engine_start(const engine_config *cfg) {
  if (engine_has_workers() || probe_is_busy()) return -4;
  engine_init_once();
  /* One line per start, into the log the app reads: a field report then says
   * whether this device's kernel offers Fast Open, instead of inferring it from
   * timing. Nothing uses it yet (see docs/41, ADR-09): turning it on changes what
   * connect() means — the SYN waits for the first write — which the racing dial
   * path has to be reworked for, and that needs a device run. */
  fprintf(stderr, "[shroudly] tcp fastopen (client side): %s\n",
          sock_fastopen_capable() ? "available" : "unavailable");
  int eff_min_ttl = cfg->min_ttl > 0 ? cfg->min_ttl : (cfg->router_safe ? 2 : 1);
  sock_set_min_ttl(eff_min_ttl);
  engine_set_router_safe(cfg->router_safe);
  fake_ttl_learn_reset(); /* embedded restart must not inherit an old path's TTL */
  fake_configure(cfg->fake_sni[0] ? cfg->fake_sni : NULL, cfg->fake_ttl);
  g_cfg = *cfg; /* caller storage is not borrowed, even on a failed bind */
  engine_set_detour_socks(cfg->detour_host, cfg->detour_port,
                          cfg->detour_user, cfg->detour_pass,
                          cfg->detour_blackhole);
  /* No workers from an earlier session remain at this point. */
  atomic_store(&g_stats.conns_total, 0);
  atomic_store(&g_stats.bytes_up, 0);
  atomic_store(&g_stats.bytes_down, 0);
  atomic_store(&g_stats.desync_applied, 0);
  atomic_store(&g_stats.tls_seen, 0);
  atomic_store(&g_stats.http_seen, 0);
  atomic_store(&g_stats.probe_success, 0);
  atomic_store(&g_stats.probe_fail, 0);
  atomic_store(&g_stats.udp_desync_applied, 0);
  atomic_store(&g_stats.domestic_bypassed, 0);
  atomic_store(&g_stats.kernel_stalls, 0);
  atomic_store(&g_stats.forged_rsts, 0);
  atomic_store(&g_stats.remote_rst_shortcircuits, 0);
  atomic_store(&g_stats.half_open_throttled, 0);
  atomic_store(&g_stats.detour_routed, 0);
  atomic_store(&g_stats.user_blocked, 0);
  doh_init(cfg->doh_host, cfg->doh_ip);
  engine_forget();

  struct sockaddr_in addr;
  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_port = htons((uint16_t)cfg->listen_port);
  if (inet_pton(AF_INET, cfg->listen_addr[0] ? cfg->listen_addr : "127.0.0.1",
                &addr.sin_addr) != 1) {
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  }

  sock_t l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (l == SOCK_INVALID) return -1;
  int yes = 1;
#ifdef _WIN32
  /* SO_REUSEADDR does not mean on Windows what it means elsewhere: it lets a
   * second process bind the same address and port and take over the
   * connections, which for a proxy the whole system is pointed at would hand
   * every request to whoever asked second. SO_EXCLUSIVEADDRUSE is the option
   * that reserves the port. */
  setsockopt(l, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&yes, sizeof(yes));
#else
  setsockopt(l, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof(yes));
#endif
  if (bind(l, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
    sock_close(l); return -2;
  }
  if (listen(l, 128) != 0) {
    sock_close(l); return -3;
  }
  accept_arg *aa = (accept_arg *)malloc(sizeof(*aa));
  if (!aa) { sock_close(l); return -1; }
  aa->l = l;
  aa->gen = atomic_fetch_add(&g_generation, 1) + 1;

  g_listener = l;
  atomic_store(&g_running, 1);
  /* With --auto the ladder decides, not --strategy; say how many techniques it
   * has here so the app can describe what is actually running. */
  /* pid: which process the engine is (a supervisor that did not start it
   * through a handle it keeps can tell it by that). */
  int bound_port = cfg->listen_port;
  if (bound_port == 0) {
    struct sockaddr_in bound;
    socklen_t bl = sizeof(bound);
    if (getsockname(l, (struct sockaddr *)&bound, &bl) == 0) bound_port = ntohs(bound.sin_port);
    g_cfg.listen_port = bound_port;
  }
#ifdef _WIN32
  long pid = (long)GetCurrentProcessId();
#else
  long pid = (long)getpid();
#endif
  engine_printf("{\"type\":\"ready\",\"port\":%d,\"techniques\":%d,\"pid\":%ld}\n", bound_port,
                usable_presets(), pid);
  if (engine_worker_spawn(accept_loop, aa, 256 * 1024) != 0) {
    free(aa);
    atomic_store(&g_running, 0);
    g_listener = SOCK_INVALID;
    sock_close(l);
    return -1;
  }
  return 0;
}

void engine_stop(void) {
  atomic_store(&g_running, 0);
  doh_cancel_pending();
  if (g_listener != SOCK_INVALID) {
    sock_t l = g_listener; g_listener = SOCK_INVALID;
#if defined(__linux__)
    /* On Linux close() does not wake an accept() blocked on the socket in
     * another thread; shutdown() does, and stops new connections the same.
     * The accept loop then closes it, so the descriptor is never closed under
     * the loop and handed to something else in the process meanwhile (an
     * engine run inside another program, see engine_main). */
    shutdown(l, SHUT_RDWR);
#else
    sock_close(l);
#endif
  }
}

/* Normal control-thread context only (never the signal handler). No worker
 * is detached from ownership on timeout: engine_has_workers stays true. */
int engine_drain(int timeout_ms) {
  uint64_t deadline = now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0);
  do {
    mutex_lock(&g_conn_mx);
    for (engine_conn *c = g_connections; c; c = c->next) {
      shutdown(c->client, SHUT_RDWR_C);
      if (c->relay_up != SOCK_INVALID) shutdown(c->relay_up, SHUT_RDWR_C);
    }
    mutex_unlock(&g_conn_mx);
    if (!engine_has_workers()) return 1;
    if (now_ms() >= deadline) break;
    sleep_ms(10);
  } while (1);
  return !engine_has_workers();
}

int engine_network_is_current(const engine_net_context *ctx) {
  mutex_lock(&g_hs_mx);
  int current = context_current_locked(ctx);
  mutex_unlock(&g_hs_mx);
  return current;
}

int engine_learn_context(const engine_net_context *ctx, const char *host, int preset) {
  mutex_lock(&g_hs_mx);
  int current = context_current_locked(ctx);
  if (current) hs_learn_locked(ctx->scope, host, preset, now_ms());
  mutex_unlock(&g_hs_mx);
  return current;
}

/* What an earlier run learned (the app keeps it across restarts): a host, the
 * technique by name, and how long ago it was learned. It is stored as that
 * old, so one learned more than HS_VERIFY_MS ago is checked against the
 * untouched request before it is relied on again, and one that no longer
 * works is replaced by the ladder like any other. 0, or -1 for a name that
 * is not a host, a technique this build does not have, or one that cannot
 * do anything here. */
int engine_restore(const char *host, const char *technique, uint64_t age) {
  return engine_restore_scoped(host, technique, age, NULL);
}

/* LEARNN <scope> ...: the same, for an entry the app learned on a named
 * network, so it is not replayed onto every other one. */
int engine_restore_scoped(const char *host, const char *technique, uint64_t age,
                          const char *scope) {
  size_t n = strlen(host);
  if (n == 0 || n > 253) return -1;
  /* A raw technique (a stream that is not TLS or HTTP), learned for an
   * address or a name alike. */
  if (strncmp(technique, "raw-", 4) == 0) {
    for (size_t i = 0; i < n; i++) {
      char c = host[i];
      if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == ':')) return -1;
    }
    char normalized[LM_SCOPE_MAX];
    learnmem_scope(scope, normalized, sizeof(normalized));
    return raw_restore(host, technique, age, normalized);
  }
  if (ip_literal(host)) return -1;
  for (size_t i = 0; i < n; i++) {
    char c = host[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return -1;
  }
  int p = -1, np = strategy_preset_count();
  for (int i = 0; i < np; i++) if (strcmp(strategy_preset(i)->name, technique) == 0) { p = i; break; }
  if (p < 0 || !preset_usable(strategy_preset(p))) return -1;
  /* Stored as that old, in the unscoped memory: one learned more than
   * HS_VERIFY_MS ago is checked against the untouched request before it is
   * relied on again, and one that no longer works is replaced by the ladder
   * like any other. */
  uint64_t now = now_ms(), t = now > age ? now - age : 0;
  hs_learn_scoped(scope, host, p, t);
  return 0;
}
