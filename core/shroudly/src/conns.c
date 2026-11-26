/*
 * conns.c — Live per-domain connection table + BLOCK / DETOUR / ONLY-MODE
 * routing rules (LN-17 + LN-02).
 */
#include "conns.h"
#include "platform.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
  int              used;
  char             host[256];
  int              active;
  uint64_t         total;
  _Atomic uint64_t up;
  _Atomic uint64_t down;
  _Atomic uint64_t last;
  int              route;
  char             err[32];
} host_row;

typedef struct {
  int         used;
  _Atomic int h;     /* index into `g_rows`, or `-1` when unassigned */
  int         route;
} act_slot;

typedef struct {
  int     used;
  int     fam;       /* 0 = domain suffix, AF_INET (4), or AF_INET6 (6) */
  char    dom[256];  /* normalized domain or textual CIDR */
  uint8_t net[16];   /* masked network prefix when fam != 0 */
  int     bits;      /* prefix length: 0..32 (IPv4) or 0..128 (IPv6) */
} detour_rule;

static mutex_t     g_mx;
static _Atomic int g_init_state = 0; /* 0 = uninit, 1 = initing, 2 = ready */

static host_row    g_rows[CONNS_HOSTS];
static act_slot    g_act[CONNS_ACTIVE];

static char        g_block[CONNS_BLOCK][256];
static _Atomic int g_block_count = 0;

static detour_rule g_detour[CONNS_DETOUR];
static char        g_detour_excl[CONNS_DETOUR][256];
static _Atomic int g_detour_count = 0;

static char        g_only[CONNS_ONLY][256];
static _Atomic int g_only_on = 0;

void conns_init(void) {
  int st = atomic_load_explicit(&g_init_state, memory_order_acquire);
  if (st == 2) return;
  int expected = 0;
  if (atomic_compare_exchange_strong(&g_init_state, &expected, 1)) {
    mutex_init(&g_mx);
    for (int i = 0; i < CONNS_ACTIVE; i++) {
      atomic_store_explicit(&g_act[i].h, -1, memory_order_relaxed);
    }
    atomic_store_explicit(&g_init_state, 2, memory_order_release);
    return;
  }
  while (atomic_load_explicit(&g_init_state, memory_order_acquire) != 2) {
    sleep_ms(1);
  }
}

static void norm_host(const char *src, char *out, size_t cap) {
  if (!out || cap == 0) return;
  out[0] = 0;
  if (!src) return;
  while (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n') src++;
  /* Strip leading wildcard `*.` or leading `.` on domain suffix rules. */
  if (src[0] == '*' && src[1] == '.') src += 2;
  while (*src == '.') src++;
  if (*src == '[') src++;
  size_t k = 0;
  for (size_t i = 0; src[i] && k + 1 < cap; i++) {
    char c = src[i];
    if (c == ']' || c == ' ' || c == '\t' || c == '\r' || c == '\n') break;
    if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    out[k++] = c;
  }
  while (k > 0 && out[k - 1] == '.') k--;
  out[k] = 0;
}

/* Valid DNS host label characters (rejects paths, ports, spaces, control chars). */
static int valid_domain_norm(const char *s) {
  if (!s || !s[0]) return 0;
  size_t n = strlen(s);
  if (n > 253) return 0;
  int has_alpha_or_dot = 0;
  for (size_t i = 0; i < n; i++) {
    char c = s[i];
    if ((c >= 'a' && c <= 'z') || c == '_') has_alpha_or_dot = 1;
    else if (c == '.') {
      if (i == 0 || i + 1 == n || s[i - 1] == '.') return 0;
      has_alpha_or_dot = 1;
    } else if (!((c >= '0' && c <= '9') || c == '-')) {
      return 0;
    }
  }
  return has_alpha_or_dot;
}

/* `host` equals `dom` or is a subdomain `*.dom`. */
static int domain_matches(const char *host, const char *dom) {
  if (!host[0] || !dom[0]) return 0;
  size_t hl = strlen(host), dl = strlen(dom);
  if (hl == dl) return memcmp(host, dom, dl) == 0;
  if (hl > dl && host[hl - dl - 1] == '.') {
    return memcmp(host + (hl - dl), dom, dl) == 0;
  }
  return 0;
}

static void mask_prefix(uint8_t *b, int total_bytes, int bits) {
  int full = bits / 8;
  int rem  = bits % 8;
  if (full < total_bytes) {
    if (rem > 0) {
      b[full] &= (uint8_t)(0xFFu << (8 - rem));
      full++;
    }
    if (full < total_bytes) memset(b + full, 0, (size_t)(total_bytes - full));
  }
}

static int prefix_eq(const uint8_t *a, const uint8_t *net, int bits) {
  int full = bits / 8;
  int rem  = bits % 8;
  if (full > 0 && memcmp(a, net, (size_t)full) != 0) return 0;
  if (rem > 0) {
    uint8_t m = (uint8_t)(0xFFu << (8 - rem));
    if ((a[full] & m) != (net[full] & m)) return 0;
  }
  return 1;
}

/* Parse IPv4/IPv6 literal or `addr/bits` into `r`. Returns 1 if parsed as IP/CIDR,
 * 0 if not an IP/CIDR (caller may treat as domain), or -1 if malformed `/bits`. */
static int parse_cidr_rule(const char *norm, detour_rule *r) {
  char addr_buf[128];
  const char *slash = strchr(norm, '/');
  int explicit_bits = -1;
  if (slash) {
    size_t alen = (size_t)(slash - norm);
    if (alen == 0 || alen >= sizeof(addr_buf) || slash[1] == 0) return -1;
    memcpy(addr_buf, norm, alen);
    addr_buf[alen] = 0;
    char *endp = NULL;
    long b = strtol(slash + 1, &endp, 10);
    if (!endp || *endp != 0 || b < 0 || b > 128) return -1;
    explicit_bits = (int)b;
  } else {
    size_t n = strlen(norm);
    if (n == 0 || n >= sizeof(addr_buf)) return 0;
    memcpy(addr_buf, norm, n + 1);
  }

  struct in_addr a4;
  if (inet_pton(AF_INET, addr_buf, &a4) == 1) {
    int bits = (explicit_bits < 0) ? 32 : explicit_bits;
    if (bits > 32) return -1;
    memset(r, 0, sizeof(*r));
    r->used = 1;
    r->fam = AF_INET;
    r->bits = bits;
    memcpy(r->net, &a4, 4);
    mask_prefix(r->net, 4, bits);
    snprintf(r->dom, sizeof(r->dom), "%s/%d", addr_buf, bits);
    return 1;
  }

  struct in6_addr a6;
  if (inet_pton(AF_INET6, addr_buf, &a6) == 1) {
    int bits = (explicit_bits < 0) ? 128 : explicit_bits;
    if (bits > 128) return -1;
    memset(r, 0, sizeof(*r));
    r->used = 1;
    r->fam = AF_INET6;
    r->bits = bits;
    memcpy(r->net, &a6, 16);
    mask_prefix(r->net, 16, bits);
    snprintf(r->dom, sizeof(r->dom), "%s/%d", addr_buf, bits);
    return 1;
  }

  return slash ? -1 : 0;
}

static int parse_host_ip(const char *norm, int *fam_out, uint8_t ip_out[16]) {
  struct in_addr a4;
  if (inet_pton(AF_INET, norm, &a4) == 1) {
    *fam_out = AF_INET;
    memset(ip_out, 0, 16);
    memcpy(ip_out, &a4, 4);
    return 1;
  }
  struct in6_addr a6;
  if (inet_pton(AF_INET6, norm, &a6) == 1) {
    static const uint8_t v4mapped[12] = { 0,0,0,0, 0,0,0,0, 0,0,0xff,0xff };
    if (memcmp(&a6, v4mapped, 12) == 0) {
      *fam_out = AF_INET;
      memset(ip_out, 0, 16);
      memcpy(ip_out, ((const uint8_t *)&a6) + 12, 4);
      return 1;
    }
    *fam_out = AF_INET6;
    memcpy(ip_out, &a6, 16);
    return 1;
  }
  return 0;
}

static int find_or_alloc_row_locked(const char *norm, uint64_t t) {
  int empty_idx = -1;
  int oldest_idle = -1;
  uint64_t oldest_idle_t = UINT64_MAX;
  int oldest_any = 0;
  uint64_t oldest_any_t = UINT64_MAX;

  for (int i = 0; i < CONNS_HOSTS; i++) {
    if (g_rows[i].used && strcmp(g_rows[i].host, norm) == 0) {
      return i;
    }
    if (!g_rows[i].used) {
      if (empty_idx < 0) empty_idx = i;
      continue;
    }
    uint64_t lt = atomic_load_explicit(&g_rows[i].last, memory_order_relaxed);
    if (g_rows[i].active == 0 && lt < oldest_idle_t) {
      oldest_idle_t = lt;
      oldest_idle = i;
    }
    if (lt < oldest_any_t) {
      oldest_any_t = lt;
      oldest_any = i;
    }
  }

  int pick = (empty_idx >= 0) ? empty_idx : (oldest_idle >= 0 ? oldest_idle : oldest_any);
  /* Detach any active slot still pointing to an evicted row. */
  if (g_rows[pick].used) {
    for (int s = 0; s < CONNS_ACTIVE; s++) {
      if (g_act[s].used && atomic_load_explicit(&g_act[s].h, memory_order_relaxed) == pick) {
        atomic_store_explicit(&g_act[s].h, -1, memory_order_release);
      }
    }
  }
  memset(&g_rows[pick], 0, sizeof(g_rows[pick]));
  g_rows[pick].used = 1;
  snprintf(g_rows[pick].host, sizeof(g_rows[pick].host), "%s", norm);
  atomic_store_explicit(&g_rows[pick].up, 0, memory_order_relaxed);
  atomic_store_explicit(&g_rows[pick].down, 0, memory_order_relaxed);
  atomic_store_explicit(&g_rows[pick].last, t, memory_order_relaxed);
  return pick;
}

void conns_reset_session(void) {
  conns_init();
  mutex_lock(&g_mx);
  memset(g_rows, 0, sizeof(g_rows));
  for (int i = 0; i < CONNS_ACTIVE; i++) {
    g_act[i].used = 0;
    g_act[i].route = CONN_DIRECT;
    atomic_store_explicit(&g_act[i].h, -1, memory_order_release);
  }
  mutex_unlock(&g_mx);
}

void conns_reset(void) {
  conns_init();
  mutex_lock(&g_mx);
  memset(g_rows, 0, sizeof(g_rows));
  for (int i = 0; i < CONNS_ACTIVE; i++) {
    g_act[i].used = 0;
    g_act[i].route = CONN_DIRECT;
    atomic_store_explicit(&g_act[i].h, -1, memory_order_release);
  }
  memset(g_block, 0, sizeof(g_block));
  memset(g_detour, 0, sizeof(g_detour));
  memset(g_detour_excl, 0, sizeof(g_detour_excl));
  memset(g_only, 0, sizeof(g_only));
  atomic_store_explicit(&g_block_count, 0, memory_order_release);
  atomic_store_explicit(&g_detour_count, 0, memory_order_release);
  atomic_store_explicit(&g_only_on, 0, memory_order_release);
  mutex_unlock(&g_mx);
}

int conns_open(const char *host, int route) {
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return -1;
  uint64_t t = now_ms();

  mutex_lock(&g_mx);
  int slot = -1;
  for (int i = 0; i < CONNS_ACTIVE; i++) {
    if (!g_act[i].used) { slot = i; break; }
  }
  int h = find_or_alloc_row_locked(norm, t);
  g_rows[h].total++;
  g_rows[h].route = route;
  atomic_store_explicit(&g_rows[h].last, t, memory_order_relaxed);
  if (slot >= 0) {
    g_rows[h].active++;
    g_act[slot].used = 1;
    g_act[slot].route = route;
    atomic_store_explicit(&g_act[slot].h, h, memory_order_release);
  }
  mutex_unlock(&g_mx);
  return slot;
}

void conns_name(int slot, const char *host) {
  if (slot < 0 || slot >= CONNS_ACTIVE || !host || !host[0]) return;
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return;
  uint64_t t = now_ms();

  mutex_lock(&g_mx);
  if (g_act[slot].used) {
    int old_h = atomic_load_explicit(&g_act[slot].h, memory_order_relaxed);
    if (old_h >= 0 && old_h < CONNS_HOSTS && g_rows[old_h].used &&
        strcmp(g_rows[old_h].host, norm) == 0) {
      atomic_store_explicit(&g_rows[old_h].last, t, memory_order_relaxed);
      mutex_unlock(&g_mx);
      return;
    }
    if (old_h >= 0 && old_h < CONNS_HOSTS && g_rows[old_h].used) {
      if (g_rows[old_h].active > 0) g_rows[old_h].active--;
      if (g_rows[old_h].total > 0) g_rows[old_h].total--;
      /* Reclaim transient IP-literal row when SNI reveals its real domain and
       * nothing else used that bare IP row. */
      if (g_rows[old_h].active == 0 && g_rows[old_h].total == 0 &&
          atomic_load_explicit(&g_rows[old_h].up, memory_order_relaxed) == 0 &&
          atomic_load_explicit(&g_rows[old_h].down, memory_order_relaxed) == 0) {
        g_rows[old_h].used = 0;
      }
    }
    int new_h = find_or_alloc_row_locked(norm, t);
    g_rows[new_h].active++;
    g_rows[new_h].total++;
    g_rows[new_h].route = g_act[slot].route;
    atomic_store_explicit(&g_rows[new_h].last, t, memory_order_relaxed);
    atomic_store_explicit(&g_act[slot].h, new_h, memory_order_release);
  }
  mutex_unlock(&g_mx);
}

void conns_route(int slot, int route) {
  if (slot < 0 || slot >= CONNS_ACTIVE) return;
  conns_init();
  mutex_lock(&g_mx);
  if (g_act[slot].used) {
    g_act[slot].route = route;
    int h = atomic_load_explicit(&g_act[slot].h, memory_order_relaxed);
    if (h >= 0 && h < CONNS_HOSTS && g_rows[h].used) {
      g_rows[h].route = route;
    }
  }
  mutex_unlock(&g_mx);
}

void conns_bytes(int slot, uint64_t up, uint64_t down) {
  if (slot < 0 || slot >= CONNS_ACTIVE || (up == 0 && down == 0)) return;
  int h = atomic_load_explicit(&g_act[slot].h, memory_order_acquire);
  if (h < 0 || h >= CONNS_HOSTS) return;
  if (up > 0)   atomic_fetch_add_explicit(&g_rows[h].up, up, memory_order_relaxed);
  if (down > 0) atomic_fetch_add_explicit(&g_rows[h].down, down, memory_order_relaxed);
  atomic_store_explicit(&g_rows[h].last, now_ms(), memory_order_relaxed);
}

static inline uint64_t conns_age_ms(uint64_t now, uint64_t prev) {
  return now >= prev ? (now - prev) : 0;
}

void conns_udp_note(const char *host, uint64_t up, uint64_t down) {
  if (!host || !host[0]) return;
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return;
  uint64_t t = now_ms();
  mutex_lock(&g_mx);
  int h = find_or_alloc_row_locked(norm, t);
  if (up > 0 && down == 0 && g_rows[h].total == 0) {
    g_rows[h].total = 1;
  } else if (up > 0 && conns_age_ms(t, atomic_load_explicit(&g_rows[h].last, memory_order_relaxed)) >= 10000) {
    g_rows[h].total++;
  }
  if (g_rows[h].active == 0) g_rows[h].route = CONN_UDP;
  if (up > 0)   atomic_fetch_add_explicit(&g_rows[h].up, up, memory_order_relaxed);
  if (down > 0) atomic_fetch_add_explicit(&g_rows[h].down, down, memory_order_relaxed);
  atomic_store_explicit(&g_rows[h].last, t, memory_order_relaxed);
  mutex_unlock(&g_mx);
}

void conns_err(const char *host, const char *what) {
  if (!host || !host[0]) return;
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return;
  uint64_t t = now_ms();
  mutex_lock(&g_mx);
  int h = find_or_alloc_row_locked(norm, t);
  snprintf(g_rows[h].err, sizeof(g_rows[h].err), "%s", what ? what : "");
  atomic_store_explicit(&g_rows[h].last, t, memory_order_relaxed);
  mutex_unlock(&g_mx);
}

void conns_close(int slot) {
  if (slot < 0 || slot >= CONNS_ACTIVE) return;
  conns_init();
  uint64_t t = now_ms();
  mutex_lock(&g_mx);
  if (g_act[slot].used) {
    int h = atomic_load_explicit(&g_act[slot].h, memory_order_relaxed);
    if (h >= 0 && h < CONNS_HOSTS && g_rows[h].used) {
      if (g_rows[h].active > 0) g_rows[h].active--;
      atomic_store_explicit(&g_rows[h].last, t, memory_order_relaxed);
    }
    atomic_store_explicit(&g_act[slot].h, -1, memory_order_release);
    g_act[slot].used = 0;
  }
  mutex_unlock(&g_mx);
}

/* ── Block list ─────────────────────────────────────────────────────────── */

int conns_block_add(const char *domain) {
  conns_init();
  char norm[256];
  norm_host(domain, norm, sizeof(norm));
  int dummy_fam = 0; uint8_t dummy_ip[16];
  if (!valid_domain_norm(norm) && !parse_host_ip(norm, &dummy_fam, dummy_ip)) return -1;

  int rc = -1;
  mutex_lock(&g_mx);
  int free_i = -1;
  for (int i = 0; i < CONNS_BLOCK; i++) {
    if (g_block[i][0] && strcmp(g_block[i], norm) == 0) {
      mutex_unlock(&g_mx);
      return 0;
    }
    if (!g_block[i][0] && free_i < 0) free_i = i;
  }
  if (free_i >= 0) {
    snprintf(g_block[free_i], sizeof(g_block[free_i]), "%s", norm);
    atomic_fetch_add_explicit(&g_block_count, 1, memory_order_release);
    rc = 0;
  }
  mutex_unlock(&g_mx);
  return rc;
}

int conns_block_remove(const char *domain) {
  conns_init();
  char norm[256];
  norm_host(domain, norm, sizeof(norm));
  if (!norm[0]) return -1;
  int removed = 0;
  mutex_lock(&g_mx);
  for (int i = 0; i < CONNS_BLOCK; i++) {
    if (g_block[i][0] && (strcmp(g_block[i], norm) == 0 || domain_matches(norm, g_block[i]))) {
      g_block[i][0] = 0;
      removed++;
    }
  }
  if (removed > 0) {
    int prev = atomic_load_explicit(&g_block_count, memory_order_relaxed);
    atomic_store_explicit(&g_block_count, prev > removed ? prev - removed : 0, memory_order_release);
  }
  mutex_unlock(&g_mx);
  return 0;
}

void conns_block_clear(void) {
  conns_init();
  mutex_lock(&g_mx);
  memset(g_block, 0, sizeof(g_block));
  atomic_store_explicit(&g_block_count, 0, memory_order_release);
  mutex_unlock(&g_mx);
}

int conns_has_blocks(void) {
  return atomic_load_explicit(&g_block_count, memory_order_acquire) > 0;
}

static int blocked_locked(const char *norm) {
  for (int i = 0; i < CONNS_BLOCK; i++) {
    if (g_block[i][0] && domain_matches(norm, g_block[i])) return 1;
  }
  return 0;
}

int conns_blocked(const char *host) {
  if (!conns_has_blocks() || !host || !host[0]) return 0;
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return 0;
  mutex_lock(&g_mx);
  int r = blocked_locked(norm);
  mutex_unlock(&g_mx);
  return r;
}

/* ── Selective Detour list (`DETOUR` / `TOR`) ───────────────────────────── */

int conns_detour_add(const char *entry) {
  conns_init();
  char norm[256];
  norm_host(entry, norm, sizeof(norm));
  if (!norm[0]) return -1;

  detour_rule parsed;
  memset(&parsed, 0, sizeof(parsed));
  int cr = parse_cidr_rule(norm, &parsed);
  if (cr < 0) return -1;
  if (cr == 0) {
    if (!valid_domain_norm(norm)) return -1;
    parsed.used = 1;
    parsed.fam = 0;
    snprintf(parsed.dom, sizeof(parsed.dom), "%s", norm);
  }

  int rc = -1;
  mutex_lock(&g_mx);
  /* Clear any explicit user exclusion covered by this newly added domain. */
  if (parsed.fam == 0) {
    for (int i = 0; i < CONNS_DETOUR; i++) {
      if (g_detour_excl[i][0] &&
          (strcmp(g_detour_excl[i], parsed.dom) == 0 || domain_matches(g_detour_excl[i], parsed.dom))) {
        g_detour_excl[i][0] = 0;
      }
    }
  }
  int free_i = -1;
  for (int i = 0; i < CONNS_DETOUR; i++) {
    if (g_detour[i].used) {
      if (g_detour[i].fam == parsed.fam && strcmp(g_detour[i].dom, parsed.dom) == 0) {
        mutex_unlock(&g_mx);
        return 0;
      }
    } else if (free_i < 0) {
      free_i = i;
    }
  }
  if (free_i >= 0) {
    g_detour[free_i] = parsed;
    atomic_fetch_add_explicit(&g_detour_count, 1, memory_order_release);
    rc = 0;
  }
  mutex_unlock(&g_mx);
  return rc;
}

int conns_detour_autolearn(const char *entry) {
  conns_init();
  char norm[256];
  norm_host(entry, norm, sizeof(norm));
  if (!norm[0]) return -1;

  detour_rule parsed;
  memset(&parsed, 0, sizeof(parsed));
  int cr = parse_cidr_rule(norm, &parsed);
  if (cr < 0) return -1;
  if (cr == 0) {
    if (!valid_domain_norm(norm)) return -1;
    parsed.used = 1;
    parsed.fam = 0;
    snprintf(parsed.dom, sizeof(parsed.dom), "%s", norm);
  }

  int rc = -1;
  mutex_lock(&g_mx);
  if (parsed.fam == 0) {
    for (int i = 0; i < CONNS_DETOUR; i++) {
      if (g_detour_excl[i][0] &&
          (strcmp(g_detour_excl[i], parsed.dom) == 0 || domain_matches(parsed.dom, g_detour_excl[i]))) {
        mutex_unlock(&g_mx);
        return 0;
      }
    }
  }
  int free_i = -1;
  for (int i = 0; i < CONNS_DETOUR; i++) {
    if (g_detour[i].used) {
      if (g_detour[i].fam == parsed.fam && strcmp(g_detour[i].dom, parsed.dom) == 0) {
        mutex_unlock(&g_mx);
        return 0;
      }
    } else if (free_i < 0) {
      free_i = i;
    }
  }
  if (free_i >= 0) {
    g_detour[free_i] = parsed;
    atomic_fetch_add_explicit(&g_detour_count, 1, memory_order_release);
    rc = 0;
  }
  mutex_unlock(&g_mx);
  return rc;
}

int conns_detour_remove(const char *entry) {
  conns_init();
  char norm[256];
  norm_host(entry, norm, sizeof(norm));
  if (!norm[0]) return -1;

  detour_rule parsed;
  memset(&parsed, 0, sizeof(parsed));
  int cr = parse_cidr_rule(norm, &parsed);

  mutex_lock(&g_mx);
  int removed = 0;
  int parent_still_matches = 0;
  for (int i = 0; i < CONNS_DETOUR; i++) {
    if (!g_detour[i].used) continue;
    if (cr == 1 && g_detour[i].fam == parsed.fam && strcmp(g_detour[i].dom, parsed.dom) == 0) {
      g_detour[i].used = 0;
      removed++;
    } else if (cr == 0 && g_detour[i].fam == 0) {
      if (strcmp(g_detour[i].dom, norm) == 0) {
        g_detour[i].used = 0;
        removed++;
      } else if (domain_matches(norm, g_detour[i].dom)) {
        parent_still_matches = 1;
      }
    }
  }
  if (removed > 0) {
    int prev = atomic_load_explicit(&g_detour_count, memory_order_relaxed);
    atomic_store_explicit(&g_detour_count, prev > removed ? prev - removed : 0, memory_order_release);
  }
  /* When a subdomain like `platform.openai.com` is turned OFF by the user while
   * parent `openai.com` remains in the built-in sanctions pack, record an
   * explicit exclusion so `conns_detour("platform.openai.com")` returns 0! */
  if (cr == 0 && parent_still_matches && valid_domain_norm(norm)) {
    int exists = 0, free_e = -1;
    for (int i = 0; i < CONNS_DETOUR; i++) {
      if (g_detour_excl[i][0] && strcmp(g_detour_excl[i], norm) == 0) { exists = 1; break; }
      if (!g_detour_excl[i][0] && free_e < 0) free_e = i;
    }
    if (!exists && free_e >= 0) {
      snprintf(g_detour_excl[free_e], sizeof(g_detour_excl[free_e]), "%s", norm);
    }
  }
  mutex_unlock(&g_mx);
  return 0;
}

void conns_detour_clear(void) {
  conns_init();
  mutex_lock(&g_mx);
  memset(g_detour, 0, sizeof(g_detour));
  memset(g_detour_excl, 0, sizeof(g_detour_excl));
  atomic_store_explicit(&g_detour_count, 0, memory_order_release);
  mutex_unlock(&g_mx);
}

int conns_has_detour(void) {
  return atomic_load_explicit(&g_detour_count, memory_order_acquire) > 0;
}

int conns_detour_count(void) {
  return atomic_load_explicit(&g_detour_count, memory_order_acquire);
}

static int detour_locked(const char *norm, int fam, const uint8_t ip[16]) {
  if (fam == 0) {
    for (int i = 0; i < CONNS_DETOUR; i++) {
      if (g_detour_excl[i][0] && domain_matches(norm, g_detour_excl[i])) return 0;
    }
  }
  for (int i = 0; i < CONNS_DETOUR; i++) {
    if (!g_detour[i].used) continue;
    if (fam == 0 && g_detour[i].fam == 0) {
      if (domain_matches(norm, g_detour[i].dom)) return 1;
    } else if (fam != 0 && g_detour[i].fam == fam) {
      if (prefix_eq(ip, g_detour[i].net, g_detour[i].bits)) return 1;
    }
  }
  return 0;
}

int conns_detour(const char *host) {
  if (!conns_has_detour() || !host || !host[0]) return 0;
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return 0;
  int fam = 0;
  uint8_t ip[16];
  (void)parse_host_ip(norm, &fam, ip);
  mutex_lock(&g_mx);
  int r = detour_locked(norm, fam, ip);
  mutex_unlock(&g_mx);
  return r;
}

int conns_detour_explicit_domain(const char *host) {
  if (!conns_has_detour() || !host || !host[0]) return 0;
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return 0;
  int fam = 0;
  uint8_t ip[16];
  if (parse_host_ip(norm, &fam, ip)) return 0;
  mutex_lock(&g_mx);
  int r = detour_locked(norm, 0, ip);
  mutex_unlock(&g_mx);
  return r;
}

int conns_load_detour_file(const char *path) {
  if (!path || !path[0]) return -1;
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  char line[512];
  int added = 0;
  while (fgets(line, sizeof(line), f)) {
    char *hash = strchr(line, '#');
    if (hash) *hash = 0;
    char *p = line;
    while (*p) {
      while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',') p++;
      if (!*p) break;
      char *tok = p;
      while (*p && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n' && *p != ',') p++;
      char saved = *p;
      *p = 0;
      if (conns_detour_add(tok) == 0) added++;
      *p = saved;
    }
  }
  fclose(f);
  return added;
}

/* ── Only Listed Domains (`ONLY` / `ONLY-MODE`) ─────────────────────────── */

int conns_only_add(const char *domain) {
  conns_init();
  char norm[256];
  norm_host(domain, norm, sizeof(norm));
  if (!valid_domain_norm(norm)) return -1;
  int rc = -1;
  mutex_lock(&g_mx);
  int free_i = -1;
  for (int i = 0; i < CONNS_ONLY; i++) {
    if (g_only[i][0] && strcmp(g_only[i], norm) == 0) {
      mutex_unlock(&g_mx);
      return 0;
    }
    if (!g_only[i][0] && free_i < 0) free_i = i;
  }
  if (free_i >= 0) {
    snprintf(g_only[free_i], sizeof(g_only[free_i]), "%s", norm);
    rc = 0;
  }
  mutex_unlock(&g_mx);
  return rc;
}

int conns_only_remove(const char *domain) {
  conns_init();
  char norm[256];
  norm_host(domain, norm, sizeof(norm));
  if (!norm[0]) return -1;
  mutex_lock(&g_mx);
  for (int i = 0; i < CONNS_ONLY; i++) {
    if (g_only[i][0] && (strcmp(g_only[i], norm) == 0 || domain_matches(norm, g_only[i]))) {
      g_only[i][0] = 0;
    }
  }
  mutex_unlock(&g_mx);
  return 0;
}

void conns_only_clear(void) {
  conns_init();
  mutex_lock(&g_mx);
  memset(g_only, 0, sizeof(g_only));
  mutex_unlock(&g_mx);
}

void conns_only_mode(int on) {
  conns_init();
  atomic_store_explicit(&g_only_on, on ? 1 : 0, memory_order_release);
}

int conns_only_mode_on(void) {
  return atomic_load_explicit(&g_only_on, memory_order_acquire);
}

static int only_locked(const char *norm) {
  for (int i = 0; i < CONNS_ONLY; i++) {
    if (g_only[i][0] && domain_matches(norm, g_only[i])) return 1;
  }
  return 0;
}

int conns_only_listed(const char *host) {
  if (!host || !host[0]) return 0;
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return 0;
  mutex_lock(&g_mx);
  int r = only_locked(norm);
  mutex_unlock(&g_mx);
  return r;
}

int conns_only_skip(const char *host) {
  if (!conns_only_mode_on()) return 0;
  if (!host || !host[0]) return 0;
  conns_init();
  char norm[256];
  norm_host(host, norm, sizeof(norm));
  if (!norm[0]) return 0;
  int fam = 0;
  uint8_t ip[16];
  /* Never skip an IP literal before TLS SNI / HTTP Host has been inspected! */
  if (parse_host_ip(norm, &fam, ip)) return 0;
  mutex_lock(&g_mx);
  int listed = only_locked(norm);
  mutex_unlock(&g_mx);
  return listed ? 0 : 1;
}

/* ── `CONNS` JSON snapshot emission ─────────────────────────────────────── */

static const char *route_str(int route) {
  switch (route) {
    case CONN_TECHNIQUE: return "desync";
    case CONN_SERVER:    return "server";
    case CONN_DETOUR:    return "detour";
    case CONN_UDP:       return "udp";
    default:             return "direct";
  }
}

static void json_escape(const char *in, char *out, size_t cap) {
  if (!out || cap == 0) return;
  size_t k = 0;
  for (size_t i = 0; in && in[i] && k + 2 < cap; i++) {
    unsigned char c = (unsigned char)in[i];
    if (c == '"' || c == '\\') {
      if (k + 3 >= cap) break;
      out[k++] = '\\';
      out[k++] = (char)c;
    } else if (c >= 0x20 && c < 0x7f) {
      out[k++] = (char)c;
    }
  }
  out[k] = 0;
}

typedef struct {
  char     host[256];
  int      active;
  uint64_t total;
  uint64_t up;
  uint64_t down;
  uint64_t age;
  int      route;
  int      blocked;
  int      detour;
  int      only;
  char     err[32];
} emit_snap;

void conns_emit(void (*out)(const char *line)) {
  if (!out) return;
  conns_init();
  emit_snap *snaps = (emit_snap *)calloc(CONNS_HOSTS, sizeof(emit_snap));
  if (!snaps) return;

  uint64_t t = now_ms();
  int n = 0;
  int only_mode = conns_only_mode_on();
  int detour_n  = conns_detour_count();
  int block_n   = atomic_load_explicit(&g_block_count, memory_order_acquire);

  mutex_lock(&g_mx);
  for (int i = 0; i < CONNS_HOSTS; i++) {
    if (!g_rows[i].used || !g_rows[i].host[0]) continue;
    emit_snap *s = &snaps[n++];
    snprintf(s->host, sizeof(s->host), "%s", g_rows[i].host);
    s->active = g_rows[i].active;
    s->total  = g_rows[i].total;
    s->up     = atomic_load_explicit(&g_rows[i].up, memory_order_relaxed);
    s->down   = atomic_load_explicit(&g_rows[i].down, memory_order_relaxed);
    uint64_t lt = atomic_load_explicit(&g_rows[i].last, memory_order_relaxed);
    s->age    = conns_age_ms(t, lt);
    s->route  = g_rows[i].route;
    snprintf(s->err, sizeof(s->err), "%s", g_rows[i].err);
    int fam = 0; uint8_t ip[16];
    (void)parse_host_ip(s->host, &fam, ip);
    s->blocked = blocked_locked(s->host);
    s->detour  = detour_locked(s->host, fam, ip);
    s->only    = (fam == 0) ? only_locked(s->host) : 0;
  }
  mutex_unlock(&g_mx);

  /* Sort active connections first, then most-recently active (`age` ascending),
   * so the UI receives a ready-to-render top-N list with zero extra sorting! */
  for (int i = 1; i < n; i++) {
    emit_snap cur = snaps[i];
    int j = i - 1;
    while (j >= 0) {
      int cur_act = cur.active > 0;
      int j_act   = snaps[j].active > 0;
      int swap = (cur_act > j_act) || (cur_act == j_act && cur.age < snaps[j].age);
      if (!swap) break;
      snaps[j + 1] = snaps[j];
      j--;
    }
    snaps[j + 1] = cur;
  }

  char line[1024];
  char h_esc[300], e_esc[80];
  for (int i = 0; i < n; i++) {
    json_escape(snaps[i].host, h_esc, sizeof(h_esc));
    json_escape(snaps[i].err, e_esc, sizeof(e_esc));
    snprintf(line, sizeof(line),
             "{\"type\":\"conn\",\"host\":\"%s\",\"active\":%d,\"conns\":%llu,"
             "\"up\":%llu,\"down\":%llu,\"last_ms\":%llu,\"route\":\"%s\","
             "\"blocked\":%s,\"detour\":%s,\"only\":%s,\"err\":\"%s\"}\n",
             h_esc,
             snaps[i].active,
             (unsigned long long)snaps[i].total,
             (unsigned long long)snaps[i].up,
             (unsigned long long)snaps[i].down,
             (unsigned long long)snaps[i].age,
             route_str(snaps[i].route),
             snaps[i].blocked ? "true" : "false",
             snaps[i].detour ? "true" : "false",
             snaps[i].only ? "true" : "false",
             e_esc);
    out(line);
  }
  snprintf(line, sizeof(line),
           "{\"type\":\"conns_end\",\"n\":%d,\"only_mode\":%s,\"detour_rules\":%d,\"block_rules\":%d}\n",
           n, only_mode ? "true" : "false", detour_n, block_n);
  out(line);
  free(snaps);
}
