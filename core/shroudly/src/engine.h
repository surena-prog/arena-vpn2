#ifndef SHROUDLY_ENGINE_H
#define SHROUDLY_ENGINE_H

#include "platform.h"

#include <stdint.h>
#include <stdio.h>
#include "strategy.h"
#include "learnmem.h"

typedef struct {
  char     listen_addr[64];   /* default 127.0.0.1 */
  int      listen_port;       /* SOCKS5 listen port, default 10800 */
  int      use_doh;           /* resolve names via DoH */
  char     doh_host[128];     /* e.g. cloudflare-dns.com */
  char     doh_ip[64];        /* bootstrap IP, e.g. 1.1.1.1 */
  int      auto_probe;        /* pick a working strategy per host automatically */
  int      prefer_ipv6;
  /* --ipv4-only: never look an address up as IPv6 nor connect over it, for
   * a network whose IPv6 is broken or throttled (the user's choice, #59). */
  int      ipv4_only;
  /* --drop-quic: datagrams to UDP port 443 (QUIC) are dropped by the relay,
   * so apps use TCP, which the techniques get through (#59). */
  int      drop_quic;
  /* --raw-local (tests): search for techniques for streams that are not TLS
   * or HTTP on this computer and its network too, which is never done
   * otherwise (no filter sits there). */
  int      raw_local;
  strategy strat;             /* active strategy (used when auto_probe is off,
                                 and as the first candidate when it is on) */
  /* SOCKS5 username/password (RFC 1929), from --auth-file. Empty: no
   * authentication, and SOCKS4 is taken as well. Set: every connection must
   * be SOCKS5 and give exactly these. */
  char     auth_user[256];
  char     auth_pass[256];
  /* --fake-net: address ranges that stand in for names and are no real
   * destination (a tunnel's own map of names to made-up addresses). A
   * CONNECT to one is refused at once and a datagram to one is dropped, so a
   * stand-in address that outlived its mapping fails fast instead of waiting
   * out a connect timeout. */
#define ENGINE_FAKE_NET_MAX 8
  struct { int fam; uint8_t addr[16]; int bits; } fake_net[ENGINE_FAKE_NET_MAX];
  int      fake_net_n;
  /* --watch: domains the app wants to hear about. A connection to one of them
   * or to a name under it is told as {"type":"seen","host":...}, once per
   * name every ENGINE_WATCH_EVERY_MS; nothing about the connection changes.
   * The desktop app watches the domain of Discord's voice servers, and takes
   * a connection to a voice server's own name (not the other names there)
   * for a call starting, in a browser or in the app, whose sound then goes
   * over UDP, which only the Advanced mode can do anything for. */
#define ENGINE_WATCH_MAX      8
#define ENGINE_WATCH_EVERY_MS (10 * 60 * 1000)
  char     watch[ENGINE_WATCH_MAX][128];
  int      watch_n;
  /* Phase SH-03 (zapret2-grade unrooted Android capabilities): */
  int      udp_desync;        /* --udp-desync: low-TTL UDP decoys for STUN/Discord/DTLS/QUIC */
  int      udp_fake_ttl;      /* --udp-fake-ttl <1..8>, default 3 */
  int      udp_fake_repeats;  /* --udp-fake-repeats <1..6>, default 2 */
  int      smart_quic;        /* --smart-quic: drop UDP/443 only for destinations that blackhole QUIC */
  int      bypass_ir;         /* --bypass-ir: direct untouched relay + ISP DNS for .ir & domestic hosts */
#define ENGINE_DIRECT_MAX 32
  char     direct_domains[ENGINE_DIRECT_MAX][128];
  int      direct_n;
  /* Phase SH-04 (ByeByeDPI / hufrea/byedpi zero-root userspace upgrades): */
  char     fake_sni[128];     /* --fake-sni <domain>: decoy SNI for vmsplice+splice OP_FAKE */
  int      fake_ttl;          /* --fake-ttl <2..12>: fallback for TCP decoys without explicit DSL ttl= */
  /* Smart Wi-Fi Modem Guard (Home CPE router NAT & TTL=1 FastPath shield): */
  int      min_ttl;           /* --min-ttl <1..8>: floor for low-TTL sends (2 on Wi-Fi so TTL=1 never dies on 192.168.1.1) */
  int      router_safe;       /* --router-safe: gentler ladder leg/conntrack ceiling for home Wi-Fi modems */
  /* Phase LN-02 + LN-17 (Hybrid Smart Selective Detour + Live Domain Control): */
  char     detour_host[64];   /* --detour-socks <host:port>: local SOCKS5 helper (WARP/Geph5/VLESS) */
  int      detour_port;       /* 0 = disabled */
  char     detour_user[128];  /* --detour-auth <user:pass> (optional) */
  char     detour_pass[128];
  int      detour_blackhole;  /* --detour-blackhole: auto-detour when direct TCP SYN blackholes */
  /* --cut-noreply-ms <ms>: how long a request may stay unanswered before the
   * connection is reported as cut (see engine_effective_cut_noreply_ms). 0
   * keeps the default, so every existing caller means what it meant before. */
  int      cut_noreply_ms;
} engine_config;

/* The no-answer cut threshold actually used, from what a host asked for. The
 * default is 10 s; a filter that swallows a SYN and resets it later can be told
 * apart sooner on a network where that has been measured, but never sooner than
 * 1.5 s (below the stall threshold the report would not say which cut fired)
 * and never later than 30 s (an unanswered connection is dead long before). */
#define ENGINE_CUT_NOREPLY_DEFAULT_MS 10000
#define ENGINE_CUT_NOREPLY_MIN_MS      1500
#define ENGINE_CUT_NOREPLY_MAX_MS     30000
int  engine_effective_cut_noreply_ms(int requested);

/* Add the ranges in spec ("198.18.0.0/15", or several joined by commas;
 * IPv4 or IPv6, a bare address is one host) to cfg's fake_net. 0, or -1 when
 * one does not parse or there are more than ENGINE_FAKE_NET_MAX in all. */
int  engine_add_fake_net(engine_config *cfg, const char *spec);

/* Add a domain to watch (see watch above): lower-cased, a trailing dot
 * dropped. 0, or -1 when it is not a plain domain name or there are more
 * than ENGINE_WATCH_MAX. */
int  engine_add_watch(engine_config *cfg, const char *domain);

/* Add one or more comma-separated domains/suffixes (e.g. ".ir,shaparak.ir")
 * to cfg's direct domestic bypass list. 0 on success, -1 when full/invalid. */
int  engine_add_direct(engine_config *cfg, const char *spec);

/* Read "user:pass" (one line; a trailing newline is ignored) from path into
 * cfg. Each part 1..255 bytes. 0 on success, -1 when the file cannot be read
 * or does not hold that. */
int  engine_load_auth(engine_config *cfg, const char *path);

/* Parse "host:port" (e.g. "127.0.0.1:28443") into cfg's selective detour helper.
 * Enables `detour_blackhole = 1` by default when a valid port is parsed. */
int  engine_parse_detour_socks(engine_config *cfg, const char *spec);

/* Parse "user:pass" into cfg's selective detour SOCKS5 credentials. */
int  engine_parse_detour_auth(engine_config *cfg, const char *spec);

/* Update or disable (`port <= 0`) the live selective detour SOCKS5 endpoint at
 * runtime without restarting the engine or dropping TUN sockets. */
int  engine_set_detour_socks(const char *host, int port,
                             const char *user, const char *pass,
                             int detour_blackhole);

/* Emit the live per-domain connection table (`CONNS`) via `engine_printf`. */
void engine_emit_conns(void);

/* Kick open connections for `domain` whose route != `keep_route` (`keep_route < 0`
 * closes all routes, e.g. on `BLOCK`) and clear stale ND state for `domain`. */
void engine_on_rule_change(const char *domain, int keep_route);

typedef struct {
  _Atomic uint64_t conns_total;
  _Atomic uint64_t conns_active;
  _Atomic uint64_t bytes_up;
  _Atomic uint64_t bytes_down;
  _Atomic uint64_t desync_applied;
  _Atomic uint64_t tls_seen;
  _Atomic uint64_t http_seen;
  _Atomic uint64_t probe_success;
  _Atomic uint64_t probe_fail;
  _Atomic uint64_t udp_desync_applied;
  _Atomic uint64_t domestic_bypassed;
  _Atomic uint64_t kernel_stalls;
  _Atomic uint64_t forged_rsts;
  _Atomic uint64_t remote_rst_shortcircuits;
  _Atomic uint64_t half_open_throttled;
  _Atomic uint64_t detour_routed;
  _Atomic uint64_t user_blocked;
} engine_stats;

/* Lifecycle calls are serialized by the caller (JNI enforces this).
 * start copies cfg into one engine-owned slot and is refused while any old
 * engine worker or async probe remains. Config has no borrowed pointers.
 * stop only
 * requests cancellation and stops accepting (also used by signal handlers).
 * drain must run in normal thread context: shutdown owned sockets, then wait.
 * A false drain result does NOT release ownership or permit a new session. */
int  engine_start(const engine_config *cfg);
void engine_stop(void);
int  engine_drain(int timeout_ms);
int  engine_has_workers(void);
unsigned engine_worker_count(void); /* diagnostic snapshot, not admission */
void engine_set_router_safe(int router_safe);
int  engine_is_router_safe(void);
/* A technique an earlier run learned for host, age milliseconds ago (see engine.c). */
int  engine_restore(const char *host, const char *technique, uint64_t age);
/* The same, learned on the network named by `scope` (see engine_set_net_scope);
 * NULL or an invalid token stores it unscoped, as engine_restore() does. */
int  engine_restore_scoped(const char *host, const char *technique, uint64_t age,
                           const char *scope);
/* The network this engine's connections leave on, as 16 hex characters the app
 * derives (NetworkCacheStore). What is learned here is then used here, and
 * every other network falls back to the unscoped entries; NULL, "" or anything
 * that is not hex means "unknown", the unscoped memory, which is what the
 * engine used before it had scopes (see learnmem.h). */
void engine_set_net_scope(const char *scope);

/* Immutable provenance for work that may outlive a NET transition. */
typedef struct { char scope[LM_SCOPE_MAX]; unsigned generation; uint64_t ttl_generation; } engine_net_context;
engine_net_context engine_network_snapshot(void);
int engine_network_is_current(const engine_net_context *ctx);
/* 1 only when learned in the captured generation; 0 for stale work. */
int engine_learn_context(const engine_net_context *ctx, const char *host, int preset);

int  engine_is_running(void);
const engine_stats *engine_get_stats(void);

/* Emit a one-line JSON stats record (consumed by the UI), see engine_printf. */
void engine_emit_stats(void);

/* ── where the JSON lines go ─────────────────────────────────────────────
 * The program writes them to its stdout. The Android app runs the engine
 * inside its own process instead (engine_main with a pipe), where stdout
 * goes nowhere. */

/* The stream for every line from now on; NULL is stdout. */
void engine_set_output(FILE *out);
/* From now on every line is dropped: the run that owned the stream has
 * ended and its stream is about to be closed. Lines from connections of that
 * run still finishing must not reach a closed stream. engine_set_output()
 * turns output back on. */
void engine_output_off(void);
/* One whole JSON line (fmt ends in "\n"), written in one go and flushed, so
 * lines from different threads never mix. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((format(printf, 1, 2)))
#endif
void engine_printf(const char *fmt, ...);

/* ── the whole run ───────────────────────────────────────────────────────
 * What the shroudly-core program does (main.c): read the options, start the
 * SOCKS port, print the ready line, then obey the commands read from `in`
 * (STATS, PROBE, LEARN, STOP) until STOP or the end of `in`, and print the
 * stopped line. Events go to `out`. Returns the program's exit code.
 *
 * embedded: inside another program's process (the Android app, on a thread
 * of its own) rather than as a program of its own. Then no signal handlers
 * are installed, nothing ends the process, every option starts from its
 * default (an earlier run in the same process leaves nothing behind), and
 * the function returns 0 only after workers drain. A drain timeout returns 4;
 * engine_has_workers()/probe_is_busy() continue to block a new run until exit.
 * Only one control-loop invocation at a time (enforced by the JNI wrapper). */
int engine_main(int argc, char **argv, FILE *in, FILE *out, int embedded);

#endif
