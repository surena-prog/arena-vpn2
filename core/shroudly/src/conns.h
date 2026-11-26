#ifndef SHROUDLY_CONNS_H
#define SHROUDLY_CONNS_H

/* Live per-domain connection table + user routing rules (LN-17 + LN-02).
 *
 * Adapted and hardened from MIT shroudly-core `conns.{h,c}` for Arena-Aether:
 *   - Lock-free atomic `conns_bytes` on the hot `relay()` path with zero C11
 *     data races (`_Atomic int` slot->row index + `_Atomic uint64_t` timestamp).
 *   - Once-per-process mutex initialization (`conns_init`) safe across embedded
 *     Android JNI stop/start cycles in the same `:vpn` process.
 *   - Per-domain `BLOCK` list, selective `DETOUR` list (supporting both domain
 *     suffixes AND IPv4/IPv6 CIDR blocks + explicit exclusion overrides for the
 *     built-in sanctions pack), and off-by-default `ONLY-MODE` (`ONLY` list).
 */

#include <stddef.h>
#include <stdint.h>

#define CONNS_HOSTS   256   /* distinct domains remembered at once (LRU evicted) */
#define CONNS_ACTIVE 1024   /* live TCP connection slots tracked simultaneously  */
#define CONNS_BLOCK   512   /* domains in the user block list                    */
#define CONNS_DETOUR  512   /* domains or IPv4/IPv6 CIDRs in the detour list     */
#define CONNS_ONLY    512   /* domains in the "Only Listed Domains" list         */

/* How a connection went out (shown in `CONNS` JSON `route`). */
#define CONN_DIRECT     0   /* untouched direct socket (domestic / plain / only-skip) */
#define CONN_TECHNIQUE  1   /* direct socket with Shroudly DPI desync / ladder        */
#define CONN_SERVER     2   /* full-tunnel upstream chain (`--upstream` / chained)    */
#define CONN_DETOUR     3   /* selective detour helper (`--detour-socks`: WARP/Geph5/VLESS) */
#define CONN_UDP        4   /* UDP association flow (QUIC / STUN / voice / gaming)    */
#define CONN_TOR        CONN_DETOUR /* upstream CLI alias compatibility               */

/* Initialize internal mutexes once per process. Safe to call repeatedly. */
void conns_init(void);

/* Reset everything (rows, active slots, block/detour/only rules, only-mode).
 * Called before parsing CLI flags in a fresh `engine_main` run. */
void conns_reset(void);

/* Reset only live/recent connection rows & active slots while keeping configured
 * `BLOCK`, `DETOUR`, and `ONLY` rules intact (called on `engine_start`). */
void conns_reset_session(void);

/* Record a newly opened TCP connection; returns slot `0..CONNS_ACTIVE-1` or `-1`. */
int  conns_open(const char *host, int route);

/* Update the domain name of `slot` once TLS SNI or HTTP Host (`pi.host`) is read
 * (crucial on Android `TUN_VPN` where `rq.host` arrives as a literal IP). */
void conns_name(int slot, const char *host);

/* Update the route classification (`CONN_*`) of `slot`. */
void conns_route(int slot, int route);

/* Hot-path lock-free byte accounting for `slot`. */
void conns_bytes(int slot, uint64_t up, uint64_t down);

/* Record a UDP datagram flow & byte delta under `CONN_UDP`. */
void conns_udp_note(const char *host, uint64_t up, uint64_t down);

/* Record a short human-readable failure tag (`"blocked"`, `"unreachable"`,
 * `"reset"`, `"detour_failed"`, ...) on `host`'s row; `""` clears it on success. */
void conns_err(const char *host, const char *what);

/* Release `slot` when its TCP connection worker exits. */
void conns_close(int slot);

/* Emit all non-empty rows as `{"type":"conn",...}\n` followed by
 * `{"type":"conns_end","n":...,"only_mode":...,"detour_rules":...,"block_rules":...}\n`. */
void conns_emit(void (*out)(const char *line));

/* ── User per-domain Block list (`BLOCK` / `UNBLOCK` / `BLOCK-CLEAR`) ── */
int  conns_block_add(const char *domain);
int  conns_block_remove(const char *domain);
void conns_block_clear(void);
int  conns_blocked(const char *host);
int  conns_has_blocks(void);

/* ── Selective Detour list (`DETOUR`/`TOR`, `UNDETOUR`/`UNTOR`, `DETOUR-CLEAR`) ──
 * Accepts domain suffixes (`chatgpt.com`, `.openai.com`) OR IPv4/IPv6 addresses
 * and CIDRs (`149.154.160.0/20`, `2001:67c:4e8::/48`).
 * Also tracks explicit user exclusions (`conns_detour_exclude`) so removing a
 * built-in sanctioned domain at runtime overrides any broader parent rule! */
int  conns_detour_add(const char *entry);
/* Auto-learn a runtime-detected SYN-blackholed host/IP into `g_detour` while
 * strictly honoring explicit user `UNDETOUR` exclusions (`g_detour_excl`). */
int  conns_detour_autolearn(const char *entry);
int  conns_detour_remove(const char *entry);
void conns_detour_clear(void);
int  conns_detour(const char *host);
int  conns_detour_explicit_domain(const char *host);
int  conns_has_detour(void);
int  conns_detour_count(void);
/* Bulk-load newline/comma-separated detour entries from `path` (`#` comments ignored).
 * Returns number of entries added, or `-1` if `path` could not be opened. */
int  conns_load_detour_file(const char *path);

/* Upstream source-level aliases */
#define conns_tor_add    conns_detour_add
#define conns_tor_remove conns_detour_remove
#define conns_tor_clear  conns_detour_clear
#define conns_tor        conns_detour

/* ── "Only Listed Domains" mode (`ONLY`, `UNONLY`, `ONLY-CLEAR`, `ONLY-MODE`) ── */
int  conns_only_add(const char *domain);
int  conns_only_remove(const char *domain);
void conns_only_clear(void);
void conns_only_mode(int on);
int  conns_only_mode_on(void);
int  conns_only_listed(const char *host);
/* Returns 1 when `ONLY-MODE` is ON and `host` is NOT in the `ONLY` list
 * (meaning Shroudly should relay `host` untouched as `CONN_DIRECT`). */
int  conns_only_skip(const char *host);

#endif
