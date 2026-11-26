#ifndef SHROUDLY_FAKE_H
#define SHROUDLY_FAKE_H

#include "platform.h"
#include "proto.h"

/* Phase SH-04 (ByeByeDPI / hufrea/byedpi zero-root userspace TCP fake decoy):
 *
 * On Linux & unrooted Android, pages gifted to a TCP socket via
 * `mmap(MAP_PRIVATE|MAP_ANONYMOUS)` + `vmsplice(SPLICE_F_GIFT)` + `splice()`
 * are referenced zero-copy (`skb_frag_t`) in the kernel's `sk_write_queue`.
 *
 * 1. We build a realistic decoy in `pages` (real ClientHello / HTTP request
 *    with SNI/Host rewritten to `fake_sni`, Random & KeyShare randomized, and
 *    SessionID watermarked via `^ SHROUDLY_DECOY_SID_XOR`).
 * 2. We lower `IP_TTL` / `IPV6_UNICAST_HOPS` (e.g. TTL 4..6; plus optional
 *    RFC 2385 `TCP_MD5SIG` if compiled into the kernel) and `splice()` the
 *    decoy onto the wire. The ISP's DPI middlebox (2..4 hops away) inspects
 *    the benign SNI at `seq=1` and whitelists the flow, while the packet
 *    expires before reaching the origin server.
 * 3. Once `TCP_INFO.tcpi_notsent_bytes == 0`, we overwrite `pages` in-place
 *    with `real` and restore `TTL = 64`. When the kernel retransmits `seq=1`,
 *    it reads the updated physical page — delivering 100% genuine `real` bytes!
 * 4. Belt-and-braces safety: if a nearby CDN edge is closer than `ttl` hops,
 *    `tls_server_hello_sid_mismatch()` detects the echoed `SHROUDLY_DECOY_SID_XOR`
 *    SessionID in `read_reply()` / `BlockCheck` and immediately rejects that
 *    leg before a single byte ever reaches the client app.
 */
#if defined(__linux__)
#define SHROUDLY_HAS_FAKE 1
#endif

/* 1 when this build supports zero-copy userspace TCP decoys. */
int  fake_available(void);

/* Configure target decoy SNI (NULL/empty -> "www.wikipedia.org"; supports
 * byedpi wildcards `?` letter, `#` digit, `*` alnum) and default TTL (2..12). */
void fake_configure(const char *sni, int default_ttl);
/* Synchronous JNI send scope on this thread only; always pair begin/end. TTL 0 means Auto. */
void fake_thread_override_begin(const char *sni, int default_ttl);
void fake_thread_override_end(void);

/* Test hook: allow TTL-only decoys on 127.0.0.1 loopback sockets (default 0). */
void fake_set_allow_loopback_for_test(int allow);

#define FAKE_TLS_TEMPLATE_MAX 2048

/* Populate `dst[0..n-1]` with a JA3-preserving decoy derived from `real[0..n-1]`.
 * Returns 1 on success, 0 if no meaningful decoy can be constructed. */
int  fake_build_decoy_preview(uint8_t *dst, const uint8_t *real, int n,
                              const proto_info *pi, const char *sni_override);

/* LN-05 (Twiddle-style native Conscrypt ClientHello template capture & dynamic
 * SNI rewriter): register a genuine ClientHello record captured on loopback
 * from the host OS TLS stack (Android Conscrypt / BoringSSL). Pass NULL or 0
 * to clear. Returns 0 on success, -1 if `ch` is not a well-formed ClientHello
 * record containing a `server_name` (0x0000) extension. */
int  fake_set_tls_template(const uint8_t *ch, int ch_len);
int  fake_set_tls_template_hex(const char *hex);
int  fake_get_tls_template_len(void);

/* Build a standalone variable-length TLS ClientHello decoy from the registered
 * device template, substituting an arbitrary-length `sni_override` (or
 * configured `--fake-sni`) and recomputing all 5 nested TLS length fields
 * (Record, Handshake 24-bit, Extensions total, server_name ext, server_name_list,
 * and host_name), plus fresh Random, watermarked SessionID (^ 0x5A), fresh
 * KeyShare bytes, and ECH -> RFC 7685 Padding neutralization.
 * Returns total record length (> 0) on success, or 0 if unset / `out_cap` too small. */
int  fake_build_from_template(uint8_t *out, int out_cap, const char *sni_override);

/* LN-31 transaction APIs. The cover occupies the SAME TCP sequence range as
 * the original, not an extra prefix. Its rejection remains network-dependent. */
int fake_build_deception_preview(uint8_t *dst, const uint8_t *real, int n, const proto_info *pi);
int fake_send_prepared(sock_t s, int family, const uint8_t *decoy, const uint8_t *real,
                       int n, int ttl, int use_md5, uint64_t generation,
                       const int *cuts, int ncuts, int segment_cap);

/* ── learned decoy TTL (`FIX-17`) ─────────────────────────────────────────
 * Without root there is no way to measure the hop distance to a server (that
 * needs the SYN-ACK, which only the raw backends see), so the decoy TTL is a
 * blind constant. The decoy echo guard is a free oracle instead: a ServerHello
 * that echoes the XOR-watermarked SessionID proves the decoy reached the
 * server, i.e. the TTL was too high for that destination. This table remembers
 * one small, self-expiring TTL per destination and hands the effective value to
 * fake_send_first(). Keys are IPv4 addresses in network byte order; the table
 * is bounded and never leaves the process. */

#define FAKE_TTL_CAP        256
#define FAKE_TTL_TTL_MS     (30 * 60 * 1000)  /* a learned TTL is forgotten after 30 min */
#define FAKE_TTL_MIN        2
#define FAKE_TTL_MAX        12

/* One step down, floored at FAKE_TTL_MIN. Pure, so it is unit-tested. */
int  fake_ttl_after_leak(int ttl);
/* Current-generation convenience API; live reply paths use the explicit generation below. */
void fake_note_decoy_leak_socket(sock_t s, int strategy_ttl);
/* Positive strategy_ttl explicitly overrides the session default; 0 inherits it
 * (or 5 if unset). Clamp to safety bounds, then lower for learned destination TTL.
 * The leak recorder must receive the same strategy_ttl input as the send path. */
int  fake_effective_ttl(sock_t s, int strategy_ttl);
/* Reset advances the generation and clears the active-network table.
 * Explicit-generation operations reject stale work. Effective TTL returns 0
 * for a stale generation: callers must decline the fake, not set socket TTL 0.
 * Unqualified helpers below are for explicit current-table/test callers. */
void fake_ttl_learn_reset(void);
uint64_t fake_ttl_generation(void);
void fake_ttl_learn_put_generation(uint32_t ip, int ttl, uint64_t now, uint64_t generation);
int fake_ttl_learn_get_generation(uint32_t ip, uint64_t now, uint64_t generation);
int fake_effective_ttl_generation(sock_t s, int strategy_ttl, uint64_t generation);
void fake_note_decoy_leak_socket_generation(sock_t s, int strategy_ttl, uint64_t generation);
void fake_ttl_learn_put(uint32_t ip_be, int ttl, uint64_t now_ms);
int  fake_ttl_learn_get(uint32_t ip_be, uint64_t now_ms);  /* 0 = unknown/expired */
int  fake_ttl_learn_count(void);                            /* entries currently held */
/* Proactive Auto-TTL hop calibration cache (LN-23): records a rootless
 * IP_RECVERR/SYN-calibrated safe decoy TTL for ip_be under `generation`.
 * Enforces the learned safety ceiling against nearby servers AND supplies a
 * hop-calibrated default when neither DSL ttl= nor --fake-ttl was forced. */
void fake_autottl_put_generation(uint32_t ip_be, int calibrated_ttl, uint64_t now_ms, uint64_t generation);
int  fake_autottl_get_generation(uint32_t ip_be, uint64_t now_ms, uint64_t generation);

/* Send bytes [0,n) of `real` as a low-TTL zero-copy decoy, then swap the
 * physical page to `real` for TCP retransmission. Returns `n` on success or
 * -1 if unsupported / declined (caller falls back cleanly). */
int  fake_send_first(sock_t s, int family, const uint8_t *real, int n,
                     const proto_info *pi, int ttl, int use_md5, uint64_t generation);

#endif
