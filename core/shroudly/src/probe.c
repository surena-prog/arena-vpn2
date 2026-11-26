#include "probe.h"

/* Comfortably inside the app's engine-liveness window while giving 5-host
 * cellular sweeps enough budget across diverse OOB/TLSRec/Split families. */
#define PROBE_BUDGET_MS      22000
#define BLOCKCHECK_BUDGET_MS 35000
#include "platform.h"
#include "proto.h"
#include "desync.h"
#include "fake.h"
#include "doh.h"
#include <stdatomic.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>

static _Atomic int g_probe_cancel = 0;
static _Atomic int g_blockcheck_busy = 0;

void probe_cancel_reset(void) {
  atomic_store_explicit(&g_probe_cancel, 0, memory_order_release);
}

void probe_request_cancel(void) {
  atomic_store_explicit(&g_probe_cancel, 1, memory_order_release);
}

static int probe_is_cancelled(void) {
  return atomic_load_explicit(&g_probe_cancel, memory_order_acquire) != 0;
}

int probe_is_busy(void) { return atomic_load(&g_blockcheck_busy) != 0; }

void probe_wait_idle(int max_ms) {
  uint64_t deadline = now_ms() + (uint64_t)(max_ms > 0 ? max_ms : 0);
  while (atomic_load_explicit(&g_blockcheck_busy, memory_order_acquire) != 0 &&
         now_ms() < deadline) {
    sleep_ms(15);
  }
}

/* Build a realistic TLS 1.2/1.3 ClientHello for `host` with SNI, ALPN (h2 +
 * http/1.1), X25519 supported_groups, signature_algorithms, and TLS 1.3
 * supported_versions so real CDNs answer with ServerHello rather than
 * handshake_failure alerts. */
static int build_clienthello(uint8_t *b, const char *host) {
  int hl = (int)strlen(host);
  if (hl <= 0 || hl > 200) return -1;
  int p = 0;
  int rec = p; p += 5;
  int hs = p;
  b[p++] = 0x01;                 /* ClientHello */
  int hslen = p; p += 3;
  b[p++] = 0x03; b[p++] = 0x03;  /* legacy_version TLS 1.2 */
  uint64_t seed = now_ms();
  for (int i = 0; i < 32; i++) b[p++] = (uint8_t)((seed >> (i & 7)) ^ (uint64_t)(i * 37 + 19));
  /* 32-byte legacy_session_id so TLS 1.3 ServerHello echo & decoy-leak check
   * (`tls_server_hello_sid_mismatch`) work during PROBE / BLOCKCHECK too! */
  b[p++] = 32;
  for (int i = 0; i < 32; i++) b[p++] = (uint8_t)(((seed >> ((i * 3) & 15)) + (uint64_t)(i * 53 + 0x29)) & 0xffu);
  /* Cipher suites (TLS 1.3 + ECDHE TLS 1.2) */
  b[p++] = 0x00; b[p++] = 0x0c;
  b[p++]=0x13;b[p++]=0x01; b[p++]=0x13;b[p++]=0x02; b[p++]=0x13;b[p++]=0x03;
  b[p++]=0xc0;b[p++]=0x2b; b[p++]=0xc0;b[p++]=0x2f; b[p++]=0xcc;b[p++]=0xa9;
  b[p++] = 0x01; b[p++] = 0x00;  /* compression: null */
  int ext = p; p += 2;
  /* 0x0000 server_name (SNI) */
  b[p++]=0x00; b[p++]=0x00;
  int snilen = 2 + 1 + 2 + hl;
  b[p++]=(uint8_t)((snilen>>8)&0xff); b[p++]=(uint8_t)(snilen&0xff);
  b[p++]=(uint8_t)(((hl+3)>>8)&0xff); b[p++]=(uint8_t)((hl+3)&0xff);
  b[p++]=0x00;
  b[p++]=(uint8_t)((hl>>8)&0xff); b[p++]=(uint8_t)(hl&0xff);
  memcpy(b + p, host, (size_t)hl); p += hl;
  /* 0x000a supported_groups: x25519 (0x001d), secp256r1 (0x0017) */
  b[p++]=0x00;b[p++]=0x0a; b[p++]=0x00;b[p++]=0x06; b[p++]=0x00;b[p++]=0x04;
  b[p++]=0x00;b[p++]=0x1d; b[p++]=0x00;b[p++]=0x17;
  /* 0x000d signature_algorithms */
  b[p++]=0x00;b[p++]=0x0d; b[p++]=0x00;b[p++]=0x08; b[p++]=0x00;b[p++]=0x06;
  b[p++]=0x04;b[p++]=0x03; b[p++]=0x08;b[p++]=0x04; b[p++]=0x04;b[p++]=0x01;
  /* 0x0010 ALPN: h2, http/1.1 */
  b[p++]=0x00;b[p++]=0x10; b[p++]=0x00;b[p++]=0x0e; b[p++]=0x00;b[p++]=0x0c;
  b[p++]=0x02; b[p++]='h'; b[p++]='2';
  b[p++]=0x08; memcpy(b+p, "http/1.1", 8); p += 8;
  /* 0x002b supported_versions: TLS 1.3 (0x0304), TLS 1.2 (0x0303) */
  b[p++]=0x00;b[p++]=0x2b; b[p++]=0x00;b[p++]=0x05; b[p++]=0x04;
  b[p++]=0x03;b[p++]=0x04; b[p++]=0x03;b[p++]=0x03;
  /* 0x0033 key_share: dummy 32-byte x25519 public key so TLS 1.3 servers send ServerHello/HRR */
  b[p++]=0x00;b[p++]=0x33; b[p++]=0x00;b[p++]=0x26; b[p++]=0x00;b[p++]=0x24;
  b[p++]=0x00;b[p++]=0x1d; b[p++]=0x00;b[p++]=0x20;
  for (int i = 0; i < 32; i++) b[p++] = (uint8_t)(0x41 + i);

  int extend = p;
  b[ext] = (uint8_t)(((extend - ext - 2) >> 8) & 0xff);
  b[ext + 1] = (uint8_t)((extend - ext - 2) & 0xff);
  int hsend = p;
  int hlen = hsend - hs - 4;
  b[hslen] = (uint8_t)((hlen >> 16) & 0xff);
  b[hslen + 1] = (uint8_t)((hlen >> 8) & 0xff);
  b[hslen + 2] = (uint8_t)(hlen & 0xff);
  int reclen = hsend - rec - 5;
  b[rec] = 0x16; b[rec + 1] = 0x03; b[rec + 2] = 0x01;
  b[rec + 3] = (uint8_t)((reclen >> 8) & 0xff);
  b[rec + 4] = (uint8_t)(reclen & 0xff);
  return hsend;
}

static int resolve_probe_addr_cfg(const char *host, const engine_config *cfg,
                                  struct sockaddr_storage *sa, socklen_t *sl) {
  int use_doh = cfg ? cfg->use_doh : 0;
  int want6 = cfg && cfg->prefer_ipv6 && !cfg->ipv4_only;
  if (use_doh) {
    if (want6 && doh_resolve(host, 443, 1, sa, sl) == 0) return 0;
    if (doh_resolve(host, 443, 0, sa, sl) == 0) return 0;
    if (!want6 && cfg && !cfg->ipv4_only && doh_resolve(host, 443, 1, sa, sl) == 0) return 0;
  }
  if (doh_strict()) return -1; /* a failed configured resolver is not permission for OS DNS */
  struct addrinfo h, *r = NULL;
  memset(&h, 0, sizeof(h));
  h.ai_family = (cfg && cfg->ipv4_only) ? AF_INET : AF_UNSPEC;
  h.ai_socktype = SOCK_STREAM;
  if (plat_getaddrinfo(host, "443", &h, &r) != 0 || !r) return -1;
  const struct addrinfo *chosen = r;
  if (want6) {
    for (const struct addrinfo *it = r; it; it = it->ai_next) {
      if (it->ai_family == AF_INET6) { chosen = it; break; }
    }
  }
  memcpy(sa, chosen->ai_addr, chosen->ai_addrlen);
  *sl = (socklen_t)chosen->ai_addrlen;
  freeaddrinfo(r);
  return 0;
}

#if defined(__GNUC__) || defined(__clang__)
__attribute__((unused))
#endif
static int resolve_probe_addr(const char *host, int use_doh,
                              struct sockaddr_storage *sa, socklen_t *sl) {
  engine_config cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.use_doh = use_doh;
  cfg.ipv4_only = 1;
  return resolve_probe_addr_cfg(host, &cfg, sa, sl);
}

/* BlockCheck connects to the resolved address, so reject non-public destinations
 * after resolution as well as validating names in the Android caller. This also
 * prevents DNS rebinding into the device or LAN. Unknown address families fail closed. */
static int blockcheck_public_addr(const struct sockaddr_storage *sa) {
  if (sa->ss_family == AF_INET) {
    uint32_t ip = ntohl(((const struct sockaddr_in *)sa)->sin_addr.s_addr);
    unsigned a = ip >> 24, b = (ip >> 16) & 255, c = (ip >> 8) & 255;
    if (a == 0 || a == 10 || a == 127 || a >= 224) return 0;
    if (a == 100 && b >= 64 && b <= 127) return 0;
    if (a == 169 && b == 254) return 0;
    if (a == 172 && b >= 16 && b <= 31) return 0;
    if (a == 192 && (b == 168 || b == 0 || (b == 2))) return 0;
    if (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100))) return 0;
    if (a == 203 && b == 0 && c == 113) return 0;
    return 1;
  }
  if (sa->ss_family == AF_INET6) {
    const uint8_t *b = ((const struct sockaddr_in6 *)sa)->sin6_addr.s6_addr;
    /* Strict global unicast 2000::/3 only; reject unspecified, loopback, ULA, link-local, multicast. */
    if ((b[0] & 0xe0u) != 0x20u) return 0;
    /* Reject documentation 2001:db8::/32, benchmarking 2001:2::/48, 6to4/Teredo bogons, & Iran TIC poison 2001:4188:2:600::/64 */
    if (b[0] == 0x20 && b[1] == 0x01) {
      if (b[2] == 0x0d && b[3] == 0xb8) return 0;
      if (b[2] == 0x00 && b[3] == 0x02 && b[4] == 0x00 && b[5] == 0x00) return 0;
      if (b[2] == 0x00 && b[3] == 0x00) return 0; /* Teredo 2001::/32 */
      if (b[2] == 0x41 && b[3] == 0x88 && b[4] == 0x00 && b[5] == 0x02 &&
          b[6] == 0x06 && b[7] == 0x00) return 0;
    }
    return 1;
  }
  return 0;
}

static int is_valid_server_hello(const uint8_t *r, int n) {
  /* Require a genuine TLS Handshake record (0x16 0x03 0x00..0x04) starting a
   * ServerHello (handshake message type 0x02 at byte 5). Never treat DPI-forged
   * or protocol-error TLS Alerts (0x15) as a successful bypass! */
  if (n < 6) return 0;
  if (r[0] != 0x16 || r[1] != 0x03 || r[2] > 0x04) return 0;
  int rlen = (r[3] << 8) | r[4];
  if (rlen <= 0 || rlen > 16384 + 2048) return 0;
  return r[5] == 0x02;
}

/* RFC 8446 §4.1.3 HelloRetryRequest SHA-256("HelloRetryRequest") random sentinel. */
static int is_hello_retry_request(const uint8_t *r, int n) {
  static const uint8_t HRR_RANDOM[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
    0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
    0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
  };
  /* Record header (5) + Handshake header (4: type=0x02 + 24-bit len) + version (2) + random (32) = 43 */
  if (n < 43 || !is_valid_server_hello(r, n)) return 0;
  return memcmp(r + 11, HRR_RANDOM, 32) == 0;
}

/* Verifies that a server's TLS Flight-1 did NOT stall mid-handshake (`kernel_stall` / multi-packet
 * Certificate blackhole on stateful DPI such as MCI):
 * - Once >= 2048 bytes of valid TLS records starting with `ServerHello` arrive across 2+ TCP MSS
 *   segments without a TLS Alert, multi-segment delivery is proven (`return 1`).
 * - Below 2048 bytes, accept ONLY when every received TLS record is complete (no mid-record
 *   packet-drop truncation) AND either:
 *     (a) the flight includes a complete post-ServerHello TLS 1.3 encrypted flight (`0x17`) or
 *         TLS 1.2 post-ServerHello handshake record (`Certificate` / `ServerHelloDone`), OR
 *     (b) `ServerHello` is an RFC 8446 `HelloRetryRequest` (which legitimately ends Flight-1
 *         without a Certificate record). */
static int tls_server_flight_verified(const uint8_t *r, int n) {
  if (!is_valid_server_hello(r, n)) return 0;
  int sh_rlen = (r[3] << 8) | r[4];
  int sh_end = 5 + sh_rlen;
  if (n < sh_end) return 0; /* Even the ServerHello record itself was truncated mid-stream! */

  /* Check if ServerHello packed a second handshake message (e.g. TLS 1.2 Certificate 0x0b)
   * inside the exact same first 0x16 record. */
  int hs_len = (r[6] << 16) | (r[7] << 8) | r[8];
  int has_post_sh_payload = (9 + hs_len < sh_end);
  int hrr = is_hello_retry_request(r, n);

  int pos = sh_end;
  while (pos < n) {
    if (pos + 5 > n) {
      /* Truncated 5-byte TLS record header: accept only if >= 2048B already arrived cleanly. */
      return n >= 2048 && has_post_sh_payload;
    }
    uint8_t ctype = r[pos];
    uint8_t maj = r[pos + 1];
    uint8_t minv = r[pos + 2];
    int rec_len = (r[pos + 3] << 8) | r[pos + 4];
    if (maj != 0x03 || minv > 0x04 || rec_len <= 0 || rec_len > 16384 + 2048) return 0;
    if (ctype == 0x15) return 0; /* TLS Alert (e.g. DPI or handshake rejection) is never a win */
    if (ctype != 0x14 && ctype != 0x16 && ctype != 0x17) return 0;

    if (pos + 5 + rec_len > n) {
      /* Mid-record cut: if < 2048B total, packet #2 of Certificate was dropped by DPI! */
      return (ctype == 0x17 || ctype == 0x16) && n >= 2048;
    }
    if (ctype == 0x17 || ctype == 0x16) {
      has_post_sh_payload = 1;
    }
    pos += 5 + rec_len;
  }

  return has_post_sh_payload || hrr;
}

static void calibrate_probe_autottl(const engine_net_context *ctx,
                                    const struct sockaddr_storage *sa,
                                    socklen_t sl,
                                    uint64_t deadline) {
  if (!ctx || !sa || sa->ss_family != AF_INET || !blockcheck_public_addr(sa)) return;
  uint64_t cur = now_ms();
  if (cur >= deadline || probe_is_cancelled() || !engine_network_is_current(ctx)) return;
  uint32_t ip_be = ((const struct sockaddr_in *)sa)->sin_addr.s_addr;
  if (fake_autottl_get_generation(ip_be, cur, ctx->ttl_generation) > 0) return;
  uint64_t rem = deadline - cur;
  if (rem < 120) return;
  int budget = rem / 6 > 180 ? 180 : (int)(rem / 6);
  if (budget < 80) budget = 80;
  int ttl = sock_probe_path_ttl((const struct sockaddr *)sa, (int)sl, budget);
  if (ttl >= FAKE_TTL_MIN && !probe_is_cancelled() && engine_network_is_current(ctx)) {
    fake_autottl_put_generation(ip_be, ttl, now_ms(), ctx->ttl_generation);
  }
}

static int test_strategy_addr(const engine_net_context *ctx, const char *host, const struct sockaddr_storage *sa, socklen_t sl,
                              const strategy *st, int conn_ms, int read_ms, int *rtt_out) {
  uint64_t t0 = now_ms();
  sock_t s = socket(sa->ss_family, SOCK_STREAM, IPPROTO_TCP);
  if (s == SOCK_INVALID) return 0;
  int want_mss = strategy_desired_mss(st);
  if (want_mss > 0) (void)sock_set_maxseg(s, want_mss);
  if (sock_connect_timeout(s, (const struct sockaddr *)sa, (int)sl, conn_ms) != 0) {
    sock_close(s);
    return 0;
  }
  sock_set_nodelay(s, 1);

  uint8_t ch[640];
  int chlen = build_clienthello(ch, host);
  if (chlen < 0) { sock_close(s); return 0; }
  proto_info pi;
  proto_inspect(ch, (size_t)chlen, &pi);

  int send_rc = st
    ? desync_send_first(s, sa->ss_family, ch, chlen, (int)sizeof(ch), &pi, st, NULL, ctx->ttl_generation)
    : sock_send_all(s, ch, (size_t)chlen, 0);
  if (send_rc != 0) { sock_close(s); return 0; }

  int ok = 0;
  uint8_t r[3072];
  int got = 0;
  uint64_t rdead = now_ms() + (uint64_t)read_ms;
  while (got < (int)sizeof(r)) {
    if (got >= 96 && tls_server_flight_verified(r, got)) break;
    uint64_t now = now_ms();
    if (now >= rdead) break;
    /* Before ServerHello arrives, wait up to `read_ms`; once ServerHello header is in hand
     * (`got >= 96`), allow up to 320ms per TCP segment for the server's Certificate flight
     * so mid-handshake stateful freezes (`kernel_stall`) fail fast without slowing healthy CDNs. */
    int wait_slice = got < 96 ? (int)(rdead - now) : 320;
    if (wait_slice > (int)(rdead - now)) wait_slice = (int)(rdead - now);
    if (wait_slice <= 0 || sock_wait_readable(s, wait_slice) != 1) break;
    int n = recv(s, (char *)r + got, (int)sizeof(r) - got, 0);
    if (n <= 0) break;
    got += n;
  }
  if (tls_server_flight_verified(r, got) && !tls_server_hello_sid_mismatch(&pi, r, got)) {
    ok = 1;
    if (rtt_out) *rtt_out = (int)(now_ms() - t0);
  }
  sock_close(s);
  return ok;
}

static int dns_is_censored(const char *host) {
  if (doh_strict()) return 0; /* diagnostic skipped; false means not detected, not proven clean */
  struct addrinfo hints, *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  if (plat_getaddrinfo(host, "443", &hints, &res) != 0 || !res) {
    if (res) freeaddrinfo(res);
    return 0;
  }
  struct sockaddr_storage sa;
  memset(&sa, 0, sizeof(sa));
  memcpy(&sa, res->ai_addr, res->ai_addrlen);
  freeaddrinfo(res);
  return doh_addr_is_block(&sa);
}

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

int probe_host(const char *host_in, const engine_config *cfg) {
  engine_net_context ctx = engine_network_snapshot();
  char hbuf[256];
  json_host(hbuf, sizeof(hbuf), host_in);
  const char *host = host_in;
  const char *dnsb = dns_is_censored(host) ? "true" : "false";

  struct sockaddr_storage sa;
  socklen_t sl = 0;
  if (resolve_probe_addr_cfg(host, cfg, &sa, &sl) != 0) {
    engine_printf("{\"type\":\"probe\",\"scope\":\"%s\",\"host\":\"%s\",\"ok\":false,\"blocked\":true,"
                  "\"suggest\":\"advanced\",\"dns_blocked\":%s}\n", ctx.scope, hbuf, dnsb);
    return -1;
  }

  int rtt = 0;
  if (test_strategy_addr(&ctx, host, &sa, sl, NULL, 3000, 2500, &rtt)) {
    if (probe_is_cancelled() || !engine_network_is_current(&ctx)) return -1;
    engine_printf("{\"type\":\"probe\",\"scope\":\"%s\",\"host\":\"%s\",\"ok\":true,\"strategy\":\"none\","
                  "\"rtt_ms\":%d,\"blocked\":false,\"dns_blocked\":%s}\n", ctx.scope, hbuf, rtt, dnsb);
    return -2;
  }

  int n = strategy_preset_count();
  uint64_t deadline = now_ms() + PROBE_BUDGET_MS;
  calibrate_probe_autottl(&ctx, &sa, sl, deadline);
  for (int i = 0; i < n; i++) {
    if (probe_is_cancelled() || !engine_network_is_current(&ctx) || now_ms() >= deadline) {
      engine_printf("{\"type\":\"probe\",\"scope\":\"%s\",\"host\":\"%s\",\"ok\":false,\"blocked\":true,"
                    "\"suggest\":\"advanced\",\"partial\":true,\"tried\":%d,\"dns_blocked\":%s}\n",
                    ctx.scope, hbuf, i, dnsb);
      return -1;
    }
    if (cfg->router_safe && i > 0) sleep_ms(18);
    const strategy *st = strategy_preset(i);
    if (test_strategy_addr(&ctx, host, &sa, sl, st, 2500, 2200, &rtt)) {
      if (probe_is_cancelled() || !engine_learn_context(&ctx, host, i)) return -1;
      engine_printf("{\"type\":\"probe\",\"scope\":\"%s\",\"host\":\"%s\",\"strategy\":\"%s\",\"ok\":true,"
                    "\"rtt_ms\":%d,\"blocked\":true,\"dns_blocked\":%s}\n", ctx.scope, hbuf, st->name, rtt, dnsb);
      return i;
    }
  }

  engine_printf("{\"type\":\"probe\",\"scope\":\"%s\",\"host\":\"%s\",\"ok\":false,\"blocked\":true,"
                "\"suggest\":\"advanced\",\"dns_blocked\":%s}\n", ctx.scope, hbuf, dnsb);
  return -1;
}

int probe_blockcheck(const char *hosts_csv, const engine_config *cfg) {
  engine_net_context ctx = engine_network_snapshot();
  return probe_blockcheck_scoped(hosts_csv, cfg, &ctx);
}

static int blockcheck_aborted(const engine_net_context *ctx) {
  return probe_is_cancelled() || !engine_network_is_current(ctx);
}

static int blockcheck_current(const engine_net_context *ctx, uint64_t deadline) {
  return !blockcheck_aborted(ctx) && now_ms() < deadline;
}

int probe_blockcheck_scoped(const char *hosts_csv, const engine_config *cfg,
                            const engine_net_context *ctx) {
  return probe_blockcheck_scoped_id(hosts_csv, cfg, ctx, 0, now_ms() + BLOCKCHECK_BUDGET_MS);
}

int probe_blockcheck_scoped_id(const char *hosts_csv, const engine_config *cfg,
                            const engine_net_context *ctx, uint64_t request_id, uint64_t global_deadline) {
  static const char *DEFAULT_HOSTS = "www.youtube.com,www.instagram.com,discord.com,cloudflare.com";
  const char *src = (hosts_csv && *hosts_csv) ? hosts_csv : DEFAULT_HOSTS;

  char copy[1024];
  strncpy(copy, src, sizeof(copy) - 1);
  copy[sizeof(copy) - 1] = 0;

  char hosts[8][256];
  int nhosts = 0;
  char *p = copy;
  while (*p && nhosts < 8) {
    while (*p == ',' || isspace((unsigned char)*p)) p++;
    if (!*p) break;
    char *start = p;
    while (*p && *p != ',' && !isspace((unsigned char)*p)) p++;
    size_t len = (size_t)(p - start);
    if (len > 0 && len < sizeof(hosts[0])) {
      memcpy(hosts[nhosts], start, len);
      hosts[nhosts][len] = 0;
      nhosts++;
    }
    if (*p) p++;
  }
  if (nhosts == 0) return -1;

  /* Representative family-diverse preset order via strategy_ladder_order so
   * BlockCheck tests pure MCI OOB (`oob-mci`, `multioob-merge`, `oob-sni`),
   * `tlsrec-midsld`, `multi-tlsrec`, `hshdr-tlsver2`, `fake-split`,
   * `split-midsld`, `disoob-tlsrec`, and `disorder-tlsrec`. */
  const int np = strategy_preset_count();
  int ladder[STRATEGY_MAX_PRESETS];
  int nladder = strategy_ladder_order(ladder, STRATEGY_MAX_PRESETS, 0);
  if (nladder <= 0 || nladder > np) {
    for (int i = 0; i < np; i++) ladder[i] = i;
    nladder = np;
  }
  const int max_try = nladder < 12 ? nladder : 12;
  int wins[STRATEGY_MAX_PRESETS];
  memset(wins, 0, sizeof(wins));
  int plain_wins = 0;
  int opened = 0;
  int last_good_preset = -1;

  uint64_t t_start = now_ms();


  engine_printf("{\"type\":\"blockcheck\",\"id\":%llu,\"scope\":\"%s\",\"stage\":\"start\",\"total\":%d}\n", (unsigned long long)request_id, ctx->scope, nhosts);

  for (int h = 0; h < nhosts; h++) {
    if (!blockcheck_current(ctx, global_deadline)) break;
    char hbuf[256];
    json_host(hbuf, sizeof(hbuf), hosts[h]);
    int dns_blk = dns_is_censored(hosts[h]);
    struct sockaddr_storage sa;
    socklen_t sl = 0;
    if (!blockcheck_current(ctx, global_deadline)) break;
    int resolved = resolve_probe_addr_cfg(hosts[h], cfg, &sa, &sl);
    if (!blockcheck_current(ctx, global_deadline)) break;
    if (resolved != 0 || !blockcheck_public_addr(&sa)) {
      engine_printf("{\"type\":\"blockcheck\",\"id\":%llu,\"scope\":\"%s\",\"stage\":\"host\",\"index\":%d,\"total\":%d,"
                    "\"host\":\"%s\",\"ok\":false,\"strategy\":\"\",\"rtt_ms\":0,\"dns_blocked\":%s}\n",
                    (unsigned long long)request_id, ctx->scope, h + 1, nhosts, hbuf, dns_blk ? "true" : "false");
      continue;
    }

    int rtt = 0;
    /* Fast baseline check first (1100ms): if unfiltered on this ISP, don't waste time. */
    if (blockcheck_current(ctx, global_deadline) && test_strategy_addr(ctx, hosts[h], &sa, sl, NULL, 1100, 950, &rtt)) {
      if (blockcheck_aborted(ctx)) break;
      plain_wins++;
      opened++;
      engine_printf("{\"type\":\"blockcheck\",\"id\":%llu,\"scope\":\"%s\",\"stage\":\"host\",\"index\":%d,\"total\":%d,"
                    "\"host\":\"%s\",\"ok\":true,\"strategy\":\"none\",\"rtt_ms\":%d,\"dns_blocked\":%s}\n",
                    (unsigned long long)request_id, ctx->scope, h + 1, nhosts, hbuf, rtt, dns_blk ? "true" : "false");
      continue;
    }

    calibrate_probe_autottl(ctx, &sa, sl, global_deadline);

    /* Try previous winning preset FIRST so multi-host sweeps finish in ~2-4 seconds! */
    int matched = -1;
    if (blockcheck_current(ctx, global_deadline) && last_good_preset >= 0 && last_good_preset < np) {
      const strategy *st = strategy_preset(last_good_preset);
      if (test_strategy_addr(ctx, hosts[h], &sa, sl, st, 1250, 1050, &rtt)) {
        matched = last_good_preset;
      }
    }

    for (int k = 0; matched < 0 && k < max_try && blockcheck_current(ctx, global_deadline); k++) {
      int i = ladder[k];
      if (i == last_good_preset || i < 0 || i >= np) continue;
      const strategy *st = strategy_preset(i);
      if (st->n_ops == 1 && st->ops[0].kind == OP_FAKE) continue;
      if (cfg->router_safe && k > 0) sleep_ms(18);
      if (!blockcheck_current(ctx, global_deadline)) break;
      if (test_strategy_addr(ctx, hosts[h], &sa, sl, st, 1250, 1050, &rtt)) {
        matched = i;
        break;
      }
    }

    if (blockcheck_aborted(ctx)) break;
    if (matched >= 0) {
      if (!engine_learn_context(ctx, hosts[h], matched)) break;
      wins[matched]++;
      last_good_preset = matched;
      opened++;
      engine_printf("{\"type\":\"blockcheck\",\"id\":%llu,\"scope\":\"%s\",\"stage\":\"host\",\"index\":%d,\"total\":%d,"
                    "\"host\":\"%s\",\"ok\":true,\"strategy\":\"%s\",\"rtt_ms\":%d,\"dns_blocked\":%s}\n",
                    (unsigned long long)request_id, ctx->scope, h + 1, nhosts, hbuf, strategy_preset(matched)->name, rtt, dns_blk ? "true" : "false");
    } else {
      engine_printf("{\"type\":\"blockcheck\",\"id\":%llu,\"scope\":\"%s\",\"stage\":\"host\",\"index\":%d,\"total\":%d,"
                    "\"host\":\"%s\",\"ok\":false,\"strategy\":\"\",\"rtt_ms\":0,\"dns_blocked\":%s}\n",
                    (unsigned long long)request_id, ctx->scope, h + 1, nhosts, hbuf, dns_blk ? "true" : "false");
    }
  }

  int best_idx = -1, best_score = 0;
  for (int i = 0; i < np; i++) {
    if (wins[i] > best_score) {
      best_score = wins[i];
      best_idx = i;
    }
  }
  const char *recommended = ""; /* no measured winner is not evidence for AUTO */
  if (best_idx >= 0) recommended = strategy_preset(best_idx)->name;
  else if (plain_wins == nhosts && nhosts > 0) recommended = "none";

  /* Only cancellation, a true physical network change, or expiring with zero
   * opened hosts marks the scan interrupted; hitting `global_deadline` on host
   * #4/#5 after already opening earlier hosts preserves the measured winner! */
  int aborted = blockcheck_aborted(ctx);
  int timed_out_empty = (now_ms() >= global_deadline) && (best_idx < 0) && (plain_wins == 0);
  int interrupted = aborted || timed_out_empty;
  if (interrupted) { recommended = ""; best_idx = -1; }
  unsigned long long elapsed = (unsigned long long)(now_ms() - t_start);
  /* The probe builds its own ClientHello with no Encrypted ClientHello
   * extension (probe.c:build_clienthello), so what it measures is not what a
   * browser sends for ECH names — mark it in the result (BUG-2026-058). */
  engine_printf("{\"type\":\"blockcheck\",\"id\":%llu,\"scope\":\"%s\",\"stage\":\"done\",\"recommended\":\"%s\","
                "\"opened\":%d,\"total\":%d,\"elapsed_ms\":%llu,\"echless\":true,\"interrupted\":%s}\n",
                (unsigned long long)request_id, ctx->scope, recommended, opened, nhosts, elapsed, interrupted ? "true" : "false");
  return best_idx;
}

typedef struct {
  char          hosts_csv[1024];
  engine_config cfg;
  engine_net_context ctx;
  uint64_t request_id, deadline;
} blockcheck_task_t;

static void *blockcheck_worker(void *arg) {
  blockcheck_task_t *task = (blockcheck_task_t *)arg;
  probe_blockcheck_scoped_id(task->hosts_csv, &task->cfg, &task->ctx, task->request_id, task->deadline);
  free(task);
  atomic_store_explicit(&g_blockcheck_busy, 0, memory_order_release);
  return NULL;
}

int probe_blockcheck_async(const char *hosts_csv, const engine_config *cfg) {
  return probe_blockcheck_async_id(hosts_csv, cfg, 0);
}

int probe_blockcheck_async_id(const char *hosts_csv, const engine_config *cfg, uint64_t request_id) {
  if (!cfg) return -1;
  int expected = 0;
  if (!atomic_compare_exchange_strong_explicit(
          &g_blockcheck_busy, &expected, 1, memory_order_acq_rel, memory_order_acquire)) {
    return -2; /* scan already running */
  }
  blockcheck_task_t *task = (blockcheck_task_t *)calloc(1, sizeof(*task));
  if (!task) {
    atomic_store_explicit(&g_blockcheck_busy, 0, memory_order_release);
    return -1;
  }
  if (hosts_csv && *hosts_csv) {
    strncpy(task->hosts_csv, hosts_csv, sizeof(task->hosts_csv) - 1);
  }
  task->cfg = *cfg;
  task->ctx = engine_network_snapshot();
  task->request_id = request_id;
  task->deadline = now_ms() + BLOCKCHECK_BUDGET_MS;
  if (thread_spawn(blockcheck_worker, task, 256 * 1024) != 0) {
    free(task);
    atomic_store_explicit(&g_blockcheck_busy, 0, memory_order_release);
    return -1;
  }
  return 0;
}
