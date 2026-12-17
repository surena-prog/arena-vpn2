#define _GNU_SOURCE
#include "deception.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/time.h>
#include <sys/uio.h>

static void put16(uint8_t *p, int v) {
  p[0] = (uint8_t)((v >> 8) & 0xFF);
  p[1] = (uint8_t)(v & 0xFF);
}

/* Build a syntactically valid TLS 1.2/1.3-shaped ClientHello carrying SNI and,
 * when `with_ech` is set, an ECH extension (type 0xfe0d) after it.
 * Returns the record length, or 0 when `cap` is too small. */
static int build_client_hello(uint8_t *buf, int cap, const char *host,
                              int sid_len, int with_ech) {
  int host_len = (int)strlen(host);
  int sni_ext = 4 + 2 + 1 + 2 + host_len;      /* hdr + list_len + type + len + name */
  int alpn_ext = 4 + 2 + 1 + 2;                /* hdr + list_len + uint8 len + "h2" */
  int ech_ext = with_ech ? 4 + 4 : 0;          /* hdr + opaque payload */
  int exts = sni_ext + alpn_ext + ech_ext;
  int body = 2 + 32 + 1 + sid_len + 2 + 4 + 1 + 1 + 2 + exts;
  int total = 5 + 4 + body;
  if (total > cap) return 0;

  uint8_t *p = buf;
  p[0] = 0x16; p[1] = 0x03; p[2] = 0x01;
  put16(p + 3, 4 + body);                      /* record length */
  p[5] = 0x01;                                 /* ClientHello */
  p[6] = 0; p[7] = 0; p[8] = (uint8_t)body;    /* handshake length (body < 256) */
  p += 5 + 4;
  put16(p, 0x0303); p += 2;                    /* legacy_version */
  memset(p, 0x11, 32); p += 32;                /* random */
  *p++ = (uint8_t)sid_len;
  for (int i = 0; i < sid_len; i++) *p++ = (uint8_t)(0x40 + i);
  put16(p, 4); p += 2;                         /* cipher suites length */
  put16(p, 0x1301); p += 2;
  put16(p, 0x1302); p += 2;
  *p++ = 0x01; *p++ = 0x00;                    /* compression */
  put16(p, exts); p += 2;                      /* extensions length */

  put16(p, 0x0000); p += 2;                    /* SNI */
  put16(p, (2 + 1 + 2 + host_len)); p += 2;
  put16(p, (1 + 2 + host_len)); p += 2;
  *p++ = 0x00;
  put16(p, host_len); p += 2;
  memcpy(p, host, (size_t)host_len); p += host_len;

  put16(p, 0x0010); p += 2;                    /* ALPN */
  put16(p, 5); p += 2;
  put16(p, 3); p += 2;
  *p++ = 2;
  memcpy(p, "h2", 2); p += 2;

  if (with_ech) {
    put16(p, 0xfe0d); p += 2;                  /* Encrypted ClientHello */
    put16(p, 4); p += 2;
    memcpy(p, "ECH!", 4); p += 4;
  }
  return (int)(p - buf);
}



static int capture, drain_fail, splice_fail, splice_calls, splice_fail_after, pieces, vmsplice_fail;
static uint8_t wire[65536];
static int wire_len;
static const uint8_t *pending_page;
static size_t pending_offset;
ssize_t __real_vmsplice(int fd, const struct iovec *vec, size_t count, unsigned flags);
ssize_t __wrap_vmsplice(int fd, const struct iovec *vec, size_t count, unsigned flags) {
  if (vmsplice_fail) { errno = EPERM; return -1; }
  if (capture) {
    long page = sysconf(_SC_PAGESIZE);
    assert(count == 1 && page > 0 && vec[0].iov_len == (size_t)page);
    assert(((uintptr_t)vec[0].iov_base & ((size_t)page - 1)) == 0);
    pending_page = vec[0].iov_base; pending_offset = 0;
  }
  return __real_vmsplice(fd, vec, count, flags);
}
ssize_t __real_splice(int fdin, off_t *in, int fdout, off_t *out, size_t n, unsigned flags);
ssize_t __wrap_splice(int fdin, off_t *in, int fdout, off_t *out, size_t n, unsigned flags) {
  if (splice_fail || (splice_fail_after && splice_calls++ >= splice_fail_after)) { errno = EIO; return -1; }
  ssize_t moved = __real_splice(fdin, in, fdout, out, n, flags);
  if (capture && moved > 0) {
    assert(pending_page && wire_len + moved <= (ssize_t)sizeof(wire));
    memcpy(wire + wire_len, pending_page + pending_offset, (size_t)moved);
    wire_len += (int)moved; pending_offset += (size_t)moved; ++pieces;
  }
  return moved;
}
int __real_sock_wait_sent_drained(sock_t s, int timeout);
int __wrap_sock_wait_sent_drained(sock_t s, int timeout) {
  return drain_fail ? 0 : __real_sock_wait_sent_drained(s, timeout);
}
static int listener(int *port) {
  int s = socket(AF_INET, SOCK_STREAM, 0); assert(s >= 0);
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
  assert(bind(s, (void *)&a, sizeof(a)) == 0 && listen(s, 8) == 0);
  socklen_t size = sizeof(a); assert(getsockname(s, (void *)&a, &size) == 0);
  *port = ntohs(a.sin_port); return s;
}
static int dial(int port) {
  int s = socket(AF_INET, SOCK_STREAM, 0); assert(s >= 0);
  struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons(port) };
  assert(connect(s, (void *)&a, sizeof(a)) == 0); return s;
}
static int read_full(int s, uint8_t *out, int n) {
  int at = 0;
  while (at < n) { int r = (int)recv(s, out + at, (size_t)(n-at), 0); if (r <= 0) return -1; at += r; }
  return at;
}
static void pair(int *client, int *server) {
  int port; int l = listener(&port); *client = dial(port); *server = accept(l, NULL, NULL); close(l);
  struct timeval timeout = { 3, 0 };
  assert(setsockopt(*server, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
}
static void tests(void) {
  strategy st;
  assert(strategy_parse("fake(md5),split(midsld),split(sni),mss(88)", &st) == 0);
  assert(deception_strategy_supported(&st));
  uint8_t real[1024], original[1024], got[1024];
  int n = build_client_hello(real, sizeof(real), "origin.example.org", 32, 1);
  memcpy(original, real, (size_t)n);
  fake_thread_override_begin("cover.example.org", 4);
  int c, s; pair(&c, &s); capture = 1; wire_len = 0; pieces = 0;
  int saved = sock_get_ttl(c, AF_INET);
  assert(deception_send_tls(c, AF_INET, real, n, &st, fake_ttl_generation()) == n);
  capture = 0;
  assert(wire_len == n && pieces >= 3 && memcmp(wire, real, (size_t)n) != 0);
  proto_info pi = {0}; proto_inspect(wire, (size_t)n, &pi);
  assert(pi.kind == PROTO_TLS && pi.ech_ext_off == -1 && pi.host_len == 18);
  assert(memmem(wire + pi.host_off, (size_t)pi.host_len, "cover.example.org", 17));
  assert(read_full(s, got, n) == n && memcmp(got, original, (size_t)n) == 0);
  assert(memcmp(real, original, (size_t)n) == 0 && sock_get_ttl(c, AF_INET) == saved);
  assert(send(c, "NEXT", 4, 0) == 4 && read_full(s, got, 4) == 4 && !memcmp(got, "NEXT", 4));
  close(c); close(s);
  const char *bad[] = { "split(1)", "fake,oob(1)", "fake,disorder(1)", "fake,tlsrec(sni)", "fake(badsum)" };
  for (unsigned i=0; i<sizeof(bad)/sizeof(*bad); ++i) {
    assert(strategy_parse(bad[i], &st) == 0 && !deception_strategy_supported(&st));
    assert(deception_send_tls(-1, AF_INET, real, n, &st, fake_ttl_generation()) == -2);
  }
  assert(strategy_parse("fake(md5),split(midsld)", &st) == 0);
  assert(deception_send_tls(-1, AF_INET, real, n-1, &st, fake_ttl_generation()) == -2);
  fake_thread_override_end(); fake_thread_override_begin("a-cover-host-that-does-not-fit.example.org", 4);
  assert(deception_send_tls(-1, AF_INET, real, n, &st, fake_ttl_generation()) == -2);
  fake_thread_override_end(); fake_thread_override_begin("cover.example.org", 4);
  /* Auto never exposes the real SNI, including when it matches a candidate or padded cover. */
  const char *hosts[] = { "a.b", "x.wikipedia.org", "www.wikipedia.org", "origin.example.org" };
  for (unsigned i = 0; i < sizeof(hosts)/sizeof(*hosts); ++i) {
    int len = build_client_hello(real, sizeof(real), hosts[i], 32, 0);
    proto_info real_info, auto_info;
    proto_inspect(real, (size_t)len, &real_info);
    fake_thread_override_end(); fake_thread_override_begin("", 4);
    assert(fake_build_deception_preview(got, real, len, &real_info));
    proto_inspect(got, (size_t)len, &auto_info);
    assert(auto_info.host_len == real_info.host_len && strcmp(auto_info.host, hosts[i]) != 0);
  }
  n = build_client_hello(real, sizeof(real), "origin.example.org", 32, 1);
  fake_thread_override_end(); fake_thread_override_begin("origin.example.org", 4);
  assert(deception_send_tls(-1, AF_INET, real, n, &st, fake_ttl_generation()) == -2);
  fake_thread_override_end(); fake_thread_override_begin("cover.example.org", 4);
  /* A queued but undrained cover is terminal. No real release / ordinary fallback. */
  pair(&c, &s); drain_fail = 1;
  assert(deception_send_tls(c, AF_INET, real, n, &st, fake_ttl_generation()) == -3);
  drain_fail = 0; assert(recv(s, got, sizeof(got), 0) <= 0); close(c); close(s);
  pair(&c, &s); splice_fail = 1;
  assert(deception_send_tls(c, AF_INET, real, n, &st, fake_ttl_generation()) == -3);
  splice_fail = 0; assert(recv(s, got, sizeof(got), 0) <= 0); close(c); close(s);
  /* At least one genuine splice succeeded before the injected failure. The
   * queued partial cover must not escape when the caller closes its socket. */
  pair(&c, &s); splice_calls = 0; splice_fail_after = 1;
  assert(deception_send_tls(c, AF_INET, real, n, &st, fake_ttl_generation()) == -3);
  assert(splice_calls >= 2); splice_fail_after = 0; close(c);
  assert(recv(s, got, sizeof(got), 0) <= 0); close(s);
  pair(&c, &s); vmsplice_fail = 1;
  assert(deception_send_tls(c, AF_INET, real, n, &st, fake_ttl_generation()) == -1);
  vmsplice_fail = 0; assert(sock_get_ttl(c, AF_INET) == saved); close(c);
  assert(recv(s, got, sizeof(got), 0) == 0); close(s);
  /* A fragmented ClientHello is buffered and released with exact provider record framing. */
  assert(strategy_parse("fake(md5),split(midsld),split(sni)", &st) == 0);
  uint8_t fragmented[1100], flat[1100]; int cut = 18;
  memcpy(fragmented, real, (size_t)cut); put16(fragmented + 3, cut - 5);
  fragmented[cut] = 22; fragmented[cut+1] = 3; fragmented[cut+2] = 1; put16(fragmented + cut + 3, n - cut);
  memcpy(fragmented + cut + 5, real + cut, (size_t)(n - cut));
  pair(&c, &s); capture = 1; wire_len = 0; pieces = 0;
  assert(deception_send_tls(c, AF_INET, fragmented, n + 5, &st, fake_ttl_generation()) == n + 5);
  capture = 0; assert(wire_len == n + 5 && pieces >= 3);
  assert(read_full(s, got, n + 5) == n + 5 && memcmp(got, fragmented, (size_t)(n + 5)) == 0);
  assert(memcmp(wire, fragmented, (size_t)(n + 5)) != 0 && memcmp(wire, fragmented, 5) == 0);
  memcpy(flat, wire, (size_t)cut); memcpy(flat + cut, wire + cut + 5, (size_t)(n - cut)); put16(flat + 3, n - 5);
  proto_inspect(flat, (size_t)n, &pi); assert(pi.host_len == 18 && memmem(flat + pi.host_off, (size_t)pi.host_len, "cover.example.org", 17));
  close(c); close(s);
  /* TTL-only deception cannot safely expire on a private/loopback path. */
  assert(strategy_parse("fake,split(midsld)", &st) == 0);
  pair(&c, &s);
  assert(deception_send_tls(c, AF_INET, real, n, &st, fake_ttl_generation()) == -1);
  assert(sock_get_ttl(c, AF_INET) == saved); close(c);
  assert(recv(s, got, sizeof(got), 0) == 0); close(s);
  fake_thread_override_end();
  puts("PASS: independent full cover, Shroudly split/MSS plan, exact real release, TTL restore, unsupported/no-replay failures");
}
/* Test bridge for a real OpenSSL/Python TLS+WS+VLESS exchange. Not an app server. */
static int bridge(int port) {
  int local; int l = listener(&local); printf("%d\n", local); fflush(stdout);
  int in = accept(l, NULL, NULL); close(l);
  uint8_t hello[65536]; if (read_full(in, hello, 5) != 5) return 2;
  int n = ((int)hello[3] << 8) + hello[4] + 5;
  if (n > (int)sizeof(hello) || n < 9 || read_full(in, hello+5, n-5) != n-5) return 3;
  int out = dial(port);
  strategy st; assert(strategy_parse("fake(md5),split(midsld),mss(512)", &st) == 0);
  fake_thread_override_begin("cover.example.org", 4);
  int r = deception_send_tls(out, AF_INET, hello, n, &st, fake_ttl_generation());
  fake_thread_override_end();
  if (r != n) { fprintf(stderr, "deception refused: %d\n", r); return 4; }
  struct pollfd fds[2] = {{.fd=in,.events=POLLIN}, {.fd=out,.events=POLLIN}};
  uint8_t buf[16384];
  while (poll(fds, 2, 5000) > 0) {
    for (int i=0; i<2; ++i) if (fds[i].revents) {
      int nr = (int)recv(fds[i].fd, buf, sizeof(buf), 0);
      if (nr <= 0) { close(in); close(out); return 0; }
      if (sock_send_all(fds[1-i].fd, buf, (size_t)nr, 0)) return 5;
    }
  }
  close(in); close(out); return 6;
}
int main(int argc, char **argv) { if (argc == 3 && !strcmp(argv[1], "--bridge")) return bridge(atoi(argv[2])); tests(); return 0; }
