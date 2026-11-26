/*
 * End-to-end live loopback integration test for LN-17 (`conns.c` live domain
 * table, `BLOCK`/`UNBLOCK`, `ONLY-MODE`) + LN-02 (`HYBRID_SMART` selective
 * `--detour-socks` over both SOCKS5h domains AND Android `TUN_VPN` IP-literal
 * SNI inspection + `--detour-blackhole` TCP SYN failure auto-recovery).
 */
#include "engine.h"
#include "conns.h"
#include "platform.h"

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static _Atomic int g_servers_stop = 0;
static _Atomic int g_direct_chatgpt_leaks = 0;
static _Atomic int g_direct_hits = 0;
static _Atomic int g_detour_hits = 0;
static _Atomic int g_detour_domain_atyp_hits = 0;

static int bind_loopback_listener(int *port_out) {
  int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  assert(s >= 0);
  int one = 1;
  setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = 0;
  assert(bind(s, (struct sockaddr *)&a, sizeof(a)) == 0);
  assert(listen(s, 32) == 0);
  socklen_t al = sizeof(a);
  assert(getsockname(s, (struct sockaddr *)&a, &al) == 0);
  *port_out = (int)ntohs(a.sin_port);
  return s;
}

static int read_exact_fd(int fd, void *buf, size_t n) {
  uint8_t *p = (uint8_t *)buf;
  size_t got = 0;
  while (got < n) {
    ssize_t r = recv(fd, p + got, n - got, 0);
    if (r <= 0) return -1;
    got += (size_t)r;
  }
  return 0;
}

static int read_http_req(int fd, char *buf, size_t cap) {
  size_t got = 0;
  while (got + 1 < cap) {
    ssize_t r = recv(fd, buf + got, cap - 1 - got, 0);
    if (r <= 0) break;
    got += (size_t)r;
    buf[got] = 0;
    if (strstr(buf, "\r\n\r\n") != NULL) return (int)got;
  }
  buf[got] = 0;
  return got > 0 ? (int)got : -1;
}

/* Mock Direct Origin HTTP server: answers `X-Via: direct-origin` and asserts
 * zero payload bytes for `chatgpt.com` ever leak onto the direct socket! */
static void *origin_server_loop(void *arg) {
  int l = *(int *)arg;
  while (!atomic_load(&g_servers_stop)) {
    if (sock_wait_readable(l, 50) <= 0) continue;
    int c = accept(l, NULL, NULL);
    if (c < 0) continue;
    sock_set_timeouts(c, 1500);
    char req[4096];
    int n = read_http_req(c, req, sizeof(req));
    if (n > 0) {
      if (strstr(req, "Host: chatgpt.com") != NULL) {
        atomic_fetch_add(&g_direct_chatgpt_leaks, 1);
      }
      atomic_fetch_add(&g_direct_hits, 1);
      const char *resp =
          "HTTP/1.1 200 OK\r\n"
          "X-Via: direct-origin\r\n"
          "Content-Length: 6\r\n"
          "Connection: close\r\n\r\n"
          "DIRECT";
      (void)sock_send_all(c, (const uint8_t *)resp, strlen(resp), 0);
    }
    sock_close(c);
  }
  return NULL;
}

/* Mock SOCKS5h Detour Helper (simulating local WARP / Geph5 / VLESS exit with
 * RFC 1929 auth `arena:secret`): verifies `ATYP == 0x03` (domain name) so DNS
 * is resolved at the foreign exit, and answers `X-Via: detour-helper`. */
static void *detour_socks_loop(void *arg) {
  int l = *(int *)arg;
  while (!atomic_load(&g_servers_stop)) {
    if (sock_wait_readable(l, 50) <= 0) continue;
    int c = accept(l, NULL, NULL);
    if (c < 0) continue;
    sock_set_timeouts(c, 2000);
    uint8_t h[4];
    if (read_exact_fd(c, h, 2) != 0 || h[0] != 0x05) { sock_close(c); continue; }
    uint8_t methods[255];
    if (read_exact_fd(c, methods, h[1]) != 0) { sock_close(c); continue; }
    int has_auth = 0;
    for (int i = 0; i < h[1]; i++) if (methods[i] == 0x02) has_auth = 1;
    if (!has_auth) { sock_close(c); continue; }
    uint8_t sel[2] = { 0x05, 0x02 };
    if (sock_send_all(c, sel, 2, 0) != 0) { sock_close(c); continue; }

    uint8_t ah[2], ubuf[256], pbuf[256], plen = 0;
    if (read_exact_fd(c, ah, 2) != 0 || ah[0] != 0x01) { sock_close(c); continue; }
    if (read_exact_fd(c, ubuf, ah[1]) != 0) { sock_close(c); continue; }
    ubuf[ah[1]] = 0;
    if (read_exact_fd(c, &plen, 1) != 0 || read_exact_fd(c, pbuf, plen) != 0) { sock_close(c); continue; }
    pbuf[plen] = 0;
    int auth_ok = (strcmp((char *)ubuf, "arena") == 0 && strcmp((char *)pbuf, "secret") == 0);
    uint8_t arep[2] = { 0x01, (uint8_t)(auth_ok ? 0x00 : 0x01) };
    (void)sock_send_all(c, arep, 2, 0);
    if (!auth_ok) { sock_close(c); continue; }

    uint8_t chdr[4];
    if (read_exact_fd(c, chdr, 4) != 0 || chdr[0] != 0x05 || chdr[1] != 0x01) { sock_close(c); continue; }
    char target[260] = {0};
    if (chdr[3] == 0x03) {
      uint8_t dl = 0;
      if (read_exact_fd(c, &dl, 1) != 0 || read_exact_fd(c, target, dl) != 0) { sock_close(c); continue; }
      target[dl] = 0;
      atomic_fetch_add(&g_detour_domain_atyp_hits, 1);
    } else if (chdr[3] == 0x01) {
      uint8_t ip4[4];
      if (read_exact_fd(c, ip4, 4) != 0) { sock_close(c); continue; }
      snprintf(target, sizeof(target), "%u.%u.%u.%u", ip4[0], ip4[1], ip4[2], ip4[3]);
    } else {
      sock_close(c); continue;
    }
    uint8_t pbytes[2];
    if (read_exact_fd(c, pbytes, 2) != 0) { sock_close(c); continue; }

    uint8_t ok_rep[10] = { 0x05, 0x00, 0x00, 0x01, 127,0,0,1, 0,0 };
    if (sock_send_all(c, ok_rep, sizeof(ok_rep), 0) != 0) { sock_close(c); continue; }

    char req[4096];
    if (read_http_req(c, req, sizeof(req)) > 0) {
      atomic_fetch_add(&g_detour_hits, 1);
      char body[320];
      int blen = snprintf(body, sizeof(body), "DETOURED:%s", target);
      char resp[640];
      int rlen = snprintf(resp, sizeof(resp),
                          "HTTP/1.1 200 OK\r\n"
                          "X-Via: detour-helper\r\n"
                          "X-Target: %s\r\n"
                          "Content-Length: %d\r\n"
                          "Connection: close\r\n\r\n%s",
                          target, blen, body);
      (void)sock_send_all(c, (const uint8_t *)resp, (size_t)rlen, 0);
    }
    sock_close(c);
  }
  return NULL;
}

typedef struct {
  int argc;
  char **argv;
  FILE *in;
  FILE *out;
  int rc;
} engine_run_ctx;

static void *engine_thread_fn(void *p) {
  engine_run_ctx *ctx = (engine_run_ctx *)p;
  ctx->rc = engine_main(ctx->argc, ctx->argv, ctx->in, ctx->out, 1);
  return NULL;
}

/* Perform a SOCKS5 CONNECT through Shroudly (`127.0.0.1:shroudly_port`).
 * `use_ip_atyp == 1` sends `ATYP=0x01` (`127.0.0.1:dst_port`), matching Android
 * `hev-socks5-tunnel` in `TUN_VPN` mode! `use_ip_atyp == 0` sends `ATYP=0x03`. */
static int socks5_http_get(int shroudly_port, int use_ip_atyp,
                           const char *socks_host, uint16_t dst_port,
                           const char *http_host, char *out, size_t out_cap) {
  out[0] = 0;
  int s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  assert(s >= 0);
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons((uint16_t)shroudly_port);
  assert(connect(s, (struct sockaddr *)&a, sizeof(a)) == 0);
  sock_set_timeouts(s, 4000);

  uint8_t greet[3] = { 0x05, 0x01, 0x00 };
  assert(sock_send_all(s, greet, 3, 0) == 0);
  uint8_t grep[2];
  assert(read_exact_fd(s, grep, 2) == 0 && grep[0] == 0x05 && grep[1] == 0x00);

  uint8_t req[300];
  size_t k = 0;
  req[k++] = 0x05; req[k++] = 0x01; req[k++] = 0x00;
  if (use_ip_atyp) {
    req[k++] = 0x01;
    req[k++] = 127; req[k++] = 0; req[k++] = 0; req[k++] = 1;
  } else {
    size_t hl = strlen(socks_host);
    req[k++] = 0x03; req[k++] = (uint8_t)hl;
    memcpy(req + k, socks_host, hl); k += hl;
  }
  req[k++] = (uint8_t)(dst_port >> 8);
  req[k++] = (uint8_t)(dst_port & 0xff);
  assert(sock_send_all(s, req, k, 0) == 0);

  uint8_t srep[10];
  assert(read_exact_fd(s, srep, 4) == 0 && srep[0] == 0x05);
  if (srep[1] != 0x00) { sock_close(s); return -1; }
  assert(srep[3] == 0x01 && read_exact_fd(s, srep + 4, 6) == 0);

  char hreq[512];
  int hlen = snprintf(hreq, sizeof(hreq),
                      "GET /test HTTP/1.1\r\nHost: %s\r\nUser-Agent: arena-test\r\nConnection: close\r\n\r\n",
                      http_host);
  assert(sock_send_all(s, (const uint8_t *)hreq, (size_t)hlen, 0) == 0);

  size_t total = 0;
  while (total + 1 < out_cap) {
    ssize_t n = recv(s, out + total, out_cap - 1 - total, 0);
    if (n <= 0) break;
    total += (size_t)n;
  }
  out[total] = 0;
  sock_close(s);
  return (int)total;
}

int main(void) {
  plat_init();

  int origin_port = 0, detour_port = 0, dead_port = 0;
  int origin_l = bind_loopback_listener(&origin_port);
  int detour_l = bind_loopback_listener(&detour_port);
  int dead_l   = bind_loopback_listener(&dead_port);
  sock_close(dead_l); /* closed immediately -> guaranteed ECONNREFUSED blackhole */

  pthread_t th_origin, th_detour;
  assert(pthread_create(&th_origin, NULL, origin_server_loop, &origin_l) == 0);
  assert(pthread_create(&th_detour, NULL, detour_socks_loop, &detour_l) == 0);

  char sanctions_path[] = "/tmp/shroudly-sanctions-XXXXXX";
  int sfd = mkstemp(sanctions_path);
  assert(sfd >= 0);
  const char *sanctions_txt =
      "# Arena-Aether LN-02 test sanctions pack\n"
      "chatgpt.com\n"
      "openai.com\n";
  assert(write(sfd, sanctions_txt, strlen(sanctions_txt)) == (ssize_t)strlen(sanctions_txt));
  close(sfd);

  int cmd_pipe[2], evt_pipe[2];
  assert(pipe(cmd_pipe) == 0 && pipe(evt_pipe) == 0);
  FILE *cmd_wr = fdopen(cmd_pipe[1], "w");
  FILE *cmd_in = fdopen(cmd_pipe[0], "r");
  FILE *evt_out = fdopen(evt_pipe[1], "w");
  FILE *evt_rd = fdopen(evt_pipe[0], "r");
  assert(cmd_wr && cmd_in && evt_out && evt_rd);

  char detour_arg[64];
  snprintf(detour_arg, sizeof(detour_arg), "127.0.0.1:%d", detour_port);
  char *argv[] = {
    "shroudly-core",
    "--listen", "127.0.0.1",
    "--port", "0",
    "--raw-local",
    "--strategy", "split(sni)",
    "--detour-socks", detour_arg,
    "--detour-auth", "arena:secret",
    "--detour-file", sanctions_path
  };
  engine_run_ctx run = {
    .argc = (int)(sizeof(argv) / sizeof(argv[0])),
    .argv = argv,
    .in = cmd_in,
    .out = evt_out,
    .rc = -1
  };
  pthread_t th_engine;
  assert(pthread_create(&th_engine, NULL, engine_thread_fn, &run) == 0);

  /* Wait for `{"type":"ready","port":...}` */
  char line[2048];
  int shroudly_port = 0;
  while (fgets(line, sizeof(line), evt_rd)) {
    const char *p = strstr(line, "\"type\":\"ready\",\"port\":");
    if (p) {
      shroudly_port = atoi(p + strlen("\"type\":\"ready\",\"port\":"));
      break;
    }
  }
  assert(shroudly_port > 0);

  /* 1. Path 1: SOCKS5h domain `chatgpt.com` detours before touching direct TCP */
  char resp[4096];
  assert(socks5_http_get(shroudly_port, 0, "chatgpt.com", (uint16_t)origin_port, "chatgpt.com", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "X-Via: detour-helper") != NULL);
  assert(strstr(resp, "DETOURED:chatgpt.com") != NULL);

  /* 2. Path 3 (Android `TUN_VPN` Shared-IP mode): BOTH `regular.example` and
   *    `chatgpt.com` arrive as `SOCKS5 CONNECT 127.0.0.1:<origin_port>` (`ATYP=1`).
   *    `regular.example` MUST go Direct; `chatgpt.com` MUST go via Detour with
   *    ZERO payload bytes leaked to `origin_l` and `ATYP=3` `"chatgpt.com"`! */
  assert(socks5_http_get(shroudly_port, 1, "127.0.0.1", (uint16_t)origin_port, "regular.example", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "X-Via: direct-origin") != NULL);

  assert(socks5_http_get(shroudly_port, 1, "127.0.0.1", (uint16_t)origin_port, "chatgpt.com", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "X-Via: detour-helper") != NULL);
  assert(strstr(resp, "DETOURED:chatgpt.com") != NULL);
  assert(atomic_load(&g_direct_chatgpt_leaks) == 0);

  /* 3. Live 1-click subdomain exclusion (`UNDETOUR platform.openai.com`) while
   *    parent `openai.com` stays detoured, plus `BLOCK` / `UNBLOCK`! */
  assert(socks5_http_get(shroudly_port, 1, "127.0.0.1", (uint16_t)origin_port, "api.openai.com", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "DETOURED:api.openai.com") != NULL);

  fprintf(cmd_wr, "UNDETOUR platform.openai.com\n");
  fflush(cmd_wr);
  sleep_ms(30);

  assert(socks5_http_get(shroudly_port, 1, "127.0.0.1", (uint16_t)origin_port, "platform.openai.com", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "X-Via: direct-origin") != NULL);
  assert(socks5_http_get(shroudly_port, 1, "127.0.0.1", (uint16_t)origin_port, "api.openai.com", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "DETOURED:api.openai.com") != NULL);

  fprintf(cmd_wr, "BLOCK evil.example\n");
  fflush(cmd_wr);
  sleep_ms(30);
  assert(socks5_http_get(shroudly_port, 1, "127.0.0.1", (uint16_t)origin_port, "sub.evil.example", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "HTTP/1.1 403 Forbidden") != NULL);

  fprintf(cmd_wr, "UNBLOCK evil.example\n");
  fflush(cmd_wr);
  sleep_ms(30);
  assert(socks5_http_get(shroudly_port, 1, "127.0.0.1", (uint16_t)origin_port, "sub.evil.example", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "X-Via: direct-origin") != NULL);

  /* 4. Path 2 (`--detour-blackhole`): Direct TCP SYN to `dead_port` fails with
   *    ECONNREFUSED -> Shroudly sniffs `Host: blackholed.example` and recovers
   *    transparently through `--detour-socks`! */
  assert(socks5_http_get(shroudly_port, 1, "127.0.0.1", (uint16_t)dead_port, "blackholed.example", resp, sizeof(resp)) > 0);
  assert(strstr(resp, "DETOURED:blackholed.example") != NULL);

  /* 5. `FAKE-TLS-HEX` (`LN-05`) + `ONLY-MODE` + `CONNS` + `STATS` live JSON verification */
  /* Minimal valid 66-byte TLS 1.3 ClientHello record carrying SNI "a.org" (5B) */
  const char *valid_ch_hex =
      "160301003d"              /* TLS Record: Handshake, len = 61 (66 total) */
      "01000039"                /* Handshake: ClientHello, len = 57 */
      "0303"                    /* Legacy version TLS 1.2 */
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" /* 32B Random */
      "00"                      /* SessionID len = 0 */
      "00021301"                /* CipherSuites (len=2): TLS_AES_128_GCM_SHA256 */
      "0100"                    /* CompressionMethods (len=1): null */
      "000e"                    /* Extensions total len = 14 */
      "0000000a0008000005612e6f7267"; /* server_name (0x0000): "a.org" */
  fprintf(cmd_wr, "FAKE-TLS-HEX %s\nFAKE-TLS-HEX invalid_zz\nFAKE-TLS-HEX off\nONLY youtube.com\nONLY-MODE on\nCONNS\nSTATS\n",
          valid_ch_hex);
  fflush(cmd_wr);

  int saw_tmpl_loaded = 0, saw_tmpl_bad = 0, saw_tmpl_cleared = 0;
  int saw_chatgpt_detour = 0, saw_platform_direct = 0, saw_conns_end = 0, saw_stats = 0;
  while (fgets(line, sizeof(line), evt_rd)) {
    if (strstr(line, "\"type\":\"fake_tls_template\"") && strstr(line, "\"ok\":true") &&
        strstr(line, "\"bytes\":66")) {
      saw_tmpl_loaded = 1;
    }
    if (strstr(line, "\"type\":\"fake_tls_template\"") && strstr(line, "\"ok\":false")) {
      saw_tmpl_bad = 1;
    }
    if (strstr(line, "\"type\":\"fake_tls_template\"") && strstr(line, "\"ok\":true") &&
        strstr(line, "\"bytes\":0")) {
      saw_tmpl_cleared = 1;
    }
    if (strstr(line, "\"type\":\"conn\"") && strstr(line, "\"host\":\"chatgpt.com\"") &&
        strstr(line, "\"route\":\"detour\"") && strstr(line, "\"detour\":true")) {
      saw_chatgpt_detour = 1;
    }
    if (strstr(line, "\"type\":\"conn\"") && strstr(line, "\"host\":\"platform.openai.com\"") &&
        strstr(line, "\"detour\":false")) {
      saw_platform_direct = 1;
    }
    if (strstr(line, "\"type\":\"conns_end\"") && strstr(line, "\"only_mode\":true")) {
      saw_conns_end = 1;
    }
    if (strstr(line, "\"type\":\"stats\"") && strstr(line, "\"detour_routed\":5") &&
        strstr(line, "\"user_blocked\":1")) {
      saw_stats = 1;
      break;
    }
  }
  assert(saw_tmpl_loaded && saw_tmpl_bad && saw_tmpl_cleared);
  assert(saw_chatgpt_detour && saw_platform_direct && saw_conns_end && saw_stats);
  assert(atomic_load(&g_detour_hits) == 5);
  assert(atomic_load(&g_detour_domain_atyp_hits) == 5);

  fprintf(cmd_wr, "STOP\n");
  fflush(cmd_wr);
  pthread_join(th_engine, NULL);
  assert(run.rc == 0);

  fclose(cmd_wr);
  fclose(cmd_in);
  fclose(evt_out);
  fclose(evt_rd);
  unlink(sanctions_path);

  atomic_store(&g_servers_stop, 1);
  pthread_join(th_origin, NULL);
  pthread_join(th_detour, NULL);
  sock_close(origin_l);
  sock_close(detour_l);

  puts("ok   LN-17 + LN-02 + LN-05 live loopback: SOCKS5h + TUN_VPN IP+SNI detour, zero SNI leak, 1-click UNDETOUR/BLOCK, TCP blackhole auto-detour, FAKE-TLS-HEX, ONLY-MODE & CONNS JSON");
  return 0;
}
