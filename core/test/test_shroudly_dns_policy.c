/* Exercise the shipping UDP redirect/fallback functions, including private
 * helpers. Linker wrappers intercept ALL sends: no external DNS traffic. */
#include "../shroudly/src/engine.c"
#include <assert.h>
#include <errno.h>

static int outbound_sends, forwarder_sends, fail_forwarder;
static int g_capture_udp_sends = 0;
static int g_cap_count = 0;
static int g_cap_ttl[8];
static size_t g_cap_len[8];
static uint8_t g_cap_pkt[8][1500];

ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                     const struct sockaddr *to, socklen_t tl) {
  (void)flags; (void)tl;
  if (g_capture_udp_sends && g_cap_count < 8) {
    int fam = to ? to->sa_family : AF_INET;
    g_cap_ttl[g_cap_count] = sock_get_ttl(fd, fam);
    g_cap_len[g_cap_count] = len;
    size_t cp = len < sizeof(g_cap_pkt[0]) ? len : sizeof(g_cap_pkt[0]);
    memcpy(g_cap_pkt[g_cap_count], buf, cp);
    g_cap_count++;
  }
  outbound_sends++;
  return (ssize_t)len;
}
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
  (void)fd; (void)buf; (void)flags;
  forwarder_sends++;
  if (fail_forwarder) { errno = EIO; return -1; }
  return (ssize_t)len;
}

static const uint8_t hdr[] = {0,0,0,1,8,8,8,8,0,53};
static const uint8_t query[] = {
  0x12,0x34,1,0,0,1,0,0,0,0,0,0,
  7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1
};
static void init_assoc(udp_assoc *u) {
  memset(u, 0, sizeof(*u));
  u->relay = u->out4 = u->out6 = u->dns = SOCK_INVALID;
}
static void close_assoc(udp_assoc *u) {
  if (u->dns != SOCK_INVALID) sock_close(u->dns);
  if (u->out4 != SOCK_INVALID) sock_close(u->out4);
  if (u->out6 != SOCK_INVALID) sock_close(u->out6);
  free(u->dq);
}

int main(void) {
  assert(plat_init() == 0);
  engine_init_once();
  g_cfg.use_doh = 1;
  doh_set_local("127.0.0.1", 12345);
  doh_set_strict(1);
  assert(doh_strict());
  sudp_dst d;
  assert(sudp_parse(hdr, sizeof(hdr), &d) == SUDP_OK);
  udp_assoc u;
  init_assoc(&u);

  /* Valid requests still reach the selected local forwarder. */
  assert(udp_dns_redirect(&u, &d, hdr, query, sizeof(query)) == 1);
  assert(forwarder_sends == 1 && outbound_sends == 0);
  assert(u.dq[0].used);
  u.dq[0].t = now_ms() - UDP_DNS_PLAIN_MS - 1;
  udp_dns_tick(&u, 1000);
  assert(outbound_sends == 0 && !u.dq[0].plain && u.dq[0].used);

  /* Expiry frees the slot without leaking. */
  u.dq[0].t = now_ms() - UDP_DNS_WAIT_MS - 1;
  udp_dns_tick(&u, 1000);
  assert(!u.dq[0].used && outbound_sends == 0);

  /* Full queue, malformed/oversized queries, and failed forwarder sends:
   * the fallback sink must refuse ALL UDP/53, regardless of redirect result. */
  for (int i = 0; i < UDP_DNS_SLOTS; i++) {
    u.dq[i].used = 1; u.dq[i].plain = 0; u.dq[i].t = now_ms();
  }
  assert(udp_dns_redirect(&u, &d, hdr, query, sizeof(query)) == 0);
  assert(udp_send_out(&u, &d, query, sizeof(query)) == -1);
  assert(udp_dns_redirect(&u, &d, hdr, query, 1) == 0);
  assert(udp_send_out(&u, &d, query, 1) == -1);
  assert(udp_dns_redirect(&u, &d, hdr, query, UDP_DNS_Q_MAX + 1) == 0);
  assert(udp_send_out(&u, &d, query, sizeof(query)) == -1);
  memset(u.dq, 0, UDP_DNS_SLOTS * sizeof(*u.dq));
  fail_forwarder = 1;
  assert(udp_dns_redirect(&u, &d, hdr, query, sizeof(query)) == 0);
  assert(udp_send_out(&u, &d, query, sizeof(query)) == -1);
  fail_forwarder = 0;
  assert(outbound_sends == 0);

  /* IPv6 and domain destinations cannot bypass the same fail-closed sink. */
  sudp_dst other = d;
  other.atyp = 4;
  assert(udp_send_out(&u, &other, query, sizeof(query)) == -1);
  other.atyp = 3;
  strcpy(other.host, "dns.example.com");
  assert(udp_send_out(&u, &other, query, sizeof(query)) == -1);

  /* LAN-addressed DNS follows strict policy, instead of silently bypassing it. */
  uint8_t lan_hdr[sizeof(hdr)];
  memcpy(lan_hdr, hdr, sizeof(hdr));
  lan_hdr[4] = 192; lan_hdr[5] = 168; lan_hdr[6] = 1; lan_hdr[7] = 1;
  sudp_dst lan;
  assert(sudp_parse(lan_hdr, sizeof(lan_hdr), &lan) == SUDP_OK);
  assert(udp_dns_redirect(&u, &lan, lan_hdr, query, sizeof(query)) == 1);
  assert(udp_send_out(&u, &lan, query, sizeof(query)) == -1);

  /* Non-DNS UDP remains available even in strict mode. */
  other = d; other.port = 123;
  assert(udp_send_out(&u, &other, query, sizeof(query)) == 0);
  assert(outbound_sends == 1);

  /* Non-strict retains the existing LAN exception and public plaintext retry. */
  doh_set_strict(0);
  assert(udp_dns_redirect(&u, &lan, lan_hdr, query, sizeof(query)) == 0);
  memset(u.dq, 0, UDP_DNS_SLOTS * sizeof(*u.dq));
  udp_dns_q *e = &u.dq[0];
  e->used = 1; e->t = now_ms() - UDP_DNS_PLAIN_MS - 1;
  e->hl = sizeof(hdr); e->ql = sizeof(query);
  memcpy(e->hdr, hdr, sizeof(hdr)); memcpy(e->q, query, sizeof(query));
  udp_dns_tick(&u, 1000);
  assert(outbound_sends == 2 && e->plain);

  /* LN-25: Kernel-verified rootless Fake QUIC Initial on SOCK_DGRAM (:443):
   * Emits 2 RFC 9000 §14.1 1200-byte Fake QUIC Initials at `IP_TTL = 3` with
   * spoofed DCID and QDPI-shaped [12%, 28%] MSB prefix, restores `TTL >= 32`
   * BEFORE the real QUIC Initial, and caps decoys to `UDP_FLOW_FIRST_N` (2). */
  g_cfg.udp_desync = 1;
  g_cfg.udp_fake_ttl = 3;
  g_cfg.udp_fake_repeats = 2;
  udp_flow_init(&g_udp_flows);

  uint8_t quic_hdr[] = {0, 0, 0, 1, 162, 159, 198, 2, 0x01, 0xbb}; /* 162.159.198.2:443 */
  sudp_dst qdst;
  assert(sudp_parse(quic_hdr, sizeof(quic_hdr), &qdst) == SUDP_OK);

  uint8_t real_qinit[1200];
  memset(real_qinit, 0x42, sizeof(real_qinit));
  real_qinit[0] = 0xc3;
  real_qinit[1] = 0x00; real_qinit[2] = 0x00; real_qinit[3] = 0x00; real_qinit[4] = 0x01;
  real_qinit[5] = 8;
  memcpy(real_qinit + 6, "\xaa\xbb\xcc\xdd\x11\x22\x33\x44", 8);

  g_capture_udp_sends = 1;
  g_cap_count = 0;
  assert(udp_send_out(&u, &qdst, real_qinit, sizeof(real_qinit)) == 0);
  assert(g_cap_count == 3);
  for (int k = 0; k < 2; k++) {
    assert(g_cap_ttl[k] == 3);
    assert(g_cap_len[k] == QUIC_FAKE_INITIAL_LEN);
    assert(g_cap_pkt[k][0] == 0xc3);
    assert(memcmp(g_cap_pkt[k] + 6, real_qinit + 6, 8) != 0);
    int msb = 0;
    for (int i = 0; i < 256; i++) if (g_cap_pkt[k][i] & 0x80u) msb++;
    assert(msb >= 31 && msb <= 71);
  }
  assert(g_cap_ttl[2] >= 32); /* Original socket TTL restored before real QUIC Initial! */
  assert(g_cap_len[2] == sizeof(real_qinit));
  assert(memcmp(g_cap_pkt[2], real_qinit, sizeof(real_qinit)) == 0);

  /* Packet #2 on the same flow triggers decoys; packet #3 (> UDP_FLOW_FIRST_N) sends 0 decoys! */
  g_cap_count = 0;
  assert(udp_send_out(&u, &qdst, real_qinit, sizeof(real_qinit)) == 0);
  assert(g_cap_count == 3);
  g_cap_count = 0;
  assert(udp_send_out(&u, &qdst, real_qinit, sizeof(real_qinit)) == 0);
  assert(g_cap_count == 1 && g_cap_ttl[0] >= 32);
  g_capture_udp_sends = 0;
  g_cfg.udp_desync = 0;

  close_assoc(&u);
  puts("ok   strict UDP DNS policy + LN-25 kernel-TTL-verified 1200B Fake QUIC Initial & flow cap");
  return 0;
}
