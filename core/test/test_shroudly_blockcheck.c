/* Deterministic BlockCheck deadline/correlation checks using the shipping runner.
 * Wrapped OS DNS advances a thread-local clock instead of sleeping or networking. */
#include "../shroudly/src/probe.c"
#include "../shroudly/src/fake.h"
#include <assert.h>

static _Thread_local uint64_t clock_advance;
static int dns_calls, expire_in_dns;
uint64_t __real_now_ms(void);
uint64_t __wrap_now_ms(void) { return __real_now_ms() + clock_advance; }
int __wrap_getaddrinfo(const char *name, const char *service,
                       const struct addrinfo *hints, struct addrinfo **out) {
  (void)name; (void)service; (void)hints;
  dns_calls++; *out = NULL;
  if (expire_in_dns) clock_advance = BLOCKCHECK_BUDGET_MS + 1;
  return EAI_AGAIN;
}
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
  (void)fd; (void)buf; (void)len; (void)flags;
  assert(!"BlockCheck must not send after budget expiry"); return -1;
}
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *to, socklen_t tl) {
  (void)to; (void)tl; return __wrap_send(fd, buf, len, flags);
}
int __wrap_doh_resolve(const char *name, uint16_t port, int want6,
    struct sockaddr_storage *out, socklen_t *outlen) {
  (void)name; (void)port; (void)want6; (void)out; (void)outlen;
  return -1; // simulate a failed configured resolver, never send actual DNS
}
static void expired_scan(uint64_t id, int during_dns) {
  clock_advance = 0; dns_calls = 0; expire_in_dns = during_dns;
  engine_net_context ctx = engine_network_snapshot();
  engine_config cfg = {0};
  FILE *out = tmpfile(); assert(out); engine_set_output(out);
  probe_cancel_reset();
  uint64_t deadline = during_dns ? now_ms() + BLOCKCHECK_BUDGET_MS : 0;
  assert(probe_blockcheck_scoped_id("unused.invalid", &cfg, &ctx, id, deadline) == -1);
  assert(dns_calls == during_dns);
  rewind(out); char event[2048], token[64]; int lines = 0;
  snprintf(token, sizeof(token), "\"id\":%llu,", (unsigned long long)id);
  while (fgets(event, sizeof(event), out)) {
    assert(strstr(event, token));
    assert(!strstr(event, "\"stage\":\"host\""));
    if (strstr(event, "\"stage\":\"done\"")) {
      assert(strstr(event, "\"interrupted\":true"));
      assert(strstr(event, "\"recommended\":\"\""));
      assert(strstr(event, "\"opened\":0"));
    }
    lines++;
  }
  assert(lines == 2);
  engine_output_off(); fclose(out); clock_advance = 0;
}
int main(void) {
  plat_init();
  struct sockaddr_storage public_check = {0};
  struct sockaddr_in *v4 = (struct sockaddr_in *)&public_check;
  v4->sin_family = AF_INET;
  const char *denied[] = {"127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "169.254.169.254", "100.64.1.1", "198.18.0.1", "224.0.0.1", "192.0.2.1"};
  for (unsigned i = 0; i < sizeof(denied)/sizeof(denied[0]); i++) {
    assert(inet_pton(AF_INET, denied[i], &v4->sin_addr) == 1);
    assert(!blockcheck_public_addr(&public_check));
  }
  assert(inet_pton(AF_INET, "1.1.1.1", &v4->sin_addr) == 1);
  assert(blockcheck_public_addr(&public_check));
  public_check.ss_family = AF_INET6;
  assert(!blockcheck_public_addr(&public_check));
  struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&public_check;
  memset(v6, 0, sizeof(*v6));
  v6->sin6_family = AF_INET6;
  assert(inet_pton(AF_INET6, "2606:4700:4700::1111", &v6->sin6_addr) == 1);
  assert(blockcheck_public_addr(&public_check));
  const char *denied_v6[] = {"::", "::1", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1", "2001:4188:2:600::1"};
  for (unsigned i = 0; i < sizeof(denied_v6)/sizeof(denied_v6[0]); i++) {
    assert(inet_pton(AF_INET6, denied_v6[i], &v6->sin6_addr) == 1);
    assert(!blockcheck_public_addr(&public_check));
  }
  FILE *in = tmpfile(), *out = tmpfile(); assert(in && out);
  char *argv[] = {"shroudly", "--port", "0", "--strategy", "none"};
  assert(engine_main(5, argv, in, out, 1) == 0);
  engine_output_off(); fclose(in); fclose(out);
  doh_set_local("127.0.0.1", 65500); doh_set_strict(1);
  struct sockaddr_storage addr; socklen_t len;
  dns_calls = 0;
  assert(dns_is_censored("unused.invalid") == 0);
  assert(resolve_probe_addr("unused.invalid", 1, &addr, &len) == -1);
  assert(dns_calls == 0); // neither diagnostic nor failure path may bypass strict DNS
  doh_set_strict(0); doh_set_local(NULL, 0);
  expired_scan(71, 0); // queued work has already spent its budget
  expired_scan(72, 1); // DNS returns after the deadline: no TCP or success publication
  expired_scan(0, 0);  // legacy callers retain id 0, never a new Android request
  atomic_store(&g_blockcheck_busy, 1);
  engine_config cfg = {0};
  assert(probe_blockcheck_async_id("unused.invalid", &cfg, 73) == -2);
  uint64_t ttl_generation = fake_ttl_generation();
  assert(engine_start(&cfg) == -4); // probe ownership also fences config reuse
  assert(fake_ttl_generation() == ttl_generation);
  atomic_store(&g_blockcheck_busy, 0);

  /* TLS Flight-1 verification: reject mid-flight stateful freezes (`kernel_stall`) while
   * accepting multi-segment Certificate flights, compact complete flights, and HRR! */
  {
    uint8_t flight[3072];
    memset(flight, 0, sizeof(flight));
    /* Build a valid 117-byte ServerHello body inside a 122-byte 0x16 record */
    flight[0] = 0x16; flight[1] = 0x03; flight[2] = 0x03;
    flight[3] = 0x00; flight[4] = 117;
    flight[5] = 0x02; /* ServerHello */
    flight[6] = 0x00; flight[7] = 0x00; flight[8] = 113;
    flight[9] = 0x03; flight[10] = 0x03;
    memset(flight + 11, 0xAB, 32); /* Normal non-HRR random */

    /* 1) Bare non-HRR ServerHello alone (stalled before Certificate) -> REJECT */
    assert(!tls_server_flight_verified(flight, 122));
    /* 2) Truncated ServerHello (< 122B) -> REJECT */
    assert(!tls_server_flight_verified(flight, 96));

    /* Append ChangeCipherSpec (6 bytes: 122..128) + 3200-byte 0x17 encrypted Certificate flight */
    flight[122] = 0x14; flight[123] = 0x03; flight[124] = 0x03;
    flight[125] = 0x00; flight[126] = 0x01; flight[127] = 0x01;
    flight[128] = 0x17; flight[129] = 0x03; flight[130] = 0x03;
    flight[131] = (uint8_t)((3200 >> 8) & 0xff);
    flight[132] = (uint8_t)(3200 & 0xff);

    /* 3) Packet #2 dropped by MCI mid-Certificate (only 1360B arrived < 2048B) -> REJECT */
    assert(!tls_server_flight_verified(flight, 1360));
    /* 4) Multi-segment Certificate burst (>= 2048B arrived cleanly) -> ACCEPT */
    assert(tls_server_flight_verified(flight, 2200));

    /* 5) Compact complete TLS 1.3 flight (e.g. 600B Ed25519 cert ending cleanly at 733B) -> ACCEPT */
    flight[131] = (uint8_t)((600 >> 8) & 0xff);
    flight[132] = (uint8_t)(600 & 0xff);
    assert(tls_server_flight_verified(flight, 133 + 600));

    /* 6) ServerHello followed by TLS Alert (0x15) -> REJECT */
    flight[128] = 0x15; flight[129] = 0x03; flight[130] = 0x03;
    flight[131] = 0x00; flight[132] = 0x02;
    assert(!tls_server_flight_verified(flight, 135));

    /* 7) RFC 8446 HelloRetryRequest (legitimately ends Flight-1 after ServerHello) -> ACCEPT */
    static const uint8_t hrr_rnd[32] = {
      0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
      0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
      0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
      0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C
    };
    memcpy(flight + 11, hrr_rnd, 32);
    assert(tls_server_flight_verified(flight, 122));
  }

  plat_cleanup();
  puts("ok   BlockCheck IDs, queued expiry, expiry inside OS DNS, no false recommendation, busy rejection, strict DNS, TLS Flight-1 verification");
  return 0;
}
