/* Real resolver publication paths, deterministic interleavings, no DNS I/O. */
#include "../shroudly/src/doh.c"
#include <assert.h>

static int os_calls, move_during_os, cancel_during_os;
static int nested_probe_remaining, nested_last_rc, nested_peak_active;
static struct addrinfo result;
static struct sockaddr_in result_addr;
static resolver_context snapshot(void) {
  mutex_lock(&g_cache_mx);
  resolver_context ctx = context_locked();
  mutex_unlock(&g_cache_mx);
  return ctx;
}
static int publish(resolver_context ctx, const char *host, int family, int last) {
  uint8_t addresses[1][16] = {{8,8,8,0}};
  addresses[0][family == AF_INET ? 3 : 15] = (uint8_t)last;
  struct sockaddr_storage out[1]; socklen_t len[1];
  return answer(&ctx, host, 443, family, addresses, 1, 60, out, len, 1);
}
int __wrap_getaddrinfo(const char *name, const char *service,
                       const struct addrinfo *hints, struct addrinfo **out) {
  (void)service; (void)hints;
  int active_now = plat_resolver_active();
  assert(active_now > 0);
  if (active_now > nested_peak_active) nested_peak_active = active_now;
  os_calls++;
  if (nested_probe_remaining > 0) {
    nested_probe_remaining--;
    struct addrinfo *inner = NULL;
    int rc = plat_getaddrinfo("nested.example", "443", NULL, &inner);
    if (rc != 0) nested_last_rc = rc;
    if (rc == 0 && inner) freeaddrinfo(inner);
  }
  if (cancel_during_os) doh_cancel_pending();
  if (move_during_os) {
    doh_clear_cache();
    assert(publish(snapshot(), name, AF_INET, 9) == 1);
  }
  memset(&result_addr, 0, sizeof(result_addr));
  result_addr.sin_family = AF_INET;
  inet_pton(AF_INET, "8.8.8.8", &result_addr.sin_addr);
  memset(&result, 0, sizeof(result));
  result.ai_family = AF_INET;
  result.ai_addr = (struct sockaddr *)&result_addr;
  result.ai_addrlen = sizeof(result_addr);
  *out = &result;
  return 0;
}
void __wrap_freeaddrinfo(struct addrinfo *p) { assert(p == &result); }
/* Fail immediately if a regression sends any DNS packet. */
ssize_t __wrap_send(int fd, const void *buf, size_t len, int flags) {
  (void)fd; (void)buf; (void)len; (void)flags;
  assert(!"unexpected DNS network I/O"); return -1;
}
ssize_t __wrap_sendto(int fd, const void *buf, size_t len, int flags,
                      const struct sockaddr *to, socklen_t tl) {
  (void)to; (void)tl; return __wrap_send(fd, buf, len, flags);
}
static void *cancel_wait(void *arg) {
  (void)arg;
  sleep_ms(100);
  doh_cancel_pending();
  return NULL;
}
static int build_aaaa_reply(uint8_t *buf, const uint8_t (*ips)[16], int n_ips) {
  static const uint8_t hdr_q[] = {
    0xab, 0xcd, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    7, 'y','o','u','t','u','b','e', 3, 'c','o','m', 0,
    0x00, 0x1c, 0x00, 0x01
  };
  memcpy(buf, hdr_q, sizeof(hdr_q));
  buf[6] = (uint8_t)((n_ips >> 8) & 0xff);
  buf[7] = (uint8_t)(n_ips & 0xff);
  int p = (int)sizeof(hdr_q);
  for (int i = 0; i < n_ips; i++) {
    uint8_t rr_hdr[12] = {
      0xc0, 0x0c,             /* compressed name -> youtube.com */
      0x00, 0x1c,             /* TYPE AAAA (28) */
      0x00, 0x01,             /* CLASS IN */
      0x00, 0x00, 0x00, 0x3c, /* TTL 60 */
      0x00, 0x10              /* RDLENGTH 16 */
    };
    memcpy(buf + p, rr_hdr, 12);
    p += 12;
    memcpy(buf + p, ips[i], 16);
    p += 16;
  }
  return p;
}

static void test_ipv6_poison_and_bogon_filtering(void) {
  doh_add_block_ip("10.10.34.35");
  doh_add_block_ip("10.10.34.0/24");
  doh_add_block_ip("2001:4188:2:600::/64");
  doh_add_block_ip("2001:db8:bad::/48");

  struct in6_addr iran_v6, iran_v6_host, mapped_iran, clean_cf, non_poison_tic, custom_cidr_v6, ula_v6, loop_v6;
  assert(inet_pton(AF_INET6, "2001:4188:2:600::1", &iran_v6) == 1);
  assert(inet_pton(AF_INET6, "2001:4188:2:600:10:10:34:36", &iran_v6_host) == 1);
  assert(inet_pton(AF_INET6, "::ffff:10.10.34.35", &mapped_iran) == 1);
  assert(inet_pton(AF_INET6, "2606:4700:4700::1111", &clean_cf) == 1);
  assert(inet_pton(AF_INET6, "2001:4188:2:601::1", &non_poison_tic) == 1);
  assert(inet_pton(AF_INET6, "2001:db8:bad::beef", &custom_cidr_v6) == 1);
  assert(inet_pton(AF_INET6, "fd12:3456:789a::1", &ula_v6) == 1);
  assert(inet_pton(AF_INET6, "::1", &loop_v6) == 1);

  assert(doh_ipv6_is_blockpage(iran_v6.s6_addr) == 1);
  assert(doh_ipv6_is_blockpage(iran_v6_host.s6_addr) == 1);
  assert(doh_ipv6_is_blockpage(mapped_iran.s6_addr) == 1);
  assert(doh_ipv6_is_blockpage(custom_cidr_v6.s6_addr) == 1);
  assert(doh_ipv6_is_blockpage(clean_cf.s6_addr) == 0);
  assert(doh_ipv6_is_blockpage(non_poison_tic.s6_addr) == 0);
  /* Loopback and ULA are bogons, NOT blockpages (preserves hosts-file / local semantics). */
  assert(doh_ipv6_is_blockpage(loop_v6.s6_addr) == 0);
  assert(doh_ipv6_is_blockpage(ula_v6.s6_addr) == 0);

  struct sockaddr_storage ss;
  memset(&ss, 0, sizeof(ss));
  struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
  s6->sin6_family = AF_INET6;
  s6->sin6_addr = iran_v6_host;
  assert(doh_addr_is_block(&ss) == 1);
  assert(sys_answer_refused(&ss, 0) == 1);
  assert(sys_answer_refused(&ss, 1) == 1); /* Blockpage refused even for trusted local names */

  s6->sin6_addr = ula_v6;
  assert(doh_addr_is_block(&ss) == 1);
  assert(sys_answer_refused(&ss, 0) == 1);
  assert(sys_answer_refused(&ss, 1) == 0); /* ULA allowed for trusted local names (.lan) */

  s6->sin6_addr = clean_cf;
  assert(doh_addr_is_block(&ss) == 0);

  /* Wire AAAA DNS parsing & doh_reply_usable */
  uint8_t wire[512];
  uint8_t out_addrs[DOH_MAX_ADDRS][16];
  int n = 0;
  uint32_t ttl = 0;

  /* 1. Poison-only AAAA (2001:4188:2:600:10:10:34:36) -> DNS_BLOCKED & unusable */
  uint8_t poison_only[1][16];
  memcpy(poison_only[0], iran_v6_host.s6_addr, 16);
  int wlen = build_aaaa_reply(wire, poison_only, 1);
  assert(dns_parse(wire, wlen, 1, out_addrs, DOH_MAX_ADDRS, &n, &ttl) == DNS_BLOCKED);
  assert(n == 0);
  assert(doh_reply_usable(wire, wlen, 28) == 0);

  /* 2. ULA-only AAAA -> DNS_PRIVATE & unusable */
  uint8_t ula_only[1][16];
  memcpy(ula_only[0], ula_v6.s6_addr, 16);
  wlen = build_aaaa_reply(wire, ula_only, 1);
  assert(dns_parse(wire, wlen, 1, out_addrs, DOH_MAX_ADDRS, &n, &ttl) == DNS_PRIVATE);
  assert(doh_reply_usable(wire, wlen, 28) == 0);

  /* 3. Mixed [Iran poison, Clean Cloudflare AAAA] -> strips poison, keeps clean AAAA */
  uint8_t mixed[2][16];
  memcpy(mixed[0], iran_v6_host.s6_addr, 16);
  memcpy(mixed[1], clean_cf.s6_addr, 16);
  wlen = build_aaaa_reply(wire, mixed, 2);
  assert(dns_parse(wire, wlen, 1, out_addrs, DOH_MAX_ADDRS, &n, &ttl) == 0);
  assert(n == 1 && memcmp(out_addrs[0], clean_cf.s6_addr, 16) == 0);
  assert(doh_reply_usable(wire, wlen, 28) == 1);

  /* 4. Genuine empty NOERROR (0 AAAA records) -> DNS_NODATA & usable */
  wlen = build_aaaa_reply(wire, NULL, 0);
  assert(dns_parse(wire, wlen, 1, out_addrs, DOH_MAX_ADDRS, &n, &ttl) == DNS_NODATA);
  assert(doh_reply_usable(wire, wlen, 28) == 1);
}

static void test_cancel_wait(void) {
  // An unanswered local UDP socket models a blackholed forwarder. No sends.
  udp_ask a = {0};
  a.s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  assert(a.s != SOCK_INVALID);
  struct sockaddr_in local = {0};
  local.sin_family = AF_INET; local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(bind(a.s, (struct sockaddr *)&local, sizeof(local)) == 0);
  a.ctx = snapshot();
  pthread_t worker;
  assert(pthread_create(&worker, NULL, cancel_wait, NULL) == 0);
  uint8_t addrs[DOH_MAX_ADDRS][16]; int n = 0; uint32_t ttl = 0;
  uint64_t t = now_ms();
  assert(udp_ask_wait(&a, 5000, addrs, &n, &ttl) == -1);
  assert(now_ms() - t < 1500); // Old implementation waits the full five seconds.
  assert(pthread_join(worker, NULL) == 0);
  udp_ask_close(&a);
  assert(!context_current(&a.ctx));
  doh_resume();
  assert(!context_current(&a.ctx)); // resume must not revive stopped requests
  assert(context_current(&(resolver_context){.generation = doh_generation()}));
}
int main(void) {
  assert(plat_init() == 0);
  doh_init(NULL, NULL);
  resolver_context a = snapshot();
  assert(publish(a, "example.org", AF_INET, 1) == 1);
  plain_failed(&a); assert(g_plain_dead_until > 0);
  doh_clear_cache();
  resolver_context b = snapshot();
  assert(b.generation != a.generation && !g_plain_dead_until);
  for (int family = AF_INET; family <= AF_INET6; family += AF_INET6 - AF_INET) {
    assert(publish(b, "example.org", family, 2) == 1);
    assert(publish(a, "example.org", family, 1) == -1);
    cache_entry *e = cache_find("example.org", family, 0, NULL);
    assert(e && e->addr[0][family == AF_INET ? 3 : 15] == 2);
  }
  plain_failed(&a); assert(!g_plain_dead_until);
  cache_entry *e = cache_find("example.org", AF_INET, 0, NULL);
  e->refreshing = 1; g_refreshing = 2; // one old worker, one current
  refresh_done(&a, "example.org", AF_INET, 0);
  assert(e->refreshing && !e->refresh_after && g_refreshing == 1);
  refresh_done(&b, "example.org", AF_INET, 0);
  assert(!e->refreshing && e->refresh_after > 0 && g_refreshing == 0);

  struct sockaddr_storage sa; socklen_t sl;
  assert(doh_resolve_all("example.org", 443, 0, &sa, &sl, 1) == 1);
  doh_forget_generation("example.org", &sa, a.generation);
  assert(cache_find("example.org", AF_INET, 0, NULL));
  doh_forget_generation("example.org", &sa, b.generation);
  assert(!cache_find("example.org", AF_INET, 0, NULL));

  // A -> B -> A endpoint/configuration still has a different generation.
  doh_set_local("127.0.0.1", 1234);
  resolver_context first = snapshot();
  doh_set_local("127.0.0.1", 4321);
  doh_set_local("127.0.0.1", 1234);
  assert(!context_current(&first));
  resolver_context same = snapshot();
  doh_set_local("127.0.0.1", 1234);
  assert(context_current(&same)); // no-op is not a new epoch
  doh_set_strict(1);
  assert(!context_current(&same) && doh_strict());
  assert(!first.strict && first.port == 1234); // immutable configuration
  doh_set_local(NULL, 0);
  doh_set_strict(0);

  // A refresh scheduled before a clear cannot start queries in the new epoch.
  refresh_job *job = calloc(1, sizeof(*job)); assert(job);
  job->ctx = snapshot(); job->family = AF_INET; strcpy(job->name, "router");
  g_refreshing = 1;
  doh_clear_cache();
  assert(g_refreshing == 1 && doh_worker_count() == 1); // invalidation is not worker completion
  refresh_thread(job);
  assert(g_refreshing == 0 && doh_worker_count() == 0 && os_calls == 0);
  // Clear during the real OS fallback: old output is neither returned nor cached.
  move_during_os = 1;
  assert(doh_resolve_all("router", 443, 0, &sa, &sl, 1) == -1);
  assert(os_calls == 1);
  e = cache_find("router", AF_INET, 0, NULL);
  assert(e && e->addr[0][3] == 9);
  test_cancel_wait();
  // Cancellation during a non-cancellable OS call discards its eventual answer.
  move_during_os = 0; cancel_during_os = 1;
  assert(doh_resolve_all("localprinter", 443, 0, &sa, &sl, 1) == -1);
  assert(!cache_find("localprinter", AF_INET, 0, NULL));
  int before = os_calls;
  assert(doh_resolve_all("anotherprinter", 443, 0, &sa, &sl, 1) == -1);
  assert(os_calls == before); // no fallback admission after stop
  doh_resume(); cancel_during_os = 0;
  assert(doh_resolve_all("localprinter", 443, 0, &sa, &sl, 1) == 1);
  test_ipv6_poison_and_bogon_filtering();
  // Router-safe plat_getaddrinfo concurrency cap (1 under router-safe, 4 otherwise)
  // and CPE OS-DNS fallback shield when encrypted DoH port is configured.
  {
    struct addrinfo *ai = NULL;
    plat_set_router_safe(1);
    assert(plat_is_router_safe() == 1);
    nested_probe_remaining = 1;
    nested_last_rc = 0;
    nested_peak_active = 0;
    int before_cap = os_calls;
    assert(plat_getaddrinfo("outer.example", "443", NULL, &ai) == 0);
    if (ai) freeaddrinfo(ai);
    assert(os_calls == before_cap + 1); // 2nd concurrent call rejected before syscall
    assert(nested_last_rc == EAI_AGAIN);
    assert(nested_peak_active == 1);
    assert(plat_resolver_active() == 0);

    plat_set_router_safe(0);
    assert(plat_is_router_safe() == 0);
    nested_probe_remaining = 4; // outer (1) + 3 inner (2..4) succeed, 5th rejected
    nested_last_rc = 0;
    nested_peak_active = 0;
    before_cap = os_calls;
    ai = NULL;
    assert(plat_getaddrinfo("outer4.example", "443", NULL, &ai) == 0);
    if (ai) freeaddrinfo(ai);
    assert(os_calls == before_cap + 4);
    assert(nested_last_rc == EAI_AGAIN);
    assert(nested_peak_active == 4);
    assert(plat_resolver_active() == 0);

    // Under router-safe + active DoH port, public names skip OS getaddrinfo on DoH failure,
    // while LAN names (.local / single-label) still use OS DNS.
    doh_clear_cache();
    doh_set_local("127.0.0.1", 15353);
    plat_set_router_safe(1);
    udp_ask empty_fwd = {.s = SOCK_INVALID};
    resolver_context rs_ctx = snapshot();
    plain_failed(&rs_ctx); // isolate OS fallback path without UDP I/O
    int before_shield = os_calls;
    assert(resolve_fallback(&rs_ctx, "blocked-wan.example.com", 443, 0, 0, &empty_fwd, &sa, &sl, 1) == -1);
    assert(os_calls == before_shield); // zero CPE OS-DNS hits for WAN hostnames
    assert(resolve_fallback(&rs_ctx, "modem.local", 443, 0, 0, &empty_fwd, &sa, &sl, 1) == 1);
    assert(os_calls == before_shield + 1); // LAN .local still resolves
    assert(resolve_fallback(&rs_ctx, "homegateway", 443, 0, 0, &empty_fwd, &sa, &sl, 1) == 1);
    assert(os_calls == before_shield + 2); // single-label LAN host still resolves

    // Without DoH forwarder (port == 0), OS DNS remains available even under router-safe.
    doh_set_local(NULL, 0);
    resolver_context nodoh_ctx = snapshot();
    plain_failed(&nodoh_ctx);
    assert(resolve_fallback(&nodoh_ctx, "wan-nodoh.example.com", 443, 0, 0, &empty_fwd, &sa, &sl, 1) == 1);
    assert(os_calls == before_shield + 3);

    g_plain_dead_until = 0;
    plat_set_router_safe(0);
    doh_clear_cache();
  }
  puts("ok   Router-safe os_dns cap (1 vs 4) & CPE OS-DNS shield (WAN skipped when DoH active, LAN preserved)");
  puts("ok   LN-15 IPv6 DNS poison (2001:4188:2:600::/64), CIDR block-ip, bogon/ULA filtering, doh_reply_usable");
  puts("ok   DNS cancellation: pending UDP wait, no stale resume, delayed OS answer, stopped admission, fresh restart");
  puts("ok   DNS generations: stale IPv4/IPv6 publication, resolver backoff, refresh ownership, forget, config A-B-A, delayed OS reply");
  assert(plat_resolver_active() == 0);
  plat_cleanup();
  return 0;
}
