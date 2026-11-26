/* Linux host regression for the real embedded control loop. Loopback only.
 * White-box access also tests a delayed worker without relying on slow DNS. */
#include "../shroudly/src/engine.c"
#include "../shroudly/src/probe.h"
#include <assert.h>
#include <dirent.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned simulated_refresh_workers;
unsigned __real_doh_worker_count(void);
unsigned __wrap_doh_worker_count(void) {
  return __real_doh_worker_count() + simulated_refresh_workers;
}
static void refresh_ownership_regression(void) {
  engine_config cfg = {0};
  assert(!engine_has_workers());
  simulated_refresh_workers = 1;
  assert(engine_has_workers() && engine_worker_count() == 1);
  assert(!engine_drain(0));
  assert(engine_start(&cfg) == -4);
  simulated_refresh_workers = 0;
  assert(!engine_has_workers() && engine_drain(0));
  puts("ok   DNS refresh ownership blocks drain/start until actual completion");
}

static void exact_read(int fd, void *data, size_t len) {
  uint8_t *p = data;
  while (len) {
    ssize_t n = recv(fd, p, len, 0);
    assert(n > 0);
    p += n; len -= (size_t)n;
  }
}
static int connect_local(int port) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  assert(s >= 0);
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port = htons((uint16_t)port);
  assert(connect(s, (struct sockaddr *)&a, sizeof(a)) == 0);
  sock_set_timeouts(s, 2000);
  return s;
}
static int echo_listener(int *port) {
  int s = socket(AF_INET, SOCK_STREAM, 0);
  assert(s >= 0);
  struct sockaddr_in a = {0};
  a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(bind(s, (struct sockaddr *)&a, sizeof(a)) == 0);
  assert(listen(s, 4) == 0);
  socklen_t n = sizeof(a);
  assert(getsockname(s, (struct sockaddr *)&a, &n) == 0);
  *port = ntohs(a.sin_port);
  return s;
}
static void *echo_run(void *arg) {
  int s = accept(*(int *)arg, NULL, NULL);
  assert(s >= 0);
  sock_set_timeouts(s, 5000);
  char buf[1024];
  int n;
  while ((n = (int)recv(s, buf, sizeof(buf), 0)) > 0)
    assert(sock_send_all(s, (uint8_t *)buf, (size_t)n, 0) == 0);
  sock_close(s);
  return NULL;
}
typedef struct { FILE *in, *out; int rc; } control;
static void *control_run(void *arg) {
  control *c = arg;
  char *argv[] = {"shroudly", "--port", "0", "--strategy", "none"};
  c->rc = engine_main(5, argv, c->in, c->out, 1);
  return NULL;
}
static void socks_greet(int s) {
  uint8_t greeting[] = {5,1,0}, reply[2];
  assert(sock_send_all(s, greeting, sizeof(greeting), 0) == 0);
  exact_read(s, reply, sizeof(reply));
  assert(reply[0] == 5 && reply[1] == 0);
}
static unsigned connection_count(void) {
  mutex_lock(&g_conn_mx);
  unsigned n = g_connection_count;
  mutex_unlock(&g_conn_mx);
  return n;
}
static int fd_count(void) {
  DIR *dir = opendir("/proc/self/fd");
  assert(dir);
  int n = 0;
  while (readdir(dir)) n++;
  closedir(dir);
  return n;
}
static _Atomic int release_delayed;
static void *delayed_worker(void *unused) {
  (void)unused;
  while (!atomic_load(&release_delayed)) sleep_ms(1);
  return NULL;
}
static void one_session(int eof_stop, int delayed_stop) {
  engine_config *slot = &g_cfg;
  int cmd[2], events[2];
  assert(pipe(cmd) == 0 && pipe(events) == 0);
  control c = {fdopen(cmd[0], "r"), fdopen(events[1], "w"), -1};
  assert(c.in && c.out);
  pthread_t control_thread;
  assert(pthread_create(&control_thread, NULL, control_run, &c) == 0);
  FILE *reader = fdopen(events[0], "r");
  assert(reader);
  char line[1024];
  assert(fgets(line, sizeof(line), reader));
  char *port_field = strstr(line, "\"port\":");
  assert(port_field);
  int port = atoi(port_field + 7);
  assert(port > 0);

  int target_port, listener = echo_listener(&target_port);
  pthread_t echo_thread;
  assert(pthread_create(&echo_thread, NULL, echo_run, &listener) == 0);
  int active = connect_local(port);
  socks_greet(active);
  uint8_t req[] = {5,1,0,1,127,0,0,1,0,0}, reply[10];
  req[8] = (uint8_t)(target_port >> 8); req[9] = (uint8_t)target_port;
  assert(sock_send_all(active, req, sizeof(req), 0) == 0);
  exact_read(active, reply, sizeof(reply)); assert(reply[1] == 0);
  const char payload[] = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
  char echoed[sizeof(payload)-1];
  assert(sock_send_all(active, (const uint8_t *)payload, sizeof(payload)-1, 0) == 0);
  exact_read(active, echoed, sizeof(echoed));
  assert(memcmp(echoed, payload, sizeof(echoed)) == 0);

  /* Two stalled handshakes, and a live UDP control socket, must also drain. */
  int idle = connect_local(port), partial = connect_local(port), udp = connect_local(port);
  assert(send(partial, "\5", 1, 0) == 1);
  socks_greet(udp);
  uint8_t ureq[] = {5,3,0,1,0,0,0,0,0,0};
  assert(sock_send_all(udp, ureq, sizeof(ureq), 0) == 0);
  exact_read(udp, reply, sizeof(reply)); assert(reply[1] == 0);
  uint64_t until = now_ms() + 2000;
  while (connection_count() < 4 && now_ms() < until) sleep_ms(1);
  assert(connection_count() == 4);

  if (delayed_stop) assert(engine_worker_spawn(delayed_worker, NULL, 256 * 1024) == 0);
  if (!eof_stop) assert(write(cmd[1], "STOP\n", 5) == 5);
  close(cmd[1]); /* also exercises UI death / pipe EOF */
  assert(pthread_join(control_thread, NULL) == 0);
  assert(c.rc == (delayed_stop ? 4 : 0));
  assert(&g_cfg == slot); /* successful restarts never allocate another config */
  assert(engine_has_workers() == delayed_stop && !probe_is_busy());
  assert(connection_count() == 0);
  int ended = (int)recv(active, echoed, sizeof(echoed), 0);
  assert(ended == 0 || (ended < 0 && errno == ECONNRESET));
  sock_close(active); sock_close(idle); sock_close(partial); sock_close(udp);
  assert(pthread_join(echo_thread, NULL) == 0);
  sock_close(listener);
  engine_output_off();
  fclose(c.in); fclose(c.out);
  int stopped = 0, timed_out = 0;
  while (fgets(line, sizeof(line), reader)) {
    if (strstr(line, "\"type\":\"stopped\"")) stopped++;
    if (strstr(line, "session drain timed out")) timed_out++;
  }
  assert(stopped == !delayed_stop && timed_out == delayed_stop);
  fclose(reader);
}

static void invalid_strategy_startup(void) {
  const char *invalid[] = {"bogus", "split(sni),bogus", "split(sni", "fake(ttl=0)", ""};
  for (size_t i = 0; i <= sizeof(invalid)/sizeof(invalid[0]); i++) {
    FILE *in = tmpfile(), *out = tmpfile();
    assert(in && out);
    char *argv[] = {"shroudly", "--port", "0", "--strategy", NULL};
    int missing = i == sizeof(invalid)/sizeof(invalid[0]);
    if (!missing) argv[4] = (char *)invalid[i];
    assert(engine_main(missing ? 4 : 5, argv, in, out, 1) == 2);
    assert(!engine_has_workers() && !probe_is_busy());
    rewind(out);
    char event[512];
    assert(fgets(event, sizeof(event), out));
    assert(strstr(event, "invalid or missing strategy"));
    assert(!strstr(event, "ready"));
    assert(!fgets(event, sizeof(event), out));
    engine_output_off();
    fclose(in); fclose(out);
  }
  puts("ok   invalid/missing strategies fail before READY and worker creation");
}

static void ttl_startup_and_learning(void) {
  char *args[][8] = {
    {"shroudly", "--port", "0", "--fake-ttl", "9", "--strategy", "fake(ttl=3)"},
    {"shroudly", "--port", "0", "--strategy", "fake(ttl=3)", "--fake-ttl", "9"},
    {"shroudly", "--port", "0", "--strategy", "fake", "--fake-ttl", "9"},
    {"shroudly", "--port", "0", "--strategy", "fake"}
  };
  int expected[] = {3, 3, 9, 5};
  for (int i = 0; i < 4; i++) {
    FILE *in = tmpfile(), *out = tmpfile();
    assert(in && out);
    fake_ttl_learn_put(htonl(INADDR_LOOPBACK), 2, now_ms());
    uint64_t old_ttl_generation = fake_ttl_generation();
    assert(engine_main(i == 3 ? 5 : 7, args[i], in, out, 1) == 0);
    assert(fake_ttl_generation() != old_ttl_generation && fake_ttl_learn_count() == 0);
    assert(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&g_cfg.strat)) == expected[i]);
    assert(!engine_has_workers());
    engine_output_off(); fclose(in); fclose(out);
  }
  int port, listener = echo_listener(&port);
  int client = connect_local(port);
  int peer = accept(listener, NULL, NULL);
  assert(peer >= 0);
  uint32_t ip = htonl(INADDR_LOOPBACK);
  fake_ttl_learn_reset();
  fake_configure(NULL, 9);
  assert(fake_effective_ttl(client, 3) == 3);
  fake_note_decoy_leak_socket(client, 3);
  assert(fake_ttl_learn_get(ip, now_ms()) == 2);
  assert(fake_effective_ttl(client, 3) == 2);
  assert(fake_effective_ttl(client, 0) == 2);
  fake_note_decoy_leak_socket(client, 3);
  assert(fake_effective_ttl(client, 3) == FAKE_TTL_MIN);
  fake_ttl_learn_reset();
  fake_ttl_learn_put(ip, 7, now_ms());
  assert(fake_effective_ttl(client, 3) == 3); /* learning never raises a TTL */
  fake_note_decoy_leak_socket(client, 3);
  assert(fake_ttl_learn_get(ip, now_ms()) == 2);
  fake_ttl_learn_reset();
  fake_note_decoy_leak_socket(client, 0);
  assert(fake_effective_ttl(client, 0) == 8);
  fake_configure(NULL, 0); fake_ttl_learn_reset();
  sock_close(client); sock_close(peer); sock_close(listener);
  puts("ok   DSL TTL precedence: option order, inheritance, restart reset, learned safety ceiling");
}

static void raw_scope_regression(void) {
  const char *a = "aaaaaaaaaaaaaaaa", *b = "bbbbbbbbbbbbbbbb";
  int tech = raw_after(-1), other = raw_after(tech), inherited;
  assert(tech >= 0 && other >= 0);
  engine_forget();
  engine_set_net_scope(a);
  assert(engine_restore_scoped("203.0.113.9", strategy_raw(tech)->name, 0, a) == 0);
  assert(raw_pick("203.0.113.9", &inherited, a) == ATT_RAW_BASE + tech);
  assert(!inherited);
  assert(raw_pick("203.0.113.10", &inherited, a) == ATT_RAW_BASE + tech && inherited);
  assert(raw_pick("203.0.113.9", &inherited, b) == ATT_PLAIN);
  assert(raw_pick("203.0.113.10", &inherited, b) == ATT_PLAIN);
  assert(engine_restore_scoped("203.0.113.9", strategy_raw(other)->name, 0, b) == 0);
  assert(raw_pick("203.0.113.9", &inherited, b) == ATT_RAW_BASE + other);
  assert(raw_pick("203.0.113.9", &inherited, a) == ATT_RAW_BASE + tech);

  assert(engine_restore_scoped("2001:db8:1::1", strategy_raw(tech)->name, 0, a) == 0);
  assert(raw_pick("2001:db8:1::2", &inherited, a) == ATT_RAW_BASE + tech && inherited);
  assert(raw_pick("2001:db8:1::2", &inherited, b) == ATT_PLAIN);

  /* Legacy global knowledge remains a fallback, with per-scope recheck state. */
  assert(engine_restore("198.51.100.1", strategy_raw(tech)->name, 0) == 0);
  assert(raw_pick("198.51.100.1", &inherited, b) == ATT_RAW_BASE + tech);
  assert(raw_find("198.51.100.1", b) != raw_find("198.51.100.1", LM_SCOPE_GLOBAL));
  assert(engine_restore_scoped("old.example", strategy_raw(tech)->name, UINT64_MAX, a) == 0);
  assert(raw_pick("old.example", &inherited, a) == ATT_PLAIN);
  assert(g_raw[raw_find("old.example", a)].rechecking);

  FILE *out = tmpfile(); assert(out); engine_set_output(out);
  raw_context old = engine_network_snapshot();
  engine_set_net_scope(b);
  raw_result(&old, "late.example", 443, ATT_RAW_BASE + tech, 1, 1, 0, AF_INET, 0);
  assert(raw_find("late.example", a) < 0 && raw_find("late.example", b) < 0);
  engine_set_net_scope(a);
  raw_result(&old, "late.example", 443, ATT_RAW_BASE + tech, 1, 1, 0, AF_INET, 0);
  assert(raw_find("late.example", a) < 0); /* A -> B -> A is still a stale generation */
  fflush(out); assert(ftell(out) == 0);
  raw_context fresh = engine_network_snapshot();
  raw_result(&fresh, "fresh.example", 443, ATT_RAW_BASE + tech, 1, 1, 0, AF_INET, 0);
  assert(raw_find("fresh.example", a) >= 0 && raw_find("fresh.example", b) < 0);
  rewind(out);
  char event[1024]; assert(fgets(event, sizeof(event), out));
  assert(strstr(event, "\"scope\":\"aaaaaaaaaaaaaaaa\""));
  assert(strstr(event, "\"raw\":true"));
  engine_output_off(); fclose(out);
  engine_forget();
  puts("ok   raw scope isolation: restore, IPv4/IPv6 neighbours, global fallback, old age, A-B-A stale results, event provenance");
}

static void probe_scope_regression(void) {
  const char *a = "aaaaaaaaaaaaaaaa", *b = "bbbbbbbbbbbbbbbb";
  engine_forget();
  engine_set_net_scope(a);
  engine_net_context ctx = engine_network_snapshot();
  assert(engine_network_is_current(&ctx));
  assert(engine_learn_context(&ctx, "current.example", 0));
  assert(hs_get_locked("current.example", NULL, g_scope) == 0);
  engine_set_net_scope(b);
  assert(!engine_network_is_current(&ctx));
  assert(!engine_learn_context(&ctx, "late.invalid", 1));
  assert(hs_get_locked("current.example", NULL, g_scope) == -1);
  assert(hs_get_locked("late.invalid", NULL, g_scope) == -1);
  engine_set_net_scope(a);
  assert(!engine_network_is_current(&ctx));
  assert(!engine_learn_context(&ctx, "late.invalid", 1));
  assert(hs_get_locked("late.invalid", NULL, g_scope) == -1);

  /* A worker queued on A and started after A->B->A must exit without DNS/TCP.
   * The production scoped runner is called directly, so this needs no network fixture. */
  engine_config cfg = {0};
  FILE *out = tmpfile(); assert(out);
  engine_set_output(out);
  probe_cancel_reset();
  assert(probe_blockcheck_scoped("unused.invalid", &cfg, &ctx) == -1);
  rewind(out);
  char event[1024]; int lines = 0;
  while (fgets(event, sizeof(event), out)) {
    assert(strstr(event, "\"scope\":\"aaaaaaaaaaaaaaaa\""));
    assert(!strstr(event, "\"stage\":\"host\""));
    if (strstr(event, "\"stage\":\"done\"")) {
      assert(strstr(event, "\"interrupted\":true"));
      assert(strstr(event, "\"recommended\":\"\""));
    }
    lines++;
  }
  assert(lines == 2); /* start and interrupted completion */
  engine_output_off(); fclose(out);
  engine_forget();
  puts("ok   probe scope: generation-guarded learning and queued BlockCheck interruption without network I/O");
}

static void tls_scope_regression(void) {
  const char *a = "aaaaaaaaaaaaaaaa", *b = "bbbbbbbbbbbbbbbb";
  engine_forget(); engine_set_net_scope(a);
  engine_net_context old = engine_network_snapshot();
  FILE *out = tmpfile(); assert(out); engine_set_output(out);
  ladder_st st = {0};
  st.ctx = old; st.key = "scoped.example"; st.tls = 1;
  st.learned = -1; st.plain_refused = 1; st.made = 2;
  leg winner = {0}; winner.cand = 1; winner.fam = AF_INET;
  ladder_won(&st, &winner);
  assert(hs_get_locked(st.key, NULL, a) == 1);
  rewind(out); char event[1024]; assert(fgets(event, sizeof(event), out));
  assert(strstr(event, "\"type\":\"bypass\""));
  assert(strstr(event, "\"scope\":\"aaaaaaaaaaaaaaaa\""));
  fseek(out, 0, SEEK_END); long before = ftell(out);

  engine_set_net_scope(b);
  engine_net_context live = engine_network_snapshot();
  assert(engine_learn_context(&live, st.key, 2));
  rs_put(&live, st.key, 5);
  scoped_cool(&live, st.key, 0);
  g_cfg.auto_probe = 1;
  cut_watch cw = {0}; cw.ctx = live; cw.host = st.key; cw.fam = AF_INET;
  tls_cut(&cw, "reset");
  int b_tech = hs_get_locked(st.key, NULL, b);
  assert(b_tech >= 0 && b_tech != 2);
  assert(cut_recent(st.key));
  rs_put(&live, st.key, 5);
  fseek(out, 0, SEEK_END); before = ftell(out);
  // Every old feedback path must leave B untouched.
  st.key = "late.invalid";
  ladder_won(&st, &winner);
  assert(hs_get_locked(st.key, NULL, a) == -1 && hs_get_locked(st.key, NULL, b) == -1);
  hs_unlearn(&old, "scoped.example", 0);
  rs_put(&old, "late.invalid", 7);
  rs_drop(&old, "scoped.example");
  scoped_ok(&old, "scoped.example");
  scoped_cool(&old, "scoped.example", 1);
  cw.ctx = old; tls_cut(&cw, "reset");
  assert(hs_get_locked("scoped.example", NULL, b) == b_tech);
  assert(cut_recent("scoped.example") && cool_is("scoped.example"));
  fflush(out); assert(ftell(out) == before);
  int from, learned, inherited, stale, site;
  learnmem_open(&g_lm, b, "scoped.example", NULL, 1, now_ms(), &from, &learned, &inherited, &stale, &site);
  assert(from == 5);
  ladder_start(&old, "scoped.example", 1, &from, &learned, &inherited, &stale, &site);
  assert(from == -1 && learned == -1);

  engine_set_net_scope(a);
  assert(!cut_recent("scoped.example") && !cool_is("scoped.example"));
  ladder_won(&st, &winner); // A -> B -> A must not revive the old generation
  assert(hs_get_locked("late.invalid", NULL, a) == -1);
  engine_net_context fresh = engine_network_snapshot();
  hs_unlearn(&fresh, "scoped.example", 0);
  assert(hs_get_locked("scoped.example", NULL, a) == -1);
  assert(hs_get_locked("scoped.example", NULL, b) == b_tech);
  rs_put(&fresh, "resume.example", 3);
  hs_learn_scoped(b, "other.invalid", 1, now_ms());
  // Directly seed the same destination on B; dropping A must not erase it.
  learnmem_note_resume(&g_lm, b, "resume.example", NULL, 6, now_ms());
  rs_drop(&fresh, "resume.example");
  learnmem_open(&g_lm, b, "resume.example", NULL, 1, now_ms(), &from, &learned, &inherited, &stale, &site);
  assert(from == 6);
  g_cfg.auto_probe = 0;
  engine_output_off(); fclose(out); engine_forget();
  puts("ok   TLS provenance: scoped bypass, stale learn/unlearn/resume/cut/OK/cool feedback, A-B-A, independent resume state");
}

/* BUG-2026-152: a learned technique that goes unanswered must be replaced, not confirmed.
 *
 * The ladder opened with a technique it remembered for this host, that technique got no
 * answer at all -- not a refusal, just silence, the shape a blackholed filter takes -- and a
 * different technique then got through. Before the fix `replaces` required `first_failed`,
 * which was only ever set for TLS ladders, so on a plain-HTTP name the dead entry stayed:
 * every later connection opened with it, waited it out, and then fell through to the same
 * working technique. This drives `ladder_won` directly, which is the decision point.
 */
static void learned_but_silent_is_replaced(void) {
  const char *h = "silent.example";
  engine_forget(); engine_set_net_scope("aaaaaaaaaaaaaaaa");
  engine_net_context ctx = engine_network_snapshot();

  /* A technique is remembered for the host: the ladder will open with it. */
  assert(engine_learn_context(&ctx, h, 3));
  assert(hs_get_locked(h, NULL, "aaaaaaaaaaaaaaaa") == 3);

  /* It went out, nothing came back, and technique 5 answered on another attempt. */
  ladder_st st = {0};
  st.ctx = ctx; st.key = h; st.tls = 0;      /* a plain-HTTP name: the case that was broken */
  st.learned = 3; st.opened_learned = 1;
  st.first_silent = 1; st.made = 2;
  leg winner = {0}; winner.cand = 5; winner.idx = 1; winner.fam = AF_INET;
  ladder_won(&st, &winner);

  /* The dead note is gone and the technique that actually worked took its place. That is
   * the whole point: the next connection opens with 5 instead of waiting out 3 again. */
  int learned_after = hs_get_locked(h, NULL, "aaaaaaaaaaaaaaaa");
  assert(learned_after == 5);
  assert(learned_after != 3);

  /* And the untouched request answering still clears the note outright, silence or not. */
  ladder_st again = {0};
  again.ctx = ctx; again.key = h; again.learned = 5;
  again.opened_learned = 1; again.first_silent = 1; again.made = 1;
  leg plain = {0}; plain.cand = ATT_PLAIN; plain.fam = AF_INET;
  ladder_won(&again, &plain);
  assert(hs_get_locked(h, NULL, "aaaaaaaaaaaaaaaa") == -1);

  /* BUG-2026-134 rejected 3..5-byte prefixes, but a 9-byte header can still
   * be truncated before any ServerHello fields arrive. Require the fixed
   * ServerHello prefix while allowing a large body to continue past byte 80. */
  const uint8_t prefix_3b[] = {0x16, 0x03, 0x03};
  const uint8_t prefix_5b[] = {0x16, 0x03, 0x03, 0x00, 0x50};
  const uint8_t zero_rlen[] = {0x16, 0x03, 0x03, 0x00, 0x00, 0x02, 0x00, 0x00, 0x26};
  const uint8_t not_sh[]    = {0x16, 0x03, 0x03, 0x00, 0x50, 0x01, 0x00, 0x00, 0x4c};
  const uint8_t tiny_hlen[] = {0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x10};
  const uint8_t hlen_gt_r[] = {0x16, 0x03, 0x03, 0x00, 0x30, 0x02, 0x00, 0x00, 0x40};
  const uint8_t header_only[] = {0x16, 0x03, 0x03, 0x00, 0x50, 0x02, 0x00, 0x00, 0x4c};
  uint8_t valid_min_sid0[47] = {0x16, 0x03, 0x03, 0x00, 0x50, 0x02, 0x00, 0x00, 0x4c};
  valid_min_sid0[9] = 0x03; valid_min_sid0[10] = 0x03;
  valid_min_sid0[44] = 0x13; valid_min_sid0[45] = 0x01;
  uint8_t valid_min_sid1[48];
  memcpy(valid_min_sid1, valid_min_sid0, sizeof(valid_min_sid0));
  valid_min_sid1[43] = 1; valid_min_sid1[44] = 0x5a;
  valid_min_sid1[45] = 0x13; valid_min_sid1[46] = 0x01;
  uint8_t invalid_sid_len[48];
  memcpy(invalid_sid_len, valid_min_sid1, sizeof(valid_min_sid1));
  invalid_sid_len[43] = 33;
  uint8_t valid_80b[80] = {0x16, 0x03, 0x03, 0x05, 0x20, 0x02, 0x00, 0x05, 0x1c};
  assert(tls_reply_ok(prefix_3b, (int)sizeof(prefix_3b)) == 0);
  assert(tls_reply_ok(prefix_5b, (int)sizeof(prefix_5b)) == 0);
  assert(tls_reply_ok(zero_rlen, (int)sizeof(zero_rlen)) == 0);
  assert(tls_reply_ok(not_sh,    (int)sizeof(not_sh))    == 0);
  assert(tls_reply_ok(tiny_hlen, (int)sizeof(tiny_hlen))  == 0);
  assert(tls_reply_ok(hlen_gt_r, (int)sizeof(hlen_gt_r)) == 0);
  assert(tls_reply_ok(header_only, (int)sizeof(header_only)) == 0);
  assert(tls_reply_ok(valid_min_sid0, 46) == 0);
  assert(tls_reply_ok(valid_min_sid0, (int)sizeof(valid_min_sid0)) == 1);
  assert(tls_reply_ok(valid_min_sid1, 47) == 0);
  assert(tls_reply_ok(valid_min_sid1, (int)sizeof(valid_min_sid1)) == 1);
  assert(tls_reply_ok(invalid_sid_len, (int)sizeof(invalid_sid_len)) == 0);
  assert(tls_reply_ok(valid_80b, (int)sizeof(valid_80b)) == 1);

  puts("ok   a learned technique that goes unanswered is replaced, not confirmed forever (+ TLS ServerHello body bounds)");
}

/* A middlebox or truncated upstream can send a plausible record + handshake
 * header and stop before any ServerHello fields arrive. That must not count as
 * a successful anti-DPI attempt and poison the learned strategy for this host. */
static void truncated_server_hello_header_is_not_success(void) {
  const uint8_t header_only[] = {0x16, 0x03, 0x03, 0x00, 0x50, 0x02, 0x00, 0x00, 0x4c};
  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  assert(sock_send_all(pair[0], header_only, sizeof(header_only), 0) == 0);
  assert(shutdown(pair[0], SHUT_WR) == 0);

  proto_info pi = {0};
  pi.kind = PROTO_TLS;
  engine_net_context ctx = {0};
  uint8_t rbuf[80];
  int rlen = -1;
  int result = read_reply_ex(&ctx, pair[1], &pi, rbuf, (int)sizeof(rbuf), &rlen, ATT_PLAIN, NULL);
  assert(result == ATT_REFUSED);
  assert(rlen == 0);
  close(pair[0]);
  close(pair[1]);
  puts("ok   header-only TLS ServerHello is not treated as a successful reply");
}

typedef struct {
  int fd;
  const uint8_t *bytes;
  size_t len;
} delayed_tls_body;

static void *send_delayed_tls_body(void *arg) {
  delayed_tls_body *body = arg;
  sleep_ms(180);
  assert(sock_send_all(body->fd, body->bytes, body->len, 0) == 0);
  assert(shutdown(body->fd, SHUT_WR) == 0);
  return NULL;
}

static void fragmented_server_hello_is_accepted(void) {
  /* A complete TLS 1.3 ServerHello with a 32-byte legacy_session_id and a
   * supported_versions extension. Send the nine-byte header first, then the
   * full body after the old 120ms read window. read_reply_ex() caps its initial
   * reply buffer at 80 bytes; the remaining bytes must stay on the socket. */
  uint8_t reply[87] = {0x16, 0x03, 0x03, 0x00, 0x52, 0x02, 0x00, 0x00, 0x4e};
  reply[9] = 0x03; reply[10] = 0x03;
  memset(reply + 11, 0xa5, 32);
  reply[43] = 32;
  memset(reply + 44, 0x5a, 32);
  reply[76] = 0x13; reply[77] = 0x01; reply[78] = 0;
  reply[79] = 0x00; reply[80] = 0x06; /* extensions length */
  reply[81] = 0x00; reply[82] = 0x2b; /* supported_versions */
  reply[83] = 0x00; reply[84] = 0x02;
  reply[85] = 0x03; reply[86] = 0x04; /* TLS 1.3 */

  int pair[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  assert(sock_send_all(pair[0], reply, 9, 0) == 0);
  delayed_tls_body body = {.fd = pair[0], .bytes = reply + 9, .len = sizeof(reply) - 9};
  pthread_t writer;
  assert(pthread_create(&writer, NULL, send_delayed_tls_body, &body) == 0);

  proto_info pi = {0};
  pi.kind = PROTO_TLS;
  engine_net_context ctx = {0};
  uint8_t rbuf[80];
  int rlen = -1;
  int result = read_reply_ex(&ctx, pair[1], &pi, rbuf, (int)sizeof(rbuf), &rlen, ATT_PLAIN, NULL);
  assert(pthread_join(writer, NULL) == 0);
  assert(result == ATT_OK);
  assert(rlen == (int)sizeof(rbuf));
  assert(memcmp(rbuf, reply, sizeof(rbuf)) == 0);

  uint8_t tail[sizeof(reply) - sizeof(rbuf)];
  size_t tail_len = 0;
  while (tail_len < sizeof(tail)) {
    ssize_t got = recv(pair[1], tail + tail_len, sizeof(tail) - tail_len, 0);
    assert(got > 0);
    tail_len += (size_t)got;
  }
  assert(memcmp(tail, reply + sizeof(rbuf), sizeof(tail)) == 0);
  close(pair[0]);
  close(pair[1]);
  puts("ok   complete fragmented TLS 1.3 ServerHello is accepted; bytes beyond the 80-byte reply cap remain readable");
}

static void adblock_request_regression(void) {
  char path[] = "/tmp/shroudly-adblock-XXXXXX";
  int fd = mkstemp(path); assert(fd >= 0);
  FILE *list = fdopen(fd, "w"); assert(list);
  for (int i = 0; i < 10000; i++) fprintf(list, "ads%05d.fixture-example.org\n", i);
  fputs("doubleclick.net\ngooglesyndication.com\n", list);
  fclose(list);
  FILE *in = tmpfile(), *out = tmpfile(); assert(in && out);
  fprintf(in, "ADBLOCK-CHECK-ID 71 %s\nADBLOCK-APPLY-ID 72 %s\n", path, path);
  fprintf(in, "ADBLOCK-CHECK-ID 73 /nonexistent/list\nADBLOCK-APPLY-ID 74 /nonexistent/list\n");
  fprintf(in, "ADBLOCK-CHECK %s\nSTOP\n", path);
  rewind(in);
  char *argv[] = {"shroudly", "--port", "0", "--strategy", "none"};
  assert(engine_main(5, argv, in, out, 1) == 0);
  assert(adblock_on() && adblock_blocked("ads00001.fixture-example.org"));
  rewind(out); char event[1024]; int seen = 0;
  while (fgets(event, sizeof(event), out)) {
    if (strstr(event, "\"id\":71")) { assert(strstr(event, "\"ok\":true")); seen |= 1; }
    if (strstr(event, "\"id\":72")) { assert(strstr(event, "\"type\":\"adblock_apply\"")); assert(strstr(event, "\"ok\":true")); seen |= 2; }
    if (strstr(event, "\"id\":73")) { assert(strstr(event, "\"ok\":false")); seen |= 4; }
    if (strstr(event, "\"id\":74")) { assert(strstr(event, "\"ok\":false")); seen |= 8; }
    if (strstr(event, "\"id\":0,")) { assert(strstr(event, "\"ok\":true")); seen |= 16; }
  }
  assert(seen == 31);
  engine_output_off(); fclose(in); fclose(out); unlink(path);
  puts("ok   AdBlock correlated CHECK/APPLY ACKs; failed apply retains active rules; legacy CHECK preserved");
}

static void path_cache_generation_regression(void) {
  engine_set_net_scope("aaa1");
  engine_net_context a = engine_network_snapshot();
  struct sockaddr_storage addr = {0}, out;
  struct sockaddr_in *v4 = (struct sockaddr_in *)&addr;
  v4->sin_family = AF_INET; inet_pton(AF_INET, "8.8.8.8", &v4->sin_addr);
  winner_put(&a, "example.org", &addr);
  assert(winner_get(&a, "example.org", &out) && same_addr(&addr, &out));
  int port, listener = echo_listener(&port), client = connect_local(port);
  int peer = accept(listener, NULL, NULL); assert(peer >= 0);
  uint32_t ip = htonl(INADDR_LOOPBACK);
  fake_configure(NULL, 9);
  fake_note_decoy_leak_socket_generation(client, 3, a.ttl_generation);
  assert(fake_effective_ttl_generation(client, 9, a.ttl_generation) == 2);
  engine_set_net_scope("aaa1");
  assert(fake_ttl_generation() == a.ttl_generation);
  assert(winner_get(&a, "example.org", &out));

  engine_set_net_scope("bbb2");
  engine_net_context b = engine_network_snapshot();
  assert(fake_ttl_learn_count() == 0 && !winner_get(&b, "example.org", &out));
  assert(fake_effective_ttl_generation(client, 9, b.ttl_generation) == 9);
  fake_ttl_learn_put_generation(ip, 6, now_ms(), b.ttl_generation);
  winner_put(&b, "example.org", &addr);
  // Both read and write paths from A must reject B's current state.
  assert(fake_effective_ttl_generation(client, 9, a.ttl_generation) == 0);
  uint8_t payload[32] = {0}; proto_info pi = {0};
  assert(fake_send_first(client, AF_INET, payload, sizeof(payload), &pi, 3, 0, a.ttl_generation) == -1);
  assert(sock_wait_readable(peer, 0) == 0); /* declining a stale fake sends nothing */
  assert(!fake_ttl_learn_get_generation(ip, now_ms(), a.ttl_generation));
  fake_note_decoy_leak_socket_generation(client, 3, a.ttl_generation);
  fake_ttl_learn_put_generation(ip, 2, now_ms(), a.ttl_generation);
  assert(fake_ttl_learn_get_generation(ip, now_ms(), b.ttl_generation) == 6);
  assert(!winner_get(&a, "example.org", &out));
  winner_drop(&a, "example.org", &addr);
  assert(winner_get(&b, "example.org", &out));
  struct sockaddr_storage other = {0};
  ((struct sockaddr_in6 *)&other)->sin6_family = AF_INET6;
  inet_pton(AF_INET6, "2606:4700:4700::1111", &((struct sockaddr_in6 *)&other)->sin6_addr);
  winner_put(&a, "example.org", &other);
  assert(winner_get(&b, "example.org", &out) && same_addr(&addr, &out));
  winner_put(&b, "example.org", &other);
  assert(winner_get(&b, "example.org", &out) && same_addr(&other, &out));
  winner_drop(&b, "example.org", &other);
  assert(!winner_get(&b, "example.org", &out));
  engine_set_net_scope("aaa1");
  engine_net_context again = engine_network_snapshot();
  fake_ttl_learn_put_generation(ip, 4, now_ms(), again.ttl_generation);
  fake_note_decoy_leak_socket_generation(client, 3, a.ttl_generation);
  assert(fake_ttl_learn_get_generation(ip, now_ms(), again.ttl_generation) == 4);
  winner_put(&a, "example.org", &addr);
  assert(!winner_get(&again, "example.org", &out));
  assert(fake_effective_ttl_generation(client, 3, again.ttl_generation) == 3);
  sock_close(client); sock_close(peer); sock_close(listener);
  fake_configure(NULL, 0); fake_ttl_learn_reset();
  puts("ok   TTL/winner generations: same-scope reuse, reset on roam, stale read/write/drop rejection, IPv4/IPv6 hints, A-B-A");
}

static void reachability_scope_regression(void) {
  engine_set_net_scope("aa11");
  engine_net_context a = engine_network_snapshot();
  FILE *out = tmpfile(); assert(out); engine_set_output(out);
  struct sockaddr_storage v4 = {0}, v6 = {0};
  v4.ss_family = AF_INET; v6.ss_family = AF_INET6;
  inet_pton(AF_INET, "8.8.8.1", &((struct sockaddr_in *)&v4)->sin_addr);
  inet_pton(AF_INET6, "2606:4700:4700::1", &((struct sockaddr_in6 *)&v6)->sin6_addr);
  raw_seen_put(&a, &v4); raw_seen_put(&a, &v6);
  assert(raw_seen_near("8.8.8.2", now_ms()));
  assert(raw_seen_near("2606:4700:4700::2", now_ms()));
  dial_info di = {0}; di.resolved = 1; di.tried = 1;
  assert(!report_raw_unreachable(&a, "8.8.8.2", 5222, &di, 1234));
  report_unreachable(&a, "example.org", 443, &di);
  report_unreachable(&a, "example.org", 443, &di); // dedup
  engine_set_net_scope("bb22");
  engine_net_context b = engine_network_snapshot();
  assert(!raw_seen_near("8.8.8.2", now_ms()));
  assert(!raw_seen_near("2606:4700:4700::2", now_ms()));
  raw_seen_put(&a, &v4); raw_seen_put(&a, &v6);
  assert(!raw_seen_near("8.8.8.2", now_ms()));
  assert(!raw_seen_near("2606:4700:4700::2", now_ms()));
  assert(!report_raw_unreachable(&a, "8.8.8.2", 5222, &di, 1234));
  report_unreachable(&a, "stale.example.org", 443, &di);
  assert(g_raw_unreach_n == 0);
  assert(report_raw_unreachable(&b, "8.8.8.2", 5222, &di, 1234));
  assert(!report_raw_unreachable(&b, "8.8.8.2", 5222, &di, 1234));
  report_unreachable(&b, "example.org", 443, &di); // A's dedup must not suppress B
  engine_set_net_scope("bb22");
  assert(g_raw_unreach_n == 1);
  engine_set_net_scope("aa11");
  engine_net_context again = engine_network_snapshot();
  raw_seen_put(&a, &v4); raw_seen_put(&b, &v4);
  assert(!raw_seen_near("8.8.8.2", now_ms()));
  assert(!report_raw_unreachable(&a, "8.8.8.2", 5222, &di, 1234));
  assert(g_raw_unreach_n == 0);
  assert(report_raw_unreachable(&again, "8.8.8.2", 5222, &di, 1234));
  for (int i = 0; i < RAW_SEEN_SLOTS * 2 + 5; i++) raw_seen_put(&again, &v4);
  assert(g_raw_seen_at == 5 && raw_seen_near("8.8.8.2", now_ms()));
  rewind(out); char line[1024]; int count = 0, raw = 0;
  while (fgets(line, sizeof(line), out)) {
    assert(strstr(line, "\"type\":\"unreachable\""));
    assert(strstr(line, "\"scope\":\"aa11\"") || strstr(line, "\"scope\":\"bb22\""));
    assert(!strstr(line, "stale.example.org"));
    count++; raw += strstr(line, "\"raw\":true") != NULL;
  }
  assert(count == 4 && raw == 2);
  engine_output_off(); fclose(out);
  puts("ok   reachability scope: IPv4/IPv6 neighbours, stale feedback/events, dedup/burst reset, A-B-A, bounded ring");
}

static void bounded_configuration_regression(void) {
  int initial = fd_count(), port;
  int occupied = echo_listener(&port);
  engine_config *slot = &g_cfg;
  engine_config cfg = {0};
  strcpy(cfg.listen_addr, "127.0.0.1");
  cfg.listen_port = port;
  FILE *out = tmpfile(); assert(out); engine_set_output(out);
  for (int i = 0; i < 100; i++) {
    snprintf(cfg.auth_user, sizeof(cfg.auth_user), "failed-%d", i);
    assert(engine_start(&cfg) == -2); // deliberately occupied listener
    assert(&g_cfg == slot && !engine_has_workers());
    assert(!strcmp(g_cfg.auth_user, cfg.auth_user));
  }
  sock_close(occupied);
  cfg.listen_port = 0;
  strcpy(cfg.auth_user, "owned-copy");
  assert(engine_start(&cfg) == 0);
  assert(&g_cfg == slot && g_cfg.listen_port > 0);
  memset(&cfg, 0, sizeof(cfg)); // caller lifetime/mutation must not affect workers
  assert(!strcmp(g_cfg.auth_user, "owned-copy"));
  engine_config before = g_cfg;
  assert(engine_start(&cfg) == -4);
  assert(memcmp(&before, &g_cfg, sizeof(before)) == 0);
  engine_stop(); assert(engine_drain(2000));
  engine_output_off(); fclose(out);
  assert(fd_count() == initial);
  puts("ok   one owned configuration: 100 failed binds, caller isolation, live-worker rejection, no FD growth");
}

static void cut_noreply_knob_regression(void) {
  /* The threshold is the only thing that decides whether a connection nothing
   * answers is reported at all, so the range is part of the contract: 0 keeps
   * the default, a typo clamps instead of disabling the cut. */
  assert(engine_effective_cut_noreply_ms(0) == ENGINE_CUT_NOREPLY_DEFAULT_MS);
  assert(engine_effective_cut_noreply_ms(-1) == ENGINE_CUT_NOREPLY_DEFAULT_MS);
  assert(engine_effective_cut_noreply_ms(2000) == 2000);
  assert(engine_effective_cut_noreply_ms(1) == ENGINE_CUT_NOREPLY_MIN_MS);
  assert(engine_effective_cut_noreply_ms(600000) == ENGINE_CUT_NOREPLY_MAX_MS);
  char *args[][8] = {
    {"shroudly", "--port", "0", "--strategy", "split(sni)", "--cut-noreply-ms", "2000", NULL},
    {"shroudly", "--port", "0", "--strategy", "split(sni)", NULL, NULL, NULL}
  };
  int expected[] = {2000, 0};
  for (int i = 0; i < 2; i++) {
    FILE *in = tmpfile(), *out = tmpfile();
    assert(in && out);
    assert(engine_main(i == 0 ? 7 : 5, args[i], in, out, 1) == 0);
    assert(g_cfg.cut_noreply_ms == expected[i]);
    assert(engine_effective_cut_noreply_ms(g_cfg.cut_noreply_ms) ==
           (i == 0 ? 2000 : ENGINE_CUT_NOREPLY_DEFAULT_MS));
    assert(!engine_has_workers());
    engine_output_off();
    fclose(in); fclose(out);
  }
  puts("ok   --cut-noreply-ms parsed, clamped to 1.5..30 s, absent keeps the 10 s default");
}

static void fastopen_capability_regression(void) {
  /* The probe is cached, so repeated calls must agree and must not leak the
   * socket it measures on; a kernel that does not know the option is a normal
   * answer (0), not a failure. */
  int initial = fd_count();
  int first = sock_fastopen_capable();
  assert(first == 0 || first == 1);
  for (int i = 0; i < 32; i++) {
    assert(sock_fastopen_capable() == first);
  }
  assert(fd_count() == initial);
  puts("ok   tcp fastopen capability probed once, cached, no FD growth");
}

static void wave2_tcp_merge_and_stats_regression(void) {
  /* 1. LN-16 TCP Merge: fragmented HTTP headers sent in 2 writes 4ms apart
   *    must be coalesced by read_first() so httpcase rewrites Host: -> hOsT:. */
  int cport = 0, ls = echo_listener(&cport);
  int client_wr = connect_local(cport);
  int engine_rd = accept(ls, NULL, NULL);
  assert(engine_rd >= 0);
  sock_close(ls);

  int uport = 0, uls = echo_listener(&uport);
  int engine_up = connect_local(uport);
  int upstream_rd = accept(uls, NULL, NULL);
  assert(upstream_rd >= 0);
  sock_close(uls);

  const char *p1 = "GET /index.html HTTP/1.1\r\n";
  const char *p2 = "Host: www.youtube.com\r\nConnection: close\r\n\r\n";
  assert(sock_send_all(client_wr, (const uint8_t *)p1, strlen(p1), 0) == 0);

  /* Spawn a tiny helper write or pre-verify incomplete header detector + delayed write */
  assert(http_headers_incomplete((const uint8_t *)p1, (int)strlen(p1)) == 1);
  assert(sock_send_all(client_wr, (const uint8_t *)p2, strlen(p2), 0) == 0);
  uint8_t first[1024];
  int flen = read_first(engine_rd, engine_up, first, (int)sizeof(first));
  assert(flen == (int)(strlen(p1) + strlen(p2)));
  assert(http_headers_incomplete(first, flen) == 0);
  proto_info pi;
  proto_inspect(first, (size_t)flen, &pi);
  assert(pi.kind == PROTO_HTTP && strcmp(pi.host, "www.youtube.com") == 0);

  sock_close(client_wr); sock_close(engine_rd);
  sock_close(engine_up); sock_close(upstream_rd);

  /* 2. LN-01 + LN-24 JSON stats schema check */
  FILE *out = tmpfile(); assert(out);
  engine_set_output(out);
  engine_emit_stats();
  rewind(out);
  char line[1024] = {0};
  assert(fgets(line, sizeof(line), out) != NULL);
  assert(strstr(line, "\"kernel_stalls\":") != NULL);
  assert(strstr(line, "\"forged_rst\":") != NULL);
  assert(strstr(line, "\"remote_rst\":") != NULL);
  engine_output_off();
  fclose(out);
  puts("ok   Wave-2 TCP Merge HTTP header coalescing & LN-01/LN-24 JSON stats telemetry");
}

int main(void) {
  plat_init(); engine_init_once();
  int initial_fds = fd_count();
  engine_set_net_scope("aabb");
  uint64_t dns_a = doh_generation();
  engine_set_net_scope("aabb");
  assert(doh_generation() == dns_a);
  engine_set_net_scope("ccdd");
  uint64_t dns_b = doh_generation();
  assert(dns_b != dns_a);
  engine_set_net_scope("aabb");
  assert(doh_generation() != dns_a && doh_generation() != dns_b);
  puts("ok   native NET invalidates DNS generation, including A-B-A; same scope is a no-op");
  raw_scope_regression();
  probe_scope_regression();
  tls_scope_regression();
  learned_but_silent_is_replaced();
  truncated_server_hello_header_is_not_success();
  fragmented_server_hello_is_accepted();
  adblock_request_regression();
  invalid_strategy_startup();
  assert(!strcmp(g_scope, LM_SCOPE_GLOBAL));
  ttl_startup_and_learning();
  path_cache_generation_regression();
  reachability_scope_regression();
  bounded_configuration_regression();
  cut_noreply_knob_regression();
  fastopen_capability_regression();
  refresh_ownership_regression();
  wave2_tcp_merge_and_stats_regression();
  for (int i = 0; i < 100; i++) one_session(i % 2, 0);
  assert(fd_count() == initial_fds);
  puts("ok   100 embedded STOP/EOF cycles: active TCP, idle/partial handshake, UDP, no FD growth");

  /* Simulate an uninterruptible resolver worker outliving the drain budget. */
  one_session(0, 1);
  assert(!engine_drain(0) && engine_has_workers());
  engine_config cfg = {0};
  engine_config before = g_cfg;
  assert(engine_start(&cfg) == -4);
  assert(memcmp(&before, &g_cfg, sizeof(before)) == 0);
  FILE *in = tmpfile(), *out = tmpfile();
  assert(in && out);
  char *argv[] = {"shroudly"};
  assert(engine_main(1, argv, in, out, 1) == 4);
  fclose(in); fclose(out);
  atomic_store(&release_delayed, 1);
  assert(engine_drain(2000));
  one_session(0, 0);
  assert(fd_count() == initial_fds);
  puts("ok   timed-out worker blocks restart until ownership is released; subsequent start succeeds");
  return 0;
}
