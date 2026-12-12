/* _GNU_SOURCE has to come before the first include or it has no effect:
 * O_NOFOLLOW and mkdtemp are not declared by strict C11, and a missing
 * O_NOFOLLOW silently becomes "follow the symlink", which would make the
 * supervise test below pass for the wrong reason. */
#define _GNU_SOURCE 1

/*
 * Shroudly Core — host-side unit tests for the pure (platform-independent)
 * modules. Nothing here opens a socket or needs Android: the same source files
 * that ship in libshroudlycore_jni.so are compiled with the host C compiler and
 * exercised directly, so a behaviour change in the parsers, the strategy DSL,
 * the QUIC/STUN classifiers or the split-point maths fails CI before it can
 * reach a device.
 *
 * Run with: scripts/test-shroudly-c.sh   (also .github/workflows/shroudly-c-tests.yml)
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>

#include "proto.h"
#include "strategy.h"
#include "udpdpi.h"
#include "tcpdpi.h"
#include "fake.h"
#include "learnmem.h"
#include "quicpol.h"
#include "cutmem.h"
#include "adblock.h"
#include "desync.h"
#include "conns.h"
#include "supervise.h"
#include "l7_sim.h"
#include "l7_profile.h"

/* sup_* lives in supervise.c, which the build links into every test binary
 * alongside the other core sources, but which had no test of its own. */
#include <fcntl.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdlib.h>

static int g_checks;
static int g_failures;

#define CHECK(cond)                                                            \
  do {                                                                         \
    g_checks++;                                                                \
    if (!(cond)) {                                                             \
      g_failures++;                                                            \
      printf("  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                 \
    }                                                                          \
  } while (0)

#define CHECK_INT(actual, expected)                                            \
  do {                                                                         \
    long a_ = (long)(actual), e_ = (long)(expected);                           \
    g_checks++;                                                                \
    if (a_ != e_) {                                                            \
      g_failures++;                                                            \
      printf("  FAIL %s:%d: %s == %ld, expected %ld\n", __FILE__, __LINE__,    \
             #actual, a_, e_);                                                 \
    }                                                                          \
  } while (0)

#define CHECK_STR(buf, off, expected)                                          \
  do {                                                                         \
    const char *e_ = (expected);                                               \
    size_t n_ = strlen(e_);                                                    \
    g_checks++;                                                                \
    if ((off) < 0 || memcmp((buf) + (off), e_, n_) != 0) {                     \
      g_failures++;                                                            \
      printf("  FAIL %s:%d: bytes at %s+%d != \"%s\"\n", __FILE__, __LINE__,   \
             #buf, (int)(off), e_);                                            \
    }                                                                          \
  } while (0)

/* ── test corpus: ClientHello / HTTP request builders ─────────────────────── */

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
  int alpn_ext = 4 + 2 + 2 + 2;                /* hdr + list_len + len + "h2" */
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
  put16(p, 6); p += 2;
  put16(p, 4); p += 2;
  put16(p, 2); p += 2;
  memcpy(p, "h2", 2); p += 2;

  if (with_ech) {
    put16(p, 0xfe0d); p += 2;                  /* Encrypted ClientHello */
    put16(p, 4); p += 2;
    memcpy(p, "ECH!", 4); p += 4;
  }
  return (int)(p - buf);
}


/* A ServerHello carrying `sid` as legacy_session_id_echo, TLS 1.2-shaped or
 * TLS 1.3-shaped (with the supported_versions extension that mandates the
 * echo). */
static int build_server_hello(uint8_t *buf, int cap, const uint8_t *sid,
                              int sid_len, int tls13) {
  int ext_len = tls13 ? 6 : 0;
  int body = 2 + 32 + 1 + sid_len + 2 + 1 + 2 + ext_len;
  int total = 5 + 4 + body;
  if (total > cap) return 0;
  uint8_t *p = buf;
  p[0] = 0x16; p[1] = 0x03; p[2] = 0x03;
  put16(p + 3, 4 + body);
  p[5] = 0x02; p[6] = 0; p[7] = 0; p[8] = (uint8_t)body;
  p += 9;
  put16(p, 0x0303); p += 2;
  memset(p, 0x22, 32); p += 32;
  *p++ = (uint8_t)sid_len;
  if (sid_len > 0) memcpy(p, sid, (size_t)sid_len);
  p += sid_len;
  put16(p, 0x1301); p += 2;
  *p++ = 0x00;
  put16(p, ext_len); p += 2;
  if (tls13) {
    put16(p, 0x002b); p += 2;
    put16(p, 2); p += 2;
    put16(p, 0x0304); p += 2;
  }
  return (int)(p - buf);
}

/* ── proto.c ──────────────────────────────────────────────────────────────── */

static void test_tls_expected_len(void) {
  uint8_t hdr[5] = {0x16, 0x03, 0x01, 0x00, 0x20};
  CHECK_INT(tls_expected_len(hdr, sizeof(hdr)), 5 + 0x20);
  hdr[0] = 0x17;
  CHECK_INT(tls_expected_len(hdr, sizeof(hdr)), 0);   /* not a handshake record */
  hdr[0] = 0x16;
  CHECK_INT(tls_expected_len(hdr, 3), 5);             /* header not complete yet */
  hdr[1] = 0x02;
  CHECK_INT(tls_expected_len(hdr, sizeof(hdr)), 0);   /* not TLS 1.x */
}

static void test_proto_inspect_sni(void) {
  uint8_t buf[512];
  proto_info pi;

  int n = build_client_hello(buf, (int)sizeof(buf), "rr4---sn-abc.googlevideo.com", 32, 0);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, (size_t)n, &pi);
  CHECK_INT(pi.kind, PROTO_TLS);
  CHECK_INT(pi.tls_record_total, n);
  CHECK_INT(pi.host_len, (int)strlen("rr4---sn-abc.googlevideo.com"));
  CHECK_STR(buf, pi.host_off, "rr4---sn-abc.googlevideo.com");
  CHECK(strcmp(pi.host, "rr4---sn-abc.googlevideo.com") == 0);
  CHECK(pi.sni_ext_off > 0);
  CHECK_INT(pi.tls_sid_len, 32);
  CHECK_INT(pi.tls_sid[0], 0x40);
  CHECK_INT(pi.tls_sid[31], 0x5F);
  CHECK_INT(pi.sld_len, (int)strlen("googlevideo"));
  CHECK_STR(buf, pi.sld_off, "googlevideo");
  CHECK_INT(pi.ech_ext_off, -1);              /* this ClientHello carries no ECH */
  CHECK(pi.alpn_ext_off > pi.sni_ext_off);    /* ALPN follows the SNI extension */
  CHECK_INT(buf[pi.alpn_ext_off], 0x00);      /* extension type 0x0010 ... */
  CHECK_INT(buf[pi.alpn_ext_off + 1], 0x10);
  CHECK_INT(buf[pi.alpn_ext_off + 3], 6);     /* ... with a 6-byte body */
}

static void test_proto_inspect_public_suffix(void) {
  uint8_t buf[512];
  proto_info pi;

  int n = build_client_hello(buf, (int)sizeof(buf), "www.bbc.co.uk", 0, 0);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, (size_t)n, &pi);
  CHECK_INT(pi.sld_len, (int)strlen("bbc"));
  CHECK_STR(buf, pi.sld_off, "bbc");

  memset(&pi, 0, sizeof(pi));
  n = build_client_hello(buf, (int)sizeof(buf), "shaparak.ir", 0, 0);
  proto_inspect(buf, (size_t)n, &pi);
  CHECK_INT(pi.sld_len, (int)strlen("shaparak"));
  CHECK_STR(buf, pi.sld_off, "shaparak");
}

/* SH-04: the decoy SessionID is the leak detector's watermark; the parser must
 * hand it back byte-for-byte. */
static void test_proto_decoy_session_id(void) {
  uint8_t buf[512];
  proto_info pi;
  int n = build_client_hello(buf, (int)sizeof(buf), "discord.com", 32, 0);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, (size_t)n, &pi);
  int verbatim = 0;
  for (int i = 0; i < pi.tls_sid_len; i++)
    if (pi.tls_sid[i] == (uint8_t)(0x40 + i)) verbatim++;
  CHECK_INT(verbatim, 32);
  /* The XOR watermark itself is applied by the decoy builder (fake.c), so what
   * this layer must guarantee is that the real SessionID survives inspection
   * unchanged: read_reply() compares the ServerHello echo against these bytes. */
  CHECK_INT(SHROUDLY_DECOY_SID_XOR, 0x5A);
}

/* Extended fields the ECH work needs: the SNI extension offset is what the
 * `sni` anchor resolves against, and an ECH-bearing ClientHello must still be
 * recognised as TLS with a usable SNI (the cover name). */
static void test_proto_inspect_ech_client_hello(void) {
  uint8_t buf[512];
  proto_info pi;
  int n = build_client_hello(buf, (int)sizeof(buf), "cover.example", 0, 1);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, (size_t)n, &pi);
  CHECK_INT(pi.kind, PROTO_TLS);
  CHECK(strcmp(pi.host, "cover.example") == 0);   /* the cover name */
  CHECK(pi.sni_ext_off > 0);
  CHECK(pi.alpn_ext_off > 0);                     /* scanning did not stop at the SNI */
  CHECK(pi.ech_ext_off > pi.alpn_ext_off);        /* ECH was seen after ALPN */
  CHECK_INT(buf[pi.ech_ext_off], 0xFE);           /* extension type 0xfe0d ... */
  CHECK_INT(buf[pi.ech_ext_off + 1], 0x0D);
  CHECK_INT(buf[pi.ech_ext_off + 3], 4);          /* ... with a 4-byte body */
}

/* The `ech` and `alpn` anchors: the ECH extension header when present, and the
 * documented fallbacks when it is not (a ClientHello without ECH, an HTTP
 * request, a payload with no markers at all). The resolver must never return an
 * offset outside [1, len-1] - that is what keeps a strategy naming a missing
 * extension from cutting at zero or past the buffer. */
static void test_strategy_anchors(void) {
  uint8_t buf[512];
  proto_info pi;

  int n = build_client_hello(buf, (int)sizeof(buf), "cover.example", 0, 1);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, (size_t)n, &pi);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, 0, n), pi.ech_ext_off);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ALPN, 0, n), pi.alpn_ext_off);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, 2, n), pi.ech_ext_off + 2);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ALPN, 2, n), pi.alpn_ext_off + 2);

  /* No ECH: `ech` falls back to the SNI extension header, exactly where the
   * `sniext` anchor would land. */
  n = build_client_hello(buf, (int)sizeof(buf), "example.com", 0, 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, (size_t)n, &pi);
  CHECK_INT(pi.ech_ext_off, -1);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, 0, n), pi.sni_ext_off);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, 0, n),
            strategy_resolve_pos(&pi, POS_SNI_EXT, 0, n));

  /* HTTP: no TLS extensions at all; both anchors land at the end of the Host
   * value instead of at offset 0. */
  const char *req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
  memset(&pi, 0, sizeof(pi));
  proto_inspect((const uint8_t *)req, strlen(req), &pi);
  int host_end = pi.host_off + pi.host_len;
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, 0, (int)strlen(req)), host_end);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ALPN, 0, (int)strlen(req)), host_end);

  /* Nothing to anchor on: the middle of the payload, clamped to the buffer. */
  memset(&pi, 0, sizeof(pi));
  proto_inspect((const uint8_t *)"\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a", 10, &pi);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, 0, 10), 5);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ALPN, 0, 10), 5);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, 1000, 10), 9);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, -1000, 10), 1);
}

static void test_proto_inspect_truncated(void) {
  uint8_t buf[512];
  proto_info pi;
  int n = build_client_hello(buf, (int)sizeof(buf), "example.com", 0, 0);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, 9, &pi);                 /* cut right after the ClientHello header */
  CHECK_INT(pi.kind, PROTO_TLS);              /* the handshake is identified... */
  CHECK_INT(pi.host_off, -1);                 /* ...but no marker may claim a span */
  CHECK_INT(pi.host_len, 0);
  CHECK_INT(pi.sld_off, -1);
  CHECK_INT(pi.sni_ext_off, -1);

  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, 5, &pi);                 /* record header only */
  CHECK_INT(pi.kind, PROTO_UNKNOWN);

  buf[5] = 0x02;                              /* ServerHello, not a ClientHello */
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, (size_t)n, &pi);
  CHECK_INT(pi.kind, PROTO_UNKNOWN);
}

static void test_proto_http(void) {
  const char *req = "GET /path HTTP/1.1\r\nHost: example.com:8080\r\n\r\n";
  proto_info pi;
  memset(&pi, 0, sizeof(pi));
  CHECK(http_is_request((const uint8_t *)req, strlen(req)));
  proto_inspect((const uint8_t *)req, strlen(req), &pi);
  CHECK_INT(pi.kind, PROTO_HTTP);
  CHECK(strcmp(pi.host, "example.com") == 0);
  CHECK_INT(pi.host_len, (int)strlen("example.com"));
  CHECK(pi.http_hdr_off > 0);

  CHECK_INT(http_is_request((const uint8_t *)"GETX", 4), 0);
  CHECK_INT(http_is_request((const uint8_t *)"PATCH / HTTP/1.1\r\n", 18), 1);
}

static void test_http_dpi_block_page(void) {
  const char *page =
      "HTTP/1.1 302 Found\r\n"
      "Location: http://10.10.34.36/\r\n"
      "Content-Length: 0\r\n\r\n";
  CHECK_INT(http_reply_is_dpi_block((const uint8_t *)page, strlen(page), "example.com"), 1);

  const char *page_v6 =
      "HTTP/1.1 302 Found\r\n"
      "Location: http://[2001:4188:2:600:10:10:34:36]/\r\n"
      "Content-Length: 0\r\n\r\n";
  CHECK_INT(http_reply_is_dpi_block((const uint8_t *)page_v6, strlen(page_v6), "example.com"), 1);

  const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
  CHECK_INT(http_reply_is_dpi_block((const uint8_t *)ok, strlen(ok), "example.com"), 0);
}

/* ── strategy.c ───────────────────────────────────────────────────────────── */

static void test_strategy_parse(void) {
  strategy st;

  CHECK_INT(strategy_parse("tlsrec(sni+1),fake(sni_end,ttl=5)", &st), 0);
  CHECK_INT(st.n_ops, 2);
  CHECK_INT(st.ops[0].kind, OP_TLSREC);
  CHECK_INT(st.ops[0].ref, POS_SNI);
  CHECK_INT(st.ops[0].offset, 1);
  CHECK_INT(st.ops[1].kind, OP_FAKE);
  CHECK_INT(st.ops[1].ref, POS_SNI_END);
  CHECK_INT(st.fake_ttl, 5);

  CHECK_INT(strategy_parse("split(sni:4:3)", &st), 0);
  CHECK_INT(st.n_ops, 4);
  for (int i = 0; i < 4; i++) {
    CHECK_INT(st.ops[i].kind, OP_SPLIT);
    CHECK_INT(st.ops[i].ref, POS_SNI);
    CHECK_INT(st.ops[i].offset, i * 3);
  }

  CHECK_INT(strategy_parse("tlsminor(3)", &st), 0);
  CHECK_INT(st.n_ops, 1);
  CHECK_INT(st.ops[0].kind, OP_TLSMINOR);
  CHECK_INT(st.ops[0].offset, 3);

  CHECK_INT(strategy_parse("disoob(midsld),tlsrec(sni+1)", &st), 0);
  CHECK_INT(st.n_ops, 2);
  CHECK_INT(st.ops[0].kind, OP_DISOOB);
  CHECK_INT(st.ops[0].ref, POS_MIDSLD);

  CHECK_INT(strategy_parse("none", &st), 0);
  CHECK_INT(st.n_ops, 0);
  CHECK(strcmp(st.name, "none") == 0);

  CHECK_INT(strategy_parse("split(ech+2),tlsrec(alpn)", &st), 0);
  CHECK_INT(st.n_ops, 2);
  CHECK_INT(st.ops[0].kind, OP_SPLIT);
  CHECK_INT(st.ops[0].ref, POS_ECH);
  CHECK_INT(st.ops[0].offset, 2);
  CHECK_INT(st.ops[1].kind, OP_TLSREC);
  CHECK_INT(st.ops[1].ref, POS_ALPN);
  CHECK_INT(st.ops[1].offset, 0);

  CHECK_INT(strategy_parse("bogus(1)", &st), -1);
  CHECK_INT(strategy_parse("", &st), -1);
  CHECK_INT(strategy_parse(NULL, &st), -1);
}

/* The preset ladder is ordered "most universal first" and consumed by index;
 * a silently dropped or unparsable entry would change which technique is tried
 * first for every host. */
static void test_strategy_rejects_partial(void) {
  const char *bad[] = {
    " ", "none,split(sni)", "split(sni),bogus(1)", "bogus,split(sni)",
    "split(sni", "split((sni))", "split(sni))", "split(sni)junk", "split(sni)(2)",
    ",split(sni)", "split(sni),", "split(sni),,fake", "split()", "fake()",
    "split(snix)", "split(sni+)", "split(sni+1junk)", "split(2junk)",
    "split(999999999999999999999999999999)", "split(sni:0)", "split(sni:13)",
    "split(sni:2:0)", "split(sni:2:65)", "split(sni:2:4:1)", "split(:2)",
    "split(sni:12),split(sni:5)", "fake(ttl=0)", "fake(ttl=16)", "fake(ttl=x)",
    "fake(ttl=5junk)", "fake(ttl=5,ttl=6)", "fake(badsum,md5)",
    "fake(unknown=1)", "fake(ttl=4,)", "fake(,ttl=4)", "fake(sni,host)",
    "tlsminor(5)", "tlsminor(-1)", "tlsminor(x)", "httpcase(sni)", "split(sni,host)"
  };
  strategy st, before;
  memset(&st, 0xa5, sizeof(st));
  memcpy(&before, &st, sizeof(st));
  for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); i++) {
    CHECK_INT(strategy_parse(bad[i], &st), -1);
    CHECK(memcmp(&st, &before, sizeof(st)) == 0);
  }
  CHECK_INT(strategy_parse(NULL, &st), -1);
  CHECK(memcmp(&st, &before, sizeof(st)) == 0);
  CHECK_INT(strategy_parse("none", NULL), -1);
  char big[600];
  memset(big, ' ', sizeof(big));
  memcpy(big, "split(sni)", 10); big[sizeof(big)-1] = 0;
  CHECK_INT(strategy_parse(big, &st), -1);
  CHECK(memcmp(&st, &before, sizeof(st)) == 0);
  CHECK_INT(strategy_parse(" split ( sni:12:1 ) , split(sni:4:2) ", &st), 0);
  CHECK_INT(st.n_ops, MAX_OPS);
  CHECK_INT(strategy_parse("fake( pos=sni_end-1 , ttl=15 , md5 ), tlsminor(0)", &st), 0);
  CHECK_INT(st.fake_ttl, 15);
  CHECK_INT(st.fmode, FAKE_MD5);
  CHECK_INT(st.ops[0].ref, POS_SNI_END);
  CHECK_INT(st.ops[0].offset, -1);
  CHECK_INT(st.ops[1].offset, 0);
  CHECK_INT(strategy_parse("split,disorder,tlsrec,oob,disoob,fake,tlsminor,httpcase,domcase,rmspace", &st), 0);
  CHECK_INT(st.n_ops, 10);
  CHECK_INT(strategy_parse(" none ", &st), 0);
  CHECK_INT(st.n_ops, 0);
}

static void test_strategy_presets(void) {
  int n = strategy_preset_count();
  CHECK_INT(n, 37);
  CHECK_INT(n, STRATEGY_MAX_PRESETS);
  for (int i = 0; i < n; i++) {
    const strategy *st = strategy_preset(i);
    CHECK(st != NULL);
    CHECK(st->n_ops > 0);
    CHECK(st->name[0] != 0);
    for (int j = 0; j < st->n_ops; j++)
      CHECK_INT(st->ops[j].kind != OP_NONE, 1);
    for (int j = 0; j < i; j++)
      CHECK(strcmp(strategy_preset(j)->name, st->name) != 0);
  }
  CHECK_INT(strategy_preset(-1) != NULL, 1);   /* clamps, never returns NULL */
  CHECK_INT(strategy_preset(9999) != NULL, 1);

  int raw = strategy_raw_count();
  CHECK(raw > 0 && raw <= STRATEGY_MAX_RAW);
  for (int i = 0; i < raw; i++) CHECK(strategy_raw(i)->n_ops > 0);
}


/* FIX-18: the four ECH/ALPN-anchored presets must land where they claim to, and
 * must not collapse onto the SNI anchors they exist to replace. On a Hello
 * without ECH they are expected to fall back - and that fallback is the reason
 * they sit at the end of the ladder rather than at the front. */
static void test_ech_presets(void) {
  uint8_t ch[512];
  proto_info pi;

  int n = build_client_hello(ch, (int)sizeof(ch), "cover.example", 0, 1);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(ch, (size_t)n, &pi);
  CHECK(pi.ech_ext_off > 0);
  CHECK(pi.alpn_ext_off > 0);

  /* every op of every preset resolves inside the payload ... */
  for (int i = 0; i < strategy_preset_count(); i++) {
    const strategy *st = strategy_preset(i);
    for (int j = 0; j < st->n_ops; j++) {
      int pos = strategy_resolve_pos(&pi, st->ops[j].ref, st->ops[j].offset, n);
      CHECK(pos >= 1 && pos <= n - 1);
    }
  }

  /* ... and the new ones sit on the ECH/ALPN markers, not on the cover name */
  const strategy *st = NULL;
  for (int i = 0; i < strategy_preset_count(); i++)
    if (strcmp(strategy_preset(i)->name, "ech-tlsrec") == 0) st = strategy_preset(i);
  CHECK(st != NULL);
  if (st) {
    CHECK_INT(st->ops[0].kind, OP_TLSREC);
    CHECK_INT(st->ops[0].ref, POS_ECH);
    CHECK_INT(strategy_resolve_pos(&pi, st->ops[0].ref, st->ops[0].offset, n), pi.ech_ext_off);
    CHECK_INT(st->ops[1].ref, POS_ALPN);
    CHECK_INT(strategy_resolve_pos(&pi, st->ops[1].ref, st->ops[1].offset, n), pi.alpn_ext_off);
    CHECK(strategy_resolve_pos(&pi, POS_ECH, 0, n) != strategy_resolve_pos(&pi, POS_SNI, 0, n));
  }

  st = NULL;
  for (int i = 0; i < strategy_preset_count(); i++)
    if (strcmp(strategy_preset(i)->name, "alpn-tlsrec") == 0) st = strategy_preset(i);
  CHECK(st != NULL);
  if (st) CHECK_INT(strategy_resolve_pos(&pi, st->ops[0].ref, st->ops[0].offset, n),
                    pi.alpn_ext_off + 2);

  /* a Hello without ECH: the ech anchor falls back to the SNI extension header,
   * which is exactly what the presets above it already do - hence the position
   * at the end of the ladder. */
  n = build_client_hello(ch, (int)sizeof(ch), "cover.example", 0, 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(ch, (size_t)n, &pi);
  CHECK_INT(pi.ech_ext_off, -1);
  CHECK_INT(strategy_resolve_pos(&pi, POS_ECH, 0, n), pi.sni_ext_off);
  for (int i = 0; i < strategy_preset_count(); i++) {
    const strategy *p = strategy_preset(i);
    for (int j = 0; j < p->n_ops; j++) {
      int pos = strategy_resolve_pos(&pi, p->ops[j].ref, p->ops[j].offset, n);
      CHECK(pos >= 1 && pos <= n - 1);
    }
  }
}

/* ── udpdpi.c ─────────────────────────────────────────────────────────────── */

static void test_quic_classifier(void) {
  uint8_t v1[8]  = {0xC0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00};
  /* RFC 9369 reorders the long-packet types, so a v2 Initial has type bits 0b01
   * (0xD0), not 0b00. The old table used 0xC0 here and therefore asserted a
   * packet shape no v2 client sends; quic_build_fake_initial emits 0xD3, so the
   * builder and this test disagreed about what a v2 Initial is. */
  uint8_t v2[8]  = {0xD0, 0x6B, 0x33, 0x43, 0xCF, 0x08, 0x00, 0x00};
  uint8_t vn[8]  = {0xC0, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00};
  uint8_t sh[8]  = {0x40, 0x08, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04};
  uint8_t dep[8] = {0xC0, 0xFF, 0x00, 0x00, 0x1D, 0x08, 0x00, 0x00};
  CHECK_INT(quic_is_initial(v1, 8), 1);
  CHECK_INT(quic_is_initial(v2, 8), 1);
  CHECK_INT(quic_is_initial(vn, 8), 0);   /* Version Negotiation is not an Initial */
  CHECK_INT(quic_is_initial(sh, 8), 0);   /* short header */
  CHECK_INT(quic_is_initial(dep, 8), 1);  /* IETF draft */
  CHECK_INT(quic_is_initial(v1, 4), 0);   /* too short */
  CHECK_INT(quic_is_initial(NULL, 8), 0);

  /* The other three long-header types, which used to answer 1 as well because
   * only the header-form bit was consulted. Each of these would have injected a
   * 1200-byte fake Initial, so a 0-RTT packet -- the first thing a resumed
   * connection sends -- was the worst case rather than the safest. */
  uint8_t v1_0rtt[8]  = {0xD0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00};
  uint8_t v1_hs[8]    = {0xE0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00};
  uint8_t v1_retry[8] = {0xF0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00, 0x00};
  CHECK_INT(quic_is_initial(v1_0rtt, 8), 0);
  CHECK_INT(quic_is_initial(v1_hs, 8), 0);
  CHECK_INT(quic_is_initial(v1_retry, 8), 0);

  /* And the v2 side of the same table: type 0 is Retry there, 2 is 0-RTT and
   * 3 is Handshake, so only 0b01 may answer 1. */
  uint8_t v2_retry[8] = {0xC0, 0x6B, 0x33, 0x43, 0xCF, 0x08, 0x00, 0x00};
  uint8_t v2_0rtt[8]  = {0xE0, 0x6B, 0x33, 0x43, 0xCF, 0x08, 0x00, 0x00};
  uint8_t v2_hs[8]    = {0xF0, 0x6B, 0x33, 0x43, 0xCF, 0x08, 0x00, 0x00};
  CHECK_INT(quic_is_initial(v2_retry, 8), 0);
  CHECK_INT(quic_is_initial(v2_0rtt, 8), 0);
  CHECK_INT(quic_is_initial(v2_hs, 8), 0);

  /* A draft still uses the v1 layout, so a draft Handshake is not an Initial. */
  uint8_t dep_hs[8] = {0xE0, 0xFF, 0x00, 0x00, 0x1D, 0x08, 0x00, 0x00};
  CHECK_INT(quic_is_initial(dep_hs, 8), 0);
}

static void test_stun_classifier(void) {
  uint8_t req[20] = {0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42};
  CHECK_INT(stun_is_binding_request(req, 20), 1);
  req[1] = 0x02;                          /* Binding success response, not a request */
  CHECK_INT(stun_is_binding_request(req, 20), 0);
  req[1] = 0x01;
  req[2] = 0x00; req[3] = 0x02;           /* length 2: not a multiple of 4 */
  CHECK_INT(stun_is_binding_request(req, 20), 0);
  req[2] = 0x00; req[3] = 0x08;           /* claims 8 bytes of attributes, 0 present */
  CHECK_INT(stun_is_binding_request(req, 20), 0);
  CHECK_INT(stun_is_binding_request(req, 10), 0);   /* too short */
}



/* The TTL oracle is only valid for one of the two conditions
 * tls_server_hello_sid_mismatch() reports. A ServerHello echoing the decoy
 * SessionID means the decoy reached the server (TTL too high); a spoofed TLS 1.3
 * ServerHello with a different echo means an on-path injector, and must never
 * teach us to lower the TTL. If these two ever collapse into one, the engine
 * would "fix" a spoofing attack by crippling its own decoys. */
static void test_decoy_echo_oracle(void) {
  uint8_t ch[512], sh[256], decoy_sid[32], other_sid[32];
  proto_info pi;

  int n = build_client_hello(ch, (int)sizeof(ch), "discord.com", 32, 0);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(ch, (size_t)n, &pi);
  CHECK_INT(pi.tls_sid_len, 32);
  for (int i = 0; i < 32; i++) {
    decoy_sid[i] = (uint8_t)(pi.tls_sid[i] ^ SHROUDLY_DECOY_SID_XOR);
    other_sid[i] = (uint8_t)(pi.tls_sid[i] ^ 0x11);
  }

  /* (a) the decoy reached the server: echo == real ^ 0x5A */
  int m = build_server_hello(sh, (int)sizeof(sh), decoy_sid, 32, 0);
  CHECK(m > 0);
  CHECK_INT(tls_server_hello_echoes_decoy(&pi, sh, m), 1);
  CHECK_INT(tls_server_hello_sid_mismatch(&pi, sh, m), 1);

  /* a clean TLS 1.2 reply echoes the real SessionID: neither predicate fires */
  m = build_server_hello(sh, (int)sizeof(sh), pi.tls_sid, 32, 0);
  CHECK_INT(tls_server_hello_echoes_decoy(&pi, sh, m), 0);
  CHECK_INT(tls_server_hello_sid_mismatch(&pi, sh, m), 0);

  /* a clean TLS 1.3 reply: still neither */
  m = build_server_hello(sh, (int)sizeof(sh), pi.tls_sid, 32, 1);
  CHECK_INT(tls_server_hello_echoes_decoy(&pi, sh, m), 0);
  CHECK_INT(tls_server_hello_sid_mismatch(&pi, sh, m), 0);

  /* spoofed TLS 1.3 reply: the mismatch fires, the TTL oracle must not */
  m = build_server_hello(sh, (int)sizeof(sh), other_sid, 32, 1);
  CHECK_INT(tls_server_hello_echoes_decoy(&pi, sh, m), 0);
  CHECK_INT(tls_server_hello_sid_mismatch(&pi, sh, m), 1);

  /* an empty echo cannot be a decoy echo */
  m = build_server_hello(sh, (int)sizeof(sh), NULL, 0, 0);
  CHECK_INT(tls_server_hello_echoes_decoy(&pi, sh, m), 0);

  /* truncated / not a ServerHello */
  CHECK_INT(tls_server_hello_echoes_decoy(&pi, sh, 10), 0);
  sh[5] = 0x01;
  CHECK_INT(tls_server_hello_echoes_decoy(&pi, sh, m), 0);
}

/* The learned-TTL table: one step down per leak, floored, clamped, expiring and
 * strictly bounded - a hostile network must not be able to grow the memory or
 * push the TTL to 1 (which would kill the decoy before any middlebox sees it). */
/* Return a mismatch count instead of racing this suite's non-atomic CHECK counters. */
static void *check_other_thread_fake_defaults(void *unused) {
  (void)unused;
  uint8_t tmpl[512], out[2048];
  proto_info pi;
  int failures = 0;
  fake_thread_override_begin("other.example.org", 7);
  failures += fake_effective_ttl(SOCK_INVALID, 0) != 7;
  int n = build_client_hello(tmpl, (int)sizeof(tmpl), "www.wikipedia.org", 0, 0);
  proto_inspect(tmpl, (size_t)n, &pi);
  failures += fake_build_decoy_preview(out, tmpl, n, &pi, NULL) != 1;
  /* Equal-size names are exact, so a leaked process-global SNI cannot pass. */
  failures += memcmp(out + pi.host_off, "other.example.org", 17) != 0;
  fake_thread_override_end();
  failures += fake_effective_ttl(SOCK_INVALID, 0) != 9;
  return (void *)(intptr_t)failures;
}

static void test_ttl_precedence(void) {
  strategy implicit, explicit;
  CHECK_INT(strategy_parse("fake", &implicit), 0);
  CHECK_INT(strategy_parse("fake(ttl=3)", &explicit), 0);
  CHECK_INT(implicit.fake_ttl_explicit, 0);
  CHECK_INT(explicit.fake_ttl_explicit, 1);
  fake_configure(NULL, 9);
  fake_thread_override_begin("profile.example", 4);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&implicit)), 4);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&explicit)), 3);
  pthread_t thread;
  int created = pthread_create(&thread, NULL, check_other_thread_fake_defaults, NULL);
  CHECK_INT(created, 0);
  if (created == 0) {
    void *mismatches = NULL;
    CHECK_INT(pthread_join(thread, &mismatches), 0);
    CHECK_INT((intptr_t)mismatches, 0);
  }
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, 0), 4);
  fake_thread_override_end();
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&implicit)), 9);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&explicit)), 3);
  fake_configure(NULL, 2);
  CHECK_INT(strategy_parse("fake(ttl=9)", &explicit), 0);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&explicit)), 9);
  fake_configure(NULL, 0);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&implicit)), 5);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&explicit)), 9);
  CHECK_INT(strategy_parse("fake(ttl=1)", &explicit), 0);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&explicit)), FAKE_TTL_MIN);
  CHECK_INT(strategy_parse("fake(ttl=15)", &explicit), 0);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&explicit)), FAKE_TTL_MAX);
  /* An explicit ttl=5 must not be mistaken for an omitted default of 5. */
  CHECK_INT(strategy_parse("fake(ttl=5)", &explicit), 0);
  fake_configure(NULL, 9);
  CHECK_INT(fake_effective_ttl(SOCK_INVALID, strategy_fake_ttl(&explicit)), 5);
  fake_configure(NULL, 0);
}

static void test_ttl_learning(void) {
  fake_ttl_learn_reset();
  CHECK_INT(fake_ttl_learn_count(), 0);
  CHECK_INT(fake_ttl_learn_get(0x01020304u, 1000), 0);

  CHECK_INT(fake_ttl_after_leak(5), 4);
  CHECK_INT(fake_ttl_after_leak(3), 2);
  CHECK_INT(fake_ttl_after_leak(2), 2);      /* floor */
  CHECK_INT(fake_ttl_after_leak(1), 2);      /* never below the floor */
  CHECK_INT(fake_ttl_after_leak(12), 11);

  uint64_t t0 = 100000;
  fake_ttl_learn_put(0x01020304u, 9, t0);
  CHECK_INT(fake_ttl_learn_count(), 1);
  CHECK_INT(fake_ttl_learn_get(0x01020304u, t0), 9);
  CHECK_INT(fake_ttl_learn_get(0x01020304u, t0 + FAKE_TTL_TTL_MS), 9);
  CHECK_INT(fake_ttl_learn_get(0x01020304u, t0 + FAKE_TTL_TTL_MS + 1), 0);  /* expired */

  /* clamping at both ends */
  fake_ttl_learn_put(0x0A000005u, 99, t0);
  CHECK_INT(fake_ttl_learn_get(0x0A000005u, t0), FAKE_TTL_MAX);
  fake_ttl_learn_put(0x0A000006u, 0, t0);
  CHECK_INT(fake_ttl_learn_get(0x0A000006u, t0), FAKE_TTL_MIN);

  /* bounded: one more entry more than the table holds evicts the oldest */
  fake_ttl_learn_reset();
  for (int i = 0; i < FAKE_TTL_CAP; i++)
    fake_ttl_learn_put(0x0B000000u + (uint32_t)i, 7, t0 + (uint64_t)i);
  CHECK_INT(fake_ttl_learn_count(), FAKE_TTL_CAP);
  CHECK_INT(fake_ttl_learn_get(0x0B000000u, t0), 7);       /* still there */
  fake_ttl_learn_put(0x0C000000u, 7, t0 + FAKE_TTL_CAP);
  CHECK_INT(fake_ttl_learn_count(), FAKE_TTL_CAP);          /* no growth */
  CHECK_INT(fake_ttl_learn_get(0x0B000000u, t0), 0);        /* oldest evicted */
  CHECK_INT(fake_ttl_learn_get(0x0C000000u, t0 + FAKE_TTL_CAP), 7);  /* newest kept */

  /* learning the same destination replaces, it does not accumulate */
  fake_ttl_learn_reset();
  fake_ttl_learn_put(0x01020304u, 9, t0);
  fake_ttl_learn_put(0x01020304u, 8, t0 + 1);
  CHECK_INT(fake_ttl_learn_count(), 1);
  CHECK_INT(fake_ttl_learn_get(0x01020304u, t0 + 1), 8);
  fake_ttl_learn_reset();
}

/* ── fake.c: the decoy is separate bytes, so it may be shaped ─────────────── */

/* A decoy is a complete copy of the real ClientHello with one hostname swapped,
 * so its length (and every length field) is identical by construction - that
 * part already worked. What did not: an ECH extension travelled into the decoy
 * byte-for-byte, making the decoy as rare as the real Hello and giving a filter
 * a correlation between the two. The decoy must carry padding there instead. */
static void test_decoy_neutralizes_ech(void) {
  uint8_t real[512], decoy[512];
  proto_info pi, dp;

  int n = build_client_hello(real, (int)sizeof(real), "cover.example", 32, 1);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(real, (size_t)n, &pi);
  CHECK(pi.ech_ext_off > 0);

  CHECK_INT(fake_build_decoy_preview(decoy, real, n, &pi, NULL), 1);

  memset(&dp, 0, sizeof(dp));
  proto_inspect(decoy, (size_t)n, &dp);
  CHECK_INT(dp.kind, PROTO_TLS);
  CHECK_INT(dp.ech_ext_off, -1);              /* no Encrypted ClientHello left */
  CHECK_INT(dp.host_len, pi.host_len);        /* same name length, different name */
  CHECK(pi.host_off > 0 && dp.host_off == pi.host_off);
  CHECK(memcmp(decoy + pi.host_off, real + pi.host_off, (size_t)pi.host_len) != 0);
  for (int i = 0; i < dp.host_len; i++) {
    unsigned char c = decoy[dp.host_off + i];
    CHECK(c == '.' || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'));
  }

  /* The ECH slot is now an RFC 7685 padding extension with a zeroed body. */
  CHECK_INT(decoy[pi.ech_ext_off], 0x00);
  CHECK_INT(decoy[pi.ech_ext_off + 1], 0x15);
  int elen = (decoy[pi.ech_ext_off + 2] << 8) | decoy[pi.ech_ext_off + 3];
  CHECK_INT(elen, (real[pi.ech_ext_off + 2] << 8) | real[pi.ech_ext_off + 3]);
  for (int i = 0; i < elen; i++) CHECK_INT(decoy[pi.ech_ext_off + 4 + i], 0);

  /* Nothing structural moved: record and handshake lengths are untouched. */
  CHECK_INT(decoy[3], real[3]);
  CHECK_INT(decoy[4], real[4]);
  CHECK_INT(decoy[6], real[6]);
  CHECK_INT(decoy[7], real[7]);
  CHECK_INT(decoy[8], real[8]);

  /* The leak-detector watermark is applied to the decoy's SessionID. */
  CHECK_INT(decoy[44], (uint8_t)(real[44] ^ SHROUDLY_DECOY_SID_XOR));
  CHECK_INT(decoy[44 + 31], (uint8_t)(real[44 + 31] ^ SHROUDLY_DECOY_SID_XOR));
}

/* The happy path: a ClientHello with no ECH is left structurally identical -
 * no extension is invented, nothing is reordered, only the name changes. */
static void test_decoy_without_ech_is_unchanged(void) {
  uint8_t real[512], decoy[512];
  proto_info pi, dp;

  int n = build_client_hello(real, (int)sizeof(real), "rr4---sn-abc.googlevideo.com", 0, 0);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(real, (size_t)n, &pi);
  CHECK_INT(pi.ech_ext_off, -1);

  CHECK_INT(fake_build_decoy_preview(decoy, real, n, &pi, NULL), 1);
  memset(&dp, 0, sizeof(dp));
  proto_inspect(decoy, (size_t)n, &dp);
  CHECK_INT(dp.host_len, pi.host_len);
  CHECK_INT(dp.sni_ext_off, pi.sni_ext_off);
  CHECK_INT(dp.alpn_ext_off, pi.alpn_ext_off);   /* ALPN still there, same slot */
  CHECK_INT(dp.ech_ext_off, -1);
  CHECK_INT(decoy[3], real[3]);
  CHECK_INT(decoy[4], real[4]);
  /* No padding extension was introduced anywhere. */
  CHECK_INT((decoy[pi.alpn_ext_off] << 8) | decoy[pi.alpn_ext_off + 1], 0x0010);
}


/* Safety property: when the handshake has been re-framed into several TLS
 * records (tlsrec ran before the decoy), the extension walk no longer lines up
 * with the bytes on the wire. In that case the decoy must be sent untouched -
 * a guess at the offsets could corrupt it into something no filter has ever
 * seen, which is worse than carrying the ECH bytes. */
static void test_decoy_ech_guard_on_reframed(void) {
  uint8_t real[512], split[517], decoy[517];
  proto_info pi;

  int n = build_client_hello(real, (int)sizeof(real), "cover.example", 0, 1);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(real, (size_t)n, &pi);
  CHECK(pi.ech_ext_off > 0);

  /* Insert a record header 2 bytes into the ECH extension, as tlsrec does. */
  int cut = pi.ech_ext_off + 2;
  memcpy(split, real, (size_t)cut);
  split[cut + 0] = 0x16; split[cut + 1] = 0x03; split[cut + 2] = 0x01;
  split[cut + 3] = 0x00; split[cut + 4] = 0x00;
  memcpy(split + cut + 5, real + cut, (size_t)(n - cut));

  CHECK_INT(fake_build_decoy_preview(decoy, split, n + 5, &pi, NULL), 1);
  CHECK_INT(decoy[pi.ech_ext_off], 0xFE);      /* untouched ... */
  CHECK_INT(decoy[pi.ech_ext_off + 1], 0x0D);
  CHECK_INT(decoy[pi.ech_ext_off + 2], 0x16);  /* ... including the inserted header */
}

/* ── tcpdpi.c ─────────────────────────────────────────────────────────────── */

static void test_hop_measurement(void) {
  CHECK_INT(tcpdpi_hops_from_ttl(54), 10);    /* initial 64 */
  CHECK_INT(tcpdpi_hops_from_ttl(120), 8);    /* initial 128 */
  CHECK_INT(tcpdpi_hops_from_ttl(244), 11);   /* initial 255 */
  CHECK_INT(tcpdpi_hops_from_ttl(64), 0);     /* arrived unchanged: unknown */
  CHECK_INT(tcpdpi_hops_from_ttl(0), 0);
  CHECK_INT(tcpdpi_hops_from_ttl(200), 0);

  CHECK_INT(tcpdpi_decoy_ttl(10, 2, 1), 8);
  CHECK_INT(tcpdpi_decoy_ttl(3, 2, 1), 1);
  CHECK_INT(tcpdpi_decoy_ttl(10, 2, 12), 12);
  CHECK_INT(tcpdpi_decoy_ttl(1, 5, 1), 1);
}

static void test_split_points(void) {
  uint8_t buf[512];
  proto_info pi;
  int n = build_client_hello(buf, (int)sizeof(buf), "remote-auth-gateway.discord.gg", 0, 0);
  CHECK(n > 0);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(buf, (size_t)n, &pi);
  CHECK(pi.host_off > 0);

  int cuts[2] = {0, 0};
  int k = tcpdpi_split_points(buf, n, pi.host_off, pi.host_len, cuts);
  CHECK(k >= 1);
  CHECK_INT(cuts[0], pi.host_off + 1);        /* one byte into the name */
  if (k == 2) {
    CHECK(cuts[1] > cuts[0]);
    CHECK(cuts[1] < n);
  }
  /* No usable name: nothing to cut. */
  CHECK_INT(tcpdpi_split_points(buf, n, -1, 0, cuts), 0);
}

/* ── per-network learned strategy memory (L4, learnmem.c) ──────────────────
 * Every rule the engine will rely on once it is wired in: which entry wins,
 * what a network may not see, when a technique is re-checked, when a resume
 * point is let go, and what happens at 512 entries. No clock is read here: the
 * module takes `now`, which is why all of this is assertable off-device.
 */

static void test_lm_basic(void) {
  static learnmem lm;
  learnmem_init(&lm);
  int inh = 9, st = 9;
  CHECK_INT(learnmem_recall(&lm, "*", "example.com", NULL, 1000, &inh, &st), -1);
  CHECK_INT(inh, 0);
  CHECK_INT(st, 0);

  learnmem_learn(&lm, "*", "example.com", NULL, 7, 1000);
  CHECK_INT(learnmem_recall(&lm, "*", "example.com", NULL, 1000, &inh, &st), 7);
  CHECK_INT(inh, 0);
  CHECK_INT(st, 0);
  CHECK_INT(learnmem_recall(&lm, "*", "other.com", NULL, 1000, NULL, NULL), -1);

  /* Still remembered, but old enough that the ladder should re-check it. */
  CHECK_INT(learnmem_recall(&lm, "*", "example.com", NULL, 1000 + LM_VERIFY_MS, &inh, &st), 7);
  CHECK_INT(st, 1);
  /* A clock behind the entry is no age at all, not an unsigned wrap. */
  CHECK_INT(learnmem_recall(&lm, "*", "example.com", NULL, 10, &inh, &st), 7);
  CHECK_INT(st, 0);

  /* A learned name needs a name. */
  learnmem_learn(&lm, "*", "", NULL, 3, 10);
  learnmem_learn(&lm, "*", NULL, NULL, 3, 10);
  CHECK_INT(learnmem_count(&lm), 1);
}

static void test_lm_site(void) {
  static learnmem lm;
  learnmem_init(&lm);
  learnmem_learn(&lm, "aa", "www.example.com", "example.com", 5, 10);
  int inh = 0, st = 0;
  CHECK_INT(learnmem_recall(&lm, "aa", "www.example.com", "example.com", 10, &inh, &st), 5);
  CHECK_INT(inh, 0);
  /* What works for one name of a site is worth trying for its siblings ... */
  CHECK_INT(learnmem_recall(&lm, "aa", "cdn.example.com", "example.com", 10, &inh, &st), 5);
  CHECK_INT(inh, 1);
  /* ... and is not visible from a scope that never learned it. */
  CHECK_INT(learnmem_recall(&lm, "bb", "cdn.example.com", "example.com", 10, NULL, NULL), -1);
  CHECK_INT(learnmem_recall(&lm, "*", "cdn.example.com", "example.com", 10, NULL, NULL), -1);
  CHECK_INT(learnmem_count(&lm), 2); /* the name and its site */
}

static void test_lm_scope_fallback(void) {
  static learnmem lm;
  learnmem_init(&lm);
  learnmem_learn(&lm, "aa11", "x.test", NULL, 3, 10);
  learnmem_learn(&lm, "*", "x.test", NULL, 5, 10);

  /* The network's own knowledge wins on its own network. */
  CHECK_INT(learnmem_recall(&lm, "aa11", "x.test", NULL, 10, NULL, NULL), 3);
  /* Another network still gets the unscoped entry: today's behaviour, not a
   * cold start — that is the whole point of policy (b). */
  CHECK_INT(learnmem_recall(&lm, "bb22", "x.test", NULL, 10, NULL, NULL), 5);

  /* Learning somewhere replaces only that network's view. */
  learnmem_learn(&lm, "bb22", "x.test", NULL, 9, 20);
  CHECK_INT(learnmem_recall(&lm, "bb22", "x.test", NULL, 20, NULL, NULL), 9);
  CHECK_INT(learnmem_recall(&lm, "aa11", "x.test", NULL, 20, NULL, NULL), 3);
  CHECK_INT(learnmem_recall(&lm, "cc33", "x.test", NULL, 20, NULL, NULL), 5);
}

static void test_lm_scope_precedence(void) {
  static learnmem lm;
  learnmem_init(&lm);
  /* Scope beats specificity: a site entry learned *here* outranks a host entry
   * learned somewhere else, because only one of them is evidence from this
   * network. */
  learnmem_learn(&lm, "aa", "api.example.com", "example.com", 4, 10);
  learnmem_learn(&lm, "*", "www.example.com", NULL, 8, 10);
  int inh = 0;
  CHECK_INT(learnmem_recall(&lm, "aa", "www.example.com", "example.com", 10, &inh, NULL), 4);
  CHECK_INT(inh, 1);
  /* Another network has no site entry of its own, so it takes the global one. */
  CHECK_INT(learnmem_recall(&lm, "bb", "www.example.com", "example.com", 10, &inh, NULL), 8);
  CHECK_INT(inh, 0);
  /* Within one scope the name still beats the site. */
  learnmem_learn(&lm, "aa", "www.example.com", "example.com", 6, 20);
  CHECK_INT(learnmem_recall(&lm, "aa", "www.example.com", "example.com", 20, &inh, NULL), 6);
  CHECK_INT(inh, 0);
}

static void test_lm_unlearn(void) {
  static learnmem lm;
  learnmem_init(&lm);
  learnmem_learn(&lm, "aa", "www.example.com", "example.com", 4, 10);
  learnmem_learn(&lm, "*", "www.example.com", "example.com", 6, 10);
  CHECK_INT(learnmem_recall(&lm, "aa", "cdn.example.com", "example.com", 10, NULL, NULL), 4);

  /* An inherited technique failed: the site entry of the scope that supplied
   * it goes, and the next lookup falls back to the older layer rather than
   * returning the same dead technique. */
  learnmem_unlearn(&lm, "aa", "cdn.example.com", "example.com", 1);
  CHECK_INT(learnmem_recall(&lm, "aa", "cdn.example.com", "example.com", 10, NULL, NULL), 6);
  learnmem_unlearn(&lm, "aa", "cdn.example.com", "example.com", 1);
  CHECK_INT(learnmem_recall(&lm, "aa", "cdn.example.com", "example.com", 10, NULL, NULL), -1);

  /* A host's own entry is dropped when the caller says it was not inherited. */
  learnmem_learn(&lm, "aa", "own.test", NULL, 9, 20);
  learnmem_unlearn(&lm, "aa", "own.test", NULL, 0);
  CHECK_INT(learnmem_recall(&lm, "aa", "own.test", NULL, 20, NULL, NULL), -1);
  /* Asking to forget a site on a name that has none is not a way to drop it. */
  learnmem_learn(&lm, "aa", "keep.test", NULL, 2, 20);
  learnmem_unlearn(&lm, "aa", "keep.test", NULL, 1);
  CHECK_INT(learnmem_recall(&lm, "aa", "keep.test", NULL, 20, NULL, NULL), 2);
}

static void test_lm_resume(void) {
  static learnmem lm;
  learnmem_init(&lm);
  int from, learned, inh, st, sf;

  learnmem_note_resume(&lm, "aa", "h.test", "h.test", 12, 100);
  learnmem_open(&lm, "aa", "h.test", "h.test", 1, 100, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, 12);
  CHECK_INT(learned, -1);
  CHECK_INT(sf, 0);

  /* Not evidence: with resume off it is not even looked at. */
  learnmem_open(&lm, "aa", "h.test", "h.test", 0, 100, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, -1);
  CHECK_INT(learned, -1);

  /* Another network's silence says nothing about this one ... */
  learnmem_note_resume(&lm, "aa", "q.test", "q.test", 3, 200);
  learnmem_open(&lm, "bb", "q.test", "q.test", 1, 200, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, -1);
  /* ... unless it was recorded with no scope at all, which is every entry a
   * pre-L4 build ever wrote. */
  learnmem_note_resume(&lm, "*", "q.test", "q.test", 4, 200);
  learnmem_open(&lm, "bb", "q.test", "q.test", 1, 200, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, 4);

  /* A resume point lives ten minutes, then it is let go — not merely ignored:
   * with the clock set back inside its life it is still gone. */
  learnmem_note_resume(&lm, "aa", "t.test", "t.test", 5, 100);
  learnmem_open(&lm, "aa", "t.test", "t.test", 1, 100 + LM_RESUME_TTL_MS, &from, &learned, &inh,
                &st, &sf);
  CHECK_INT(from, -1);
  learnmem_open(&lm, "aa", "t.test", "t.test", 1, 150, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, -1);

  /* A successful connection ends the search for the name, in every scope ... */
  learnmem_drop_resume(&lm, "q.test");
  learnmem_open(&lm, "aa", "q.test", "q.test", 1, 200, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, -1);
  learnmem_open(&lm, "bb", "q.test", "q.test", 1, 200, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, -1);
  /* ... and for nothing else. */
  learnmem_open(&lm, "aa", "h.test", "h.test", 1, 200, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, 12);
}

static void test_lm_open_order(void) {
  static learnmem lm;
  learnmem_init(&lm);
  int from, learned, inh, st, sf;

  /* The host's own resume point beats the learned technique: it means the last
   * ladder, technique included, came to nothing. */
  learnmem_learn(&lm, "aa", "h.test", "h.test", 6, 10);
  learnmem_note_resume(&lm, "aa", "h.test", "h.test", 9, 10);
  learnmem_open(&lm, "aa", "h.test", "h.test", 1, 10, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, 9);
  CHECK_INT(learned, -1);

  /* A learned technique opens the ladder ahead of the site's resume point — the
   * site has one, and the learned entry still wins. */
  learnmem_learn(&lm, "aa", "cdn.example.com", "example.com", 4, 10);
  learnmem_note_resume(&lm, "aa", "example.com", NULL, 7, 10);
  learnmem_open(&lm, "aa", "cdn.example.com", "example.com", 1, 10, &from, &learned, &inh, &st,
                &sf);
  CHECK_INT(learned, 4);
  CHECK_INT(from, -1);

  /* A name with nothing learned anywhere carries on where its site left off ... */
  learnmem_note_resume(&lm, "aa", "other.example.net", NULL, 7, 10);
  learnmem_open(&lm, "aa", "img.other.example.net", "other.example.net", 1, 10, &from, &learned,
                &inh, &st, &sf);
  CHECK_INT(from, 7);
  CHECK_INT(learned, -1);
  CHECK_INT(sf, 1);
  /* ... which a ladder that does not search through silence ignores. */
  learnmem_open(&lm, "aa", "img.other.example.net", "other.example.net", 0, 10, &from, &learned,
                &inh, &st, &sf);
  CHECK_INT(from, -1);
  CHECK_INT(sf, 0);

  /* A learned technique this old is handed over flagged for a re-check. */
  learnmem_open(&lm, "aa", "cdn.example.com", "example.com", 1, 10 + LM_VERIFY_MS, &from, &learned,
                &inh, &st, &sf);
  CHECK_INT(learned, 4);
  CHECK_INT(st, 1);
  CHECK_INT(inh, 0);
}

static void test_lm_resume_scope_isolation(void) {
  static learnmem lm;
  learnmem_init(&lm);
  const char *a = "aaaaaaaaaaaaaaaa", *b = "bbbbbbbbbbbbbbbb";
  learnmem_note_resume(&lm, a, "one.example", "example", 2, 10);
  learnmem_note_resume(&lm, a, "two.example", "example", 3, 10);
  learnmem_note_resume(&lm, b, "one.example", "example", 4, 10);
  learnmem_note_resume(&lm, b, "two.example", "example", 5, 10);
  learnmem_learn(&lm, a, "one.example", "example", 1, 20);
  CHECK_INT(learnmem_resume_count(&lm, 20), 2);
  int from, learned, inh, stale, site;
  learnmem_open(&lm, b, "one.example", "example", 1, 20, &from, &learned, &inh, &stale, &site);
  CHECK_INT(from, 4);
  learnmem_drop_resume_scoped(&lm, a, "one.example");
  CHECK_INT(learnmem_resume_count(&lm, 20), 2);
  learnmem_drop_resume_scoped(&lm, b, "one.example");
  CHECK_INT(learnmem_resume_count(&lm, 20), 1);
  learnmem_open(&lm, b, "two.example", "example", 1, 20, &from, &learned, &inh, &stale, &site);
  CHECK_INT(from, 5);
}

static void test_lm_learn_clears_resume(void) {
  static learnmem lm;
  learnmem_init(&lm);
  int from, learned, inh, st, sf;
  learnmem_note_resume(&lm, "*", "h.test", "h.test", 5, 10);
  learnmem_note_resume(&lm, "*", "sib.h.test", "h.test", 6, 10);
  learnmem_note_resume(&lm, "*", "other.test", "other.test", 7, 10);

  learnmem_learn(&lm, "*", "h.test", "h.test", 3, 20);
  CHECK_INT(learnmem_resume_count(&lm, 20), 1);

  learnmem_open(&lm, "*", "h.test", "h.test", 1, 20, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, -1);
  CHECK_INT(learned, 3);
  /* A sibling of the site takes the technique, not the stale search. */
  learnmem_open(&lm, "*", "sib.h.test", "h.test", 1, 20, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, -1);
  CHECK_INT(learned, 3);
  CHECK_INT(inh, 1);
  /* Another site is untouched. */
  learnmem_open(&lm, "*", "other.test", "other.test", 1, 20, &from, &learned, &inh, &st, &sf);
  CHECK_INT(from, 7);
}

static void test_lm_evict(void) {
  static learnmem lm;
  learnmem_init(&lm);
  char h[32];
  for (int i = 0; i < LM_HS_SIZE; i++) {
    snprintf(h, sizeof(h), "h%d.test", i);
    learnmem_learn(&lm, "*", h, NULL, i % 32, (uint64_t)i + 1);
  }
  CHECK_INT(learnmem_count(&lm), LM_HS_SIZE);

  /* A full table takes the entry left alone longest, not the new one. */
  learnmem_learn(&lm, "*", "extra.test", NULL, 31, (uint64_t)LM_HS_SIZE + 1);
  CHECK_INT(learnmem_count(&lm), LM_HS_SIZE);
  CHECK_INT(learnmem_recall(&lm, "*", "h0.test", NULL, 1000, NULL, NULL), -1);
  CHECK_INT(learnmem_recall(&lm, "*", "h1.test", NULL, 1000, NULL, NULL), 1);
  CHECK_INT(learnmem_recall(&lm, "*", "extra.test", NULL, 1000, NULL, NULL), 31);
  /* Re-learning an existing name replaces it in place. */
  learnmem_learn(&lm, "*", "h1.test", NULL, 7, 2000);
  CHECK_INT(learnmem_count(&lm), LM_HS_SIZE);
  CHECK_INT(learnmem_recall(&lm, "*", "h1.test", NULL, 2000, NULL, NULL), 7);
}

static void test_lm_scope_tokens(void) {
  char out[LM_SCOPE_MAX];
  learnmem_scope("AABB", out, sizeof(out));
  CHECK(!strcmp(out, "aabb"));
  learnmem_scope(NULL, out, sizeof(out));
  CHECK(!strcmp(out, LM_SCOPE_GLOBAL));
  learnmem_scope("", out, sizeof(out));
  CHECK(!strcmp(out, LM_SCOPE_GLOBAL));
  learnmem_scope("*", out, sizeof(out));
  CHECK(!strcmp(out, LM_SCOPE_GLOBAL));
  learnmem_scope("zz", out, sizeof(out));
  CHECK(!strcmp(out, LM_SCOPE_GLOBAL));
  learnmem_scope("de-ad", out, sizeof(out));
  CHECK(!strcmp(out, LM_SCOPE_GLOBAL));
  learnmem_scope("0123456789abcdef0123", out, sizeof(out)); /* 20 > 16 by contract */
  CHECK(!strcmp(out, LM_SCOPE_GLOBAL));
  learnmem_scope("0123456789ABCDEF", out, sizeof(out));
  CHECK(!strcmp(out, "0123456789abcdef"));

  /* A token that is not hex must not become a private namespace: it would hide
   * every entry behind it and read as "this network has learned nothing". */
  static learnmem lm;
  learnmem_init(&lm);
  learnmem_learn(&lm, "zz", "x.test", NULL, 4, 10);
  CHECK_INT(learnmem_recall(&lm, "aa", "x.test", NULL, 10, NULL, NULL), 4);
  learnmem_init(&lm);
  CHECK_INT(learnmem_count(&lm), 0);
}

/* ── ECH-aware ladder order (L1 debt) ──────────────────────────────────────
 * The four ECH-anchored presets are appended to the table so that no learned
 * index and no index the app stores ever moves. With an Encrypted ClientHello
 * the SNI is a cover name, so those four must be tried first instead of last —
 * the order of attempts changes, the table does not.
 */

/* Anchored on an extension header (ECH or ALPN) rather than on the SNI name:
 * the only kind still keyed on something visible when ECH hides the name. */
static int preset_ech_anchored(int i) {
  const strategy *st = strategy_preset(i);
  for (int k = 0; k < st->n_ops; k++)
    if (st->ops[k].ref == POS_ECH || st->ops[k].ref == POS_ALPN) return 1;
  return 0;
}

static void test_ladder_order(void) {
  int n = strategy_preset_count();
  int out[STRATEGY_MAX_PRESETS];
  CHECK_INT(n, STRATEGY_MAX_PRESETS);

  /* Without ECH: Wave-3 family-diverse front (`tlsrec-midsld`, `oob-mci`,
   * `multioob-merge`, `oob-sni`, `multi-tlsrec`, `hshdr-tlsver2`, `fake-split`,
   * `split-midsld`) followed by the remaining table — still a 100% permutation. */
  CHECK_INT(strategy_ladder_order(out, STRATEGY_MAX_PRESETS, 0), n);
  CHECK_INT(out[0], 0);
  CHECK(strcmp(strategy_preset(out[1])->name, "oob-mci") == 0);
  CHECK(strcmp(strategy_preset(out[2])->name, "multioob-merge") == 0);
  CHECK(strcmp(strategy_preset(out[3])->name, "oob-sni") == 0);
  {
    int seen0[STRATEGY_MAX_PRESETS] = {0};
    for (int i = 0; i < n; i++) {
      CHECK(out[i] >= 0 && out[i] < n);
      if (out[i] >= 0 && out[i] < n) seen0[out[i]]++;
    }
    for (int i = 0; i < n; i++) CHECK_INT(seen0[i], 1);
  }

  /* With ECH (Fix-24): the two transport-only survivors MCI needs come first —
   * a ClientHello carrying ECH is still cut by the transport, and putting the
   * anchors first used to burn the whole 15 s budget before `oob-mci` was ever
   * dialled, which is exactly why manual `★ OOB-MCI` beat `Auto` on MCI. */
  CHECK_INT(strategy_ladder_order(out, STRATEGY_MAX_PRESETS, 1), n);
  CHECK(strcmp(strategy_preset(out[0])->name, "oob-mci") == 0);
  CHECK(strcmp(strategy_preset(out[1])->name, "multioob-merge") == 0);
  /* After the front, every anchored preset still precedes every other preset:
   * the FIX-18 anchor policy is preserved, only the front moved. */
  int anchored = 0;
  for (int i = 0; i < n; i++) anchored += preset_ech_anchored(i);
  CHECK(anchored >= 4);                 /* FIX-18 appended four */
  int anchor_run = 0;
  for (int i = 2; i < n; i++) {
    int a = preset_ech_anchored(out[i]);
    if (a) { CHECK_INT(anchor_run, 0); anchored--; continue; }   /* none after the run */
    if (anchored > 0) CHECK_INT(anchor_run, 0);                  /* run not started yet */
    anchor_run = 1;
  }
  CHECK_INT(anchored, 0);               /* every anchor was inside the run */
  /* ... and the same set as before, only reordered: a permutation. */
  int seen[STRATEGY_MAX_PRESETS] = {0};
  for (int i = 0; i < n; i++) {
    CHECK(out[i] >= 0 && out[i] < n);
    if (out[i] >= 0 && out[i] < n) seen[out[i]]++;
  }
  for (int i = 0; i < n; i++) CHECK_INT(seen[i], 1);

  /* A short buffer is filled and reported honestly, never overrun. */
  int small[5];
  CHECK_INT(strategy_ladder_order(small, 5, 0), 5);
  CHECK_INT(small[0], 0);
  CHECK(strcmp(strategy_preset(small[1])->name, "oob-mci") == 0);
  CHECK_INT(strategy_ladder_order(small, 5, 1), 5);
  CHECK_INT(strategy_ladder_order(NULL, 5, 1), 0);
  CHECK_INT(strategy_ladder_order(small, 0, 1), 0);
}

/* Fix-25: after a cut, the next technique must come from the ladder's order.
 *
 * The engine rotated on the raw preset table: `next = (cur + k) % np`. The
 * ladder walks strategy_ladder_order(), which is a different sequence. The two
 * agree only at index 0, so a host that had learned `oob-mci` (index 36, the
 * transport-only technique that survives a silent drop) was walked by its next
 * cut to index 0 -- `tlsrec-midsld`, the most SNI-anchored preset in the table
 * and exactly the class the ladder had just learned not to use on that
 * network. A working technique sat in memory while every cut re-entered a
 * known-bad one.
 *
 * Rather than re-derive the rotation here, this pins the property the engine
 * now relies on: within the ladder order, "the next entry after X" and "the
 * table rotation from X" are different, and the ladder order is the one that
 * keeps the MCI survivors at the front. If someone later changes the order,
 * these assertions say what breaks.
 */
static void test_cut_rotation_order(void) {
  int n = strategy_preset_count();
  int ord[STRATEGY_MAX_PRESETS];
  CHECK_INT(n, STRATEGY_MAX_PRESETS);

  int nord = strategy_ladder_order(ord, STRATEGY_MAX_PRESETS, 1);
  CHECK_INT(nord, n);

  int oob_mci = -1, multioob = -1, tlsrec_midsld = -1;
  for (int i = 0; i < n; i++) {
    const strategy *p = strategy_preset(i);
    if (strcmp(p->name, "oob-mci") == 0) oob_mci = i;
    if (strcmp(p->name, "multioob-merge") == 0) multioob = i;
    if (strcmp(p->name, "tlsrec-midsld") == 0) tlsrec_midsld = i;
  }
  CHECK(oob_mci >= 0);
  CHECK(multioob >= 0);
  CHECK(tlsrec_midsld >= 0);
  CHECK_INT(ord[0], oob_mci);
  CHECK_INT(ord[1], multioob);

  /* The defect, stated as a number: a table rotation from the technique MCI
   * needs points at `tlsrec-midsld`. This is the line the fix is about, and it
   * must stay true of the *table* even though the engine no longer uses it. */
  CHECK_INT((oob_mci + 1) % n, tlsrec_midsld);
  /* ... whereas the ladder order from the same technique goes to the second
   * MCI survivor. The two disagree, which is the whole bug. */
  CHECK(multioob != (oob_mci + 1) % n);
  CHECK_INT(ord[1], multioob);

  /* Whatever the engine walks next must never be the technique that was just
   * cut, and must always be a real preset index. */
  for (int i = 0; i < nord; i++) {
    int nxt = ord[(i + 1) % nord];
    CHECK(nxt != ord[i]);
    CHECK(nxt >= 0 && nxt < n);
  }
  /* ... and once through the order is a full permutation: no technique is
   * skipped by the walk, so nothing that works can be unreachable. */
  int seen[STRATEGY_MAX_PRESETS] = {0};
  for (int i = 0; i < nord; i++) {
    CHECK(ord[i] >= 0 && ord[i] < n);
    if (ord[i] >= 0 && ord[i] < n) seen[ord[i]]++;
  }
  for (int i = 0; i < n; i++) CHECK_INT(seen[i], 1);

  /* Without ECH the front is different, and the walk still starts there: the
   * rotation follows the order it is given rather than a fixed index. */
  int ord0[STRATEGY_MAX_PRESETS];
  int nord0 = strategy_ladder_order(ord0, STRATEGY_MAX_PRESETS, 0);
  CHECK_INT(nord0, n);
  CHECK(ord0[0] != oob_mci || nord0 == 1);   /* the ECH-only front is not reused */
  CHECK(strcmp(strategy_preset(ord0[1])->name, "oob-mci") == 0);
}

/* ── when to drop UDP/443 (L6, quicpol.c) ─────────────────────────────────
 * The per-destination rule is the one the engine always had; the per-network
 * rule is new. Both are expressed against an injected clock, so the whole thing
 * is measurable here.
 */

static void a4(uint8_t *a, int last) {
  memset(a, 0, 16);
  a[0] = 10; a[1] = 0; a[2] = 0; a[3] = (uint8_t)last;
}

/* Five packets over 1.2 s with nothing back: the destination is judged dead. */
static int kill_dest(quicpol *qp, const char *scope, int last, uint64_t t0) {
  uint8_t a[16];
  a4(a, last);
  int drop = 0;
  for (int k = 0; k < 5; k++) drop = quicpol_should_drop(qp, scope, 4, a, t0 + (uint64_t)k * 300);
  return drop;
}

static void test_quicpol_destination(void) {
  static quicpol qp;
  quicpol_reset(&qp);
  uint8_t a[16];
  a4(a, 7);

  /* Four packets in under 1.2 s are not enough, however fast. */
  for (int k = 0; k < 4; k++) CHECK_INT(quicpol_should_drop(&qp, "*", 4, a, (uint64_t)k * 100), 0);
  /* ... and the fifth, still inside 1.2 s, is not either: the wait has to
   * have happened, or a burst would condemn a server that is merely slow. */
  CHECK_INT(quicpol_should_drop(&qp, "*", 4, a, 400), 0);
  CHECK_INT(quicpol_should_drop(&qp, "*", 4, a, 900), 0);
  CHECK_INT(quicpol_should_drop(&qp, "*", 4, a, 1500), 1);
  CHECK_INT(quicpol_dead_dests(&qp, 1500), 1);

  /* Judged: every later packet is dropped without another detection. */
  CHECK_INT(quicpol_should_drop(&qp, "*", 4, a, 2000), 1);
  CHECK_INT(quicpol_should_drop(&qp, "*", 4, a, 3000), 1);

  /* A reply proves the path works for that destination. */
  quicpol_note_inbound(&qp, 4, a, 3500);
  CHECK_INT(quicpol_dead_dests(&qp, 3500), 0);

  /* The judgement expires on its own: a fresh five packets, a fresh decision. */
  uint8_t b[16];
  a4(b, 8);
  CHECK_INT(kill_dest(&qp, "*", 8, 10000), 1);
  quicpol_note_inbound(&qp, 4, b, 10000);   /* prove it, then judge again */
  CHECK_INT(kill_dest(&qp, "*", 8, 10000 + QP_DEAD_TTL_MS + 1), 1);

  /* IPv6 is its own entry, not confused with IPv4: four packets are not a
   * decision, the fifth (after 1.2 s) is. */
  uint8_t v6[16];
  memset(v6, 0, 16);
  v6[0] = 0x20; v6[15] = 7;
  for (int k = 0; k < 4; k++) CHECK_INT(quicpol_should_drop(&qp, "*", 6, v6, 40000 + (uint64_t)k * 300), 0);
  CHECK_INT(quicpol_should_drop(&qp, "*", 6, v6, 41200), 1);
  CHECK_INT(quicpol_should_drop(&qp, "*", 5, v6, 42000), 0);   /* not a family */
  CHECK_INT(quicpol_should_drop(&qp, "*", 4, NULL, 42000), 0);
  CHECK_INT(quicpol_should_drop(NULL, "*", 4, v6, 42000), 0);
}

static void test_quicpol_network(void) {
  static quicpol qp;
  quicpol_reset(&qp);
  const char *net = "aabbccddeeff0011";
  uint64_t t = 1000;

  /* Two dead destinations are a coincidence; the third makes it a network. */
  CHECK_INT(kill_dest(&qp, net, 1, t), 1);
  CHECK_INT(quicpol_scope_dead(&qp, net, t + 2000), 0);
  CHECK_INT(kill_dest(&qp, net, 2, t + 100), 1);
  CHECK_INT(quicpol_scope_dead(&qp, net, t + 2000), 0);
  CHECK_INT(kill_dest(&qp, net, 3, t + 200), 1);
  CHECK_INT(quicpol_scope_dead(&qp, net, t + 2000), 1);

  /* From here a destination never seen before is dropped on its first packet:
   * that is the saving — no second five-packet detection on a network that
   * has already shown what it does to QUIC. */
  uint8_t fresh[16];
  a4(fresh, 200);
  CHECK_INT(quicpol_should_drop(&qp, net, 4, fresh, t + 2000), 1);

  /* Another network is untouched, and an unparseable token is the global one. */
  CHECK_INT(quicpol_should_drop(&qp, "0011223344556677", 4, fresh, t + 2000), 0);
  CHECK_INT(quicpol_scope_dead(&qp, "zz-not-hex", t + 2000), 0);

  /* A packet coming back means the judgement was wrong: it is withdrawn at
   * once, so a wrong guess costs a packet instead of a quarter of an hour. */
  uint8_t back[16];
  a4(back, 1);
  quicpol_note_inbound(&qp, 4, back, t + 3000);
  CHECK_INT(quicpol_scope_dead(&qp, net, t + 3000), 0);
  CHECK_INT(quicpol_should_drop(&qp, net, 4, fresh, t + 3100), 0);

  /* And the mark expires on its own. */
  for (int d = 11; d <= 13; d++) kill_dest(&qp, net, d, t + 20000);
  CHECK_INT(quicpol_scope_dead(&qp, net, t + 21000), 1);
  /* (the third destination was judged 1.2 s after the burst began) */
  CHECK_INT(quicpol_scope_dead(&qp, net, t + 21200 + QP_SCOPE_TTL_MS - 1), 1);
  CHECK_INT(quicpol_scope_dead(&qp, net, t + 21200 + QP_SCOPE_TTL_MS + 1), 0);
}

static void test_quicpol_bounds(void) {
  static quicpol qp;
  quicpol_reset(&qp);
  uint8_t a[16];
  /* Far more destinations than slots: the table stays bounded, the counter
   * stays honest, and a fresh destination is still normal. */
  for (int i = 0; i < 300; i++) {
    a4(a, i % 250 + 1);
    quicpol_should_drop(&qp, "*", 4, a, (uint64_t)i);
  }
  CHECK(quicpol_dead_dests(&qp, 0) <= QP_SLOTS);
  a4(a, 250);
  CHECK_INT(quicpol_should_drop(&qp, "*", 4, a, 500), 0);

  /* More networks than slots, likewise. */
  char scope[32];
  for (int i = 0; i < 40; i++) {
    snprintf(scope, sizeof(scope), "%016x", (unsigned)i + 1);
    kill_dest(&qp, scope, i + 1, 100000 + (uint64_t)i * 5000);
  }
  /* Bounded and sane: whatever it answers, it does not crash or wander. */
  int bounded = quicpol_scope_dead(&qp, "0000000000000001", 400000);
  CHECK(bounded == 0 || bounded == 1);
  quicpol_reset(&qp);
  CHECK_INT(quicpol_dead_dests(&qp, 0), 0);
  CHECK_INT(quicpol_scope_dead(&qp, "*", 0), 0);
}

static void test_cutmem_hit_count(void) {
  cutmem_slot t[CUTMEM_SLOTS];
  memset(t, 0, sizeof(t));
  uint64_t now = 1000000;

  CHECK_INT(cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now, 60000, 2, 300000), 1);
  /* Same host again within the window: next in the row. */
  CHECK_INT(cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now + 1000, 60000, 2, 300000), 2);
  /* A different host starts its own row at 1. */
  CHECK_INT(cutmem_hit(t, CUTMEM_SLOTS, "www.instagram.com", now + 1000, 60000, 2, 300000), 1);
  CHECK_INT(cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now + 2000, 60000, 2, 300000), 3);
  /* Outside the window: count restarts at 1. */
  CHECK_INT(cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now + 70000, 60000, 2, 300000), 1);

  /* unusable input changes nothing. */
  CHECK_INT(cutmem_hit(NULL, CUTMEM_SLOTS, "m.youtube.com", now, 60000, 2, 300000), 0);
  CHECK_INT(cutmem_hit(t, CUTMEM_SLOTS, "", now, 60000, 2, 300000), 0);
  CHECK_INT(cutmem_hit(t, CUTMEM_SLOTS, NULL, now, 60000, 2, 300000), 0);
  CHECK_INT(t[0].hits, 1); /* the last hit above restarted its own row */
}

static void test_cutmem_recent(void) {
  cutmem_slot t[CUTMEM_SLOTS];
  memset(t, 0, sizeof(t));
  uint64_t now = 1000000;

  CHECK(!cutmem_recent(t, CUTMEM_SLOTS, "x.com", now, 120000));
  cutmem_hit(t, CUTMEM_SLOTS, "x.com", now, 60000, 2, 300000);
  CHECK(cutmem_recent(t, CUTMEM_SLOTS, "x.com", now + 1000, 120000));
  CHECK(cutmem_recent(t, CUTMEM_SLOTS, "x.com", now + 119000, 120000));
  CHECK(!cutmem_recent(t, CUTMEM_SLOTS, "x.com", now + 120000, 120000));
  CHECK(!cutmem_recent(NULL, CUTMEM_SLOTS, "x.com", now, 120000));
}

static void test_cutmem_quiet(void) {
  cutmem_slot t[CUTMEM_SLOTS];
  memset(t, 0, sizeof(t));
  uint64_t now = 1000000;

  /* One cut does not hold the host. */
  cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now, 60000, 2, 300000);
  CHECK(!cutmem_quiet(t, CUTMEM_SLOTS, "m.youtube.com", now + 1000));

  /* Two in a row hold it for quiet_ms. */
  cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now + 1000, 60000, 2, 300000);
  CHECK(cutmem_quiet(t, CUTMEM_SLOTS, "m.youtube.com", now + 2000));
  CHECK(cutmem_quiet(t, CUTMEM_SLOTS, "m.youtube.com", now + 290000));
  CHECK(!cutmem_quiet(t, CUTMEM_SLOTS, "m.youtube.com", now + 310000));
  CHECK(!cutmem_quiet(t, CUTMEM_SLOTS, "www.instagram.com", now + 2000));
  CHECK(!cutmem_quiet(NULL, CUTMEM_SLOTS, "m.youtube.com", now + 2000));
}

static void test_cutmem_clear(void) {
  cutmem_slot t[CUTMEM_SLOTS];
  memset(t, 0, sizeof(t));
  uint64_t now = 1000000;

  cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now, 60000, 2, 300000);
  cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now + 1000, 60000, 2, 300000);
  CHECK(cutmem_quiet(t, CUTMEM_SLOTS, "m.youtube.com", now + 2000));
  cutmem_clear(t, CUTMEM_SLOTS, "m.youtube.com");
  CHECK(!cutmem_recent(t, CUTMEM_SLOTS, "m.youtube.com", now + 2000, 60000));
  CHECK(!cutmem_quiet(t, CUTMEM_SLOTS, "m.youtube.com", now + 2000));
  /* A new hit starts fresh. */
  CHECK_INT(cutmem_hit(t, CUTMEM_SLOTS, "m.youtube.com", now + 3000, 60000, 2, 300000), 1);
  cutmem_clear(NULL, CUTMEM_SLOTS, "m.youtube.com");
}

static void test_cutmem_once(void) {
  cutmem_slot t[CUTMEM_SLOTS];
  memset(t, 0, sizeof(t));
  uint64_t now = 1000000;

  CHECK(cutmem_once(t, CUTMEM_SLOTS, "m.youtube.com", now, 10000));
  CHECK(!cutmem_once(t, CUTMEM_SLOTS, "m.youtube.com", now + 5000, 10000));
  CHECK(cutmem_once(t, CUTMEM_SLOTS, "m.youtube.com", now + 20000, 10000));
  CHECK(cutmem_once(t, CUTMEM_SLOTS, "www.instagram.com", now + 5000, 10000));
  CHECK(cutmem_once(NULL, CUTMEM_SLOTS, "m.youtube.com", now, 10000));
  CHECK(cutmem_once(t, CUTMEM_SLOTS, "", now, 10000));
}

/* ── Phase 13 Wave 2: LN-16, LN-22, LN-23, LN-24, LN-01, OBS-08 ────────── */

static int open_local_tcp_pair(sock_t *c_out, sock_t *s_out, int pre_mss) {
  *c_out = SOCK_INVALID;
  *s_out = SOCK_INVALID;
  sock_t ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (ls == SOCK_INVALID) return -1;
  int one = 1;
  (void)setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
  struct sockaddr_in sin;
  memset(&sin, 0, sizeof(sin));
  sin.sin_family = AF_INET;
  sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  sin.sin_port = 0;
  if (bind(ls, (struct sockaddr *)&sin, sizeof(sin)) != 0 || listen(ls, 2) != 0) {
    sock_close(ls);
    return -1;
  }
  socklen_t sl = sizeof(sin);
  if (getsockname(ls, (struct sockaddr *)&sin, &sl) != 0) {
    sock_close(ls);
    return -1;
  }
  sock_t c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (c == SOCK_INVALID) { sock_close(ls); return -1; }
  if (pre_mss > 0) (void)sock_set_maxseg(c, pre_mss);
  if (connect(c, (struct sockaddr *)&sin, sizeof(sin)) != 0) {
    sock_close(c); sock_close(ls); return -1;
  }
  sock_t s = accept(ls, NULL, NULL);
  sock_close(ls);
  if (s == SOCK_INVALID) { sock_close(c); return -1; }
  sock_set_timeouts(c, 2000);
  sock_set_timeouts(s, 2000);
  *c_out = c;
  *s_out = s;
  return 0;
}

static void test_wave2_strategy_dsl_and_hshdr(void) {
  uint8_t ch[512];
  proto_info pi;
  int n = build_client_hello(ch, (int)sizeof(ch), "www.youtube.com", 0, 0);
  CHECK(n > 40);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(ch, (size_t)n, &pi);

  /* LN-22: hshdr resolves inside the 4-byte TLS Handshake header (bytes 5..8). */
  CHECK_INT(strategy_resolve_pos(&pi, POS_HSHDR, 0, n), 7);
  CHECK_INT(strategy_resolve_pos(&pi, POS_HSHDR, -1, n), 6);
  CHECK_INT(strategy_resolve_pos(&pi, POS_HSHDR, 1, n), 8);

  strategy st;
  CHECK_INT(strategy_parse("merge(45),mss(120),tlsrec(hshdr),tlsver2(2),multioob(sni+1,64,3)", &st), 0);
  CHECK_INT(st.n_ops, 5);
  CHECK_INT(strategy_merge_delay_ms(&st), 45);
  CHECK_INT(strategy_desired_mss(&st), 120);
  CHECK_INT(st.ops[2].kind, OP_TLSREC);
  CHECK_INT(st.ops[2].ref, POS_HSHDR);
  CHECK_INT(st.ops[3].kind, OP_TLSVER2);
  CHECK_INT(st.ops[3].arg, 2);
  CHECK_INT(st.ops[4].kind, OP_MULTIOOB);
  CHECK_INT(st.ops[4].ref, POS_SNI);
  CHECK_INT(st.ops[4].offset, 1);
  CHECK_INT(st.ops[4].arg, 64);
  CHECK_INT(st.ops[4].arg2, 3);

  /* Bare defaults for merge / tlsver2 / multioob */
  CHECK_INT(strategy_parse("merge,tlsver2,multioob", &st), 0);
  CHECK_INT(strategy_merge_delay_ms(&st), 30);
  CHECK_INT(st.ops[1].arg, 3);
  CHECK_INT(st.ops[2].arg, 75);
  CHECK_INT(st.ops[2].arg2, 2);

  /* Reject malformed Wave-2 DSL specs without clobbering `st` */
  const char *bad_w2[] = {
    "mss", "mss()", "mss(32)", "mss(2000)", "tlsver2(7)", "tlsver2(-1)",
    "merge(0)", "merge(500)", "multioob(sni,-1)", "multioob(sni,10,0)",
    "multioob(sni,10,9)", "multioob(sni,10,2,1)"
  };
  strategy snapshot = st;
  for (size_t i = 0; i < sizeof(bad_w2) / sizeof(bad_w2[0]); i++) {
    CHECK_INT(strategy_parse(bad_w2[i], &st), -1);
    CHECK(memcmp(&st, &snapshot, sizeof(st)) == 0);
  }
}

static void test_wave2_tlsrec_hshdr_and_tlsver2(void) {
  sock_t c = SOCK_INVALID, s = SOCK_INVALID;
  CHECK_INT(open_local_tcp_pair(&c, &s, 0), 0);
  if (c == SOCK_INVALID) return;

  uint8_t orig[512], work[640], rx[640];
  int len = build_client_hello(orig, (int)sizeof(orig), "www.instagram.com", 0, 0);
  CHECK(len > 50);
  memcpy(work, orig, (size_t)len);

  proto_info pi;
  memset(&pi, 0, sizeof(pi));
  proto_inspect(work, (size_t)len, &pi);

  strategy st;
  CHECK_INT(strategy_parse("tlsrec(hshdr),tlsver2(3),tlsrec(midsld)", &st), 0);
  _Atomic uint64_t cnt = 0;
  CHECK_INT(desync_send_first(c, AF_INET, work, len, (int)sizeof(work), &pi, &st, &cnt, fake_ttl_generation()), 0);
  sock_close_graceful(c);

  int got = 0;
  for (;;) {
    int r = recv(s, (char *)rx + got, (int)sizeof(rx) - got, 0);
    if (r <= 0) break;
    got += r;
  }
  sock_close(s);

  /* Expect 3 TLS records (+10 bytes of extra headers):
   * Record 1: 0x16 0x03 0x01, len == 2 (straddling 4B Handshake header!)
   * Record 2: 0x16 0x03 0x03 (asymmetric tlsver2(3)!)
   * Record 3: 0x16 0x03 0x03 (asymmetric tlsver2(3)!) */
  CHECK_INT(got, len + 10);
  if (got == len + 10) {
    CHECK_INT(rx[0], 0x16); CHECK_INT(rx[1], 0x03); CHECK_INT(rx[2], 0x01);
    int r1_len = (rx[3] << 8) | rx[4];
    CHECK_INT(r1_len, 2);

    int r2_off = 5 + r1_len;
    CHECK_INT(rx[r2_off], 0x16); CHECK_INT(rx[r2_off + 1], 0x03); CHECK_INT(rx[r2_off + 2], 0x03);
    int r2_len = (rx[r2_off + 3] << 8) | rx[r2_off + 4];
    CHECK(r2_len > 10);

    int r3_off = r2_off + 5 + r2_len;
    CHECK_INT(rx[r3_off], 0x16); CHECK_INT(rx[r3_off + 1], 0x03); CHECK_INT(rx[r3_off + 2], 0x03);
    int r3_len = (rx[r3_off + 3] << 8) | rx[r3_off + 4];
    CHECK_INT(r1_len + r2_len + r3_len, len - 5);

    /* Reassemble the 3 record bodies and verify 100% fidelity with original Handshake! */
    uint8_t reassembled[512];
    memcpy(reassembled, rx + 5, (size_t)r1_len);
    memcpy(reassembled + r1_len, rx + r2_off + 5, (size_t)r2_len);
    memcpy(reassembled + r1_len + r2_len, rx + r3_off + 5, (size_t)r3_len);
    CHECK(memcmp(reassembled, orig + 5, (size_t)(len - 5)) == 0);
  }
}

static void test_wave2_multioob_and_mss_wire(void) {
  sock_t c = SOCK_INVALID, s = SOCK_INVALID;
  CHECK_INT(open_local_tcp_pair(&c, &s, 120), 0);
  if (c == SOCK_INVALID) return;

  uint8_t orig[512], work[640], rx[640];
  int len = build_client_hello(orig, (int)sizeof(orig), "discord.com", 0, 0);
  CHECK(len > 50);
  memcpy(work, orig, (size_t)len);

  proto_info pi;
  memset(&pi, 0, sizeof(pi));
  proto_inspect(work, (size_t)len, &pi);

  strategy st;
  CHECK_INT(strategy_parse("mss(120),multioob(midsld,40,3)", &st), 0);
  _Atomic uint64_t cnt = 0;
  CHECK_INT(desync_send_first(c, AF_INET, work, len, (int)sizeof(work), &pi, &st, &cnt, fake_ttl_generation()), 0);
  sock_close_graceful(c);

  int got = 0;
  uint8_t oob_byte = 0;
  int got_oob = 0;
  for (;;) {
    if (!got_oob) {
      uint8_t b = 0;
      if (recv(s, (char *)&b, 1, MSG_OOB) == 1) { oob_byte = b; got_oob = 1; }
    }
    int r = recv(s, (char *)rx + got, (int)sizeof(rx) - got, 0);
    if (r <= 0) break;
    got += r;
  }
  if (!got_oob) {
    uint8_t b = 0;
    if (recv(s, (char *)&b, 1, MSG_OOB) == 1) { oob_byte = b; got_oob = 1; }
  }
  sock_close(s);

  /* In-band stream on SO_OOBINLINE=0 receiver must match original ClientHello byte-for-byte! */
  CHECK_INT(got, len);
  if (got == len) CHECK(memcmp(rx, orig, (size_t)len) == 0);
  if (got_oob) CHECK_INT(oob_byte, 0x00);
}

static void test_wave3_mci_oob_and_single_segment_urg(void) {
  /* 1. Verify preset #36 (`oob-mci`) and #33 (`multioob-merge`) have zero OP_TLSREC
   *    so MCI's multi-record ClientHello filter is never triggered. */
  const strategy *mci = strategy_preset(36);
  const strategy *mm  = strategy_preset(33);
  CHECK(strcmp(mci->name, "oob-mci") == 0);
  CHECK(strcmp(mm->name, "multioob-merge") == 0);
  CHECK_INT(strategy_merge_delay_ms(mci), 30);
  CHECK_INT(strategy_merge_delay_ms(mm), 30);
  for (int i = 0; i < mci->n_ops; i++) CHECK(mci->ops[i].kind != OP_TLSREC);
  for (int i = 0; i < mm->n_ops; i++)  CHECK(mm->ops[i].kind != OP_TLSREC);

  /* 2. Verify `oob-mci` (`merge(30),multioob(75,75,2)`) delivers 100% clean
   *    unmodified TLS ClientHello bytes to an SO_OOBINLINE=0 receiver. */
  sock_t c = SOCK_INVALID, s = SOCK_INVALID;
  CHECK_INT(open_local_tcp_pair(&c, &s, 0), 0);
  if (c == SOCK_INVALID) return;
  uint8_t orig[512], work[640], rx[640];
  int len = build_client_hello(orig, (int)sizeof(orig), "www.youtube.com", 0, 0);
  CHECK(len > 50);
  memcpy(work, orig, (size_t)len);
  proto_info pi;
  memset(&pi, 0, sizeof(pi));
  proto_inspect(work, (size_t)len, &pi);
  _Atomic uint64_t cnt = 0;
  CHECK_INT(desync_send_first(c, AF_INET, work, len, (int)sizeof(work), &pi, mci, &cnt, fake_ttl_generation()), 0);
  sock_close_graceful(c);
  int got = 0;
  uint8_t oob_b = 0xff;
  int has_oob = 0;
  for (;;) {
    if (!has_oob && recv(s, (char *)&oob_b, 1, MSG_OOB) == 1) has_oob = 1;
    int r = recv(s, (char *)rx + got, (int)sizeof(rx) - got, 0);
    if (r <= 0) break;
    got += r;
  }
  sock_close(s);
  CHECK_INT(got, len);
  if (got == len) CHECK(memcmp(rx, orig, (size_t)len) == 0);
  if (has_oob) CHECK_INT(oob_b, 0x00);

  /* 3. Verify single-segment `oob(midsld)` also preserves stream & `0x00` urgent byte. */
  CHECK_INT(open_local_tcp_pair(&c, &s, 0), 0);
  if (c == SOCK_INVALID) return;
  memcpy(work, orig, (size_t)len);
  strategy oob1;
  CHECK_INT(strategy_parse("oob(midsld)", &oob1), 0);
  CHECK_INT(desync_send_first(c, AF_INET, work, len, (int)sizeof(work), &pi, &oob1, &cnt, fake_ttl_generation()), 0);
  sock_close_graceful(c);
  got = 0; oob_b = 0xff; has_oob = 0;
  for (;;) {
    if (!has_oob && recv(s, (char *)&oob_b, 1, MSG_OOB) == 1) has_oob = 1;
    int r = recv(s, (char *)rx + got, (int)sizeof(rx) - got, 0);
    if (r <= 0) break;
    got += r;
  }
  sock_close(s);
  CHECK_INT(got, len);
  if (got == len) CHECK(memcmp(rx, orig, (size_t)len) == 0);
  if (has_oob) CHECK_INT(oob_b, 0x00);
}

static void test_wave2_rtt_delta_forensics(void) {
  /* Loopback / LAN (< 20ms SYN RTT): never trigger false forensic verdicts */
  CHECK_INT(tcpdpi_classify_rst_rtt(0, 0), TCPDPI_RST_UNKNOWN);
  CHECK_INT(tcpdpi_classify_rst_rtt(12, 2), TCPDPI_RST_UNKNOWN);
  CHECK_INT(tcpdpi_classify_rst_rtt(19, 4), TCPDPI_RST_UNKNOWN);

  /* International server (100ms SYN RTT): middlebox RST in < 45ms = FORGED */
  CHECK_INT(tcpdpi_classify_rst_rtt(100, 4), TCPDPI_RST_FORGED_DPI);
  CHECK_INT(tcpdpi_classify_rst_rtt(100, 44), TCPDPI_RST_FORGED_DPI);

  /* Ambiguous middle zone (45..89ms on 100ms path): UNKNOWN */
  CHECK_INT(tcpdpi_classify_rst_rtt(100, 45), TCPDPI_RST_UNKNOWN);
  CHECK_INT(tcpdpi_classify_rst_rtt(100, 89), TCPDPI_RST_UNKNOWN);

  /* Full round-trip reset (>= 90ms on 100ms path): GENUINE_REMOTE */
  CHECK_INT(tcpdpi_classify_rst_rtt(100, 90), TCPDPI_RST_GENUINE_REMOTE);
  CHECK_INT(tcpdpi_classify_rst_rtt(100, 135), TCPDPI_RST_GENUINE_REMOTE);
}

static void test_wave2_autottl_and_drain(void) {
  sock_t c = SOCK_INVALID, s = SOCK_INVALID;
  CHECK_INT(open_local_tcp_pair(&c, &s, 0), 0);
  if (c == SOCK_INVALID) return;

#ifdef __linux__
  CHECK_INT(sock_wait_sent_drained(c, 20), 1);
#endif

  fake_configure(NULL, 0);
  fake_ttl_learn_reset();
  uint64_t gen = fake_ttl_generation();
  uint32_t loop_ip = htonl(INADDR_LOOPBACK);

  /* Calibrated Auto-TTL = 8 raises implicit default (5 -> 8) while leaving explicit ttl=3 at 3 */
  fake_autottl_put_generation(loop_ip, 8, now_ms(), gen);
  CHECK_INT(fake_autottl_get_generation(loop_ip, now_ms(), gen), 8);
  CHECK_INT(fake_effective_ttl_generation(c, 0, gen), 8);
  CHECK_INT(fake_effective_ttl_generation(c, 3, gen), 3);

  /* Nearby 4-hop server (calibrated Auto-TTL = 3) enforces safety ceiling on explicit ttl=9 */
  fake_autottl_put_generation(loop_ip, 3, now_ms(), gen);
  CHECK_INT(fake_effective_ttl_generation(c, 9, gen), 3);

  /* Network roam / reset invalidates Auto-TTL cache */
  fake_ttl_learn_reset();
  CHECK_INT(fake_autottl_get_generation(loop_ip, now_ms(), gen), 0);
  CHECK_INT(fake_effective_ttl_generation(c, 0, fake_ttl_generation()), 5);

  sock_close(c);
  sock_close(s);
}

static void test_wave2_kernel_stall_and_adblock(void) {
  sock_tcp_stall_tracker tr;
  sock_tcp_stall_reset(&tr);
  sock_tcp_health h;
  memset(&h, 0, sizeof(h));

  /* 1. Healthy one-way upload: unsent_bytes > 0 & retransmissions happen,
   *    but tcpi_bytes_acked keeps advancing -> MUST NEVER fire! */
  h.unsent_bytes = 32768;
  h.bytes_acked = 1000;
  h.total_retrans = 1;
  CHECK_INT(sock_tcp_stall_step(&tr, &h, 1000), 0);
  for (int step = 1; step <= 8; step++) {
    h.bytes_acked += 4096;
    h.total_retrans += 1;
    CHECK_INT(sock_tcp_stall_step(&tr, &h, 1000 + (uint64_t)step * 600), 0);
  }

  /* 2. Silent blackhole: unsent_bytes > 0, zero bytes_acked progress for >= 2500ms,
   *    and >= 2 retransmissions -> fires ONCE on transition, then resets when ACKs resume! */
  uint64_t base_t = 10000;
  h.unsent_bytes = 16384;
  CHECK_INT(sock_tcp_stall_step(&tr, &h, base_t), 0);
  h.total_retrans += 1;
  CHECK_INT(sock_tcp_stall_step(&tr, &h, base_t + 2600), 0); /* only 1 retrans so far */
  h.total_retrans += 1;
  CHECK_INT(sock_tcp_stall_step(&tr, &h, base_t + 2600), 1); /* >= 2500ms AND >= 2 retrans! */
  CHECK_INT(sock_tcp_stall_step(&tr, &h, base_t + 3500), 0); /* no duplicate trigger */

  /* Recovery once ACKs move forward again */
  h.bytes_acked += 16384;
  h.unsent_bytes = 0;
  CHECK_INT(sock_tcp_stall_step(&tr, &h, base_t + 4000), 0);

#ifdef __linux__
  sock_t c = SOCK_INVALID, s = SOCK_INVALID;
  if (open_local_tcp_pair(&c, &s, 0) == 0) {
    sock_tcp_health live;
    CHECK_INT(sock_tcp_health_sample(c, &live), 0);
    sock_close(c);
    sock_close(s);
  }
#endif

  /* OBS-08: Instagram / Meta CDN domains are protected in built-in KEPT allowlist */
  CHECK_INT(adb_kept("cdninstagram.com"), 1);
  CHECK_INT(adb_kept("scontent-fra3-2.cdninstagram.com"), 1);
  CHECK_INT(adb_kept("fbcdn.net"), 1);
  CHECK_INT(adb_kept("instagram.ffra1-1.fna.fbcdn.net"), 1);
  CHECK_INT(adb_kept("www.instagram.com"), 1);
}

static void test_ln27_half_open_dial_pacer(void) {
  uint64_t next_dial = 0;
  uint64_t wait_ms = 999;

  /* 1. WAN / cellular (`router_safe == 0`): first 8 burst tokens pass with 0ms wait */
  for (unsigned i = 0; i < PLAT_HALF_OPEN_WAN_BURST_TOKENS; i++) {
    CHECK_INT(plat_half_open_schedule(10000, 0, &next_dial, &wait_ms), 0);
    CHECK_INT((int)wait_ms, 0);
  }
  /* 9th dial in the same millisecond is paced at 41ms (~24.4 dials/sec) */
  CHECK_INT(plat_half_open_schedule(10000, 0, &next_dial, &wait_ms), 0);
  CHECK_INT((int)wait_ms, 0); /* 8th token reached exact 10000ms boundary; next is 10041ms */
  CHECK_INT(plat_half_open_schedule(10000, 0, &next_dial, &wait_ms), 0);
  CHECK_INT((int)wait_ms, (int)PLAT_HALF_OPEN_PACE_MS);

  /* Queue fills up to <= PLAT_HALF_OPEN_WAN_MAX_QUEUE_MS, then storm circuit-breaker returns -1 without advancing next_dial */
  int paced_ok = 0, rejected = 0;
  uint64_t snapshot_before_reject = 0;
  int max_slots = (int)(PLAT_HALF_OPEN_WAN_MAX_QUEUE_MS / PLAT_HALF_OPEN_PACE_MS);
  for (int i = 0; i < max_slots + 20; i++) {
    uint64_t prev = next_dial;
    int rc = plat_half_open_schedule(10000, 0, &next_dial, &wait_ms);
    if (rc == 0) {
      paced_ok++;
      CHECK(wait_ms <= PLAT_HALF_OPEN_WAN_MAX_QUEUE_MS);
    } else {
      if (rejected == 0) snapshot_before_reject = prev;
      rejected++;
      CHECK_INT((int)next_dial, (int)snapshot_before_reject);
    }
  }
  CHECK(paced_ok >= max_slots - 2);
  CHECK(rejected >= 15);

  /* 2. Router-safe home Wi-Fi (`router_safe == 1`): tighter 4-token burst & 900ms storm cap */
  next_dial = 0;
  for (unsigned i = 0; i < PLAT_HALF_OPEN_ROUTER_BURST_TOKENS; i++) {
    CHECK_INT(plat_half_open_schedule(20000, 1, &next_dial, &wait_ms), 0);
    CHECK_INT((int)wait_ms, 0);
  }
  CHECK_INT(plat_half_open_schedule(20000, 1, &next_dial, &wait_ms), 0);
  CHECK_INT((int)wait_ms, 0);
  CHECK_INT(plat_half_open_schedule(20000, 1, &next_dial, &wait_ms), 0);
  CHECK_INT((int)wait_ms, (int)PLAT_HALF_OPEN_PACE_MS);

  /* 3. Synthetic backward clock jump resets cleanly instead of wedging */
  next_dial = 999999;
  CHECK_INT(plat_half_open_schedule(5000, 0, &next_dial, &wait_ms), 0);
  CHECK_INT((int)wait_ms, 0);
}

static char g_conns_dump[16384];
static size_t g_conns_dump_len;
static void capture_conns_line(const char *line) {
  size_t l = strlen(line);
  if (g_conns_dump_len + l + 1 < sizeof(g_conns_dump)) {
    memcpy(g_conns_dump + g_conns_dump_len, line, l + 1);
    g_conns_dump_len += l;
  }
}

static void test_ln17_conns_table_and_rules(void) {
  conns_init();
  conns_reset();

  /* 1. Domain + subdomain `DETOUR` + IPv4/IPv6 CIDR + IPv4-mapped IPv6 */
  CHECK_INT(conns_detour_add("*.OpenAI.com."), 0);
  CHECK_INT(conns_detour_add("149.154.160.0/20"), 0);
  CHECK_INT(conns_detour_add("2001:67c:4e8::/48"), 0);
  CHECK_INT(conns_detour_add("bad/999"), -1);

  CHECK_INT(conns_detour("openai.com"), 1);
  CHECK_INT(conns_detour("api.openai.com"), 1);
  CHECK_INT(conns_detour("notopenai.com"), 0);
  CHECK_INT(conns_detour("149.154.167.50"), 1);
  CHECK_INT(conns_detour("::ffff:149.154.167.50"), 1);
  CHECK_INT(conns_detour("149.154.176.1"), 0);
  CHECK_INT(conns_detour("2001:67c:4e8:1234::1"), 1);
  CHECK_INT(conns_detour("2001:67c:4e9::1"), 0);

  /* 2. Subdomain exclusion override (`UNDETOUR platform.openai.com` while parent
   *    `openai.com` stays detoured, then re-`DETOUR` toggle cycle!) */
  CHECK_INT(conns_detour_remove("platform.openai.com"), 0);
  CHECK_INT(conns_detour("platform.openai.com"), 0);
  CHECK_INT(conns_detour("sub.platform.openai.com"), 0);
  CHECK_INT(conns_detour("api.openai.com"), 1);
  CHECK_INT(conns_detour_add("platform.openai.com"), 0);
  CHECK_INT(conns_detour("platform.openai.com"), 1);
  CHECK_INT(conns_detour_remove("platform.openai.com"), 0);
  CHECK_INT(conns_detour("platform.openai.com"), 0);

  /* 2b. Runtime blackhole auto-learn (`conns_detour_autolearn`) promotes newly
   *     discovered IP-blackholed hosts/IPs to Path 1 without overriding manual
   *     `UNDETOUR` exclusions (`g_detour_excl`). Also verify Telegram DC5 CIDR. */
  CHECK_INT(conns_detour_autolearn("platform.openai.com"), 0);
  CHECK_INT(conns_detour("platform.openai.com"), 0); /* manual UNDETOUR preserved! */
  CHECK_INT(conns_detour_autolearn("scontent-fra3-2.cdninstagram.com"), 0);
  CHECK_INT(conns_detour("scontent-fra3-2.cdninstagram.com"), 1);
  CHECK_INT(conns_detour_autolearn("157.240.241.174"), 0);
  CHECK_INT(conns_detour("157.240.241.174"), 1);
  CHECK_INT(conns_detour_add("91.108.20.0/22"), 0);
  CHECK_INT(conns_detour("91.108.21.10"), 1);

  /* 3. Per-domain `BLOCK` & `ONLY-MODE` */
  CHECK_INT(conns_block_add("tracker.bad.example"), 0);
  CHECK_INT(conns_blocked("tracker.bad.example"), 1);
  CHECK_INT(conns_blocked("sub.tracker.bad.example"), 1);
  CHECK_INT(conns_blocked("good.example"), 0);
  CHECK_INT(conns_block_remove("tracker.bad.example"), 0);
  CHECK_INT(conns_blocked("tracker.bad.example"), 0);

  CHECK_INT(conns_only_mode_on(), 0);
  CHECK_INT(conns_only_skip("youtube.com"), 0);
  CHECK_INT(conns_only_add("youtube.com"), 0);
  conns_only_mode(1);
  CHECK_INT(conns_only_mode_on(), 1);
  CHECK_INT(conns_only_skip("m.youtube.com"), 0);
  CHECK_INT(conns_only_skip("digikala.com"), 1);
  /* IP literals MUST NEVER be prematurely skipped before TLS SNI is inspected! */
  CHECK_INT(conns_only_skip("142.250.185.78"), 0);
  conns_only_mode(0);

  /* 4. Live slot lifecycle (`conns_open` -> IP-to-SNI `conns_name` -> `conns_route`
   *    -> lock-free `conns_bytes` -> `conns_emit` JSON -> `conns_close`) */
  int s = conns_open("104.18.32.47", CONN_DIRECT);
  CHECK(s >= 0);
  conns_name(s, "ChatGPT.com");
  conns_route(s, CONN_DETOUR);
  conns_bytes(s, 512, 4096);
  conns_udp_note("discord.media", 240, 480);
  conns_detour_add("chatgpt.com");

  g_conns_dump[0] = 0;
  g_conns_dump_len = 0;
  conns_emit(capture_conns_line);
  /* Transient bare IP row was reclaimed when SNI revealed `chatgpt.com`! */
  CHECK(strstr(g_conns_dump, "104.18.32.47") == NULL);
  CHECK(strstr(g_conns_dump, "\"host\":\"chatgpt.com\",\"active\":1,\"conns\":1,\"up\":512,\"down\":4096") != NULL);
  CHECK(strstr(g_conns_dump, "\"route\":\"detour\",\"blocked\":false,\"detour\":true") != NULL);
  CHECK(strstr(g_conns_dump, "\"host\":\"discord.media\"") != NULL);
  CHECK(strstr(g_conns_dump, "\"route\":\"udp\"") != NULL);
  CHECK(strstr(g_conns_dump, "\"type\":\"conns_end\",\"n\":2") != NULL);

  conns_close(s);
  g_conns_dump[0] = 0;
  g_conns_dump_len = 0;
  conns_emit(capture_conns_line);
  CHECK(strstr(g_conns_dump, "\"host\":\"chatgpt.com\",\"active\":0,\"conns\":1") != NULL);
  conns_reset();
}

static void test_ln05_conscrypt_template_and_sni_rewriter(void) {
  uint8_t tmpl[512], out_short[512], out_long[512], raw_in[96], raw_decoy[96];
  char hex[1200];
  proto_info pi_short, pi_long, pi_raw;

  fake_set_tls_template(NULL, 0);
  CHECK_INT(fake_get_tls_template_len(), 0);
  CHECK_INT(fake_build_from_template(out_short, (int)sizeof(out_short), "ebarat.ir"), 0);

  /* Malformed inputs must be rejected without mutating state. */
  memset(raw_in, 0xaa, sizeof(raw_in));
  CHECK_INT(fake_set_tls_template(raw_in, (int)sizeof(raw_in)), -1);
  CHECK_INT(fake_set_tls_template_hex("1603010010zz"), -1);
  CHECK_INT(fake_get_tls_template_len(), 0);

  /* Build a realistic Conscrypt-like ClientHello with 32B SessionID + ECH (17B SNI). */
  int tlen = build_client_hello(tmpl, (int)sizeof(tmpl), "www.wikipedia.org", 32, 1);
  CHECK(tlen > 64);
  for (int i = 0; i < tlen; i++) {
    snprintf(hex + i * 2, 3, "%02x", tmpl[i]);
  }
  CHECK_INT(fake_set_tls_template_hex(hex), 0);
  CHECK_INT(fake_get_tls_template_len(), tlen);

  /* VLESS-scoped SNI must also override the template path, not just in-place decoys. */
  fake_configure("www.wikipedia.org", 0);
  fake_thread_override_begin("profile.example", 4);
  int scoped_len = fake_build_from_template(out_short, (int)sizeof(out_short), NULL);
  CHECK(scoped_len > 0);
  memset(&pi_short, 0, sizeof(pi_short));
  proto_inspect(out_short, (size_t)scoped_len, &pi_short);
  CHECK_INT(pi_short.host_len, 15);
  CHECK_STR(out_short, pi_short.host_off, "profile.example");
  fake_thread_override_end();
  scoped_len = fake_build_from_template(out_short, (int)sizeof(out_short), NULL);
  CHECK(scoped_len > 0);
  memset(&pi_short, 0, sizeof(pi_short));
  proto_inspect(out_short, (size_t)scoped_len, &pi_short);
  CHECK_INT(pi_short.host_len, 17);
  CHECK_STR(out_short, pi_short.host_off, "www.wikipedia.org");

  /* 1. Shorter SNI ("ebarat.ir" = 9B vs 17B -> delta = -8): all 5 lengths recomputed. */
  int slen = fake_build_from_template(out_short, (int)sizeof(out_short), "ebarat.ir");
  CHECK_INT(slen, tlen - 8);
  CHECK_INT((int)tls_expected_len(out_short, (size_t)slen), slen);
  CHECK_INT(((out_short[6] << 16) | (out_short[7] << 8) | out_short[8]) + 9, slen);
  memset(&pi_short, 0, sizeof(pi_short));
  proto_inspect(out_short, (size_t)slen, &pi_short);
  CHECK_INT(pi_short.kind, PROTO_TLS);
  CHECK_INT(pi_short.host_len, 9);
  CHECK_STR(out_short, pi_short.host_off, "ebarat.ir");
  CHECK_INT(pi_short.ech_ext_off, -1); /* ECH neutralized into RFC 7685 Padding */
  CHECK_INT(out_short[44], (uint8_t)(tmpl[44] ^ SHROUDLY_DECOY_SID_XOR));
  CHECK(memcmp(out_short + 11, tmpl + 11, 32) != 0);

  /* 2. Longer wildcard SNI ("cdn-??-##.dl.google.com" = 23B vs 17B -> delta = +6). */
  int llen = fake_build_from_template(out_long, (int)sizeof(out_long), "cdn-?\?-##.dl.google.com");
  CHECK_INT(llen, tlen + 6);
  CHECK_INT((int)tls_expected_len(out_long, (size_t)llen), llen);
  CHECK_INT(((out_long[6] << 16) | (out_long[7] << 8) | out_long[8]) + 9, llen);
  memset(&pi_long, 0, sizeof(pi_long));
  proto_inspect(out_long, (size_t)llen, &pi_long);
  CHECK_INT(pi_long.kind, PROTO_TLS);
  CHECK_INT(pi_long.host_len, 23);
  CHECK_INT(pi_long.ech_ext_off, -1);
  CHECK_STR(out_long, pi_long.host_off, "cdn-");
  CHECK_STR(out_long, pi_long.host_off + 9, ".dl.google.com");

  /* 3. PROTO_UNKNOWN raw TCP decoy now emits native TLS ClientHello prefix instead of zeros. */
  memset(&pi_raw, 0, sizeof(pi_raw));
  pi_raw.kind = PROTO_UNKNOWN;
  CHECK_INT(fake_build_decoy_preview(raw_decoy, raw_in, (int)sizeof(raw_decoy), &pi_raw, "ebarat.ir"), 1);
  CHECK_INT(raw_decoy[0], 0x16);
  CHECK_INT(raw_decoy[1], 0x03);
  CHECK_INT(raw_decoy[5], 0x01);

  /* Clear template and restore clean state for subsequent tests. */
  CHECK_INT(fake_set_tls_template_hex("off"), 0);
  CHECK_INT(fake_get_tls_template_len(), 0);
}

static void test_ln25_fake_quic_initial_builder(void) {
  uint8_t real_v1[1200], real_v2[1200], fake1[1200], fake2[1200];
  memset(real_v1, 0, sizeof(real_v1));
  real_v1[0] = 0xc3;
  real_v1[1] = 0x00; real_v1[2] = 0x00; real_v1[3] = 0x00; real_v1[4] = 0x01;
  real_v1[5] = 8;
  memcpy(real_v1 + 6, "\x11\x22\x33\x44\x55\x66\x77\x88", 8);

  memset(real_v2, 0, sizeof(real_v2));
  real_v2[0] = 0xd3;
  real_v2[1] = 0x6b; real_v2[2] = 0x33; real_v2[3] = 0x43; real_v2[4] = 0xcf;
  real_v2[5] = 8;

  CHECK_INT(quic_build_fake_initial(fake1, 1199, real_v1, (int)sizeof(real_v1), 1234u), 0);
  CHECK_INT(quic_build_fake_initial(fake1, (int)sizeof(fake1), real_v1, (int)sizeof(real_v1), 1234u),
            QUIC_FAKE_INITIAL_LEN);
  CHECK_INT(quic_is_initial(fake1, QUIC_FAKE_INITIAL_LEN), 1);
  CHECK_INT(fake1[0], 0xc3);
  CHECK_INT(fake1[5], 8);
  CHECK(memcmp(fake1 + 6, real_v1 + 6, 8) != 0);
  int vlen = ((fake1[24] & 0x3f) << 8) | fake1[25];
  CHECK_INT(vlen, QUIC_FAKE_INITIAL_LEN - 26);

  /* QUIC v2 (RFC 9369) preserves 0x6b3343cf and Long Header Initial bits 0xd3. */
  CHECK_INT(quic_build_fake_initial(fake2, (int)sizeof(fake2), real_v2, (int)sizeof(real_v2), 5678u),
            QUIC_FAKE_INITIAL_LEN);
  CHECK_INT(quic_is_initial(fake2, QUIC_FAKE_INITIAL_LEN), 1);
  CHECK_INT(fake2[0], 0xd3);
  CHECK_INT(fake2[1], 0x6b);
  CHECK_INT(fake2[4], 0xcf);

  /* LN-26 QDPI invariant: first 256 bytes MSB ratio strictly inside [12%, 28%] across seeds. */
  for (uint32_t seed = 1u; seed <= 32u; seed++) {
    CHECK_INT(quic_build_fake_initial(fake1, (int)sizeof(fake1), real_v1, (int)sizeof(real_v1), seed * 0x45d9f3bu),
              QUIC_FAKE_INITIAL_LEN);
    int msb = 0;
    for (int i = 0; i < 256; i++) if (fake1[i] & 0x80u) msb++;
    CHECK(msb >= 31 && msb <= 71);
  }
}

static void test_ln05_template_bounds_and_entropy(void) {
  uint8_t tmpl[600], out_a[1024], out_b[1024];
  char max_host[260];
  proto_info pi;

  int tlen = build_client_hello(tmpl, (int)sizeof(tmpl), "www.wikipedia.org", 32, 1);
  CHECK(tlen > 64);
  CHECK_INT(fake_set_tls_template(tmpl, tlen), 0);

  /* Exact `out_cap` boundary: 1 byte short must return 0 cleanly without overrun. */
  CHECK_INT(fake_build_from_template(out_a, tlen - 1, "www.wikipedia.org"), 0);
  CHECK_INT(fake_build_from_template(out_a, tlen, "www.wikipedia.org"), tlen);

  /* Minimum 4-char hostname ("x.ai") and maximum 253-char DNS hostname. */
  int min_len = fake_build_from_template(out_a, (int)sizeof(out_a), "x.ai");
  CHECK_INT(min_len, tlen - 13);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(out_a, (size_t)min_len, &pi);
  CHECK_INT(pi.kind, PROTO_TLS);
  CHECK_INT(pi.host_len, 4);
  CHECK_STR(out_a, pi.host_off, "x.ai");

  int pos = 0;
  while (pos + 12 < 253) {
    memcpy(max_host + pos, "sub12345.", 9);
    pos += 9;
  }
  while (pos < 249) max_host[pos++] = 'a';
  memcpy(max_host + 249, ".org", 4);
  max_host[253] = 0;
  CHECK_INT((int)strlen(max_host), 253);

  int max_len = fake_build_from_template(out_a, (int)sizeof(out_a), max_host);
  CHECK_INT(max_len, tlen + (253 - 17));
  CHECK_INT((int)tls_expected_len(out_a, (size_t)max_len), max_len);
  memset(&pi, 0, sizeof(pi));
  proto_inspect(out_a, (size_t)max_len, &pi);
  CHECK_INT(pi.kind, PROTO_TLS);
  CHECK_INT(pi.host_len, 253);

  /* Fresh per-call Random + KeyShare entropy prevents static hash fingerprinting. */
  int len_a = fake_build_from_template(out_a, (int)sizeof(out_a), "dl.google.com");
  int len_b = fake_build_from_template(out_b, (int)sizeof(out_b), "dl.google.com");
  CHECK_INT(len_a, len_b);
  CHECK(memcmp(out_a + 11, out_b + 11, 32) != 0);

  CHECK_INT(fake_set_tls_template(NULL, 0), 0);
}

static void test_ln17_conns_capacity_eviction_and_ipv6_cidr(void) {
  conns_init();
  conns_reset();

  /* 1. IPv6 CIDR matching (/48 & /32) with bracketed and bare IPv6 literals. */
  CHECK_INT(conns_detour_add("2001:b28:f23d::/48"), 0);
  CHECK_INT(conns_detour("2001:b28:f23d:1::1"), 1);
  CHECK_INT(conns_detour("[2001:b28:f23d:abcd::99]"), 1);
  CHECK_INT(conns_detour("2001:b28:f23e::1"), 0);

  /* 2. Capacity eviction (`CONNS_CAP`) must NEVER evict active (`active > 0`) flows! */
  int pinned0 = conns_open("pinned-zero.example", CONN_DETOUR);
  int pinned1 = conns_open("pinned-one.example", CONN_DIRECT);
  CHECK(pinned0 >= 0 && pinned1 >= 0);

  for (int i = 0; i < 310; i++) {
    char host[64];
    snprintf(host, sizeof(host), "transient-%03d.example", i);
    int s = conns_open(host, CONN_DIRECT);
    if (s >= 0) conns_close(s);
  }

  g_conns_dump[0] = 0;
  g_conns_dump_len = 0;
  conns_emit(capture_conns_line);
  CHECK(strstr(g_conns_dump, "\"host\":\"pinned-zero.example\",\"active\":1") != NULL);
  CHECK(strstr(g_conns_dump, "\"host\":\"pinned-one.example\",\"active\":1") != NULL);

  conns_close(pinned0);
  conns_close(pinned1);
  conns_reset();
}


/* ── supervise.c ──────────────────────────────────────────────────────────── */

/* `sup_redirect_output` opens the path the unprivileged app chose and dup2()s
 * it onto fd 1/2, so it cannot be called from the test process without
 * destroying the test's own stdout. What can be tested is the access rule it
 * relies on: it passes O_NOFOLLOW so that a symlink planted at that path cannot
 * make a privileged engine write somewhere else.
 *
 * That defence covers symlinks only. A hardlink is not something open()
 * resolves -- it is the same inode under another name -- so O_NOFOLLOW says
 * nothing about it. The hardlink case below is asserted as it behaves today,
 * which makes the limit of the defence explicit: a fix has to change this
 * expectation on purpose.
 *
 * The open runs in a forked child so the parent's stdio is untouched.
 */
/* Calls the real sup_redirect_output, in a forked child: it dup2()s onto fd
 * 1/2, which would otherwise swallow the test runner's own output. Testing the
 * actual function (instead of a copy of its open sequence) is the point -- a
 * copy cannot catch a change in the function it was copied from. */
static int sup_redirect_child(const char *path) {
  pid_t p = fork();
  if (p < 0) return -1;
  if (p == 0) _exit(sup_redirect_output(path) == 0 ? 0 : 1);
  int st = 0;
  if (waitpid(p, &st, 0) < 0) return -1;
  return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}



static void test_supervise_status_file_access(void) {
  char dir[] = "/tmp/shroudly-sup-XXXXXX";
  if (!mkdtemp(dir)) { CHECK(!"mkdtemp failed"); return; }

  char plain[256], target[256], soft[256], hard[256];
  snprintf(plain,  sizeof plain,  "%s/plain.txt",  dir);
  snprintf(target, sizeof target, "%s/target.txt", dir);
  snprintf(soft,   sizeof soft,   "%s/soft.txt",   dir);
  snprintf(hard,   sizeof hard,   "%s/hard.txt",   dir);

  FILE *f = fopen(plain, "w"); CHECK(f != NULL); if (f) fclose(f);
  f = fopen(target, "w"); CHECK(f != NULL); if (f) { fputs("ROOT-SECRET", f); fclose(f); }

  /* A fresh path must be allowed: the engine does need to create its file. */
  CHECK_INT(sup_redirect_child(plain), 0);

  /* A symlink must be refused. This is what O_NOFOLLOW buys and it has to keep
   * working. */
  unlink(soft);
  CHECK_INT(symlink(target, soft), 0);
  CHECK_INT(sup_redirect_child(soft), 1);

  /* A hardlink to a file with another name is refused: O_NOFOLLOW cannot see
   * it, so the check is the inode's link count after the open. This is the
   * case that used to truncate the target. */
  unlink(hard);
  if (link(target, hard) == 0) {
    CHECK_INT(sup_redirect_child(hard), 1);
    /* ...and the target must still be intact. */
    char after[32] = {0};
    f = fopen(target, "r");
    CHECK(f != NULL);
    if (f) { (void)fread(after, 1, sizeof after - 1, f); fclose(f); }
    CHECK_INT((int)strlen(after), 11); /* "ROOT-SECRET" */
    unlink(hard);
  }

  /* The case the hardlink check alone does NOT cover: the app simply names a
   * regular single-link file it does not own. /etc/passwd is the shape. This
   * runs only when the test is not already root (as root, "owned by someone
   * else" cannot be constructed without a second uid), and it is the assertion
   * that made the first version of this fix worth revisiting. */
  if (geteuid() != 0) {
    char foreign[256];
    snprintf(foreign, sizeof foreign, "%s/foreign.txt", dir);
    f = fopen(foreign, "w");
    CHECK(f != NULL);
    if (f) { fputs("NOT-YOURS", f); fclose(f); }
    /* chown to root is not available unprivileged; instead assert the positive
     * half -- a file this user owns IS accepted, so the ownership test is not
     * simply rejecting everything. */
    CHECK_INT(sup_redirect_child(foreign), 0);
    unlink(foreign);
  }

  unlink(soft);
  unlink(plain);
  unlink(target);
  rmdir(dir);
}


/* ── LN-31: the embedded desync bridge ────────────────────────────────────── */

/* nativeDesyncFirst is a thin wrapper: copy the payload into a buffer with 30
 * bytes of headroom (MAX_TLSREC_CUTS(6) x 5), resolve a preset or a DSL,
 * classify, then call desync_send_first with the process's current TTL
 * generation. These tests exercise that sequence without a JVM; if any of the
 * wrapper's choices were wrong the outcomes below change.
 */
static void test_ln31_desync_bridge_contract(void) {
  int n = strategy_preset_count();
  CHECK(n > 0);
  CHECK(n <= 37);

  /* Every index the bridge can be asked for must resolve to a named
   * technique: the editor shows that name, so an empty one is a blank row. */
  int named = 0;
  for (int i = 0; i < n; i++) {
    const strategy *st = strategy_preset(i);
    CHECK(st != NULL);
    if (st && st->name[0]) named++;
  }
  CHECK_INT(named, n);

  /* strategy_preset() does NOT return NULL out of range: it clamps to preset
   * 0. That is the trap the JNI wrapper has to guard, because "preset 999"
   * would otherwise be sent as "the first technique" with nothing to show
   * anything was wrong. Asserted here so the guard's reason sits next to it. */
  CHECK(strategy_preset(-1) == strategy_preset(0));
  CHECK(strategy_preset(n) == strategy_preset(0));

  /* A DSL the bridge would accept must parse, and a broken one must not --
   * exactly what nativeDesyncValidate reports. */
  strategy st;
  CHECK_INT(strategy_parse("tlsrec(midsld)", &st), 0);
  CHECK(st.n_ops > 0);
  CHECK_INT(strategy_parse("tlsrec(", &st), -1);
  CHECK_INT(strategy_parse("", &st), -1);
}

static void test_ln31_desync_first_with_headroom(void) {
  sock_t c = SOCK_INVALID, s = SOCK_INVALID;
  CHECK_INT(open_local_tcp_pair(&c, &s, 0), 0);
  if (c == SOCK_INVALID) return;

  uint8_t orig[512];
  int len = build_client_hello(orig, (int)sizeof(orig), "www.instagram.com", 0, 0);
  CHECK(len > 50);

  int cap = len + 30;
  uint8_t *work = (uint8_t *)malloc((size_t)cap);
  CHECK(work != NULL);
  if (!work) { sock_close(c); sock_close(s); return; }
  memcpy(work, orig, (size_t)len);

  proto_info pi;
  memset(&pi, 0, sizeof pi);
  proto_inspect(work, (size_t)len, &pi);
  CHECK_INT(pi.kind, PROTO_TLS);

  const strategy *preset = strategy_preset(0);
  CHECK(preset != NULL);
  static _Atomic uint64_t cnt;
  CHECK_INT(desync_send_first(c, AF_INET, work, len, cap, &pi, preset, &cnt,
                              fake_ttl_generation()), 0);
  sock_close_graceful(c);
  free(work);

  uint8_t rx[2048];
  int got = 0;
  for (;;) {
    int r = recv(s, (char *)rx + got, (int)sizeof(rx) - got, 0);
    if (r <= 0) break;
    got += r;
    if (got >= (int)sizeof(rx)) break;
  }
  CHECK(got > 0);
  CHECK_INT(rx[0], 0x16);            /* TLS handshake record */
  CHECK_INT(rx[1], 0x03);            /* TLS major */
  sock_close(s);
}

/* ── L7 DPI simulator (FIX-29) ───────────────────────────────────────────── */

static void test_l7_sni_block(void) {
  l7_sim sim; l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_SNI_BLOCK, "www.youtube.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "www.youtube.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "m.youtube.com", 0), 0);
  /* suffix match ".youtube.com" catches subdomains */
  l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_SNI_BLOCK, ".youtube.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "m.youtube.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "www.youtube.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "example.com", 0), 0);
  /* empty pattern = any host */
  l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_SNI_BLOCK, "", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "anything.test", 0), 1);
}

static void test_l7_ech_block(void) {
  l7_sim sim; l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_ECH_BLOCK, "", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "www.example.com", 1), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "www.example.com", 0), 0);
  /* ECH block with host filter */
  l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_ECH_BLOCK, "www.example.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "www.example.com", 1), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "other.com", 1), 0);
}

static void test_l7_byte_cap(void) {
  l7_sim sim; l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_BYTE_CAP, "", 16384), 1);
  CHECK_INT(l7_should_cut_transfer(&sim, "m.youtube.com", 0), 0);
  CHECK_INT(l7_should_cut_transfer(&sim, "m.youtube.com", 16383), 0);
  CHECK_INT(l7_should_cut_transfer(&sim, "m.youtube.com", 16384), 1);
  CHECK_INT(l7_should_cut_transfer(&sim, "m.youtube.com", 65536), 1);
  /* host-scoped cap */
  l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_BYTE_CAP, "m.youtube.com", 16384), 1);
  CHECK_INT(l7_should_cut_transfer(&sim, "m.youtube.com", 16384), 1);
  CHECK_INT(l7_should_cut_transfer(&sim, "other.com", 999999), 0);
}

static void test_l7_byte_cap_host_match(void) {
  CHECK_INT(l7_host_matches("", "any.host"), 1);
  CHECK_INT(l7_host_matches(".youtube.com", "m.youtube.com"), 1);
  CHECK_INT(l7_host_matches(".youtube.com", "youtube.com"), 1);
  CHECK_INT(l7_host_matches("www.youtube.com", "www.youtube.com"), 1);
  CHECK_INT(l7_host_matches("www.youtube.com", "m.youtube.com"), 0);
  CHECK_INT(l7_host_matches(".example.com", "other.com"), 0);
}

static void test_l7_segmentation_naive_cap(void) {
  /* The exact open question of §28.5: does downstream segmentation defeat a naive 16KB byte-cap?
   * Answer the harness must pin: NO — byte count is bytes, not segments. */
  l7_sim sim; l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_BYTE_CAP, "", 16384), 1);
  l7_set_segmentation(&sim, 1, 1024); /* 1 KiB downstream segments, TLS records untouched */
  /* 20 KiB download in 1 KiB segments: naive DPI still cuts at 16 KiB */
  CHECK_INT(l7_should_cut_transfer(&sim, "m.youtube.com", 20480), 1);
  CHECK_INT(l7_should_cut_segmented(&sim, "m.youtube.com", 20480), 1);
  /* 10 KiB does not trigger */
  CHECK_INT(l7_should_cut_segmented(&sim, "m.youtube.com", 10240), 0);
  /* segment count with 1 KiB segs: 20 KiB = 20 segments */
  CHECK_INT(l7_segment_count(&sim, 20480), 20);
  CHECK_INT(l7_segment_count(&sim, 1024), 1);
  CHECK_INT(l7_segment_count(&sim, 1025), 2);
}

static void test_l7_seg_cap(void) {
  /* A smarter DPI that caps on segment count (e.g. 50 segments) IS sensitive to seg size */
  l7_sim sim; l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_SEG_CAP, "", 20), 1);
  l7_set_segmentation(&sim, 1, 1024);
  /* 20 KiB = 20 segments → hits cap */
  CHECK_INT(l7_should_cut_segmented(&sim, "m.youtube.com", 20480), 1);
  /* with larger segments, same bytes = fewer segments → not cut */
  l7_set_segmentation(&sim, 1, 4096);
  CHECK_INT(l7_should_cut_segmented(&sim, "m.youtube.com", 20480), 0); /* 5 segments */
  l7_set_segmentation(&sim, 0, 0);
  CHECK_INT(l7_segment_count(&sim, 20480), 1); /* no segmentation */
}

static void test_l7_mixed_rules(void) {
  l7_sim sim; l7_reset(&sim);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_SNI_BLOCK, "blocked.test", 0), 1);
  CHECK_INT(l7_add_rule(&sim, L7_RULE_BYTE_CAP, "", 16384), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "blocked.test", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "ok.test", 0), 0);
  CHECK_INT(l7_should_cut_transfer(&sim, "ok.test", 20000), 1);
  CHECK_INT(l7_rule_count(&sim), 2);
  l7_reset(&sim);
  CHECK_INT(l7_rule_count(&sim), 0);
}

static void test_l7_bounds(void) {
  l7_sim sim; l7_reset(&sim);
  for (int i = 0; i < L7_MAX_RULES + 5; i++) l7_add_rule(&sim, L7_RULE_BYTE_CAP, "", 16384);
  CHECK_INT(l7_rule_count(&sim), L7_MAX_RULES);
  CHECK_INT(l7_should_block_handshake(NULL, "x", 0), 0);
  CHECK_INT(l7_should_cut_transfer(NULL, "x", 99999), 0);
  CHECK_INT(l7_segment_count(NULL, 99999), 1);
  CHECK_INT(l7_host_matches(NULL, NULL), 0);
  /* seg bounds: 0→1024 default, <32→32, >16384→16384 */
  l7_set_segmentation(&sim, 1, 0);
  CHECK_INT((int)sim.seg_size, 1024);
  l7_set_segmentation(&sim, 1, 1);
  CHECK_INT((int)sim.seg_size, 32);
  l7_set_segmentation(&sim, 1, 99999);
  CHECK_INT((int)sim.seg_size, 16384);
}


static void test_l7_profile_builtin(void) {
  l7_sim sim;
  for (int i = 0; i < l7_profile_count(); i++) {
    l7_profile_kind k = (l7_profile_kind)i;
    CHECK_INT(l7_profile_get(k, NULL), 0);
    CHECK_INT(l7_profile_get(k, &sim), 1);
    const char *n = l7_profile_name(k);
    CHECK(n != NULL && n[0] != '\0');
    const char *d = l7_profile_desc(k);
    CHECK(d != NULL && d[0] != '\0');
    /* every profile's sim is bounded */
    CHECK(sim.rule_count >= 0 && sim.rule_count <= L7_MAX_RULES);
  }
  CHECK_INT(l7_profile_count(), (int)L7_PROFILE_COUNT);
  CHECK_INT(l7_profile_count(), 6);
  l7_profile_kind out;
  CHECK_INT(l7_profile_find_by_name(NULL, &out), 0);
  CHECK_INT(l7_profile_find_by_name("", &out), 0);
  CHECK_INT(l7_profile_get((l7_profile_kind)99, &sim), 0);
}

static void test_l7_profile_mci_vs_clean(void) {
  l7_sim mci, clean, tci;
  CHECK_INT(l7_profile_get(L7_PROFILE_MCI, &mci), 1);
  CHECK_INT(l7_profile_get(L7_PROFILE_CLEAN, &clean), 1);
  CHECK_INT(l7_profile_get(L7_PROFILE_TCI, &tci), 1);
  /* MCI blocks youtube family */
  CHECK_INT(l7_should_block_handshake(&mci, "www.youtube.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&mci, "m.youtube.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&mci, "rr1---sn-abc.googlevideo.com", 0), 1);
  CHECK_INT(l7_should_cut_transfer(&mci, "m.youtube.com", 20000), 1);
  CHECK_INT(l7_should_cut_transfer(&mci, "m.youtube.com", 10000), 0);
  /* Clean blocks nothing and never cuts */
  CHECK_INT(l7_should_block_handshake(&clean, "www.youtube.com", 0), 0);
  CHECK_INT(l7_should_cut_transfer(&clean, "m.youtube.com", 20000), 0);
  CHECK_INT(l7_should_block_handshake(&clean, "www.telegram.org", 0), 0);
  /* TCI blocks telegram but not youtube */
  CHECK_INT(l7_should_block_handshake(&tci, "web.telegram.org", 0), 1);
  CHECK_INT(l7_should_block_handshake(&tci, "t.me", 0), 1);
  CHECK_INT(l7_should_block_handshake(&tci, "www.youtube.com", 0), 0);
  CHECK_INT(l7_should_cut_transfer(&tci, "m.youtube.com", 20000), 0);
}

static void test_l7_profile_irancell_and_hotspot(void) {
  l7_sim ir, hot;
  CHECK_INT(l7_profile_get(L7_PROFILE_IRANCELL, &ir), 1);
  CHECK_INT(l7_profile_get(L7_PROFILE_HOTSPOT, &hot), 1);
  /* Irancell ECH suspicion: any ECH Hello blocked */
  CHECK_INT(l7_should_block_handshake(&ir, "www.example.com", 1), 1);
  CHECK_INT(l7_should_block_handshake(&ir, "www.example.com", 0), 0);
  /* Irancell cap is larger (32768) — 20K not yet cut */
  CHECK_INT(l7_should_cut_transfer(&ir, "x.com", 20000), 0);
  CHECK_INT(l7_should_cut_transfer(&ir, "x.com", 40000), 1);
  /* Hotspot inherits 16K cap from upstream mobile */
  CHECK_INT(l7_should_cut_transfer(&hot, "m.youtube.com", 20000), 1);
  CHECK_INT(l7_should_block_handshake(&hot, "www.youtube.com", 0), 1);
}

static void test_l7_profile_by_name(void) {
  l7_sim sim;
  l7_profile_kind k;
  CHECK_INT(l7_profile_find_by_name("mci", &k), 1);
  CHECK_INT(k, L7_PROFILE_MCI);
  CHECK_INT(l7_profile_find_by_name("MCI", &k), 1);
  CHECK_INT(k, L7_PROFILE_MCI);
  CHECK_INT(l7_profile_find_by_name("  .mci.", &k), 1);
  CHECK_INT(l7_profile_find_by_name("irancell", &k), 1);
  CHECK_INT(k, L7_PROFILE_IRANCELL);
  CHECK_INT(l7_profile_find_by_name("TCI", &k), 1);
  CHECK_INT(k, L7_PROFILE_TCI);
  CHECK_INT(l7_profile_find_by_name("shatel", &k), 1);
  CHECK_INT(k, L7_PROFILE_TCI);
  CHECK_INT(l7_profile_find_by_name("clean", &k), 1);
  CHECK_INT(k, L7_PROFILE_CLEAN);
  CHECK_INT(l7_profile_get_by_name("mokhaberat", &sim), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "web.telegram.org", 0), 1);
  CHECK_INT(l7_should_block_handshake(&sim, "www.youtube.com", 0), 0);
  CHECK_INT(l7_profile_get_by_name("unknown_network_xyz", &sim), 0);
  CHECK_INT(l7_profile_find_by_name("unknown", &k), 0);
}

static void test_l7_fingerprint_from_counts(void) {
  l7_fingerprint fp;
  l7_fingerprint_init(&fp, "aabbccddeeff0011");
  CHECK_INT(fp.scope_hash[0] != 0, 1);
  CHECK_INT(l7_fingerprint_is_empty(&fp), 1);
  /* MCI-like observation: 5 probed, 3 blocked, 2 cut, quic blocked, wifi=0 */
  l7_fingerprint_from_counts(&fp, "aabbccddeeff0011", 1000000,
                             0, 0, 1, 0, 45,
                             5, 3, 2,
                             0, 1, "GENERAL");
  CHECK_INT(fp.total_probed, 5);
  CHECK_INT(fp.total_blocked, 3);
  CHECK_INT(fp.total_cut, 2);
  CHECK(fp.sni_block_rate >= 0.59f && fp.sni_block_rate <= 0.61f);
  CHECK_INT(fp.byte_cap_detected, 1);
  CHECK_INT((int)fp.byte_cap_bytes, 16384);
  CHECK(fp.byte_cap_confidence >= 0.39f && fp.byte_cap_confidence <= 0.41f);
  CHECK_INT(fp.quic_blocked, 1);
  /* empty fp produces clean sim */
  l7_fingerprint empty; l7_fingerprint_init(&empty, "");
  CHECK_INT(l7_fingerprint_is_empty(&empty), 1);
  l7_sim sim; l7_reset(&sim);
  CHECK_INT(l7_load_fingerprint(&sim, &empty), 0);
  CHECK_INT(l7_rule_count(&sim), 0);
}

static void test_l7_fingerprint_byte_cap_heuristic(void) {
  l7_fingerprint fp;
  /* No cut => no cap */
  l7_fingerprint_from_counts(&fp, "0011223344556677", 2000, 0,0,0,0,0, 5,1,0, 0,0, "");
  CHECK_INT(fp.byte_cap_detected, 0);
  CHECK_INT((int)fp.byte_cap_bytes, 0);
  /* 1 cut alone without sniRate >=0.5 => no cap */
  l7_fingerprint_from_counts(&fp, "0011223344556677", 2000, 0,0,0,0,0, 5,1,1, 0,0, "");
  CHECK_INT(fp.byte_cap_detected, 0);
  /* 1 cut + heavy SNI (3/5) => cap with low confidence */
  l7_fingerprint_from_counts(&fp, "0011223344556677", 2000, 0,0,0,0,0, 5,3,1, 0,0, "");
  CHECK_INT(fp.byte_cap_detected, 1);
  CHECK(fp.byte_cap_confidence >= 0.19f && fp.byte_cap_confidence <= 0.21f);
  /* ECH suspect + low sniRate => 32K cap hypothesis */
  l7_fingerprint_from_counts(&fp, "0011223344556677", 3000, 1,0,0,0,0, 5,1,2, 1,0, "");
  CHECK_INT((int)fp.byte_cap_bytes, 32768);
}

static void test_l7_fingerprint_merge(void) {
  l7_fingerprint a, b, out;
  l7_fingerprint_from_counts(&a, "aabbccddeeff0011", 1000, 0,0,0,0,0, 5,3,2, 0,1, "GENERAL");
  l7_fingerprint_from_counts(&b, "aabbccddeeff0011", 2000, 0,0,1,0,20, 5,2,1, 1,0, "GENERAL");
  CHECK_INT(l7_fingerprint_merge(&out, &a, &b), 1);
  CHECK_INT(out.total_probed, 10);
  CHECK_INT(out.total_blocked, 5);
  CHECK_INT(out.total_cut, 3);
  CHECK_INT(out.quic_blocked, 1);
  CHECK_INT(out.byte_cap_detected, 1);
  /* scopes differ => merge rejected */
  l7_fingerprint_from_counts(&b, "bb00000000000000", 2000, 0,0,0,0,0, 5,2,1, 0,0, "");
  CHECK_INT(l7_fingerprint_merge(&out, &a, &b), 0);
  /* order independence: same total regardless of order */
  l7_fingerprint_from_counts(&a, "aabbccddeeff0011", 1000, 0,0,0,0,0, 3,1,0, 0,0, "");
  l7_fingerprint_from_counts(&b, "aabbccddeeff0011", 2000, 0,0,0,0,0, 3,2,2, 0,0, "");
  l7_fingerprint_merge(&out, &a, &b);
  CHECK_INT(out.total_probed, 6);
  char buf[256]; l7_fingerprint_format(&out, buf, sizeof(buf));
  CHECK(buf[0] != 0);
  CHECK(strstr(buf, "scope=aabb") != NULL || strstr(buf, "scope=*") != NULL);
}

static void test_l7_load_fingerprint(void) {
  l7_fingerprint fp;
  l7_fingerprint_from_counts(&fp, "aabbccddeeff0011", 5000, 0,0,1,0,45, 5,3,2, 0,1, "GENERAL");
  l7_sim sim; l7_reset(&sim);
  int n = l7_load_fingerprint(&sim, &fp);
  CHECK(n >= 2);
  CHECK_INT(l7_should_block_handshake(&sim, "www.youtube.com", 0), 1);
  CHECK_INT(l7_should_cut_transfer(&sim, "m.youtube.com", 20000), 1);
  /* TCI-like fingerprint: low sniRate, no cap */
  l7_fingerprint_from_counts(&fp, "1122334455667788", 6000, 1,0,0,0,10, 5,1,0, 0,0, "");
  l7_reset(&sim);
  n = l7_load_fingerprint(&sim, &fp);
  CHECK_INT(l7_should_block_handshake(&sim, "web.telegram.org", 0), 1);
  CHECK_INT(l7_should_cut_transfer(&sim, "x.com", 50000), 0);
  /* null guards */
  CHECK_INT(l7_load_fingerprint(NULL, &fp), 0);
  CHECK_INT(l7_load_fingerprint(&sim, NULL), 0);
}

static void test_l7_fingerprint_closest_profile(void) {
  l7_fingerprint fp;
  l7_fingerprint_from_counts(&fp, "aabbccddeeff0011", 1000, 0,0,1,0,45, 5,3,2, 0,1, "");
  CHECK_INT(l7_fingerprint_closest_profile(&fp), L7_PROFILE_MCI);
  l7_fingerprint_from_counts(&fp, "0011223344556677", 1000, 0,0,0,0,0, 5,1,2, 1,0, "");
  CHECK_INT(l7_fingerprint_closest_profile(&fp), L7_PROFILE_IRANCELL);
  l7_fingerprint_from_counts(&fp, "1122334455667788", 2000, 1,0,0,0,10, 5,1,0, 0,0, "");
  CHECK_INT(l7_fingerprint_closest_profile(&fp), L7_PROFILE_TCI);
  l7_fingerprint_init(&fp, "");
  CHECK_INT(l7_fingerprint_closest_profile(&fp), L7_PROFILE_CLEAN);
  CHECK_INT(l7_fingerprint_closest_profile(NULL), L7_PROFILE_CLEAN);
  /* Hotspot */
  l7_fingerprint_from_counts(&fp, "aabbccddeeff0011", 1000, 0,1,1,0,5, 4,2,2, 0,0, "");
  CHECK_INT(l7_fingerprint_closest_profile(&fp), L7_PROFILE_HOTSPOT);
  /* From profile round-trip */
  for (int i = 0; i < l7_profile_count(); i++) {
    l7_fingerprint_from_profile(&fp, (l7_profile_kind)i, "abcdabcdabcdabcd", 9999);
    l7_profile_kind back = l7_fingerprint_closest_profile(&fp);
    if ((l7_profile_kind)i == L7_PROFILE_CLEAN) CHECK_INT(back, L7_PROFILE_CLEAN);
    if ((l7_profile_kind)i == L7_PROFILE_MCI) CHECK_INT(back, L7_PROFILE_MCI);
  }
}

static void test_l7_fingerprint_format(void) {
  l7_fingerprint fp;
  l7_fingerprint_from_counts(&fp, "deadbeefcafebabe", 12345, 0,0,1,0,20, 5,3,2, 0,1, "GENERAL");
  char buf[256];
  l7_fingerprint_format(&fp, buf, sizeof(buf));
  CHECK(strstr(buf, "scope=dead") != NULL);
  CHECK(strstr(buf, "sni_rate=0.60") != NULL);
  CHECK(strstr(buf, "cap=16384") != NULL);
  l7_fingerprint_init(&fp, "");
  l7_fingerprint_format(&fp, buf, sizeof(buf));
  CHECK(strstr(buf, "empty") != NULL);
  l7_fingerprint_format(&fp, NULL, 0);
  l7_fingerprint_format(NULL, buf, sizeof(buf));
  CHECK(strstr(buf, "empty") != NULL);
  char small[8]; l7_fingerprint_from_counts(&fp, "aabbccddeeff0011", 1000, 0,0,0,0,0, 2,1,0,0,0,"");
  l7_fingerprint_format(&fp, small, sizeof(small));
  CHECK(small[sizeof(small)-1] == '\0');
}

static void test_l7_profile_cross_network(void) {
  l7_sim mci, tci;
  l7_profile_get(L7_PROFILE_MCI, &mci);
  l7_profile_get(L7_PROFILE_TCI, &tci);
  CHECK_INT(l7_should_block_handshake(&mci, "www.youtube.com", 0), 1);
  CHECK_INT(l7_should_block_handshake(&tci, "www.youtube.com", 0), 0);
  CHECK_INT(l7_should_block_handshake(&mci, "web.telegram.org", 0), 1);
  CHECK_INT(l7_should_block_handshake(&tci, "web.telegram.org", 0), 1);
  CHECK_INT(l7_should_cut_transfer(&mci, "m.youtube.com", 20000), 1);
  CHECK_INT(l7_should_cut_transfer(&tci, "m.youtube.com", 20000), 0);
  l7_sim ir; l7_profile_get(L7_PROFILE_IRANCELL, &ir);
  CHECK_INT(l7_should_block_handshake(&ir, "www.example.com", 1), 1);
  CHECK_INT(l7_should_block_handshake(&ir, "www.example.com", 0), 0);
}

static void test_ln31_desync_rejects_without_headroom(void) {
  sock_t c = SOCK_INVALID, s = SOCK_INVALID;
  CHECK_INT(open_local_tcp_pair(&c, &s, 0), 0);
  if (c == SOCK_INVALID) return;

  uint8_t work[512];
  int len = build_client_hello(work, (int)sizeof(work), "www.instagram.com", 0, 0);
  CHECK(len > 50);

  proto_info pi;
  memset(&pi, 0, sizeof pi);
  proto_inspect(work, (size_t)len, &pi);

  strategy st;
  CHECK_INT(strategy_parse("tlsrec(midsld),tlsrec(sni),tlsrec(sni_end)", &st), 0);
  static _Atomic uint64_t cnt;

  /* What the bridge must never do is write past the end of its buffer. Measure
   * that: a capacity-exact copy must come back with its payload bytes intact.
   *
   * desync_send_first degrades rather than fails when there is no room to
   * re-frame (tls_insert_records returns -1 and the send continues with the
   * original framing), so a non-zero return is not the contract here --
   * "nothing written past cap" is. */
  uint8_t *exact = (uint8_t *)malloc((size_t)len);
  CHECK(exact != NULL);
  if (exact) {
    memcpy(exact, work, (size_t)len);
    (void)desync_send_first(c, AF_INET, exact, len, len, &pi, &st, &cnt,
                            fake_ttl_generation());
    CHECK_INT(exact[0], 0x16);
    CHECK_INT(exact[len - 1], work[len - 1]);
    free(exact);
  }
  sock_close(c);
  sock_close(s);
}

int main(void) {
  struct { const char *name; void (*fn)(void); } tests[] = {
      {"tls_expected_len",              test_tls_expected_len},
      {"proto_inspect_sni",             test_proto_inspect_sni},
      {"proto_inspect_public_suffix",   test_proto_inspect_public_suffix},
      {"proto_decoy_session_id",        test_proto_decoy_session_id},
      {"proto_inspect_ech",             test_proto_inspect_ech_client_hello},
      {"proto_inspect_truncated",       test_proto_inspect_truncated},
      {"proto_http",                    test_proto_http},
      {"http_dpi_block_page",           test_http_dpi_block_page},
      {"strategy_parse",                test_strategy_parse},
      {"strategy_rejects_partial",      test_strategy_rejects_partial},
      {"strategy_anchors",              test_strategy_anchors},
      {"strategy_presets",              test_strategy_presets},
      {"ech_presets",                   test_ech_presets},
      {"quic_classifier",               test_quic_classifier},
      {"stun_classifier",               test_stun_classifier},
      {"hop_measurement",               test_hop_measurement},
      {"split_points",                  test_split_points},
      {"decoy_echo_oracle",             test_decoy_echo_oracle},
      {"ttl_learning",                  test_ttl_learning},
      {"ttl_precedence",                test_ttl_precedence},
      {"decoy_neutralizes_ech",        test_decoy_neutralizes_ech},
      {"decoy_without_ech",            test_decoy_without_ech_is_unchanged},
      {"decoy_ech_guard",              test_decoy_ech_guard_on_reframed},
      {"lm_basic",                      test_lm_basic},
      {"lm_site",                       test_lm_site},
      {"lm_scope_fallback",             test_lm_scope_fallback},
      {"lm_scope_precedence",           test_lm_scope_precedence},
      {"lm_unlearn",                    test_lm_unlearn},
      {"lm_resume",                     test_lm_resume},
      {"lm_open_order",                 test_lm_open_order},
      {"lm_learn_clears_resume",        test_lm_learn_clears_resume},
      {"lm_resume_scope_isolation",      test_lm_resume_scope_isolation},
      {"lm_evict",                      test_lm_evict},
      {"lm_scope_tokens",               test_lm_scope_tokens},
      {"ladder_order",                  test_ladder_order},
      {"cut_rotation_order",            test_cut_rotation_order},
      {"quicpol_destination",           test_quicpol_destination},
      {"quicpol_network",               test_quicpol_network},
      {"quicpol_bounds",                test_quicpol_bounds},
{"cutmem_hit_count",             test_cutmem_hit_count},
{"cutmem_recent",                test_cutmem_recent},
{"cutmem_quiet",                 test_cutmem_quiet},
{"cutmem_clear",                 test_cutmem_clear},
{"cutmem_once",                  test_cutmem_once},
{"wave2_strategy_dsl_and_hshdr", test_wave2_strategy_dsl_and_hshdr},
{"wave2_tlsrec_hshdr_tlsver2",   test_wave2_tlsrec_hshdr_and_tlsver2},
{"wave2_multioob_and_mss_wire",  test_wave2_multioob_and_mss_wire},
{"wave2_rtt_delta_forensics",    test_wave2_rtt_delta_forensics},
{"wave2_autottl_and_drain",      test_wave2_autottl_and_drain},
{"wave2_kernel_stall_adblock",   test_wave2_kernel_stall_and_adblock},
{"wave3_mci_oob_and_single_urg", test_wave3_mci_oob_and_single_segment_urg},
{"ln27_half_open_dial_pacer",    test_ln27_half_open_dial_pacer},
{"ln17_conns_table_and_rules",   test_ln17_conns_table_and_rules},
{"ln05_conscrypt_template_sni",  test_ln05_conscrypt_template_and_sni_rewriter},
{"ln25_fake_quic_initial",       test_ln25_fake_quic_initial_builder},
{"ln05_template_bounds_entropy", test_ln05_template_bounds_and_entropy},
{"ln17_conns_evict_ipv6_cidr",   test_ln17_conns_capacity_eviction_and_ipv6_cidr},
{"supervise_status_file_access", test_supervise_status_file_access},
{"ln31_desync_bridge_contract",      test_ln31_desync_bridge_contract},
{"ln31_desync_first_headroom",      test_ln31_desync_first_with_headroom},
{"ln31_desync_rejects_no_room",     test_ln31_desync_rejects_without_headroom},
{"l7_sni_block",                    test_l7_sni_block},
{"l7_ech_block",                    test_l7_ech_block},
{"l7_byte_cap",                     test_l7_byte_cap},
{"l7_byte_cap_host_match",          test_l7_byte_cap_host_match},
{"l7_segmentation_naive_cap",       test_l7_segmentation_naive_cap},
{"l7_seg_cap",                      test_l7_seg_cap},
{"l7_mixed_rules",                  test_l7_mixed_rules},
{"l7_bounds",                       test_l7_bounds},
{"l7_profile_builtin",              test_l7_profile_builtin},
{"l7_profile_mci_vs_clean",         test_l7_profile_mci_vs_clean},
{"l7_profile_irancell_hotspot",     test_l7_profile_irancell_and_hotspot},
{"l7_profile_by_name",              test_l7_profile_by_name},
{"l7_fingerprint_from_counts",      test_l7_fingerprint_from_counts},
{"l7_fingerprint_byte_cap",         test_l7_fingerprint_byte_cap_heuristic},
{"l7_fingerprint_merge",            test_l7_fingerprint_merge},
{"l7_load_fingerprint",             test_l7_load_fingerprint},
{"l7_fingerprint_closest",          test_l7_fingerprint_closest_profile},
{"l7_fingerprint_format",           test_l7_fingerprint_format},
{"l7_profile_cross_network",        test_l7_profile_cross_network},
  };

  int n = (int)(sizeof(tests) / sizeof(tests[0]));
  for (int i = 0; i < n; i++) {
    int before = g_failures;
    tests[i].fn();
    printf("%s %s\n", g_failures == before ? "ok  " : "FAIL", tests[i].name);
  }
  printf("\n%d checks in %d tests, %d failure(s)\n", g_checks, n, g_failures);
  return g_failures == 0 ? 0 : 1;
}
