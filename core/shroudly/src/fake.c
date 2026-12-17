#if !defined(_WIN32) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "fake.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

static _Atomic int g_fake_lock = 0;
static char        g_fake_sni[128] = "www.wikipedia.org";
static _Atomic int g_fake_default_ttl = 0; /* 0 = built-in default 5; explicit DSL TTL wins */
static _Atomic int g_fake_allow_loopback = 0;
/* JNI per-connection settings must not reconfigure a concurrently running Shroudly engine. */
static _Thread_local int t_fake_active;
static _Thread_local char t_fake_sni[128];
static _Thread_local int t_fake_default_ttl;

static uint8_t     g_tls_tmpl[FAKE_TLS_TEMPLATE_MAX];
static int         g_tls_tmpl_len = 0;

static void fake_sni_lock(void) {
  int expected = 0;
  while (!atomic_compare_exchange_weak_explicit(
      &g_fake_lock, &expected, 1, memory_order_acquire, memory_order_relaxed)) {
    expected = 0;
  }
}

static void fake_sni_unlock(void) {
  atomic_store_explicit(&g_fake_lock, 0, memory_order_release);
}

static void snapshot_fake_sni(char out[128]) {
  if (t_fake_active && t_fake_sni[0]) { memcpy(out, t_fake_sni, 128); return; }
  if (t_fake_active) { strcpy(out, "www.wikipedia.org"); return; }
  fake_sni_lock();
  memcpy(out, g_fake_sni, sizeof(g_fake_sni));
  fake_sni_unlock();
  out[127] = 0;
}

int fake_available(void) {
#ifdef SHROUDLY_HAS_FAKE
  return 1;
#else
  return 0;
#endif
}

static void clean_fake_sni(char clean[128], const char *sni) {
  memset(clean, 0, 128);
  if (sni && *sni) {
    size_t j = 0;
    for (size_t i = 0; sni[i] && j + 1 < 128; i++) {
      unsigned char c = (unsigned char)sni[i];
      if (isalnum(c) || c == '.' || c == '-' || c == '?' || c == '#' || c == '*') {
        clean[j++] = (char)tolower(c);
      }
    }
    if (j < 3) strcpy(clean, "www.wikipedia.org");
  } else {
    strcpy(clean, "www.wikipedia.org");
  }
}

void fake_thread_override_begin(const char *sni, int default_ttl) {
  if (sni && !*sni) t_fake_sni[0] = 0; /* independent deception Auto sentinel */
  else clean_fake_sni(t_fake_sni, sni);
  t_fake_default_ttl = default_ttl >= 2 && default_ttl <= 12 ? default_ttl : 0;
  t_fake_active = 1;
}

void fake_thread_override_end(void) {
  t_fake_active = 0;
}

void fake_configure(const char *sni, int default_ttl) {
  char clean[128];
  clean_fake_sni(clean, sni);
  fake_sni_lock();
  memcpy(g_fake_sni, clean, sizeof(g_fake_sni));
  fake_sni_unlock();

  if (default_ttl >= 2 && default_ttl <= 12)
    atomic_store_explicit(&g_fake_default_ttl, default_ttl, memory_order_relaxed);
  else
    atomic_store_explicit(&g_fake_default_ttl, 0, memory_order_relaxed);
}

void fake_set_allow_loopback_for_test(int allow) {
  atomic_store_explicit(&g_fake_allow_loopback, allow ? 1 : 0, memory_order_relaxed);
}

static uint32_t next_prng(uint32_t *st) {
  uint32_t x = *st ? *st : 0x9e3779b9u;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  *st = x;
  return x;
}

static char expand_wildcard(char c, uint32_t *rng) {
  uint32_t r = next_prng(rng);
  if (c == '?') return (char)('a' + (r % 26u));
  if (c == '#') return (char)('0' + (r % 10u));
  if (c == '*') {
    uint32_t v = r % 36u;
    return v < 10u ? (char)('0' + v) : (char)('a' + (v - 10u));
  }
  return c;
}

/* Format a syntactically valid DNS hostname of EXACT length `target_len`
 * anchored to `sni_pat` (e.g. "www.wikipedia.org" -> "cdn04-eu.wikipedia.org"
 * when `target_len == 22`), so every TLS/HTTP length field stays 100% intact
 * even when `n` cuts partway through the record. */
static void format_exact_decoy_host(char *out, int target_len, const char *sni_pat, uint32_t *rng) {
  if (target_len <= 0) return;
  char snap[128];
  snapshot_fake_sni(snap);
  const char *pat = (sni_pat && *sni_pat) ? sni_pat : snap;
  int plen = (int)strlen(pat);

  if (plen == target_len) {
    for (int i = 0; i < target_len; i++) out[i] = expand_wildcard(pat[i], rng);
    return;
  }

  /* Strip leading "www." if present to obtain base domain (e.g. "wikipedia.org"). */
  const char *base = (plen > 4 && strncmp(pat, "www.", 4) == 0) ? (pat + 4) : pat;
  int blen = (int)strlen(base);

  if (target_len >= blen + 2) {
    int pad = target_len - 1 - blen; /* "<pad>.<base>" */
    static const char *const PFX = "cdn04static7eu2edge9dl5img8media3";
    int pfx_len = (int)strlen(PFX);
    for (int i = 0; i < pad; i++) {
      if (i > 0 && i < pad - 1 && (i % 18 == 17)) out[i] = '.';
      else out[i] = PFX[(i + (int)(next_prng(rng) & 3u)) % pfx_len];
    }
    if (out[0] == '.') out[0] = 'c';
    if (out[pad - 1] == '.') out[pad - 1] = '1';
    out[pad] = '.';
    for (int i = 0; i < blen; i++) out[pad + 1 + i] = expand_wildcard(base[i], rng);
    return;
  }

  /* Very short real hostname (e.g. "x.com", target_len == 5): preserve TLD if possible. */
  const char *dot = strrchr(base, '.');
  int tld_len = dot ? (int)strlen(dot) : 0; /* includes '.' */
  if (tld_len >= 3 && target_len >= tld_len + 1) {
    int head = target_len - tld_len;
    for (int i = 0; i < head; i++) out[i] = (char)('a' + (next_prng(rng) % 26u));
    for (int i = 0; i < tld_len; i++) out[head + i] = expand_wildcard(dot[i], rng);
    return;
  }

  for (int i = 0; i < target_len; i++) {
    out[i] = (i == target_len - 4 && target_len >= 6) ? '.' : (char)('a' + (next_prng(rng) % 26u));
  }
}

/* Randomize TLS ClientHello Random, watermark SessionID with SHROUDLY_DECOY_SID_XOR,
 * and randomize X25519/ECDHE KeyShare bytes (`hufrea/byedpi` FM_RAND) within `[0..n)`. */
static void randomize_tls_decoy(uint8_t *dst, int n, uint32_t *rng) {
  if (n < 12 || dst[0] != 0x16 || dst[1] != 0x03) return;
  /* ClientHello.random sits at bytes 11..42 */
  int r_end = n < 43 ? n : 43;
  for (int i = 11; i < r_end; i++) dst[i] = (uint8_t)(next_prng(rng) & 0xffu);

  if (n < 44) return;
  int sid_len = dst[43];
  if (sid_len < 0 || sid_len > 32) return;
  for (int i = 0; i < sid_len && 44 + i < n; i++) {
    dst[44 + i] ^= (uint8_t)SHROUDLY_DECOY_SID_XOR;
  }

  /* Walk extensions if entirely within `n` to randomize KeyShare (0x0033). */
  int p = 44 + sid_len;
  if (p + 2 > n) return;
  p += 2 + ((dst[p] << 8) | dst[p + 1]); /* cipher_suites */
  if (p + 1 > n) return;
  p += 1 + dst[p];                       /* compression_methods */
  if (p + 2 > n) return;
  int ext_end = p + 2 + ((dst[p] << 8) | dst[p + 1]);
  if (ext_end > n) ext_end = n;
  p += 2;
  while (p + 4 <= ext_end) {
    int etype = (dst[p] << 8) | dst[p + 1];
    int elen  = (dst[p + 2] << 8) | dst[p + 3];
    p += 4;
    if (p + elen > ext_end) break;
    if (etype == 0x0033 && elen >= 6) {
      int kp = p + 2;
      int kend = p + elen;
      while (kp + 4 <= kend) {
        int klen = (dst[kp + 2] << 8) | dst[kp + 3];
        kp += 4;
        if (kp + klen > kend) break;
        for (int i = 0; i < klen; i++) dst[kp + i] = (uint8_t)(next_prng(rng) & 0xffu);
        kp += klen;
      }
      break;
    }
    p += elen;
  }
}

/* Replace every Encrypted ClientHello extension (0xfe0d) in a decoy with an
 * RFC 7685 padding extension (0x0015) whose body is zeroed. The decoy is
 * separate bytes that die `fake_ttl` hops away, so rewriting it cannot touch
 * the real handshake - but leaving ECH in place would make the decoy exactly as
 * rare as the real ClientHello, and its opaque payload a byte-for-byte copy of
 * it, which is a correlation a filter can act on. Only the extension type
 * changes and the body is zeroed, so every length field stays intact and the
 * decoy remains a structurally valid ClientHello. Returns how many extensions
 * were rewritten. */
static int walk_and_neutralize_ech(uint8_t *dst, int n, int apply) {
  if (!dst || n < 44 || dst[0] != 0x16 || dst[1] != 0x03 || dst[5] != 0x01) return -1;
  int sid_len = dst[43];
  if (sid_len < 0 || sid_len > 32) return -1;
  int p = 44 + sid_len;
  if (p + 2 > n) return -1;
  p += 2 + ((dst[p] << 8) | dst[p + 1]);      /* cipher_suites */
  if (p + 1 > n) return -1;
  p += 1 + dst[p];                            /* compression_methods */
  if (p + 2 > n) return -1;
  int ext_end = p + 2 + ((dst[p] << 8) | dst[p + 1]);
  if (ext_end > n) return -1;
  p += 2;
  int hit = 0;
  while (p + 4 <= ext_end) {
    int etype = (dst[p] << 8) | dst[p + 1];
    int elen  = (dst[p + 2] << 8) | dst[p + 3];
    p += 4;
    if (p + elen > ext_end) return -1;
    if (etype == 0xfe0d) {
      if (apply) {
        dst[p - 4] = 0x00;
        dst[p - 3] = 0x15;                  /* extension type 0x0015: padding */
        memset(dst + p, 0, (size_t)elen);   /* RFC 7685: padding body is zeros */
      }
      hit++;
    }
    p += elen;
  }
  /* Every extension must have been consumed exactly: a payload whose handshake
   * was re-framed into several records (tlsrec) does not walk cleanly, and then
   * nothing is written at all rather than a guess at the offsets. */
  if (p != ext_end) return -1;
  return hit;
}

static int neutralize_ech(uint8_t *dst, int n) {
  int hit = walk_and_neutralize_ech(dst, n, 0);   /* validate first, write second */
  if (hit <= 0) return 0;
  return walk_and_neutralize_ech(dst, n, 1);
}

/* ── LN-05: Native Conscrypt ClientHello template & dynamic SNI rewriter ─── */

static int validate_tls_template(const uint8_t *ch, int len,
                                 int *out_ext_len_off,
                                 int *out_sni_ext_off,
                                 int *out_sni_host_len) {
  if (!ch || len < 48 || len > FAKE_TLS_TEMPLATE_MAX) return -1;
  if (ch[0] != 0x16 || ch[1] != 0x03 || ch[5] != 0x01) return -1;
  int rec_len = ((int)ch[3] << 8) | ch[4];
  if (rec_len + 5 != len) return -1;
  int hs_len = ((int)ch[6] << 16) | ((int)ch[7] << 8) | ch[8];
  if (hs_len + 9 != len) return -1;
  int sid_len = ch[43];
  if (sid_len < 0 || sid_len > 32) return -1;
  int p = 44 + sid_len;
  if (p + 2 > len) return -1;
  int cs_len = ((int)ch[p] << 8) | ch[p + 1];
  if (cs_len < 2 || (cs_len & 1) != 0 || p + 2 + cs_len > len) return -1;
  p += 2 + cs_len;
  if (p + 1 > len) return -1;
  int comp_len = ch[p];
  if (comp_len < 1 || p + 1 + comp_len > len) return -1;
  p += 1 + comp_len;
  if (p + 2 > len) return -1;
  int ext_len_off = p;
  int ext_total = ((int)ch[p] << 8) | ch[p + 1];
  p += 2;
  if (p + ext_total != len) return -1;

  int sni_ext_off = -1, sni_host_len = -1;
  while (p + 4 <= len) {
    int etype = ((int)ch[p] << 8) | ch[p + 1];
    int elen  = ((int)ch[p + 2] << 8) | ch[p + 3];
    if (p + 4 + elen > len) return -1;
    if (etype == 0x0000 && sni_ext_off < 0) {
      if (elen < 5) return -1;
      int list_len = ((int)ch[p + 4] << 8) | ch[p + 5];
      int ntype    = ch[p + 6];
      int hlen     = ((int)ch[p + 7] << 8) | ch[p + 8];
      if (list_len != elen - 2 || ntype != 0x00 || hlen != elen - 5) return -1;
      if (hlen < 1 || hlen > 253) return -1;
      sni_ext_off = p;
      sni_host_len = hlen;
    }
    p += 4 + elen;
  }
  if (p != len || sni_ext_off < 0) return -1;
  if (out_ext_len_off) *out_ext_len_off = ext_len_off;
  if (out_sni_ext_off) *out_sni_ext_off = sni_ext_off;
  if (out_sni_host_len) *out_sni_host_len = sni_host_len;
  return 0;
}

int fake_set_tls_template(const uint8_t *ch, int ch_len) {
  if (!ch || ch_len <= 0) {
    fake_sni_lock();
    g_tls_tmpl_len = 0;
    memset(g_tls_tmpl, 0, sizeof(g_tls_tmpl));
    fake_sni_unlock();
    return 0;
  }
  if (validate_tls_template(ch, ch_len, NULL, NULL, NULL) != 0) return -1;
  fake_sni_lock();
  memcpy(g_tls_tmpl, ch, (size_t)ch_len);
  g_tls_tmpl_len = ch_len;
  fake_sni_unlock();
  return 0;
}

static int hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int fake_set_tls_template_hex(const char *hex) {
  if (!hex) return fake_set_tls_template(NULL, 0);
  while (*hex && isspace((unsigned char)*hex)) hex++;
  if (!*hex || !strcmp(hex, "off") || !strcmp(hex, "clear") || !strcmp(hex, "0")) {
    return fake_set_tls_template(NULL, 0);
  }
  uint8_t buf[FAKE_TLS_TEMPLATE_MAX];
  int n = 0;
  while (*hex) {
    while (*hex && isspace((unsigned char)*hex)) hex++;
    if (!*hex) break;
    int hi = hex_nibble(hex[0]);
    int lo = hex[0] ? hex_nibble(hex[1]) : -1;
    if (hi < 0 || lo < 0 || n >= FAKE_TLS_TEMPLATE_MAX) return -1;
    buf[n++] = (uint8_t)((hi << 4) | lo);
    hex += 2;
  }
  return fake_set_tls_template(buf, n);
}

int fake_get_tls_template_len(void) {
  fake_sni_lock();
  int len = g_tls_tmpl_len;
  fake_sni_unlock();
  return len;
}

static int sanitize_decoy_host(char out[256], const char *raw, uint32_t *rng) {
  int j = 0;
  if (raw) {
    for (int i = 0; raw[i] && j < 253; i++) {
      unsigned char c = (unsigned char)raw[i];
      if (isalnum(c) || c == '.' || c == '-') {
        out[j++] = (char)tolower(c);
      } else if (c == '?' || c == '#' || c == '*') {
        out[j++] = expand_wildcard((char)c, rng);
      }
    }
  }
  while (j > 0 && out[j - 1] == '.') j--;
  out[j] = 0;
  return j;
}

int fake_build_from_template(uint8_t *out, int out_cap, const char *sni_override) {
  if (!out || out_cap <= 0) return 0;
  uint8_t tmpl[FAKE_TLS_TEMPLATE_MAX];
  char snap_sni[128];
  int tlen;
  fake_sni_lock();
  tlen = g_tls_tmpl_len;
  if (tlen > 0) memcpy(tmpl, g_tls_tmpl, (size_t)tlen);
  memcpy(snap_sni, g_fake_sni, sizeof(g_fake_sni));
  fake_sni_unlock();
  if (t_fake_active) memcpy(snap_sni, t_fake_sni, sizeof(snap_sni));
  snap_sni[127] = 0;
  if (tlen <= 0) return 0;

  int ext_len_off = 0, sni_ext_off = 0, old_hlen = 0;
  if (validate_tls_template(tmpl, tlen, &ext_len_off, &sni_ext_off, &old_hlen) != 0) return 0;

  uint32_t rng = (uint32_t)(now_ms() ^ (uint64_t)(uintptr_t)out ^ 0x6d2b79f5u);
  char new_host[256];
  int new_hlen = sanitize_decoy_host(new_host, (sni_override && *sni_override) ? sni_override : snap_sni, &rng);
  if (new_hlen < 3) {
    strcpy(new_host, "www.wikipedia.org");
    new_hlen = (int)strlen(new_host);
  }

  int delta = new_hlen - old_hlen;
  int new_total = tlen + delta;
  int old_ext_total = ((int)tmpl[ext_len_off] << 8) | tmpl[ext_len_off + 1];
  int new_ext_total = old_ext_total + delta;
  int new_rec_len = new_total - 5;
  int new_hs_len  = new_total - 9;
  if (new_total <= 0 || new_total > out_cap) return 0;
  if (new_rec_len <= 0 || new_rec_len > 0xffff) return 0;
  if (new_hs_len <= 0 || new_hs_len > 0xffffff) return 0;
  if (new_ext_total < 9 || new_ext_total > 0xffff) return 0;

  /* 1. Copy everything prior to `server_name` (0x0000) verbatim. */
  memcpy(out, tmpl, (size_t)sni_ext_off);

  /* 2. Emit resized `server_name` extension with exact 3-level lengths. */
  int elen_new = new_hlen + 5;
  int list_new = new_hlen + 3;
  uint8_t *sp = out + sni_ext_off;
  sp[0] = 0x00; sp[1] = 0x00;
  sp[2] = (uint8_t)((elen_new >> 8) & 0xff);
  sp[3] = (uint8_t)(elen_new & 0xff);
  sp[4] = (uint8_t)((list_new >> 8) & 0xff);
  sp[5] = (uint8_t)(list_new & 0xff);
  sp[6] = 0x00; /* host_name */
  sp[7] = (uint8_t)((new_hlen >> 8) & 0xff);
  sp[8] = (uint8_t)(new_hlen & 0xff);
  memcpy(sp + 9, new_host, (size_t)new_hlen);

  /* 3. Copy remaining extensions after the old SNI hostname verbatim. */
  int old_after = sni_ext_off + 9 + old_hlen;
  int tail_len  = tlen - old_after;
  if (tail_len > 0) {
    memcpy(sp + 9 + new_hlen, tmpl + old_after, (size_t)tail_len);
  }

  /* 4. Update TLS Record (16-bit), Handshake (24-bit), and Extensions (16-bit) lengths. */
  out[3] = (uint8_t)((new_rec_len >> 8) & 0xff);
  out[4] = (uint8_t)(new_rec_len & 0xff);
  out[6] = (uint8_t)((new_hs_len >> 16) & 0xff);
  out[7] = (uint8_t)((new_hs_len >> 8) & 0xff);
  out[8] = (uint8_t)(new_hs_len & 0xff);
  out[ext_len_off]     = (uint8_t)((new_ext_total >> 8) & 0xff);
  out[ext_len_off + 1] = (uint8_t)(new_ext_total & 0xff);

  /* 5. Randomize Random + KeyShare, watermark SessionID (^ 0x5A), and neutralize ECH. */
  randomize_tls_decoy(out, new_total, &rng);
  neutralize_ech(out, new_total);
  return new_total;
}

/* ── learned decoy TTL (`FIX-17`) ────────────────────────────────────────── */

typedef struct { uint32_t ip_be; int ttl; uint64_t t; int used; } fake_ttl_entry;
static fake_ttl_entry g_ttl_tbl[FAKE_TTL_CAP];
static fake_ttl_entry g_autottl_tbl[FAKE_TTL_CAP];
static uint64_t g_ttl_generation = 1; /* under fake_sni_lock; never reused */

static int clamp_ttl(int ttl) {
  if (ttl < FAKE_TTL_MIN) return FAKE_TTL_MIN;
  if (ttl > FAKE_TTL_MAX) return FAKE_TTL_MAX;
  return ttl;
}

int fake_ttl_after_leak(int ttl) { return clamp_ttl(ttl - 1); }

void fake_ttl_learn_reset(void) {
  fake_sni_lock();
  g_ttl_generation++;
  memset(g_ttl_tbl, 0, sizeof(g_ttl_tbl));
  memset(g_autottl_tbl, 0, sizeof(g_autottl_tbl));
  fake_sni_unlock();
}

void fake_ttl_learn_put_generation(uint32_t ip_be, int ttl, uint64_t now, uint64_t generation) {
  fake_sni_lock();
  if (generation != g_ttl_generation) { fake_sni_unlock(); return; }
  int slot = -1, oldest = 0;
  uint64_t oldest_t = (uint64_t)-1;
  for (int i = 0; i < FAKE_TTL_CAP; i++) {
    if (g_ttl_tbl[i].used && g_ttl_tbl[i].ip_be == ip_be) { slot = i; break; }
    if (!g_ttl_tbl[i].used) { if (slot < 0) slot = i; }
    else if (g_ttl_tbl[i].t < oldest_t) { oldest_t = g_ttl_tbl[i].t; oldest = i; }
  }
  if (slot < 0) slot = oldest;
  g_ttl_tbl[slot].ip_be = ip_be;
  g_ttl_tbl[slot].ttl = clamp_ttl(ttl);
  g_ttl_tbl[slot].t = now;
  g_ttl_tbl[slot].used = 1;
  fake_sni_unlock();
}

/* Caller holds fake_sni_lock. */
static int ttl_get_locked(uint32_t ip_be, uint64_t now) {
  for (int i = 0; i < FAKE_TTL_CAP; i++) {
    if (g_ttl_tbl[i].used && g_ttl_tbl[i].ip_be == ip_be) {
      if (now >= g_ttl_tbl[i].t && now - g_ttl_tbl[i].t <= FAKE_TTL_TTL_MS)
        return g_ttl_tbl[i].ttl;
      break;
    }
  }
  return 0;
}
int fake_ttl_learn_get_generation(uint32_t ip_be, uint64_t now, uint64_t generation) {
  fake_sni_lock();
  int r = generation == g_ttl_generation ? ttl_get_locked(ip_be, now) : 0;
  fake_sni_unlock();
  return r;
}

uint64_t fake_ttl_generation(void) {
  fake_sni_lock(); uint64_t g = g_ttl_generation; fake_sni_unlock(); return g;
}
/* Explicit current-table convenience APIs, not used by live engine feedback. */
void fake_ttl_learn_put(uint32_t ip, int ttl, uint64_t now) {
  fake_ttl_learn_put_generation(ip, ttl, now, fake_ttl_generation());
}
int fake_ttl_learn_get(uint32_t ip, uint64_t now) {
  return fake_ttl_learn_get_generation(ip, now, fake_ttl_generation());
}

int fake_ttl_learn_count(void) {
  int n = 0;
  fake_sni_lock();
  for (int i = 0; i < FAKE_TTL_CAP; i++) if (g_ttl_tbl[i].used) n++;
  fake_sni_unlock();
  return n;
}

static int peer_ipv4(sock_t s, uint32_t *ip_be) {
  struct sockaddr_storage ss;
  socklen_t sl = (socklen_t)sizeof(ss);
  if (s == SOCK_INVALID) return 0;
  if (getpeername(s, (struct sockaddr *)&ss, &sl) != 0) return 0;
  if (ss.ss_family != AF_INET) return 0;
  *ip_be = ((struct sockaddr_in *)&ss)->sin_addr.s_addr;
  return 1;
}

static int autottl_get_locked(uint32_t ip_be, uint64_t now) {
  for (int i = 0; i < FAKE_TTL_CAP; i++) {
    if (g_autottl_tbl[i].used && g_autottl_tbl[i].ip_be == ip_be) {
      if (now >= g_autottl_tbl[i].t && now - g_autottl_tbl[i].t <= FAKE_TTL_TTL_MS)
        return g_autottl_tbl[i].ttl;
      break;
    }
  }
  return 0;
}

void fake_autottl_put_generation(uint32_t ip_be, int calibrated_ttl, uint64_t now, uint64_t generation) {
  if (calibrated_ttl <= 0) return;
  int clamped = clamp_ttl(calibrated_ttl);
  fake_sni_lock();
  if (generation != g_ttl_generation) { fake_sni_unlock(); return; }
  int slot = -1, oldest = 0;
  uint64_t oldest_t = (uint64_t)-1;
  for (int i = 0; i < FAKE_TTL_CAP; i++) {
    if (g_autottl_tbl[i].used && g_autottl_tbl[i].ip_be == ip_be) { slot = i; break; }
    if (!g_autottl_tbl[i].used) { if (slot < 0) slot = i; }
    else if (g_autottl_tbl[i].t < oldest_t) { oldest_t = g_autottl_tbl[i].t; oldest = i; }
  }
  if (slot < 0) slot = oldest;
  g_autottl_tbl[slot].ip_be = ip_be;
  g_autottl_tbl[slot].ttl = clamped;
  g_autottl_tbl[slot].t = now;
  g_autottl_tbl[slot].used = 1;
  fake_sni_unlock();
  /* Also seed the safety ceiling so explicit ttl= presets never leak to a
   * nearby CDN edge whose hop count is smaller than the preset's TTL. */
  fake_ttl_learn_put_generation(ip_be, clamped, now, generation);
}

int fake_autottl_get_generation(uint32_t ip_be, uint64_t now, uint64_t generation) {
  fake_sni_lock();
  int r = generation == g_ttl_generation ? autottl_get_locked(ip_be, now) : 0;
  fake_sni_unlock();
  return r;
}

int fake_effective_ttl_generation(sock_t s, int strategy_ttl, uint64_t generation) {
  int cfg_default = t_fake_active ? t_fake_default_ttl :
      atomic_load_explicit(&g_fake_default_ttl, memory_order_relaxed);
  int base = strategy_ttl > 0 ? strategy_ttl : cfg_default;
  uint32_t ip = 0;
  int has_ip = peer_ipv4(s, &ip);
  uint64_t cur_ms = now_ms();
  fake_sni_lock();
  if (generation != g_ttl_generation) { fake_sni_unlock(); return 0; }
  if (base <= 0) {
    int auto_ttl = has_ip ? autottl_get_locked(ip, cur_ms) : 0;
    base = auto_ttl > 0 ? auto_ttl : 5;
  }
  base = clamp_ttl(base);
  int learned = has_ip ? ttl_get_locked(ip, cur_ms) : 0;
  if (learned > 0 && learned < base) base = learned;
  fake_sni_unlock();
  return base;
}

void fake_note_decoy_leak_socket_generation(sock_t s, int strategy_ttl, uint64_t generation) {
  uint32_t ip;
  if (!peer_ipv4(s, &ip)) return;
  uint64_t now = now_ms();
  /* Lower the effective TTL of this strategy, not an unrelated session default. */
  int cur = fake_effective_ttl_generation(s, strategy_ttl, generation);
  if (cur > 0) fake_ttl_learn_put_generation(ip, fake_ttl_after_leak(cur), now, generation);
}

int fake_effective_ttl(sock_t s, int strategy_ttl) {
  return fake_effective_ttl_generation(s, strategy_ttl, fake_ttl_generation());
}
void fake_note_decoy_leak_socket(sock_t s, int strategy_ttl) {
  fake_note_decoy_leak_socket_generation(s, strategy_ttl, fake_ttl_generation());
}

int fake_build_decoy_preview(uint8_t *dst, const uint8_t *real, int n,
                              const proto_info *pi, const char *sni_override) {
  if (!dst || !real || n <= 0 || !pi) return 0;
  uint32_t rng = (uint32_t)(now_ms() ^ (uint64_t)(uintptr_t)real ^ 0xa5a55a5au);

  if (pi->kind == PROTO_UNKNOWN) {
    if (n >= 16 && fake_get_tls_template_len() > 0) {
      uint8_t tmp[FAKE_TLS_TEMPLATE_MAX + 256];
      int built = fake_build_from_template(tmp, (int)sizeof(tmp), sni_override);
      if (built >= n) {
        memcpy(dst, tmp, (size_t)n);
        return 1;
      }
      if (built > 0) {
        memcpy(dst, tmp, (size_t)built);
        memset(dst + built, 0, (size_t)(n - built));
        return 1;
      }
    }
    memset(dst, 0, (size_t)n);
    return 1;
  }

  memcpy(dst, real, (size_t)n);
  int off = pi->host_off, hlen = pi->host_len;
  if (off > 0 && hlen >= 3 && off < n && hlen < 252) {
    char snap[128];
    snapshot_fake_sni(snap);
    char decoy_host[256];
    memset(decoy_host, 0, sizeof(decoy_host));
    format_exact_decoy_host(decoy_host, hlen, sni_override ? sni_override : snap, &rng);
    int copy_n = (off + hlen <= n) ? hlen : (n - off);
    memcpy(dst + off, decoy_host, (size_t)copy_n);
  } else if (pi->kind == PROTO_TLS && n >= 16) {
    /* Even if `n` cuts before `host_off`, randomize Random/SessionID and flip
     * outer record minor to 0x02 so DPI reassembly caches garbage bytes. */
    randomize_tls_decoy(dst, n, &rng);
    return 1;
  } else {
    return 0;
  }

  if (pi->kind == PROTO_TLS) {
    randomize_tls_decoy(dst, n, &rng);
    /* After the SNI rewrite, so the extension walk sees the decoy's own bytes. */
    neutralize_ech(dst, n);
  }
  return 1;
}

static int deception_cover_for_size(char cover[256], const char *snapshot, const proto_info *pi) {
  size_t size = strlen(snapshot);
  if ((int)size > pi->host_len) return 0;
  int gap = pi->host_len - (int)size;
  if (gap == 1) {
    memcpy(cover, snapshot, size);
    cover[size] = '.'; cover[size + 1] = 0; /* DNS root dot, not a different cover */
  } else if (gap >= 2) {
    /* Keep the COMPLETE configured cover as a suffix; never silently replace its TLD.
     * The prefix is valid DNS and keeps labels <= 32 bytes even for very long real SNI. */
    int prefix = gap - 1;
    for (int i = 0; i < prefix; ++i) cover[i] = (i > 0 && i % 32 == 31 && i < prefix - 1) ? '.' : 'x';
    cover[prefix] = '.';
    memcpy(cover + gap, snapshot, size + 1);
  } else {
    memcpy(cover, snapshot, size + 1);
  }
  int same = 1;
  for (int i = 0; i < pi->host_len; ++i) {
    if (tolower((unsigned char)cover[i]) != tolower((unsigned char)pi->host[i])) { same = 0; break; }
  }
  return !same;
}

/* A complete cover record is built before any send. Unlike the legacy partial
 * fake, never truncate a configured cover domain into a different random TLD. */
int fake_build_deception_preview(uint8_t *dst, const uint8_t *real, int n, const proto_info *pi) {
  if (!dst || !real || !pi || pi->host_len < 3 || pi->host_len > 251) return 0;
  char snapshot[128], cover[256];
  if (t_fake_active && !t_fake_sni[0]) {
    static const char *const covers[] = { "www.wikipedia.org", "wikipedia.org", "wiki.org", "w.org", "a.io", "a.b", "x.y" };
    for (size_t i = 0; i < sizeof(covers) / sizeof(covers[0]); ++i) {
      if (deception_cover_for_size(cover, covers[i], pi)) {
        return fake_build_decoy_preview(dst, real, n, pi, cover);
      }
    }
    return 0;
  }
  snapshot_fake_sni(snapshot);
  if (!deception_cover_for_size(cover, snapshot, pi)) return 0;
  if (!fake_build_decoy_preview(dst, real, n, pi, cover)) return 0;
  /* Wildcard/manual patterns are expanded by the legacy formatter. Verify the final
   * result too, so an explicit pattern cannot accidentally become the real wire SNI. */
  proto_info built;
  proto_inspect(dst, (size_t)n, &built);
  if (built.host_len != pi->host_len) return 0;
  for (int i = 0; i < pi->host_len; ++i) {
    if (tolower((unsigned char)built.host[i]) != tolower((unsigned char)pi->host[i])) return 1;
  }
  return 0;
}

#if defined(__linux__) && defined(SHROUDLY_HAS_FAKE)
#include <sys/mman.h>
#include <sys/uio.h>
#include <fcntl.h>
#include <unistd.h>
#include <netinet/tcp.h>

#ifndef TCP_MD5SIG
#define TCP_MD5SIG 14
#endif
struct shr_md5sig {
  struct sockaddr_storage tcpm_addr;
  uint8_t  tcpm_flags;
  uint8_t  tcpm_prefixlen;
  uint16_t tcpm_keylen;
  uint32_t tcpm_pad;
  uint8_t  tcpm_key[80];
};

static int set_md5(sock_t s, int keylen) {
  struct shr_md5sig m;
  memset(&m, 0, sizeof(m));
  socklen_t al = sizeof(m.tcpm_addr);
  if (getpeername(s, (struct sockaddr *)&m.tcpm_addr, &al) != 0) return -1;
  m.tcpm_keylen = (uint16_t)keylen;
  return setsockopt(s, IPPROTO_TCP, TCP_MD5SIG, &m, sizeof(m));
}

static int peer_is_local_or_private(sock_t s) {
  struct sockaddr_storage ss;
  socklen_t sl = sizeof(ss);
  if (getpeername(s, (struct sockaddr *)&ss, &sl) != 0) return 1;
  if (ss.ss_family == AF_INET) {
    const uint8_t *b = (const uint8_t *)&((struct sockaddr_in *)&ss)->sin_addr;
    if (b[0] == 127 || b[0] == 10 || b[0] == 0) return 1;
    if (b[0] == 192 && b[1] == 168) return 1;
    if (b[0] == 172 && (b[1] >= 16 && b[1] <= 31)) return 1;
    if (b[0] == 169 && b[1] == 254) return 1;
    return 0;
  }
  if (ss.ss_family == AF_INET6) {
    const uint8_t *b = ((struct sockaddr_in6 *)&ss)->sin6_addr.s6_addr;
    int all_zero_15 = 1;
    for (int i = 0; i < 15; i++) if (b[i] != 0) all_zero_15 = 0;
    if (all_zero_15 && (b[15] == 0 || b[15] == 1)) return 1; /* :: / ::1 */
    if ((b[0] & 0xfe) == 0xfc) return 1;                      /* fc00::/7 ULA */
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return 1;      /* fe80::/10 */
    /* IPv4-mapped ::ffff:a.b.c.d */
    int v4map = 1;
    for (int i = 0; i < 10; i++) if (b[i] != 0) v4map = 0;
    if (v4map && b[10] == 0xff && b[11] == 0xff) {
      if (b[12] == 127 || b[12] == 10) return 1;
      if (b[12] == 192 && b[13] == 168) return 1;
      if (b[12] == 172 && (b[13] >= 16 && b[13] <= 31)) return 1;
    }
    return 0;
  }
  return 1;
}

int fake_send_first(sock_t s, int family, const uint8_t *real, int n,
                    const proto_info *pi, int ttl, int use_md5, uint64_t generation) {
  if (n <= 0 || generation != fake_ttl_generation()) return -1;

  long ps = sysconf(_SC_PAGESIZE);
  if (ps <= 0) ps = 4096;
  size_t alloc = ((size_t)n + (size_t)ps - 1) & ~((size_t)ps - 1);
  void *pages = mmap(NULL, alloc, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (pages == MAP_FAILED) return -1;

  /* Fault pages writable BEFORE vmsplice() pins the physical struct page. */
  if (!fake_build_decoy_preview((uint8_t *)pages, real, n, pi, NULL)) {
    munmap(pages, alloc);
    return -1;
  }

  int fds[2];
  if (pipe(fds) != 0) {
    munmap(pages, alloc);
    return -1;
  }

  /* The configured/strategy TTL, lowered by whatever this destination taught
   * us (a decoy that reached the server was one hop too far). */
  int eff_ttl = fake_effective_ttl_generation(s, ttl, generation);
  if (eff_ttl <= 0) {
    close(fds[0]); close(fds[1]); munmap(pages, alloc);
    return -1; /* old network: decline fake, never use the next network's TTL */
  }

  int md5_set = (use_md5 && set_md5(s, 5) == 0);
  int allow_loop = atomic_load_explicit(&g_fake_allow_loopback, memory_order_relaxed);
  if (!md5_set && !allow_loop && peer_is_local_or_private(s)) {
    close(fds[0]); close(fds[1]);
    munmap(pages, alloc);
    return -1;
  }

  int saved = sock_get_ttl(s, family);
  if (saved <= 0) saved = 64;
  int ttl_set = (sock_set_ttl(s, family, eff_ttl) == 0);
  if (!md5_set && !ttl_set) {
    close(fds[0]); close(fds[1]);
    munmap(pages, alloc);
    return -1;
  }

  sock_set_nodelay(s, 1);

  struct iovec iov;
  iov.iov_base = pages;
  iov.iov_len  = (size_t)n;
  ssize_t gifted = vmsplice(fds[1], &iov, 1, SPLICE_F_GIFT);
  ssize_t sent = (gifted > 0) ? splice(fds[0], NULL, s, NULL, (size_t)gifted, 0) : -1;
  close(fds[0]);
  close(fds[1]);

  if (sent > 0) {
    /* LN-23: Verify SIOCOUTQNSD == 0 before overwriting the zero-copy vmsplice
     * page. On a congested LTE/5G radio grant, 35ms can expire while the initial
     * low-TTL decoy skb is still queued; mutating `pages` early would transmit
     * the real SNI on the initial segment instead of the decoy. Extend once up
     * to 85ms (well below Linux's 200ms initial RTO) when not yet drained. */
    if (!sock_wait_sent_drained(s, 35)) {
      (void)sock_wait_sent_drained(s, 85);
    }
    sleep_ms(1); /* allow NIC TX DMA of initial low-TTL segment before mutating page */
    memcpy(pages, real, (size_t)n);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
  }

  if (md5_set) set_md5(s, 0);
  if (ttl_set) sock_set_ttl(s, family, saved);
  munmap(pages, alloc);

  return sent > 0 ? (int)sent : -1;
}


/* Strict phase ordering: PREPARED -> COVER_QUEUED -> COVER_DRAINED -> REAL_RELEASED.
 * No ordinary write is allowed as a fallback. Gifted pages are retained by TCP;
 * replacing their contents makes retransmissions carry ONLY the original bytes.
 * This relies on Linux zero-copy behaviour and still requires Android field tests. */
int fake_send_prepared(sock_t s, int family, const uint8_t *decoy, const uint8_t *real,
                       int n, int ttl, int use_md5, uint64_t generation,
                       const int *cuts, int ncuts, int segment_cap) {
  if (!decoy || !real || n < 1 || n > 65536 || ncuts < 0 || ncuts > 16 ||
      (ncuts && !cuts) || generation != fake_ttl_generation()) return -2;
  int last = 0;
  for (int i = 0; i < ncuts; ++i) {
    if (cuts[i] <= last || cuts[i] >= n) return -2;
    last = cuts[i];
  }
  if (segment_cap < 0 || segment_cap > 1460 || (segment_cap && segment_cap < 64)) return -2;
  int effective = fake_effective_ttl_generation(s, ttl, generation);
  if (effective <= 0) return -1;
  long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0) page_size = 4096;
  /* GIFT requires page-aligned memory AND length. One page per TCP chunk makes both
   * guarantees true even when semantic cuts or MSS divide a ClientHello at odd offsets.
   * Only the chunk is spliced to TCP; the unused tail is discarded from the pipe. */
  /* 65536 / minimum MSS 64, plus at most 16 semantic/record boundaries. */
  int chunks[1056], nchunks = 0, planned = 0;
  for (int i = 0; i <= ncuts; ++i) {
    int end = i < ncuts ? cuts[i] : n;
    while (planned < end) {
      int chunk = end - planned;
      int cap = segment_cap > 0 && segment_cap < page_size ? segment_cap : (int)page_size;
      if (chunk > cap) chunk = cap;
      if (nchunks >= (int)(sizeof(chunks) / sizeof(chunks[0]))) return -2;
      chunks[nchunks++] = chunk; planned += chunk;
    }
  }
  size_t alloc = (size_t)page_size * (size_t)nchunks;
  void *pages = mmap(NULL, alloc, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (pages == MAP_FAILED) return -1;
  int offset = 0;
  for (int i = 0; i < nchunks; ++i) {
    memcpy((uint8_t *)pages + (size_t)i * (size_t)page_size, decoy + offset, (size_t)chunks[i]);
    offset += chunks[i];
  }
  int pipefd[2];
  if (pipe(pipefd)) { munmap(pages, alloc); return -1; }
  int saved = sock_get_ttl(s, family);
  if (saved <= 0) { close(pipefd[0]); close(pipefd[1]); munmap(pages, alloc); return -1; }
  int md5 = use_md5 && set_md5(s, 5) == 0;
  /* An explicit MD5 recipe may not silently become a different TTL recipe. */
  int ttl_set = 0, sent = 0, failed = 0, queued = 0;
  if ((use_md5 && !md5) || (!md5 && peer_is_local_or_private(s))) goto declined;
  ttl_set = sock_set_ttl(s, family, effective) == 0;
  if (!ttl_set) goto declined;
  sock_set_nodelay(s, 1);
  for (int i = 0; i < nchunks && !failed; ++i) {
    int chunk = chunks[i];
    struct iovec vec = { (uint8_t *)pages + (size_t)i * (size_t)page_size, (size_t)page_size };
    ssize_t gifted = vmsplice(pipefd[1], &vec, 1, SPLICE_F_GIFT);
    if (gifted != (ssize_t)page_size) { failed = 1; break; }
    queued = 1;
    ssize_t remaining = chunk;
    while (remaining > 0) {
      ssize_t moved = splice(pipefd[0], NULL, s, NULL, (size_t)remaining, 0);
      if (moved <= 0) { failed = 1; break; }
      sent += (int)moved;
      remaining -= moved;
    }
    if (failed) break;
    size_t discard = (size_t)page_size - (size_t)chunk;
    uint8_t sink[4096];
    while (discard > 0) {
      size_t take = discard < sizeof(sink) ? discard : sizeof(sink);
      ssize_t got = read(pipefd[0], sink, take);
      if (got < 0 && errno == EINTR) continue;
      if (got <= 0) { failed = 1; break; }
      discard -= (size_t)got;
    }
    if (!failed && sent < n) sock_wait_sent(s, 8);
  }
  close(pipefd[0]); close(pipefd[1]);
  if (failed && !queued) {
    int restore_failed = md5 && set_md5(s, 0) != 0;
    if (sock_set_ttl(s, family, saved) != 0) restore_failed = 1;
    munmap(pages, alloc);
    return restore_failed ? -3 : -1; /* no pipe page queued unless restore itself failed */
  }
  if (failed || sent != n || generation != fake_ttl_generation() ||
      (!sock_wait_sent_drained(s, 35) && !sock_wait_sent_drained(s, 85))) {
    /* shutdown alone does NOT purge TCP's retransmit queue. Keep both the cover
     * pages and rejection options intact until the owner closes its final FD;
     * otherwise restoring TTL/MD5 could release queued cover bytes to the peer. */
    struct linger abortive = { 1, 0 };
    setsockopt(s, SOL_SOCKET, SO_LINGER, &abortive, sizeof(abortive));
    shutdown(s, SHUT_RDWR);
    munmap(pages, alloc); /* TCP retains its own refs; contents stay the cover. */
    return -3;
  }
  sleep_ms(1);
  offset = 0;
  for (int i = 0; i < nchunks; ++i) {
    memcpy((uint8_t *)pages + (size_t)i * (size_t)page_size, real + offset, (size_t)chunks[i]);
    offset += chunks[i];
  }
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  if (md5 && set_md5(s, 0) != 0) failed = 1;
  if (sock_set_ttl(s, family, saved) != 0) failed = 1;
  if (failed) shutdown(s, SHUT_RDWR);
  munmap(pages, alloc);
  return failed ? -3 : n;
declined:
  if (md5) set_md5(s, 0);
  if (ttl_set) sock_set_ttl(s, family, saved);
  close(pipefd[0]); close(pipefd[1]); munmap(pages, alloc);
  return -1;
}

#else

int fake_send_prepared(sock_t s, int family, const uint8_t *decoy, const uint8_t *real,
                       int n, int ttl, int use_md5, uint64_t generation,
                       const int *cuts, int ncuts, int segment_cap) {
  (void)s; (void)family; (void)decoy; (void)real; (void)n; (void)ttl; (void)use_md5;
  (void)generation; (void)cuts; (void)ncuts; (void)segment_cap;
  return -1;
}

int fake_send_first(sock_t s, int family, const uint8_t *real, int n,
                    const proto_info *pi, int ttl, int use_md5, uint64_t generation) {
  (void)s; (void)family; (void)real; (void)n; (void)pi; (void)ttl; (void)use_md5; (void)generation;
  return -1;
}

#endif
