#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "strategy.h"
#include "proto.h"
#include "platform.h"
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>

static char *trim(char *s) {
  while (isspace((unsigned char)*s)) s++;
  size_t n = strlen(s);
  while (n && isspace((unsigned char)s[n - 1])) s[--n] = 0;
  return s;
}

/* No atoi fallbacks: every character and the range must be valid. */
static int parse_int(const char *s, int lo, int hi, int *out) {
  const char *p = s;
  if (*p == '+' || *p == '-') p++;
  if (!isdigit((unsigned char)*p)) return -1;
  for (; *p; p++) if (!isdigit((unsigned char)*p)) return -1;
  errno = 0;
  char *end;
  long v = strtol(s, &end, 10);
  if (errno || *end || v < lo || v > hi) return -1;
  *out = (int)v;
  return 0;
}

static int parse_ref(const char *s, pos_ref *ref, int *off) {
  static const struct { const char *name; pos_ref ref; } refs[] = {
    {"midsld", POS_MIDSLD}, {"endsld", POS_ENDSLD}, {"sniext", POS_SNI_EXT},
    {"hshdr", POS_HSHDR}, {"ech", POS_ECH}, {"alpn", POS_ALPN},
    {"sni_mid", POS_SNI_MID}, {"sni_end", POS_SNI_END}, {"sni", POS_SNI},
    {"host", POS_HOST}
  };
  for (size_t i = 0; i < sizeof(refs)/sizeof(refs[0]); i++) {
    size_t n = strlen(refs[i].name);
    if (strncmp(s, refs[i].name, n) != 0) continue;
    if (!s[n]) *off = 0;
    else if ((s[n] != '+' && s[n] != '-') ||
             parse_int(s + n, -65535, 65535, off) != 0) continue;
    *ref = refs[i].ref;
    return 0;
  }
  *ref = POS_ABS;
  return parse_int(s, -65535, 65535, off);
}

static int parse_pos_with_repeats(char *args, strat_op *op, int *reps, int *step) {
  *reps = 1; *step = 4;
  char *count = strchr(args, ':');
  if (count) {
    *count++ = 0;
    char *stride = strchr(count, ':');
    if (stride) {
      *stride++ = 0;
      if (parse_int(trim(stride), 1, 64, step) != 0) return -1;
    }
    if (parse_int(trim(count), 1, 12, reps) != 0) return -1;
  }
  args = trim(args);
  if (!*args) {
    if (count) return -1;
    op->ref = POS_ABS; op->offset = 0; /* preserve bare operation defaults */
    return 0;
  }
  return parse_ref(args, &op->ref, &op->offset);
}

int strategy_resolve_pos(const proto_info *pi, pos_ref ref, int offset, int len) {
  int base;
  switch (ref) {
    case POS_SNI:
      base = pi->host_off >= 0 ? pi->host_off : len / 2;
      break;
    case POS_SNI_MID:
      base = pi->host_off >= 0 ? pi->host_off + pi->host_len / 2 : len / 2;
      break;
    case POS_SNI_END:
      base = pi->host_off >= 0 ? pi->host_off + pi->host_len : len / 2;
      break;
    case POS_MIDSLD:
      if (pi->sld_off >= 0 && pi->sld_len > 0) base = pi->sld_off + pi->sld_len / 2;
      else if (pi->host_off >= 0) base = pi->host_off + pi->host_len / 2;
      else base = len / 2;
      break;
    case POS_ENDSLD:
      if (pi->sld_off >= 0 && pi->sld_len > 0) base = pi->sld_off + pi->sld_len;
      else if (pi->host_off >= 0) base = pi->host_off + pi->host_len;
      else base = len / 2;
      break;
    case POS_SNI_EXT:
      if (pi->sni_ext_off >= 0) base = pi->sni_ext_off;
      else if (pi->host_off >= 5) base = pi->host_off - 5;
      else base = len / 2;
      break;
    case POS_HOST:
      base = pi->http_hdr_off >= 0 ? pi->http_hdr_off : len / 2;
      break;
    case POS_ECH:
      /* With ECH the SNI is a cover name; the ECH extension itself is the one
       * stable plaintext marker, so it is the anchor. Same fallbacks as the
       * SNI anchors when the extension is absent. */
      if (pi->ech_ext_off >= 0) base = pi->ech_ext_off;
      else if (pi->sni_ext_off >= 0) base = pi->sni_ext_off;
      else if (pi->host_off >= 0) base = pi->host_off + pi->host_len;
      else base = len / 2;
      break;
    case POS_ALPN:
      if (pi->alpn_ext_off >= 0) base = pi->alpn_ext_off;
      else if (pi->host_off >= 0) base = pi->host_off + pi->host_len;
      else base = len / 2;
      break;
    case POS_HSHDR:
      /* Byte 7 straddles the 4-byte TLS Handshake header (bytes 5..8: 0x01 +
       * uint24 length) right after the 5-byte TLS record header. */
      base = (pi->kind == PROTO_TLS && len >= 9) ? 7 : 2;
      break;
    case POS_ABS:
    default:
      base = offset < 0 ? len + offset : offset;
      offset = 0;
      break;
  }
  int p = base + offset;
  if (p < 1) p = 1;
  if (p > len - 1) p = len - 1;
  return p;
}

int strategy_parse(const char *spec, strategy *out) {
  if (!out || !spec || !*spec || strlen(spec) >= 512) return -1;
  strategy parsed = {0};
  parsed.fake_ttl = 5;
  parsed.fmode = FAKE_TTL;
  parsed.split_pos = 2;
  strcpy(parsed.name, "custom");
  char tmp[512];
  strcpy(tmp, spec);
  char *cursor = trim(tmp);
  if (!strcmp(cursor, "none")) {
    strcpy(parsed.name, "none");
    *out = parsed;
    return 0;
  }

  while (*cursor) {
    char *tok = cursor;
    int depth = 0;
    for (; *cursor; cursor++) {
      if (*cursor == '(') { if (depth++) return -1; }
      else if (*cursor == ')') { if (--depth != 0) return -1; }
      else if (*cursor == ',' && !depth) break;
    }
    if (depth) return -1;
    int more = *cursor == ',';
    if (more) *cursor++ = 0;
    tok = trim(tok);
    if (!*tok) return -1;
    char *args = NULL;
    char *lp = strchr(tok, '(');
    if (lp) {
      *lp = 0;
      char *rp = strchr(lp + 1, ')');
      if (!rp || *trim(rp + 1)) return -1;
      *rp = 0;
      args = trim(lp + 1);
      if (!*args || strlen(args) >= 128) return -1;
    }
    tok = trim(tok);
    strat_op op = {0};
    if (!strcmp(tok, "split")) op.kind = OP_SPLIT;
    else if (!strcmp(tok, "disorder")) op.kind = OP_DISORDER;
    else if (!strcmp(tok, "fake")) op.kind = OP_FAKE;
    else if (!strcmp(tok, "httpcase")) op.kind = OP_HTTP_CASE;
    else if (!strcmp(tok, "domcase")) op.kind = OP_HTTP_DOMCASE;
    else if (!strcmp(tok, "rmspace")) op.kind = OP_HTTP_RMSPACE;
    else if (!strcmp(tok, "tlsrec")) op.kind = OP_TLSREC;
    else if (!strcmp(tok, "oob")) op.kind = OP_OOB;
    else if (!strcmp(tok, "disoob")) op.kind = OP_DISOOB;
    else if (!strcmp(tok, "tlsminor")) op.kind = OP_TLSMINOR;
    else if (!strcmp(tok, "multioob")) op.kind = OP_MULTIOOB;
    else if (!strcmp(tok, "merge")) op.kind = OP_MERGE;
    else if (!strcmp(tok, "tlsver2")) op.kind = OP_TLSVER2;
    else if (!strcmp(tok, "mss")) op.kind = OP_MSS;
    else return -1;

    int reps = 1, step = 4;
    if (op.kind == OP_FAKE) {
      op.ref = POS_ABS; op.offset = -1;
      int seen_ttl = 0, seen_mode = 0, seen_pos = 0;
      while (args) {
        char *sub = args;
        char *comma = strchr(sub, ',');
        args = comma ? comma + 1 : NULL;
        if (comma) *comma = 0;
        sub = trim(sub);
        if (!*sub) return -1;
        if (!strncmp(sub, "ttl=", 4)) {
          if (seen_ttl++ || parse_int(sub + 4, 1, 15, &parsed.fake_ttl)) return -1;
          parsed.fake_ttl_explicit = 1;
        } else if (!strcmp(sub, "badsum") || !strcmp(sub, "md5")) {
          if (seen_mode++) return -1;
          parsed.fmode = !strcmp(sub, "md5") ? FAKE_MD5 : FAKE_BADSUM;
        } else {
          if (!strncmp(sub, "pos=", 4)) sub += 4;
          if (seen_pos++ || parse_ref(sub, &op.ref, &op.offset)) return -1;
        }
      }
    } else if (op.kind == OP_MULTIOOB) {
      op.ref = POS_MIDSLD;
      op.offset = 0;
      op.arg = 75;   /* default slice step (LN-16: 75B micro-slicing) */
      op.arg2 = 2;   /* default max_splits */
      if (args) {
        char *c1 = strchr(args, ',');
        char *c2 = NULL;
        if (c1) {
          *c1++ = 0;
          c2 = strchr(c1, ',');
          if (c2) {
            *c2++ = 0;
            if (strchr(c2, ',')) return -1;
          }
        }
        char *p0 = trim(args);
        if (!*p0 || parse_ref(p0, &op.ref, &op.offset) != 0) return -1;
        if (c1) {
          char *p1 = trim(c1);
          if (!*p1 || parse_int(p1, 0, 1024, &op.arg) != 0) return -1;
        }
        if (c2) {
          char *p2 = trim(c2);
          if (!*p2 || parse_int(p2, 1, 8, &op.arg2) != 0) return -1;
        }
      }
    } else if (op.kind == OP_MERGE) {
      op.ref = POS_ABS;
      op.offset = 1;
      op.arg = 30;
      if (args && parse_int(args, 1, 120, &op.arg)) return -1;
    } else if (op.kind == OP_TLSVER2) {
      op.ref = POS_ABS;
      op.offset = 1;
      op.arg = 3;
      if (args && parse_int(args, 0, 4, &op.arg)) return -1;
    } else if (op.kind == OP_MSS) {
      op.ref = POS_ABS;
      op.offset = 1;
      if (!args || parse_int(args, 64, 1460, &op.arg)) return -1;
    } else if (op.kind == OP_TLSMINOR) {
      op.offset = 3;
      if (args && parse_int(args, 0, 4, &op.offset)) return -1;
    } else if (op.kind == OP_HTTP_CASE || op.kind == OP_HTTP_DOMCASE || op.kind == OP_HTTP_RMSPACE) {
      if (args) return -1;
    } else {
      char empty[] = "";
      if (parse_pos_with_repeats(args ? args : empty, &op, &reps, &step)) return -1;
    }
    if (parsed.n_ops + reps > MAX_OPS) return -1;
    for (int r = 0; r < reps; r++) {
      strat_op repeated = op;
      repeated.offset += r * step;
      parsed.ops[parsed.n_ops++] = repeated;
    }
    if (!more) break;
    cursor = trim(cursor);
    if (!*cursor) return -1;
  }
  if (!parsed.n_ops) return -1;
  *out = parsed; /* Transactional: failed input never publishes a partial strategy. */
  return 0;
}

static strategy    PRESETS[STRATEGY_MAX_PRESETS];
static int         N_PRESETS = 0;
static _Atomic int PRESETS_STATE = 0; /* 0 = uninit, 1 = building, 2 = ready */

static void add(const char *name, const char *spec) {
  if (N_PRESETS >= (int)(sizeof(PRESETS) / sizeof(PRESETS[0]))) return;
  /* `strategy_parse` is transactional: on failure it leaves the destination
   * untouched, and `PRESETS` is zero-initialised, so an unchecked call used to
   * register a preset with zero ops. That is not a broken preset, it is a
   * preset that silently applies *no desync at all* while still holding a name
   * and an index, so a ladder would report it as a working strategy and the
   * typo would never surface anywhere except as "the bypass stopped working".
   * Refuse it and say which one, once, instead. */
  if (strategy_parse(spec, &PRESETS[N_PRESETS]) != 0) {
    fprintf(stderr, "[shroudly] preset '%s' rejected by the DSL parser: %s\n", name, spec);
    return;
  }
  strncpy(PRESETS[N_PRESETS].name, name, sizeof(PRESETS[N_PRESETS].name) - 1);
  PRESETS[N_PRESETS].name[sizeof(PRESETS[N_PRESETS].name) - 1] = 0;
  N_PRESETS++;
}

static void ensure_presets(void) {
  if (atomic_load_explicit(&PRESETS_STATE, memory_order_acquire) == 2) return;
  int expected = 0;
  if (!atomic_compare_exchange_strong_explicit(
          &PRESETS_STATE, &expected, 1, memory_order_acq_rel, memory_order_acquire)) {
    while (atomic_load_explicit(&PRESETS_STATE, memory_order_acquire) != 2) {
      sleep_ms(1);
    }
    return;
  }
  /* Phase SH-03 + SH-04 (zapret2 + ByeByeDPI) unrooted Android ladder:
   *   1. Multi-TLSRec + SLD-centered cuts (`midsld`, `endsld`, `sni_end-1`)
   *   2. ByeByeDPI DisOOB (`TTL=1` + `MSG_OOB` combined) & TLSMinor 3.3 slicer
   *   3. Zero-root `vmsplice+splice` Fake-SNI decoys (verified by SessionID echo)
   *   4. HTTP `httpcase` + `domcase` + `rmspace` + `midsld` splits. */
  add("tlsrec-midsld",        "tlsrec(midsld),httpcase,domcase,rmspace,split(midsld)");
  add("multi-tlsrec",         "tlsrec(sni+1),tlsrec(midsld),tlsrec(sni_end-1),split(2)");
  add("disoob-tlsrec",        "disoob(midsld),tlsrec(sni+1)");
  add("tlsminor-slicer",      "tlsminor(3),split(sni:4:3)");
  add("tlsrec-sni-end",       "tlsrec(sni_end-1)");
  add("split-tlsrec",         "split(1),tlsrec(midsld)");
  add("disorder-tlsrec",      "disorder(midsld),tlsrec(sni_end-1)");
  add("fake-tlsrec",          "tlsrec(sni),fake(sni_end,ttl=5)");
  add("fake-split",           "fake(-1,ttl=5),split(sni+1)");
  add("split-disorder-tlsrec","split(1),disorder(midsld),tlsrec(sni+1)");
  add("tlsrec-sni-mid",       "tlsrec(sni_mid)");
  add("tlsrec-sni",           "tlsrec(sni+1)");
  add("multisplit-tlsrec",    "split(1),split(midsld),tlsrec(sni+1),tlsrec(endsld)");
  add("oob-tlsrec",           "oob(midsld),tlsrec(sni+1)");
  add("split-midsld",         "httpcase,domcase,rmspace,split(1),split(midsld)");
  add("disorder-midsld",      "httpcase,domcase,rmspace,disorder(midsld)");
  add("split-sni",            "httpcase,split(sni)");
  add("disorder-sni",         "httpcase,disorder(sni)");
  add("oob-sni",              "oob(midsld)");
  add("disoob-sni",           "disoob(midsld)");
  add("split-sni-mid",        "split(sni_mid)");
  add("disorder-sni-mid",     "disorder(sni_mid)");
  add("split-disorder",       "split(1),disorder(sni)");
  add("split2",               "split(2)");
  add("disorder2",            "disorder(2)");
  add("split-sni-end",        "split(sni_end-1)");
  add("multisplit",           "split(1),split(midsld),split(sni_end-1)");
  add("multidisorder",        "disorder(1),disorder(midsld),disorder(sni_end-1)");
  /* FIX-18: the ECH/ALPN-anchored tail of the ladder. With Encrypted ClientHello
   * the SNI above is only the public_name, so these cut at markers that stay
   * meaningful: the ECH extension header itself and ALPN. Appended (never
   * inserted) so every existing index keeps its meaning, and last in the ladder
   * because on a Hello without ECH they fall back to exactly what the entries
   * above already try. */
  add("ech-tlsrec",           "tlsrec(ech),split(alpn)");
  add("ech-split",            "split(ech),split(alpn)");
  add("alpn-tlsrec",          "tlsrec(alpn+2)");
  add("ech-disorder",         "disorder(ech),tlsrec(alpn)");
  /* Phase 13 Wave 2 + Wave 3 (LN-16 + LN-22 + MCI Pure-OOB): 4-byte TLS
   * Handshake header straddling (`hshdr`), asymmetric 2nd+ TLS record version
   * (`tlsver2`), stepped urgent Multi-OOB + burst merge (`multioob` + `merge`
   * WITHOUT `tlsrec` so MCI's multi-record filter never triggers), pre-connect
   * MSS clamp, and `oob-mci` (`merge(30),multioob(75,75,2)` matching
   * `oob.0,0` + `fragment(75, delay=30ms, maxSplit=2)`).
   * Appended at indices 32..36 so every previously learned preset index keeps
   * its exact meaning. */
  add("hshdr-tlsver2",        "tlsrec(hshdr),tlsver2(3),tlsrec(midsld)");
  add("multioob-merge",       "merge(30),multioob(midsld,75,2)");
  add("mss-hshdr",            "mss(88),tlsrec(hshdr),tlsver2(2),split(midsld)");
  add("ech-multioob",         "merge(30),multioob(ech,75,2),split(alpn)");
  add("oob-mci",              "merge(30),multioob(75,75,2)");
  atomic_store_explicit(&PRESETS_STATE, 2, memory_order_release);
}

int strategy_preset_count(void) { ensure_presets(); return N_PRESETS; }

/* Does this preset anchor on a TLS extension header rather than on the SNI
 * name? With ECH the name is a cover one, so ECH- and ALPN-anchored presets are
 * the ones still keyed on something the filter can see in the clear. */
static int preset_uses_ech(const strategy *st) {
  for (int i = 0; i < st->n_ops; i++)
    if (st->ops[i].ref == POS_ECH || st->ops[i].ref == POS_ALPN) return 1;
  return 0;
}

int strategy_ladder_order(int *out, int max, int ech_present) {
  ensure_presets();
  if (!out || max <= 0) return 0;
  int n = 0;
  if (!ech_present) {
    /* Wave-3 Family-Diverse Fast Front: interleave classic TLSRec (#0),
     * pure 2-slice MSG_OOB (#36 oob-mci, #33 multioob-merge, #18 oob-sni),
     * Multi-TLSRec (#1), hshdr-tlsver2 (#32), zero-tlsrec Fake (#8) & Split (#14)
     * ahead of the remaining table so silent-drop ISPs like MCI reach pure OOB
     * on attempt #2 (<400ms) instead of timing out 15s across 14 tlsrec clones! */
    static const int front[] = { 0, 36, 33, 18, 1, 32, 8, 14 };
    uint8_t used[STRATEGY_MAX_PRESETS] = {0};
    for (size_t k = 0; k < sizeof(front) / sizeof(front[0]) && n < max; k++) {
      int idx = front[k];
      if (idx >= 0 && idx < N_PRESETS && !used[idx]) {
        out[n++] = idx;
        used[idx] = 1;
      }
    }
    for (int i = 0; i < N_PRESETS && n < max; i++) {
      if (!used[i]) out[n++] = i;
    }
    return n;
  }
  /* Fix-24 (MCI AUTO): a ClientHello that carries ECH still leaves the
   * *transport* intact, and on a silent-drop ISP (MCI, and several Iranian
   * mobile APNs) only the pure-OOB family survives at all — record splits and
   * ECH-anchored cuts are dropped without a word. The ladder used to spend its
   * whole 15 s budget on the anchored clones first (5 anchors x 3.5 s verify
   * window > ATT_BUDGET_MS), so `oob-mci` — the one preset that works there —
   * was never reached and `Auto` looked broken next to a manual `★ OOB-MCI`.
   * Order is now: the ECH-agnostic transport front, then the ECH/ALPN-anchored
   * presets in table order, then the classic family-diverse front, then the
   * rest. Still a 100% permutation of the table. */
  static const int ech_front[] = { 36, 33 };      /* oob-mci, multioob-merge */
  static const int ech_tail[]  = { 18, 0, 32, 1, 8, 14 };
  uint8_t eused[STRATEGY_MAX_PRESETS] = {0};
  for (size_t k = 0; k < sizeof(ech_front) / sizeof(ech_front[0]) && n < max; k++) {
    int idx = ech_front[k];
    if (idx >= 0 && idx < N_PRESETS && !eused[idx]) { out[n++] = idx; eused[idx] = 1; }
  }
  for (int i = 0; i < N_PRESETS && n < max; i++) {
    if (!eused[i] && preset_uses_ech(&PRESETS[i])) { out[n++] = i; eused[i] = 1; }
  }
  for (size_t k = 0; k < sizeof(ech_tail) / sizeof(ech_tail[0]) && n < max; k++) {
    int idx = ech_tail[k];
    if (idx >= 0 && idx < N_PRESETS && !eused[idx]) { out[n++] = idx; eused[idx] = 1; }
  }
  for (int i = 0; i < N_PRESETS && n < max; i++)
    if (!eused[i]) out[n++] = i;
  return n;
}

const strategy *strategy_preset(int i) {
  ensure_presets();
  if (i < 0 || i >= N_PRESETS) return &PRESETS[0];
  return &PRESETS[i];
}

static strategy    RAW[STRATEGY_MAX_RAW];
static int         N_RAW = 0;
static _Atomic int RAW_STATE = 0;

static void add_raw(const char *name, const char *spec) {
  if (N_RAW >= STRATEGY_MAX_RAW) return;
  strategy_parse(spec, &RAW[N_RAW]);
  strncpy(RAW[N_RAW].name, name, sizeof(RAW[N_RAW].name) - 1);
  N_RAW++;
}

static void ensure_raw(void) {
  if (atomic_load_explicit(&RAW_STATE, memory_order_acquire) == 2) return;
  int expected = 0;
  if (!atomic_compare_exchange_strong_explicit(
          &RAW_STATE, &expected, 1, memory_order_acq_rel, memory_order_acquire)) {
    while (atomic_load_explicit(&RAW_STATE, memory_order_acquire) != 2) {
      sleep_ms(1);
    }
    return;
  }
  add_raw("raw-split1",      "split(1)");
  add_raw("raw-disorder1",   "disorder(1)");
  add_raw("raw-multisplit",  "split(1),split(8),split(32),split(56)");
  add_raw("raw-disorder32",  "disorder(32)");
  add_raw("raw-fake",        "fake(pos=-1,ttl=5)");
  atomic_store_explicit(&RAW_STATE, 2, memory_order_release);
}

int strategy_raw_count(void) { ensure_raw(); return N_RAW; }
const strategy *strategy_raw(int i) {
  ensure_raw();
  if (i < 0 || i >= N_RAW) return &RAW[0];
  return &RAW[i];
}
