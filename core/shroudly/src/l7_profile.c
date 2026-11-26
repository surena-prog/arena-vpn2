#include "l7_profile.h"

#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <ctype.h>

/* ── Helpers ────────────────────────────────────────────────────────────── */

static void trim_lower_copy(const char *in, char *out, size_t cap) {
  if (!out || cap == 0) return;
  out[0] = '\0';
  if (!in) return;
  size_t j = 0;
  /* skip leading whitespace / '.' / '-' */
  size_t s = 0;
  while (in[s] && isspace((unsigned char)in[s])) s++;
  while (in[s] == '.' || in[s] == '-') s++;
  for (size_t i = s; in[i] && j + 1 < cap; i++) {
    if (isspace((unsigned char)in[i])) break;
    out[j++] = (char)tolower((unsigned char)in[i]);
  }
  out[j] = '\0';
  /* trim trailing ws/'.' */
  while (j > 0 && (out[j-1] == '.' || isspace((unsigned char)out[j-1]))) out[--j] = '\0';
}

static int streq_ci(const char *a, const char *b) {
  if (!a || !b) return 0;
  return strcasecmp(a, b) == 0;
}

/* ── Built-in profiles ──────────────────────────────────────────────────
 * Distilled from docs/08 §28 captures (two access networks, build r129):
 *   - Network A (mobile MCI): SNI harsh, googlevideo/youtube/instagram blocked,
 *     byte-cap stall16k (14–36 KiB) on m.youtube.com, QUIC blackhole.
 *   - Network B (fixed TCI/Mokhaberat): TCI SNI telegram-only, no byte-cap.
 * Irancell shape is from throttling + ECH anecdotes (ECH-block, 32 KiB cap).
 * All are *approximations*; fingerprint aggregation is the ground truth.
 */

int l7_profile_get(l7_profile_kind kind, l7_sim *sim) {
  if (!sim) return 0;
  l7_reset(sim);
  switch (kind) {
  case L7_PROFILE_CLEAN:
    return 1;
  case L7_PROFILE_MCI:
    /* MCI Hamrah-e Aval — mobile, strictest */
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".youtube.com", 0);
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".googlevideo.com", 0);
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".instagram.com", 0);
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".facebook.com", 0);
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".t.me", 0);
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".telegram.org", 0);
    l7_add_rule(sim, L7_RULE_BYTE_CAP, "", 16384);
    /* ECH-bearing Hellos sometimes blocked even when SNI would pass */
    /* Represented as optional ECH_BLOCK; engine must try ech-anchored presets */
    return 1;
  case L7_PROFILE_IRANCELL:
    /* Irancell — ECH-sensitive, throttling, larger cap */
    l7_add_rule(sim, L7_RULE_ECH_BLOCK, "", 0);
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".youtube.com", 0);
    l7_add_rule(sim, L7_RULE_BYTE_CAP, "", 32768);
    return 1;
  case L7_PROFILE_TCI:
    /* TCI / Shatel fixed-line — telegram-centric, no byte-cap */
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".telegram.org", 0);
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".t.me", 0);
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".telegram.me", 0);
    return 1;
  case L7_PROFILE_MOKHABERAT:
    /* Mokhaberat regional fixed — lightest DPI, IP-heavy */
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".telegram.org", 0);
    return 1;
  case L7_PROFILE_HOTSPOT:
    /* Phone hotspot: CGNAT + MTU 1280 clamp; inherits mobile DPI via upstream */
    l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".youtube.com", 0);
    l7_add_rule(sim, L7_RULE_BYTE_CAP, "", 16384);
    return 1;
  default:
    return 0;
  }
}

const char *l7_profile_name(l7_profile_kind kind) {
  switch (kind) {
  case L7_PROFILE_CLEAN:     return "clean";
  case L7_PROFILE_MCI:       return "mci";
  case L7_PROFILE_IRANCELL:  return "irancell";
  case L7_PROFILE_TCI:       return "tci";
  case L7_PROFILE_MOKHABERAT:return "mokhaberat";
  case L7_PROFILE_HOTSPOT:   return "hotspot";
  default:                   return "unknown";
  }
}

const char *l7_profile_desc(l7_profile_kind kind) {
  switch (kind) {
  case L7_PROFILE_CLEAN:     return "No DPI — control, direct connection";
  case L7_PROFILE_MCI:       return "MCI Hamrah-e Aval — SNI youtube/googlevideo/instagram + 16KB cap + QUIC blackhole";
  case L7_PROFILE_IRANCELL:  return "Irancell — ECH block + SNI youtube + 32KB cap + throttling";
  case L7_PROFILE_TCI:       return "TCI/Shuttle fixed — SNI telegram only, no byte-cap";
  case L7_PROFILE_MOKHABERAT:return "Mokhaberat regional fixed — minimal SNI (telegram), IP-heavy";
  case L7_PROFILE_HOTSPOT:   return "Phone hotspot — CGNAT MTU1280, mobile DPI via upstream";
  default:                   return "Unknown profile";
  }
}

int l7_profile_count(void) { return (int)L7_PROFILE_COUNT; }

int l7_profile_find_by_name(const char *name, l7_profile_kind *out_kind) {
  if (!name || !out_kind) return 0;
  char tmp[64];
  trim_lower_copy(name, tmp, sizeof(tmp));
  if (tmp[0] == '\0') return 0;
  for (int i = 0; i < (int)L7_PROFILE_COUNT; i++) {
    l7_profile_kind k = (l7_profile_kind)i;
    const char *n = l7_profile_name(k);
    if (streq_ci(tmp, n)) { *out_kind = k; return 1; }
    /* aliases */
    if (streq_ci(tmp, "hamrah") && k == L7_PROFILE_MCI) { *out_kind = k; return 1; }
    if (streq_ci(tmp, "mci-mobile") && k == L7_PROFILE_MCI) { *out_kind = k; return 1; }
    if (streq_ci(tmp, "shatel") && k == L7_PROFILE_TCI) { *out_kind = k; return 1; }
    if (streq_ci(tmp, "clean-direct") && k == L7_PROFILE_CLEAN) { *out_kind = k; return 1; }
  }
  return 0;
}

int l7_profile_get_by_name(const char *name, l7_sim *sim) {
  l7_profile_kind k;
  if (!l7_profile_find_by_name(name, &k)) return 0;
  return l7_profile_get(k, sim);
}

/* ── Fingerprint ──────────────────────────────────────────────────────── */

void l7_fingerprint_init(l7_fingerprint *fp, const char *scope_hash) {
  if (!fp) return;
  memset(fp, 0, sizeof(*fp));
  if (scope_hash && scope_hash[0]) {
    snprintf(fp->scope_hash, sizeof(fp->scope_hash), "%s", scope_hash);
  } else {
    snprintf(fp->scope_hash, sizeof(fp->scope_hash), "*");
  }
}

int l7_fingerprint_is_empty(const l7_fingerprint *fp) {
  if (!fp) return 1;
  if (fp->scope_hash[0] == '\0') return 1;
  if (fp->total_probed == 0 && fp->total_blocked == 0 && fp->total_cut == 0 && !fp->quic_blocked) return 1;
  return 0;
}

void l7_fingerprint_from_counts(l7_fingerprint *fp,
                                const char *scope_hash,
                                uint64_t now_ms,
                                int is_wifi, int is_hotspot,
                                int quic_blocked, int cpe_guard_on,
                                long gateway_rtt_ms,
                                int total_probed, int total_blocked,
                                int total_cut,
                                int ech_block_suspected,
                                int ech_probe_ok,
                                const char *pack_name) {
  if (!fp) return;
  l7_fingerprint_init(fp, scope_hash);
  fp->captured_at_ms = now_ms;
  fp->is_wifi = is_wifi ? 1 : 0;
  fp->is_hotspot = is_hotspot ? 1 : 0;
  fp->quic_blocked = quic_blocked ? 1 : 0;
  fp->cpe_guard_on = cpe_guard_on ? 1 : 0;
  fp->gateway_rtt_ms = gateway_rtt_ms;
  fp->total_probed = total_probed < 0 ? 0 : (total_probed > 1000 ? 1000 : total_probed);
  fp->total_blocked = total_blocked < 0 ? 0 : (total_blocked > fp->total_probed ? fp->total_probed : total_blocked);
  fp->total_cut = total_cut < 0 ? 0 : (total_cut > fp->total_probed ? fp->total_probed : total_cut);
  fp->sni_block_rate = fp->total_probed > 0 ? (float)fp->total_blocked / (float)fp->total_probed : 0.0f;
  if (fp->sni_block_rate < 0) fp->sni_block_rate = 0;
  if (fp->sni_block_rate > 1) fp->sni_block_rate = 1;

  fp->ech_block_suspected = ech_block_suspected ? 1 : 0;
  fp->ech_probe_ok = ech_probe_ok ? 1 : 0;

  /* Heuristic: byte-cap present when >=2 distinct hosts cut at 14–36 KiB window.
   * The Kotlin builder passes total_cut as "hosts that hit [CUT] with stall16k";
   * here we only decide cap size. MCI pattern is 16 KiB; Irancell larger. */
  if (fp->total_cut >= 2) {
    fp->byte_cap_detected = 1;
    /* If hotspot and quic_blocked + cpe_guard_on, likely via MCI upstream → 16 KiB.
     * If only ECH suspected without SNI-heavy, likely Irancell → 32 KiB. */
    if (ech_block_suspected && fp->sni_block_rate < 0.3f) {
      fp->byte_cap_bytes = 32768;
    } else {
      fp->byte_cap_bytes = 16384;
    }
    fp->byte_cap_confidence = fp->total_probed > 0 ? (float)fp->total_cut / (float)fp->total_probed : 0.0f;
    if (fp->byte_cap_confidence < 0) fp->byte_cap_confidence = 0;
    if (fp->byte_cap_confidence > 1) fp->byte_cap_confidence = 1;
  } else if (fp->total_cut == 1 && fp->total_probed > 0 && fp->sni_block_rate >= 0.5f) {
    /* Single cut but heavy SNI blocking — suggest but low confidence */
    fp->byte_cap_detected = 1;
    fp->byte_cap_bytes = 16384;
    fp->byte_cap_confidence = (float)fp->total_cut / (float)fp->total_probed; /* e.g. 1/5=0.2 */
  } else {
    fp->byte_cap_detected = 0;
    fp->byte_cap_bytes = 0;
    fp->byte_cap_confidence = 0.0f;
  }

  if (pack_name && pack_name[0]) snprintf(fp->pack_name, sizeof(fp->pack_name), "%s", pack_name);
  fp->win_n = 0;
}

int l7_load_fingerprint(l7_sim *sim, const l7_fingerprint *fp) {
  if (!sim || !fp) return 0;
  l7_reset(sim);
  if (l7_fingerprint_is_empty(fp)) return 0;

  int added = 0;
  /* SNI blocks: translate block rate into representative rules.
   * 0.4+ on mobile → youtube/googlevideo family; 0.2+ → telegram. */
  if (fp->sni_block_rate >= 0.4f) {
    if (l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".youtube.com", 0)) added++;
    if (l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".googlevideo.com", 0)) added++;
    if (l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".instagram.com", 0)) added++;
  } else if (fp->sni_block_rate >= 0.2f) {
    if (l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".telegram.org", 0)) added++;
    if (l7_add_rule(sim, L7_RULE_SNI_BLOCK, ".t.me", 0)) added++;
  }

  if (fp->ech_block_suspected) {
    if (l7_add_rule(sim, L7_RULE_ECH_BLOCK, "", 0)) added++;
  }

  if (fp->byte_cap_detected && fp->byte_cap_bytes > 0) {
    /* Even low confidence is added — caller checks confidence before FAIL.
     * A cap of 0 is never added (means "no cap"). */
    if (l7_add_rule(sim, L7_RULE_BYTE_CAP, "", fp->byte_cap_bytes)) added++;
  }

  /* QUIC blocked is not a TCP L7 rule; documented as observation only.
   * The sim models TCP DPI — quicpol handles UDP/443 separately. */

  return added;
}

void l7_fingerprint_from_profile(l7_fingerprint *fp, l7_profile_kind kind,
                                 const char *scope_hash, uint64_t now_ms) {
  if (!fp) return;
  l7_sim sim;
  if (!l7_profile_get(kind, &sim)) {
    l7_fingerprint_init(fp, scope_hash);
    fp->captured_at_ms = now_ms;
    return;
  }
  /* Derive representative counts from profile rules */
  int has_youtube = 0, has_ech = 0, has_cap = 0;
  uint32_t cap = 0;
  for (int i = 0; i < sim.rule_count; i++) {
    if (sim.rules[i].kind == L7_RULE_SNI_BLOCK) {
      if (strstr(sim.rules[i].host, "youtube")) has_youtube = 1;
    }
    if (sim.rules[i].kind == L7_RULE_ECH_BLOCK) has_ech = 1;
    if (sim.rules[i].kind == L7_RULE_BYTE_CAP) { has_cap = 1; cap = sim.rules[i].cap; }
  }
  int is_wifi = (kind == L7_PROFILE_TCI || kind == L7_PROFILE_MOKHABERAT) ? 1 : 0;
  int is_hotspot = (kind == L7_PROFILE_HOTSPOT) ? 1 : 0;
  int quic_b = (kind == L7_PROFILE_MCI) ? 1 : 0;
  int tot_probed = 5;
  int tot_blocked = has_youtube ? 3 : (has_cap ? 1 : 0);
  int tot_cut = has_cap ? 2 : 0;
  l7_fingerprint_from_counts(fp, scope_hash, now_ms,
                              is_wifi, is_hotspot,
                              quic_b, 0, 0,
                              tot_probed, tot_blocked, tot_cut,
                              has_ech, has_ech ? 0 : 1,
                              l7_profile_name(kind));
  if (has_cap) {
    fp->byte_cap_bytes = cap;
    fp->byte_cap_detected = 1;
    fp->byte_cap_confidence = (float)tot_cut / (float)tot_probed;
  }
}

int l7_fingerprint_merge(l7_fingerprint *out,
                         const l7_fingerprint *a,
                         const l7_fingerprint *b) {
  if (!out || !a || !b) return 0;
  if (strcmp(a->scope_hash, b->scope_hash) != 0) return 0;

  l7_fingerprint_init(out, a->scope_hash);
  out->captured_at_ms = a->captured_at_ms > b->captured_at_ms ? a->captured_at_ms : b->captured_at_ms;
  out->is_wifi = a->is_wifi || b->is_wifi;
  out->is_hotspot = a->is_hotspot || b->is_hotspot;
  out->quic_blocked = a->quic_blocked || b->quic_blocked;
  out->cpe_guard_on = a->cpe_guard_on || b->cpe_guard_on;
  out->gateway_rtt_ms = a->gateway_rtt_ms > b->gateway_rtt_ms ? a->gateway_rtt_ms : b->gateway_rtt_ms;

  out->total_probed = a->total_probed + b->total_probed;
  if (out->total_probed > 1000) out->total_probed = 1000;
  out->total_blocked = a->total_blocked + b->total_blocked;
  out->total_cut = a->total_cut + b->total_cut;

  if (out->total_probed > 0) {
    out->sni_block_rate = (float)out->total_blocked / (float)out->total_probed;
  }

  out->ech_block_suspected = a->ech_block_suspected || b->ech_block_suspected;
  out->ech_probe_ok = a->ech_probe_ok || b->ech_probe_ok;

  /* Merge byte-cap: if either detected, keep max bytes (heavier cap is more
   * restrictive and safer to test against), confidence weighted. */
  out->byte_cap_detected = a->byte_cap_detected || b->byte_cap_detected;
  if (out->byte_cap_detected) {
    if (a->byte_cap_bytes && b->byte_cap_bytes) {
      out->byte_cap_bytes = a->byte_cap_bytes > b->byte_cap_bytes ? a->byte_cap_bytes : b->byte_cap_bytes;
    } else {
      out->byte_cap_bytes = a->byte_cap_bytes ? a->byte_cap_bytes : b->byte_cap_bytes;
      if (!out->byte_cap_bytes) out->byte_cap_bytes = 16384;
    }
    int tot = out->total_probed ? out->total_probed : 1;
    out->byte_cap_confidence = (float)out->total_cut / (float)tot;
  }

  /* Merge win distribution (sum) */
  out->win_n = 0;
  for (int i = 0; i < a->win_n && out->win_n < L7_FP_MAX_WINS; i++) {
    int found = -1;
    for (int j = 0; j < out->win_n; j++) if (strcmp(out->win_names[j], a->win_names[i]) == 0) found = j;
    if (found >= 0) out->win_counts[found] += a->win_counts[i];
    else {
      snprintf(out->win_names[out->win_n], sizeof(out->win_names[out->win_n]), "%s", a->win_names[i]);
      out->win_counts[out->win_n] = a->win_counts[i];
      out->win_n++;
    }
  }
  for (int i = 0; i < b->win_n && out->win_n < L7_FP_MAX_WINS; i++) {
    int found = -1;
    for (int j = 0; j < out->win_n; j++) if (strcmp(out->win_names[j], b->win_names[i]) == 0) found = j;
    if (found >= 0) out->win_counts[found] += b->win_counts[i];
    else if (out->win_n < L7_FP_MAX_WINS) {
      snprintf(out->win_names[out->win_n], sizeof(out->win_names[out->win_n]), "%s", b->win_names[i]);
      out->win_counts[out->win_n] = b->win_counts[i];
      out->win_n++;
    }
  }

  if (a->pack_name[0]) snprintf(out->pack_name, sizeof(out->pack_name), "%s", a->pack_name);
  else if (b->pack_name[0]) snprintf(out->pack_name, sizeof(out->pack_name), "%s", b->pack_name);
  return 1;
}

void l7_fingerprint_format(const l7_fingerprint *fp, char *buf, size_t cap) {
  if (!buf || cap == 0) return;
  if (!fp || l7_fingerprint_is_empty(fp)) { snprintf(buf, cap, "fp: empty"); return; }
  /* scope prefix only (4 hex chars) — no full hash, never an IP */
  char prefix[8] = {0};
  if (fp->scope_hash[0] == '*') snprintf(prefix, sizeof(prefix), "*");
  else { snprintf(prefix, sizeof(prefix), "%.4s", fp->scope_hash); }
  snprintf(buf, cap,
           "fp scope=%s wifi=%d hotspot=%d quic_blocked=%d sni_rate=%.2f cut=%d/%d cap=%u conf=%.2f ech_sus=%d pack=%s",
           prefix,
           fp->is_wifi, fp->is_hotspot, fp->quic_blocked,
           fp->sni_block_rate,
           fp->total_cut, fp->total_probed,
           fp->byte_cap_bytes, fp->byte_cap_confidence,
           fp->ech_block_suspected,
           fp->pack_name[0] ? fp->pack_name : "-");
}

l7_profile_kind l7_fingerprint_closest_profile(const l7_fingerprint *fp) {
  if (!fp || l7_fingerprint_is_empty(fp)) return L7_PROFILE_CLEAN;
  /* Explicit clean: nothing blocked/cut/quic */
  if (fp->sni_block_rate == 0.0f && !fp->byte_cap_detected && !fp->quic_blocked && !fp->ech_block_suspected && !fp->is_hotspot) return L7_PROFILE_CLEAN;
  if (fp->is_hotspot && fp->byte_cap_bytes == 16384) return L7_PROFILE_HOTSPOT;
  if (fp->sni_block_rate >= 0.4f && fp->byte_cap_bytes == 16384 && fp->quic_blocked) return L7_PROFILE_MCI;
  if (fp->ech_block_suspected && fp->byte_cap_bytes == 32768) return L7_PROFILE_IRANCELL;
  if (fp->sni_block_rate >= 0.2f && fp->sni_block_rate < 0.4f && !fp->byte_cap_detected) return L7_PROFILE_TCI;
  if (fp->sni_block_rate < 0.2f && !fp->byte_cap_detected) return L7_PROFILE_MOKHABERAT;
  if (fp->byte_cap_detected && fp->byte_cap_bytes == 16384) return L7_PROFILE_MCI;
  return L7_PROFILE_CLEAN;
}
