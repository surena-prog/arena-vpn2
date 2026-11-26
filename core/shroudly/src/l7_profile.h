#ifndef SHROUDLY_L7_PROFILE_H
#define SHROUDLY_L7_PROFILE_H

#include "l7_sim.h"
#include <stddef.h>
#include <stdint.h>

/* ── Per-network L7 profile & DpiFingerprint bridge (`FIX-30`) ─────────────
 * The simulator answers "would this middlebox cut this transfer?" for one
 * synthetic rule-set. A phone on MCI is not the same middlebox as a phone on
 * Irancell, and reporting "BYTE_CAP 16384" without saying *where* hides that
 * difference. This header gives the simulator names for the networks the field
 * captures describe, and a way for a fingerprint learned on a real network to
 * become the rule-set the next test runs against.
 *
 * Two paths to a populated l7_sim — both pure, bounded, no I/O:
 *
 *   (a) Built-in profiles (MCI, Irancell, TCI, …) — 2–5 rules each, distilled
 *       from BlockCheck + cutmem + quicpol captures in docs/08 §28. They ship
 *       with the harness so every CI run already checks per-network behaviour:
 *         l7_profile_get(L7_PROFILE_MCI, &sim)  ->  SNI + BYTE_CAP + optional
 *       No host byte on the wire changes — only which synthetic middlebox the
 *       harness pretends to sit behind.
 *
 *   (b) Measured fingerprint (DpiFingerprint) — a compact, privacy-safe summary
 *       produced on the phone from data the app already has (BlockCheck wins,
 *       [CUT] hosts, [SENSE] verdict, quicpol scope-dead). One fingerprint is
 *       one network; many fingerprints for the same scopeHash are merged into
 *       a consensus. That consensus is fed back to the simulator:
 *         l7_load_fingerprint(&sim, &fp)        ->  rules from observation
 *
 * The Kotlin side (DpiFingerprint.kt) builds fp from engine events + Sense and
 * serialises it as JSON for the support report. This C side builds a sim from
 * fp so the same aggregate that a user sent becomes a deterministic CI fixture.
 * No IP, URL, or credential ever leaves the phone — only counts, verdicts,
 * and public-service domain *categories* (youtube/instagram/etc), which are not
 * user-identifying.
 *
 * Fingerprint ≠ law. It records what happened (effect), not which register the
 * operator toggled. To turn effect into rule the builder applies a narrow,
 * documented heuristic (e.g. "≥2 distinct hosts stalled at 14–36 KiB ⇒ BYTE_CAP
 * 16384, confidence = cutHosts / probedHosts") and stores confidence beside
 * cap. A CI fixture that claims a cap with confidence < 0.5 is flagged WARN
 * rather than FAIL — the test must not hallucinate a DPI from one noisy cut.
 */

#define L7_PROFILE_NAME_MAX  32
#define L7_PROFILE_DESC_MAX 128
#define L7_FP_SCOPE_MAX      24   /* same token learnmem/quicpol use: 16 hex or "*" */
#define L7_FP_MAX_HOSTS      64   /* hosts the builder looked at; stored as counts */
#define L7_FP_MAX_WINS       16   /* distinct strategy names that won */

/* ── Built-in profiles ──────────────────────────────────────────────────── */

/* One profile = one named rule-set distilled from a capture. The order is
 * stable so existing learned indices never move; new profiles append at end. */
typedef enum {
  L7_PROFILE_CLEAN = 0,   /* no DPI — control */
  L7_PROFILE_MCI,         /* MCI / Hamrah-e Aval — mobile, harshest */
  L7_PROFILE_IRANCELL,    /* Irancell — mobile, ECH-sensitive + throttling */
  L7_PROFILE_TCI,         /* TCI / Shatel fixed-line — SNI-focused */
  L7_PROFILE_MOKHABERAT,  /* Mokhaberat regional fixed — IP-heavy, light DPI */
  L7_PROFILE_HOTSPOT,     /* Phone hotspot (CGNAT, clamped MTU) */
  L7_PROFILE_COUNT        /* sentinel */
} l7_profile_kind;

/* Populate *sim with the profile's rules. 1 = found, 0 = unknown kind. */
int l7_profile_get(l7_profile_kind kind, l7_sim *sim);

/* Same via name ("mci", "irancell", … case-insensitive, leading '.'/trim OK). */
int l7_profile_get_by_name(const char *name, l7_sim *sim);
int l7_profile_find_by_name(const char *name, l7_profile_kind *out_kind);

/* Human-readable metadata (never NULL). */
const char *l7_profile_name(l7_profile_kind kind);
const char *l7_profile_desc(l7_profile_kind kind);
int         l7_profile_count(void);

/* ── Measured fingerprint ─────────────────────────────────────────────────
 * Mirrors com.arena.vpn.diagnostics.DpiFingerprint (field names match exactly
 * so JSON round-trips are 1-1). All fields are bounded and every string is
 * NUL-terminated; a fingerprint with scopeHash[0]==0 is "no observation".
 *
 * Privacy: scopeHash is the 16-hex network token (NEVER an IP/SSID/BSSID);
 * host names are public-service *categories* (e.g. "youtube", "telegram")
 * or omitted entirely — counts are enough for the heuristic.
 */

typedef struct {
  char     scope_hash[L7_FP_SCOPE_MAX];  /* 16 lowercase hex or "*" */
  uint64_t captured_at_ms;               /* wall time of observation */
  /* Sense layer */
  int      is_wifi;
  int      is_hotspot;
  int      quic_blocked;                 /* 0/1 from Sense quicVerdict */
  int      cpe_guard_on;
  long     gateway_rtt_ms;
  /* BlockCheck layer */
  int      total_probed;                 /* hosts BlockCheck tried */
  int      total_blocked;                /* hosts with ok==0 after ladder */
  int      total_cut;                    /* hosts with [CUT] (stall16k) */
  float    sni_block_rate;               /* blocked / probed, 0..1 */
  /* Transfer layer */
  int      byte_cap_detected;            /* heuristic says cap present */
  uint32_t byte_cap_bytes;               /* 16384, 32768, 0 = unknown */
  float    byte_cap_confidence;          /* 0..1, cutHosts/probed as proxy */
  /* ECH layer */
  int      ech_block_suspected;          /* ECH presets lost while SNI ones won */
  int      ech_probe_ok;                 /* at least one ECH-bearing Hello won */
  /* Strategy distribution */
  char     win_names[L7_FP_MAX_WINS][32]; /* strategy names e.g. "ech-tlsrec" */
  int      win_counts[L7_FP_MAX_WINS];
  int      win_n;
  /* Meta */
  char     pack_name[16];                /* GENERAL, STREAMING, etc */
} l7_fingerprint;

/* Lifecycle */
void l7_fingerprint_init(l7_fingerprint *fp, const char *scope_hash);
int  l7_fingerprint_is_empty(const l7_fingerprint *fp);

/* Derive a fingerprint from raw counters (no I/O, no alloc). The heuristic is
 * documented inline and deliberately narrow — it must not invent a DPI. */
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
                                const char *pack_name);

/* Build a sim from a fingerprint — clears sim first. Returns rule count added.
 * An empty fp yields a CLEAN sim (0 rules); low confidence (<0.5) adds the
 * rule but caller can check fp->byte_cap_confidence before treating as FAIL. */
int l7_load_fingerprint(l7_sim *sim, const l7_fingerprint *fp);

/* Convenience: straight from profile kind to fingerprint (for docs/tests). */
void l7_fingerprint_from_profile(l7_fingerprint *fp, l7_profile_kind kind,
                                 const char *scope_hash, uint64_t now_ms);

/* Aggregation: merge 2..N fingerprints for the *same* scopeHash into one
 * consensus. Order is irrelevant; counts are summed, rates averaged weighted
 * by probed, confidence recomputed. Returns 0 when scopes differ. */
int l7_fingerprint_merge(l7_fingerprint *out,
                         const l7_fingerprint *a,
                         const l7_fingerprint *b);

/* Human-readable one-liner for log/report without PII (scope prefix only). */
void l7_fingerprint_format(const l7_fingerprint *fp, char *buf, size_t cap);

/* Heuristic mapping: fingerprint -> closest built-in profile (or CLEAN).
 * Useful for UI hint "this network behaves like MCI". */
l7_profile_kind l7_fingerprint_closest_profile(const l7_fingerprint *fp);

#endif /* SHROUDLY_L7_PROFILE_H */
