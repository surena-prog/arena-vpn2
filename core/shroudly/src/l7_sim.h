#ifndef SHROUDLY_L7_SIM_H
#define SHROUDLY_L7_SIM_H

#include <stdint.h>

/* ── L7 DPI simulator (`FIX-29`) ────────────────────────────────────────────
 * An unprivileged VpnService socket cannot decide what a real middlebox does,
 * and a phone on a censored network cannot repeat an experiment. This module
 * is the opposite: a tiny, deterministic middlebox that runs in the host
 * harness (no sockets, no locks, clock is a parameter) and answers one
 * question at a time:
 *
 *   given this handshake / this many downstream bytes / this segmentation,
 *   would a DPI described by these rules have cut the transfer?
 *
 * Rules are small, enumerable, and cover the behaviours seen in the field:
 *   - SNI block (exact host or suffix like ".youtube.com")
 *   - ECH flag block
 *   - byte-cap cut (after N downstream bytes, e.g. 16 KiB — BUG-2026-059)
 *   - downstream segmentation awareness (L7 open question, §28.5)
 *
 * Nothing here touches TLS records: downstream segmentation splits the
 * server→client TCP stream into smaller TCP segments without re-framing TLS,
 * exactly as the question in docs/08 §28.5 asks. A DPI that counts bytes
 * is not defeated by it; a DPI that counts packets might be. The simulator
 * models both so the answer is observable.
 */

#define L7_MAX_RULES   16
#define L7_HOST_MAX   256
#define L7_MAX_SEG     8192   /* segments counted, not emitted */

typedef enum {
  L7_RULE_SNI_BLOCK = 0,   /* drop handshake if host matches */
  L7_RULE_ECH_BLOCK,       /* drop if ClientHello carries ECH (0xfe0d) */
  L7_RULE_BYTE_CAP,        /* cut transfer after cap_bytes downstream */
  L7_RULE_SEG_CAP          /* cut after cap_segments downstream segments */
} l7_rule_kind;

typedef struct {
  l7_rule_kind kind;
  char         host[L7_HOST_MAX];  /* "" = any host; ".example.com"=suffix */
  uint32_t     cap;                /* bytes or segments, depending on kind */
  int          enabled;
} l7_rule;

typedef struct {
  l7_rule  rules[L7_MAX_RULES];
  int      rule_count;
  /* downstream segmentation (server→client) — pure TCP, not TLS re-framing */
  int      seg_enabled;
  uint32_t seg_size;               /* e.g. 1024 for 1 KiB segments */
} l7_sim;

/* Lifecycle */
void l7_reset(l7_sim *sim);
int  l7_add_rule(l7_sim *sim, l7_rule_kind kind, const char *host, uint32_t cap);
/* Segmentation config: 0/0 disables, e.g. 1/1024 = 1 KiB downstream segments */
void l7_set_segmentation(l7_sim *sim, int enabled, uint32_t seg_size);

/* Queries — 1 = would block/cut, 0 = would pass */
int  l7_should_block_handshake(const l7_sim *sim, const char *host, int has_ech);
int  l7_should_cut_transfer(const l7_sim *sim, const char *host, uint32_t downstream_bytes);
int  l7_should_cut_segmented(const l7_sim *sim, const char *host, uint32_t downstream_bytes);

/* Helpers for tests */
int  l7_rule_count(const l7_sim *sim);
int  l7_segment_count(const l7_sim *sim, uint32_t bytes);
int  l7_host_matches(const char *pattern, const char *host);

#endif /* SHROUDLY_L7_SIM_H */
