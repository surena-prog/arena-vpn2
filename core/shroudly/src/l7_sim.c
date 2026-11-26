#include "l7_sim.h"

#include <string.h>
#include <strings.h> /* strcasecmp */
#include <ctype.h>
#include <stdio.h>

/* case-insensitive host match: "" = any, "example.com"=exact, ".example.com"=suffix */
int l7_host_matches(const char *pattern, const char *host) {
  if (!host || !host[0]) return 0;
  if (!pattern || !pattern[0]) return 1;
  size_t plen = strlen(pattern);
  size_t hlen = strlen(host);
  if (pattern[0] == '.') {
    /* ".youtube.com" must match "m.youtube.com" and bare "youtube.com" */
    if (strcasecmp(pattern + 1, host) == 0) return 1;
    if (hlen < plen) return 0;
    const char *tail = host + hlen - plen;
    if (strcasecmp(tail, pattern) != 0) return 0;
    return 1;
  }
  /* exact */
  return strcasecmp(pattern, host) == 0;
}

void l7_reset(l7_sim *sim) {
  if (!sim) return;
  memset(sim, 0, sizeof(*sim));
}

int l7_add_rule(l7_sim *sim, l7_rule_kind kind, const char *host, uint32_t cap) {
  if (!sim) return 0;
  if (sim->rule_count >= L7_MAX_RULES) return 0;
  l7_rule *r = &sim->rules[sim->rule_count++];
  r->kind = kind;
  r->enabled = 1;
  r->cap = cap;
  if (host) snprintf(r->host, sizeof(r->host), "%s", host);
  else r->host[0] = '\0';
  return 1;
}

void l7_set_segmentation(l7_sim *sim, int enabled, uint32_t seg_size) {
  if (!sim) return;
  sim->seg_enabled = enabled ? 1 : 0;
  if (seg_size == 0) sim->seg_size = 1024;
  else sim->seg_size = seg_size;
  if (sim->seg_size < 32) sim->seg_size = 32;
  if (sim->seg_size > 16384) sim->seg_size = 16384;
}

int l7_rule_count(const l7_sim *sim) {
  return sim ? sim->rule_count : 0;
}

int l7_segment_count(const l7_sim *sim, uint32_t bytes) {
  if (!sim || !sim->seg_enabled || sim->seg_size == 0) return 1;
  if (bytes == 0) return 0;
  uint32_t n = (bytes + sim->seg_size - 1) / sim->seg_size;
  if (n > (uint32_t)L7_MAX_SEG) n = L7_MAX_SEG;
  return (int)n;
}

int l7_should_block_handshake(const l7_sim *sim, const char *host, int has_ech) {
  if (!sim) return 0;
  for (int i = 0; i < sim->rule_count; i++) {
    const l7_rule *r = &sim->rules[i];
    if (!r->enabled) continue;
    if (r->kind == L7_RULE_SNI_BLOCK) {
      if (l7_host_matches(r->host, host)) return 1;
    } else if (r->kind == L7_RULE_ECH_BLOCK) {
      if (has_ech && l7_host_matches(r->host, host)) return 1;
    }
  }
  return 0;
}

int l7_should_cut_transfer(const l7_sim *sim, const char *host, uint32_t downstream_bytes) {
  if (!sim) return 0;
  for (int i = 0; i < sim->rule_count; i++) {
    const l7_rule *r = &sim->rules[i];
    if (!r->enabled) continue;
    if (r->kind == L7_RULE_BYTE_CAP) {
      if (!l7_host_matches(r->host, host)) continue;
      if (r->cap == 0) continue;
      if (downstream_bytes >= r->cap) return 1;
    }
  }
  return 0;
}

int l7_should_cut_segmented(const l7_sim *sim, const char *host, uint32_t downstream_bytes) {
  if (!sim) return 0;
  /* byte-cap still counts bytes, segmentation does not help naive DPI */
  if (l7_should_cut_transfer(sim, host, downstream_bytes)) return 1;
  /* segment-cap counts TCP segments after segmentation */
  int segs = l7_segment_count(sim, downstream_bytes);
  for (int i = 0; i < sim->rule_count; i++) {
    const l7_rule *r = &sim->rules[i];
    if (!r->enabled) continue;
    if (r->kind == L7_RULE_SEG_CAP) {
      if (!l7_host_matches(r->host, host)) continue;
      if (r->cap == 0) continue;
      if ((uint32_t)segs >= r->cap) return 1;
    }
  }
  return 0;
}
