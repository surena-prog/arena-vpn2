/*
 * Per-network learned strategy memory. See learnmem.h for the contract and
 * docs/08 §21 for why it exists; this file is the mechanism only.
 *
 * Nothing here reads a clock, opens a socket or takes a lock: every entry point
 * is a function of its arguments, which is what lets the whole policy — scope
 * fallback, host-before-site, staleness, expiry, eviction — be asserted in the
 * host-side test harness instead of on a device.
 */
#include "learnmem.h"

#include <ctype.h>
#include <string.h>

static void copy_str(char *dst, size_t cap, const char *src) {
  size_t n = strlen(src);
  if (n >= cap) n = cap - 1;
  memcpy(dst, src, n);
  dst[n] = 0;
}

static void set_global(char *out, size_t cap) {
  copy_str(out, cap, LM_SCOPE_GLOBAL);
}

void learnmem_scope(const char *in, char *out, size_t cap) {
  if (!out || cap == 0) return;
  if (!in || !in[0] || (in[0] == '*' && !in[1])) {
    set_global(out, cap);
    return;
  }
  size_t n = strlen(in);
  /* A token that will not fit, or is not hex, is not a network: treat it as
   * unknown rather than truncating it into a namespace of its own. */
  if (n > LM_SCOPE_HEX || n >= LM_SCOPE_MAX || n >= cap) {
    set_global(out, cap);
    return;
  }
  for (size_t i = 0; i < n; i++)
    if (!isxdigit((unsigned char)in[i])) {
      set_global(out, cap);
      return;
    }
  for (size_t i = 0; i < n; i++) out[i] = (char)tolower((unsigned char)in[i]);
  out[n] = 0;
}

void learnmem_init(learnmem *lm) {
  if (!lm) return;
  memset(lm, 0, sizeof(*lm));
}

/* ── tables ────────────────────────────────────────────────────────────── */

static int hs_find(const learnmem *lm, const char *sc, const char *h) {
  for (int i = 0; i < LM_HS_SIZE; i++)
    if (lm->hs[i].used && strcmp(lm->hs[i].scope, sc) == 0 && strcmp(lm->hs[i].host, h) == 0)
      return i;
  return -1;
}

static int rs_find(const learnmem *lm, const char *sc, const char *h) {
  for (int i = 0; i < LM_RS_SIZE; i++)
    if (lm->rs[i].used && strcmp(lm->rs[i].scope, sc) == 0 && strcmp(lm->rs[i].host, h) == 0)
      return i;
  return -1;
}

/* The entry's own slot, else a free one, else the one left alone longest. */
static void hs_store(learnmem *lm, const char *sc, const char *h, int preset, uint64_t now) {
  int slot = hs_find(lm, sc, h);
  uint64_t oldest = UINT64_MAX;
  if (slot < 0) {
    for (int i = 0; i < LM_HS_SIZE; i++) {
      if (!lm->hs[i].used) {
        slot = i;
        break;
      }
      if (lm->hs[i].t < oldest) {
        oldest = lm->hs[i].t;
        slot = i;
      }
    }
  }
  if (slot < 0) slot = 0;
  memset(&lm->hs[slot], 0, sizeof(lm->hs[slot]));
  copy_str(lm->hs[slot].scope, LM_SCOPE_MAX, sc);
  copy_str(lm->hs[slot].host, LM_HOST_MAX, h);
  lm->hs[slot].preset = preset;
  lm->hs[slot].t = now;
  lm->hs[slot].used = 1;
}

static void rs_store(learnmem *lm, const char *sc, const char *h, const char *site, int next,
                     uint64_t now) {
  int slot = rs_find(lm, sc, h);
  uint64_t oldest = UINT64_MAX;
  if (slot < 0) {
    for (int i = 0; i < LM_RS_SIZE; i++) {
      if (!lm->rs[i].used) {
        slot = i;
        break;
      }
      if (lm->rs[i].t < oldest) {
        oldest = lm->rs[i].t;
        slot = i;
      }
    }
  }
  if (slot < 0) slot = 0;
  memset(&lm->rs[slot], 0, sizeof(lm->rs[slot]));
  copy_str(lm->rs[slot].scope, LM_SCOPE_MAX, sc);
  copy_str(lm->rs[slot].host, LM_HOST_MAX, h);
  if (site && site[0]) copy_str(lm->rs[slot].site, LM_HOST_MAX, site);
  lm->rs[slot].next = next;
  lm->rs[slot].t = now;
  lm->rs[slot].used = 1;
}

/* The live resume entry for (sc,h), or -1; an expired one is let go. */
static int rs_live(learnmem *lm, const char *sc, const char *h, uint64_t now) {
  int i = rs_find(lm, sc, h);
  if (i < 0) return -1;
  if (now >= lm->rs[i].t && now - lm->rs[i].t < LM_RESUME_TTL_MS) return i;
  lm->rs[i].used = 0;
  return -1;
}

/* Scope policy (b): the connection's own network, then the unscoped entries. */
static int rs_lookup(learnmem *lm, const char *sc, const char *h, uint64_t now) {
  int i = rs_live(lm, sc, h, now);
  if (i < 0 && strcmp(sc, LM_SCOPE_GLOBAL) != 0) i = rs_live(lm, LM_SCOPE_GLOBAL, h, now);
  return i;
}

/* A name's entry in the connection's own scope first, then the unscoped one. */
static int hs_find_scoped(const learnmem *lm, const char *sc, const char *key) {
  int i = hs_find(lm, sc, key);
  if (i < 0 && strcmp(sc, LM_SCOPE_GLOBAL) != 0) i = hs_find(lm, LM_SCOPE_GLOBAL, key);
  return i;
}

/* Scope-major, then the name before its site. Returns the slot or -1. */
static int hs_lookup(const learnmem *lm, const char *sc, const char *host, const char *site,
                     int *inherited) {
  if (inherited) *inherited = 0;
  for (int s = 0; s < 2; s++) {
    const char *scope = s == 0 ? sc : LM_SCOPE_GLOBAL;
    if (s == 1 && strcmp(sc, LM_SCOPE_GLOBAL) == 0) break;
    for (int pass = 0; pass < 2; pass++) {
      const char *key;
      if (pass == 0) {
        key = host;
      } else {
        key = (site && site[0] && strcmp(site, host) != 0) ? site : NULL;
      }
      if (!key) continue;
      int i = hs_find(lm, scope, key);
      if (i < 0) continue;
      if (inherited) *inherited = pass;
      return i;
    }
  }
  return -1;
}

/* ── entry points ──────────────────────────────────────────────────────── */

void learnmem_learn(learnmem *lm, const char *scope, const char *host, const char *site, int preset,
                    uint64_t now) {
  char sc[LM_SCOPE_MAX];
  if (!lm || !host || !host[0]) return;
  learnmem_scope(scope, sc, sizeof(sc));
  hs_store(lm, sc, host, preset, now);
  if (site && site[0] && strcmp(site, host) != 0) hs_store(lm, sc, site, preset, now);
  for (int i = 0; i < LM_RS_SIZE; i++) {
    if (!lm->rs[i].used || strcmp(lm->rs[i].scope, sc)) continue;
    if (strcmp(lm->rs[i].host, host) == 0) {
      lm->rs[i].used = 0;
      continue;
    }
    if (site && site[0] && lm->rs[i].site[0] && strcmp(lm->rs[i].site, site) == 0)
      lm->rs[i].used = 0;
  }
}

void learnmem_unlearn(learnmem *lm, const char *scope, const char *host, const char *site,
                      int inherited) {
  char sc[LM_SCOPE_MAX];
  if (!lm || !host || !host[0]) return;
  learnmem_scope(scope, sc, sizeof(sc));
  /* Forget the layer the caller says failed — the site's entry when the
   * technique was inherited, the host's own otherwise — in whichever scope
   * supplied it, so what is dropped is what the ladder actually tried. */
  const char *key = host;
  if (inherited) {
    if (!site || !site[0] || strcmp(site, host) == 0) return;  /* no site to forget */
    key = site;
  }
  int slot = hs_find_scoped(lm, sc, key);
  if (slot >= 0) lm->hs[slot].used = 0;
}

int learnmem_recall(const learnmem *lm, const char *scope, const char *host, const char *site,
                    uint64_t now, int *inherited, int *stale) {
  char sc[LM_SCOPE_MAX];
  if (inherited) *inherited = 0;
  if (stale) *stale = 0;
  if (!lm || !host || !host[0]) return -1;
  learnmem_scope(scope, sc, sizeof(sc));
  int inh = 0;
  int slot = hs_lookup(lm, sc, host, site, &inh);
  if (slot < 0) return -1;
  if (inherited) *inherited = inh;
  if (stale) *stale = now >= lm->hs[slot].t && now - lm->hs[slot].t >= LM_VERIFY_MS;
  return lm->hs[slot].preset;
}

void learnmem_note_resume(learnmem *lm, const char *scope, const char *host, const char *site,
                          int next, uint64_t now) {
  char sc[LM_SCOPE_MAX];
  if (!lm || !host || !host[0]) return;
  learnmem_scope(scope, sc, sizeof(sc));
  rs_store(lm, sc, host, site, next, now);
}

void learnmem_drop_resume(learnmem *lm, const char *host) {
  if (!lm || !host) return;
  for (int i = 0; i < LM_RS_SIZE; i++)
    if (lm->rs[i].used && strcmp(lm->rs[i].host, host) == 0) lm->rs[i].used = 0;
}

void learnmem_drop_resume_scoped(learnmem *lm, const char *scope, const char *host) {
  char sc[LM_SCOPE_MAX];
  if (!lm || !host) return;
  learnmem_scope(scope, sc, sizeof(sc));
  for (int i = 0; i < LM_RS_SIZE; i++)
    if (lm->rs[i].used && !strcmp(lm->rs[i].scope, sc) && !strcmp(lm->rs[i].host, host))
      lm->rs[i].used = 0;
}

void learnmem_open(learnmem *lm, const char *scope, const char *host, const char *site, int resume,
                   uint64_t now, int *from, int *learned, int *inherited, int *stale,
                   int *site_from) {
  char sc[LM_SCOPE_MAX];
  if (from) *from = -1;
  if (learned) *learned = -1;
  if (inherited) *inherited = 0;
  if (stale) *stale = 0;
  if (site_from) *site_from = 0;
  if (!lm || !host || !host[0]) return;
  learnmem_scope(scope, sc, sizeof(sc));

  /* Its own resume point first: that means the last ladder, technique included,
   * came to nothing. */
  int r = resume ? rs_lookup(lm, sc, host, now) : -1;
  if (r >= 0) {
    if (from) *from = lm->rs[r].next;
    return;
  }
  int inh = 0, st = 0;
  int preset = learnmem_recall(lm, sc, host, site, now, &inh, &st);
  if (preset >= 0) {
    if (learned) *learned = preset;
    if (inherited) *inherited = inh;
    if (stale) *stale = st;
    return;
  }
  /* Nothing of its own and nothing learned: carry on where the site's last name
   * left off, so a site of many names spreads its techniques across them. */
  if (resume && site && site[0] && strcmp(site, host) != 0) {
    r = rs_lookup(lm, sc, site, now);
    if (r >= 0) {
      if (from) *from = lm->rs[r].next;
      if (site_from) *site_from = 1;
    }
  }
}

int learnmem_count(const learnmem *lm) {
  int n = 0;
  if (!lm) return 0;
  for (int i = 0; i < LM_HS_SIZE; i++)
    if (lm->hs[i].used) n++;
  return n;
}

int learnmem_resume_count(const learnmem *lm, uint64_t now) {
  int n = 0;
  if (!lm) return 0;
  for (int i = 0; i < LM_RS_SIZE; i++)
    if (lm->rs[i].used && now >= lm->rs[i].t && now - lm->rs[i].t < LM_RESUME_TTL_MS) n++;
  return n;
}
