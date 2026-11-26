/*
 * When to drop UDP/443. See quicpol.h for the rules and why they are shaped
 * this way; docs/08 §25 for the measurements. Mechanism only: no clock, no
 * sockets, no locks.
 */
#include "quicpol.h"
#include "learnmem.h"   /* learnmem_scope(): one normalisation for scope tokens */

#include <string.h>

static int addr_len(int fam) { return fam == 6 ? 16 : 4; }

static int dest_matches(const qp_dest *d, int fam, const uint8_t addr[16]) {
  return d->used && d->fam == fam && memcmp(d->addr, addr, (size_t)addr_len(fam)) == 0;
}

void quicpol_reset(quicpol *qp) {
  if (qp) memset(qp, 0, sizeof(*qp));
}

/* The live scope entry for `sc`, or -1; an expired one is let go. */
static int scope_live(quicpol *qp, const char *sc, uint64_t now) {
  for (int i = 0; i < QP_SCOPE_SLOTS; i++) {
    if (!qp->scope[i].used || strcmp(qp->scope[i].scope, sc) != 0) continue;
    if (qp->scope[i].dead_until_ms > now) return i;
    /* Not (or no longer) dead: it may still be counting destinations. */
    return i;
  }
  return -1;
}

static int scope_slot(quicpol *qp, const char *sc, uint64_t now) {
  int i = scope_live(qp, sc, now);
  if (i >= 0) return i;
  for (int k = 0; k < QP_SCOPE_SLOTS; k++)
    if (!qp->scope[k].used) {
      i = k;
      break;
    }
  if (i < 0) {  /* full: the one dead longest / counting longest */
    i = 0;
    for (int k = 1; k < QP_SCOPE_SLOTS; k++)
      if (qp->scope[k].dead_until_ms < qp->scope[i].dead_until_ms) i = k;
  }
  memset(&qp->scope[i], 0, sizeof(qp->scope[i]));
  learnmem_scope(sc, qp->scope[i].scope, sizeof(qp->scope[i].scope));
  qp->scope[i].used = 1;
  qp->scope[i].window_start_ms = now;
  return i;
}

static int scope_is_dead(const quicpol *qp, const char *sc, uint64_t now);

/* A destination was just judged dead: count it against its network. */
static void note_dead_dest(quicpol *qp, const char *sc, uint64_t now) {
  char norm[QP_SCOPE_MAX];
  learnmem_scope(sc, norm, sizeof(norm));
  int s = scope_slot(qp, norm, now);
  qp_scope *e = &qp->scope[s];
  if (e->window_start_ms == 0 || now < e->window_start_ms ||
      now - e->window_start_ms > QP_SCOPE_WINDOW_MS) {
    /* A new window: earlier dead destinations say nothing about now. */
    e->window_start_ms = now;
    e->dead_dests = 0;
  }
  e->dead_dests++;
  if (e->dead_dests >= QP_SCOPE_DESTS) e->dead_until_ms = now + QP_SCOPE_TTL_MS;
}

int quicpol_should_drop(quicpol *qp, const char *scope, int fam, const uint8_t addr[16],
                        uint64_t now) {
  if (!qp || !addr || (fam != 4 && fam != 6)) return 0;
  /* The whole network is judged: drop at once, without touching a counter.
   * This is the point of the scope — the detection is not paid per site. */
  if (scope_is_dead(qp, scope, now)) return 1;

  int slot = -1, free_slot = -1, oldest = 0;
  for (int i = 0; i < QP_SLOTS; i++) {
    if (!qp->dest[i].used) {
      if (free_slot < 0) free_slot = i;
      continue;
    }
    if (dest_matches(&qp->dest[i], fam, addr)) {
      slot = i;
      break;
    }
    if (qp->dest[i].first_ms < qp->dest[oldest].first_ms || !qp->dest[oldest].used) oldest = i;
  }
  if (slot < 0) {
    slot = free_slot >= 0 ? free_slot : oldest;
    memset(&qp->dest[slot], 0, sizeof(qp->dest[slot]));
    qp->dest[slot].used = 1;
    qp->dest[slot].fam = fam;
    memcpy(qp->dest[slot].addr, addr, (size_t)addr_len(fam));
    qp->dest[slot].first_ms = now;
  }
  qp_dest *d = &qp->dest[slot];
  if (d->dead_until_ms > now) return 1;
  if (d->dead_until_ms != 0) {
    /* The last judgement expired: give the destination a fresh chance. */
    d->dead_until_ms = 0;
    d->out_pkts = 0;
    d->in_pkts = 0;
    d->first_ms = now;
  }
  d->out_pkts++;
  if (d->in_pkts == 0 && d->out_pkts >= QP_MIN_PKTS && now >= d->first_ms &&
      now - d->first_ms >= QP_MIN_MS) {
    d->dead_until_ms = now + QP_DEAD_TTL_MS;
    note_dead_dest(qp, scope, now);
    return 1;
  }
  return 0;
}

void quicpol_note_inbound(quicpol *qp, int fam, const uint8_t addr[16], uint64_t now) {
  if (!qp || !addr || (fam != 4 && fam != 6)) return;
  for (int i = 0; i < QP_SLOTS; i++) {
    if (!dest_matches(&qp->dest[i], fam, addr)) continue;
    /* The destination answered, so the observation starts again: without this
     * a server that said something once and then went silent could never be
     * judged, because "no reply" would have been false forever. */
    qp->dest[i].in_pkts = 0;
    qp->dest[i].out_pkts = 0;
    qp->dest[i].dead_until_ms = 0;
    qp->dest[i].first_ms = now;
    break;
  }
  /* A packet coming back is proof the path carries QUIC, so a *network* that
   * was judged dead was judged wrong. Only the scope marks are cleared: a
   * destination's own judgement is about that server and is left alone, and a
   * scope was never allowed to write one (the fast path returns before the
   * counters), so nothing here can be attributed to the wrong cause. */
  for (int i = 0; i < QP_SCOPE_SLOTS; i++) {
    if (!qp->scope[i].used) continue;
    qp->scope[i].dead_until_ms = 0;
    qp->scope[i].dead_dests = 0;
    qp->scope[i].window_start_ms = now;
  }
}

static int scope_is_dead(const quicpol *qp, const char *sc, uint64_t now) {
  char norm[QP_SCOPE_MAX];
  learnmem_scope(sc, norm, sizeof(norm));
  for (int i = 0; i < QP_SCOPE_SLOTS; i++)
    if (qp->scope[i].used && qp->scope[i].dead_until_ms > now &&
        strcmp(qp->scope[i].scope, norm) == 0)
      return 1;
  return 0;
}

int quicpol_scope_dead(const quicpol *qp, const char *scope, uint64_t now) {
  return qp ? scope_is_dead(qp, scope, now) : 0;
}

int quicpol_dead_dests(const quicpol *qp, uint64_t now) {
  int n = 0;
  if (!qp) return 0;
  for (int i = 0; i < QP_SLOTS; i++)
    if (qp->dest[i].used && qp->dest[i].dead_until_ms > now) n++;
  return n;
}
