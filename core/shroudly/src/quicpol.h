#ifndef SHROUDLY_QUICPOL_H
#define SHROUDLY_QUICPOL_H

#include <stdint.h>

/* ── when to drop UDP/443 (`L6`) ────────────────────────────────────────────
 * Shroudly never touches what a QUIC connection *says*: RFC 9001 authenticates
 * every packet after the first, so a middlebox on the path can only be fought
 * by choosing whether the packet goes out at all. Two choices exist here and
 * both are the user's, not this module's:
 *
 *   --drop-quic   drop UDP/443 outright, so every browser falls back to TCP;
 *   --smart-quic  drop it only for destinations that are not answering.
 *
 * The per-destination half of `--smart-quic` is old behaviour: count outbound
 * packets, and when a destination swallows several with nothing coming back,
 * treat QUIC as blackholed there for a while so the fallback happens at once
 * instead of after another timeout. That is fine for one page, and wasteful for
 * a network that blocks QUIC *everywhere*: each new destination pays the whole
 * detection again, five packets and 1.2 s, before the same conclusion.
 *
 * So the network is learned too. When three distinct destinations on the same
 * scope have been judged dead inside one window, the scope itself is marked
 * dead for a while and every later UDP/443 packet on it is dropped at once.
 * The mark is cleared by a single inbound UDP/443 packet, because that is
 * proof the path carries QUIC — a wrong guess then costs one packet, not a
 * session. Everything is opt-in through `--smart-quic`; with `--drop-quic`
 * none of this runs.
 *
 * As in learnmem.c: the clock is a parameter, there are no sockets, locks or
 * globals, so every rule here is asserted in the host-side test harness.
 */

#define QP_SLOTS          64   /* per-destination entries */
#define QP_SCOPE_SLOTS     8   /* networks remembered */
#define QP_DEAD_TTL_MS  (10 * 60 * 1000)  /* a destination stays dead this long */
#define QP_SCOPE_TTL_MS (15 * 60 * 1000)  /* ... and a network, once judged */
#define QP_MIN_PKTS        5   /* outbound packets before a destination is judged */
#define QP_MIN_MS       1200   /* ... and how long they must span */
#define QP_SCOPE_DESTS     3   /* distinct dead destinations before a network is */
#define QP_SCOPE_WINDOW_MS (10 * 60 * 1000)  /* ... inside this window */
#define QP_SCOPE_MAX      24   /* the same token learnmem uses */

typedef struct {
  int      used;
  int      fam;              /* 4 or 6: how many bytes of addr are meaningful */
  uint8_t  addr[16];
  uint64_t first_ms;
  uint64_t dead_until_ms;
  uint32_t out_pkts;
  uint32_t in_pkts;
} qp_dest;

typedef struct {
  int      used;
  char     scope[QP_SCOPE_MAX];
  int      dead_dests;
  uint64_t window_start_ms;
  uint64_t dead_until_ms;
} qp_scope;

typedef struct {
  qp_dest  dest[QP_SLOTS];
  qp_scope scope[QP_SCOPE_SLOTS];
} quicpol;

void quicpol_reset(quicpol *qp);

/* Count one outbound UDP/443 packet towards `addr` on `scope`, and answer
 * whether it should be dropped instead of sent. 1 = drop. */
int quicpol_should_drop(quicpol *qp, const char *scope, int fam, const uint8_t addr[16],
                        uint64_t now);

/* One inbound UDP/443 packet from `addr`: the path works, so nothing is dead. */
void quicpol_note_inbound(quicpol *qp, int fam, const uint8_t addr[16], uint64_t now);

/* Diagnostics for the tests: is this network currently judged QUIC-dead, and
 * how many destinations are dead right now. */
int quicpol_scope_dead(const quicpol *qp, const char *scope, uint64_t now);
int quicpol_dead_dests(const quicpol *qp, uint64_t now);

#endif /* SHROUDLY_QUICPOL_H */
