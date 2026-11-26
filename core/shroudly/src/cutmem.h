#ifndef SHROUDLY_CUTMEM_H
#define SHROUDLY_CUTMEM_H

#include <stdint.h>

/* ── what the last couple of minutes said about a host ─────────────────────
 * A filter that cuts a transfer does it to every connection to that host, and
 * the same host is retried by the browser several times a minute. Two things
 * the engine has to remember for a short while, and neither belongs in the
 * connection that saw it:
 *
 *   cutmem_*   — the host was cut, how many times in a row, and whether
 *                another technique is worth trying at all (BUG-2026-059);
 *   cutmem_once — this host's line was already written a moment ago, so the
 *                reader of the log sees one line per host per window and not
 *                four identical ones from four racing connections.
 *
 * Kept out of engine.c, which opens sockets and cannot be unit-tested, so the
 * arithmetic of "how long ago", "how many in a row" and "which entry to
 * recycle" is exercised by core/test/test_shroudly.c. No clock, no lock: the
 * caller passes `now` and holds whatever lock it uses.
 */
#define CUTMEM_SLOTS    64
#define CUTMEM_HOST_MAX 256

typedef struct {
  char     host[CUTMEM_HOST_MAX];
  uint64_t t;            /* when it was last cut (or last told), ms */
  uint64_t quiet_until;  /* 0, or no new technique for it until then */
  int      hits;         /* cuts in a row, as far as they were in a row */
} cutmem_slot;

/* Record one cut for `host` at `now`. A cut less than `recent_ms` after the
 * previous one is the next in a row, anything later starts the count over.
 * With `quiet_hits` (>= 1) of them in a row the host is held: no other
 * technique is tried for it until `now + quiet_ms`. Returns how many cuts the
 * row holds (1 for the first). Anything unusable — no table, no name —
 * changes nothing and returns 0. */
int  cutmem_hit(cutmem_slot *t, int n, const char *host, uint64_t now,
                uint64_t recent_ms, int quiet_hits, uint64_t quiet_ms);

/* The host was cut less than `recent_ms` ago: what is happening to it now is
 * a cut, not a success, whatever a handshake says. */
int  cutmem_recent(const cutmem_slot *t, int n, const char *host, uint64_t now,
                   uint64_t recent_ms);

/* The host is held (see cutmem_hit): another technique cannot fix it. */
int  cutmem_quiet(const cutmem_slot *t, int n, const char *host, uint64_t now);

/* The host answered a request: forget its cuts, and the hold with them. */
void cutmem_clear(cutmem_slot *t, int n, const char *host);

/* 1 the first time `host` is seen within `window_ms`, 0 when it was already
 * seen more recently than that — and the table is stamped either way. */
int  cutmem_once(cutmem_slot *t, int n, const char *host, uint64_t now, uint64_t window_ms);

#endif
