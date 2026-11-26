#include "cutmem.h"

#include <stdio.h>
#include <string.h>

/* How long ago `t` was. Another thread may have stored `t` after the caller
 * read the clock, which makes `t` the later of the two: that is no time at
 * all, not an unsigned wrap to half a billion years. */
static uint64_t age(uint64_t now, uint64_t t) { return t > now ? 0 : now - t; }

static int find_slot(const cutmem_slot *t, int n, const char *host) {
  for (int i = 0; i < n; i++)
    if (t[i].host[0] && strcmp(t[i].host, host) == 0) return i;
  return -1;
}

/* The slot for `host`, taken if it has none: the oldest entry goes, since its
 * history is the one least worth keeping. A blind overwrite would also hand a
 * new name the previous occupant's cut count. */
static int slot_for(cutmem_slot *t, int n, const char *host) {
  int slot = find_slot(t, n, host);
  if (slot >= 0) return slot;
  slot = 0;
  for (int i = 0; i < n; i++)
    if (t[i].t < t[slot].t) slot = i;
  memset(&t[slot], 0, sizeof(t[slot]));
  snprintf(t[slot].host, sizeof(t[slot].host), "%s", host);
  return slot;
}

int cutmem_hit(cutmem_slot *t, int n, const char *host, uint64_t now,
               uint64_t recent_ms, int quiet_hits, uint64_t quiet_ms) {
  if (!t || n <= 0 || !host || !host[0]) return 0;
  int i = slot_for(t, n, host);
  if (t[i].hits > 0 && age(now, t[i].t) < recent_ms) t[i].hits++;
  else t[i].hits = 1;
  t[i].t = now;
  if (quiet_hits > 0 && t[i].hits >= quiet_hits && quiet_ms > 0)
    t[i].quiet_until = now + quiet_ms;
  return t[i].hits;
}

int cutmem_recent(const cutmem_slot *t, int n, const char *host, uint64_t now,
                  uint64_t recent_ms) {
  if (!t || n <= 0 || !host || !host[0]) return 0;
  int i = find_slot(t, n, host);
  return i >= 0 && age(now, t[i].t) < recent_ms;
}

int cutmem_quiet(const cutmem_slot *t, int n, const char *host, uint64_t now) {
  if (!t || n <= 0 || !host || !host[0]) return 0;
  int i = find_slot(t, n, host);
  return i >= 0 && t[i].quiet_until > now;
}

void cutmem_clear(cutmem_slot *t, int n, const char *host) {
  if (!t || n <= 0 || !host || !host[0]) return;
  int i = find_slot(t, n, host);
  if (i >= 0) memset(&t[i], 0, sizeof(t[i]));
}

int cutmem_once(cutmem_slot *t, int n, const char *host, uint64_t now, uint64_t window_ms) {
  /* Nothing to key on: nothing has been said yet, so say it. */
  if (!t || n <= 0 || !host || !host[0]) return 1;
  int i = find_slot(t, n, host);
  int first = 1;
  if (i >= 0 && age(now, t[i].t) < window_ms) first = 0;
  if (i < 0) i = slot_for(t, n, host);
  t[i].t = now;
  t[i].hits = 1;   /* "seen", not "cut" */
  return first;
}
