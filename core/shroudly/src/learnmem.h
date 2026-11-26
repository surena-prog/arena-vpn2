#ifndef SHROUDLY_LEARNMEM_H
#define SHROUDLY_LEARNMEM_H

#include <stddef.h>
#include <stdint.h>

/* ── per-network learned strategy memory (`L4`) ────────────────────────────
 * What the engine remembers about a host, and until now had no way to keep
 * apart: a technique that worked there, and where a silent ladder left off.
 * Both were keyed by the host name alone, so a technique learned on one
 * operator was replayed on the next one — and on a network that drops a
 * blocked handshake without a word, every connection started by paying for a
 * technique that had won somewhere else (docs/08 §21).
 *
 * Three deliberate properties, all of them so this can be tested off-device:
 *
 *   - The clock is a parameter. Nothing here calls now_ms(); a test owns time.
 *   - There are no sockets, no locks and no globals: one `learnmem` value is
 *     one table, and the caller serialises access (the engine will hold the
 *     mutex it already holds around g_hs/g_rs).
 *   - Nothing here knows what a "site" is. The caller passes the site string it
 *     computes (engine.c's site_of()); NULL or a site equal to the host means
 *     "there is no site for this name". That keeps site_of() from being copied
 *     into a second place that could drift from the first.
 *
 * Scope is an opaque, normalised token for the network the connection left on:
 * `LM_SCOPE_HEX` (16) lowercase hex characters from the app (see
 * NetworkCacheStore in identifyPhysicalNetwork()), or `LM_SCOPE_GLOBAL` ("*")
 * for an unknown network. learnmem_scope() is the only way a token gets in: anything that is
 * not hex — or is too long — becomes "*", so a garbage token can never create a
 * private namespace that silently hides every entry behind it.
 *
 * Scope policy (chosen: "b", scope first, then global). A lookup asks the
 * connection's own network first and falls back to the unscoped entries, so a
 * network that has learned nothing behaves exactly as it does today instead of
 * starting cold. Within one scope the host's own entry beats its site's. Scope
 * beats specificity: a site entry learned *here* outranks a host entry learned
 * somewhere else, because only one of them is evidence from this network.
 */

#define LM_SCOPE_HEX     16   /* the token the app sends: 16 lowercase hex */
#define LM_SCOPE_MAX     24   /* room for it and its NUL */
#define LM_HOST_MAX      256
#define LM_HS_SIZE       512  /* learned techniques, as engine.c had */
#define LM_RS_SIZE       128  /* silent-search resume points, as engine.c had */
#define LM_VERIFY_MS     (30 * 60 * 1000)   /* a technique this old is re-checked */
#define LM_RESUME_TTL_MS (10 * 60 * 1000)   /* a resume point this old is forgotten */
#define LM_SCOPE_GLOBAL  "*"

typedef struct {
  int      used;
  char     scope[LM_SCOPE_MAX];
  char     host[LM_HOST_MAX];
  int      preset;
  uint64_t t;
} lm_learned;

typedef struct {
  int      used;
  char     scope[LM_SCOPE_MAX];
  char     host[LM_HOST_MAX];
  char     site[LM_HOST_MAX];  /* the site this name belonged to when it was
                                * stored, so a later success can drop every
                                * name of that site without re-deriving it */
  int      next;
  uint64_t t;
} lm_resume;

typedef struct {
  lm_learned hs[LM_HS_SIZE];
  lm_resume  rs[LM_RS_SIZE];
} learnmem;

void learnmem_init(learnmem *lm);

/* Normalise a scope token into `out` (never empty): hex only, lowercased, or
 * LM_SCOPE_GLOBAL for NULL, "", "*", non-hex or over-long input. */
void learnmem_scope(const char *in, char *out, size_t cap);

/* `preset` works for `host` on `scope`, and for its `site`: what works for one
 * name of a site is worth trying for the others. Also forgets any resume point
 * for the name and for every name of that site, in this scope: something
 * works here now, so where a search left off no longer matters. */
void learnmem_learn(learnmem *lm, const char *scope, const char *host, const char *site,
                    int preset, uint64_t now);

/* Forget the technique a ladder opened with and that did not work: the host's
 * own entry, or, when it was inherited, the site's. The entry dropped is
 * exactly the one learnmem_recall() would have returned, in whichever scope
 * supplied it — so the next lookup falls back to the older layer instead of
 * returning the same dead technique again. */
void learnmem_unlearn(learnmem *lm, const char *scope, const char *host, const char *site,
                      int inherited);

/* The technique to open with, or -1. *inherited (may be NULL) is 1 when it
 * came from the site's entry, *stale (may be NULL) when it is old enough that
 * the ladder should re-check it. */
int learnmem_recall(const learnmem *lm, const char *scope, const char *host, const char *site,
                    uint64_t now, int *inherited, int *stale);

/* Where a silent ladder left off for this name (or, from the caller, for its
 * site: pass the site key as `host`). */
void learnmem_note_resume(learnmem *lm, const char *scope, const char *host, const char *site,
                          int next, uint64_t now);

/* Explicit all-scope cleanup for legacy/admin callers. Live connection
 * feedback must use learnmem_drop_resume_scoped instead. */
void learnmem_drop_resume(learnmem *lm, const char *host);
/* Connection feedback must not erase another network's resume state. */
void learnmem_drop_resume_scoped(learnmem *lm, const char *scope, const char *host);

/* Where a host's ladder starts: *from >= 0 to carry on its own silent search
 * from there, else *learned >= 0 to open with a known technique (*inherited
 * when it is the site's, *stale when it is to be re-checked), else an untouched
 * ladder. *site_from is 1 when *from came from the site's resume point. An
 * expired resume point is let go here, as rs_live() did. */
void learnmem_open(learnmem *lm, const char *scope, const char *host, const char *site, int resume,
                   uint64_t now, int *from, int *learned, int *inherited, int *stale,
                   int *site_from);

/* Diagnostics: entries in use, and resume points still live at `now`. */
int learnmem_count(const learnmem *lm);
int learnmem_resume_count(const learnmem *lm, uint64_t now);

#endif /* SHROUDLY_LEARNMEM_H */
