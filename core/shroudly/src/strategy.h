#ifndef SHROUDLY_STRATEGY_H
#define SHROUDLY_STRATEGY_H

#include <stddef.h>
#include <stdint.h>

#include "proto.h"

/* A desync strategy is a small ordered list of operations applied to the first
 * client payload (the TLS ClientHello or HTTP request). Everything is done with
 * ordinary socket sends / zero-copy splice — no raw sockets, no root — so it
 * runs on unrooted Android VpnService sockets as well as desktop OSes. */

typedef enum {
  OP_NONE = 0,
  OP_SPLIT,         /* split into TCP segments at a computed position          */
  OP_DISORDER,      /* out-of-order delivery via low-TTL first segment         */
  OP_FAKE,          /* zero-copy vmsplice+splice Fake-SNI decoy (SH-04)        */
  OP_HTTP_CASE,     /* rewrite Host: -> hOsT: for plain HTTP                   */
  OP_HTTP_DOMCASE,  /* zapret2 domcase: alternate case of HTTP Host value      */
  OP_HTTP_RMSPACE,  /* byedpi rmspace: "Host: a.com" -> "Host:a.com\t" (SH-04) */
  OP_TLSREC,        /* RFC 8446 TLS record split (supports Multi-TLSRec <= 6)  */
  OP_OOB,           /* RFC 6093 TCP urgent out-of-band decoy byte              */
  OP_DISOOB,        /* byedpi disoob: low-TTL + MSG_OOB urgent segment (SH-04) */
  OP_TLSMINOR,      /* byedpi tlsminor: outer TLS record minor byte (SH-04)    */
  OP_MULTIOOB,      /* LN-16: urgent MSG_OOB + stepped micro-slice sequence    */
  OP_MERGE,         /* LN-16: coalesce fragmented initial app writes           */
  OP_TLSVER2,       /* LN-22: asymmetric minor version on 2nd+ TLS records     */
  OP_MSS            /* LN-22: pre-connect TCP_MAXSEG clamp + segment cap       */
} op_kind;

/* Where to split, relative to the detected semantic protocol marker. */
typedef enum {
  POS_ABS = 0,   /* absolute byte offset from start (or end if < 0) */
  POS_SNI,       /* at the SNI / Host value start                   */
  POS_SNI_MID,   /* in the middle of the full SNI / Host value      */
  POS_SNI_END,   /* just after the SNI / Host value                 */
  POS_MIDSLD,    /* zapret2 midsld: middle of Second-Level Domain   */
  POS_ENDSLD,    /* zapret2 endsld: end of Second-Level Domain      */
  POS_SNI_EXT,   /* zapret2 sniext: start of TLS SNI extension hdr  */
  POS_HOST,      /* at the HTTP Host header name                    */
  POS_ECH,       /* start of the Encrypted ClientHello extension (0xfe0d)  */
  POS_ALPN,      /* start of the ALPN extension header (0x0010)             */
  POS_HSHDR      /* LN-22: byte 7 inside 4-byte TLS Handshake header        */
} pos_ref;

typedef struct {
  op_kind kind;
  pos_ref ref;
  int     offset;  /* signed offset added to reference (or minor ver for OP_TLSMINOR) */
  int     arg;     /* auxiliary scalar: step / mss / merge_ms / tlsver2 minor */
  int     arg2;    /* secondary scalar: max_splits for OP_MULTIOOB            */
} strat_op;

#define MAX_OPS 16

typedef enum { FAKE_TTL = 0, FAKE_BADSUM = 1, FAKE_TTL_BADSEQ = 2, FAKE_MD5 = 3 } fake_mode;

typedef struct {
  char      name[32];
  strat_op  ops[MAX_OPS];
  int       n_ops;
  int       fake_ttl;     /* TTL used for OP_FAKE / OP_DISORDER low-TTL send */
  int       fake_ttl_explicit; /* DSL ttl= was supplied; otherwise inherit global default */
  fake_mode fmode;
  int       split_pos;    /* default absolute split for payloads with no marker */
} strategy;

/* Input to userspace fake TTL selection: 0 inherits the session default.
 * Keep fake_ttl=5 for legacy disorder semantics when no DSL ttl= is present. */
static inline int strategy_fake_ttl(const strategy *st) {
  return st && st->fake_ttl_explicit ? st->fake_ttl : 0;
}

/* Desired pre-connect TCP_MAXSEG clamp (64..1460) if OP_MSS is present, else 0. */
static inline int strategy_desired_mss(const strategy *st) {
  if (!st) return 0;
  for (int i = 0; i < st->n_ops; i++)
    if (st->ops[i].kind == OP_MSS && st->ops[i].arg > 0) return st->ops[i].arg;
  return 0;
}

/* Desired initial-write merge window in ms (1..120) if OP_MERGE is present, else 0. */
static inline int strategy_merge_delay_ms(const strategy *st) {
  if (!st) return 0;
  for (int i = 0; i < st->n_ops; i++)
    if (st->ops[i].kind == OP_MERGE && st->ops[i].arg > 0) return st->ops[i].arg;
  return 0;
}

/* Parse a strategy string, e.g.
 *   "tlsrec(sni),fake(sni_end,ttl=5)"
 *   "disoob(midsld),tlsrec(sni+1)"
 *   "tlsminor(3),split(sni:4:3)"
 * Returns 0 on success, -1 for any invalid/oversized/truncated input.
 * Failure leaves *out unchanged; no partial operation list is published.
 * Maximum spec length is 511 bytes, with at most MAX_OPS expanded operations. */
/* Resolve one position reference to an absolute byte offset in a payload of
 * `len` bytes, from the markers proto_inspect() found. `ech` and `alpn` fall
 * back to the SNI extension / the end of the host name when their extension is
 * absent, so a strategy naming them can never resolve outside the payload. */
int strategy_resolve_pos(const proto_info *pi, pos_ref ref, int offset, int len);

int strategy_parse(const char *spec, strategy *out);

/* Built-in presets, indexed 0..strategy_preset_count()-1, ordered by how often
 * they work in practice (most universal first). Used by auto-probe and
 * BLOCKCHECK. Never exceeds STRATEGY_MAX_PRESETS. */
/* 28 classic entries (TLS-rec / OOB / fake / HTTP ladders), four ECH/ALPN
 * entries appended in FIX-18, four Wave-2 anti-reassembly entries (LN-16 /
 * LN-22: hshdr-tlsver2, multioob-merge, mss-hshdr, ech-multioob), plus Wave-3
 * pure MCI 2-write OOB (`oob-mci`). The cap must never be smaller than the
 * table: add() silently drops anything past it. */
#define STRATEGY_MAX_PRESETS 37
int             strategy_preset_count(void);
const strategy *strategy_preset(int i);

/* Fill `out` (room for `max`) with the preset indices in the order a ladder
 * should try them, and return how many were written.
 *
 * Usually that is 0..n-1 in table order. With an Encrypted ClientHello it is
 * not: the outer SNI is a cover name, so a technique anchored on it is cutting
 * around something the filter is not deciding on, and the presets that anchor
 * on the ECH extension itself are the ones worth trying first. They are
 * appended to the table (FIX-18) so that learned indices and the app's preset
 * list never move, which used to leave them at the very end of every ladder —
 * reached only after every SNI-anchored attempt had been paid for. This decides
 * the order of attempts; it never changes what a preset is or which index it
 * has. */
int strategy_ladder_order(int *out, int max, int ech_present);

/* Techniques for a stream whose first payload is neither a TLS ClientHello
 * nor an HTTP request (MTProto, custom obfuscated protocols, games). */
#define STRATEGY_MAX_RAW 8
int             strategy_raw_count(void);
const strategy *strategy_raw(int i);

#endif
