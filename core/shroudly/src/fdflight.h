#ifndef SHROUDLY_FDFLIGHT_H
#define SHROUDLY_FDFLIGHT_H

#include <stdint.h>

#include "platform.h"
#include "proto.h"
#include "strategy.h"

/*
 * LN-31.1 — "foreign descriptor" flight control.
 *
 * The Shroudly engine owns both ends of its connections: it dials the upstream
 * socket itself, so it can apply TTL / MSS / OOB before the first byte and it
 * knows the strategy up front. Arena's Direct-VLESS engine does the opposite --
 * it dials the CDN edge itself (a plain TLS socket, or a WebSocket Upgrade over
 * port 80) and only then hands the connected fd over for its first flight.
 *
 * `desync_send_first()` is already stateless apart from the caller's counter and
 * TTL generation, so it works perfectly on such a foreign fd. This module is the
 * one place that adapts it: it takes a raw connected fd plus a strategy DSL
 * string, and reports a result the caller can act on safely. Keeping it out of
 * the JNI file means the exact same code path is exercised by the host-side C
 * tests, not just by review.
 *
 * Mutual exclusion is the caller's job and is a property of the topology, not of
 * this code: never call this while the payload is already travelling through a
 * local Shroudly tunnel (`shroudlyFrontPort > 0`), because low-TTL / OOB games on
 * a loopback socket are meaningless and can only hurt.
 */

/* Every byte of the first payload was handed to the kernel. */
#define FDFLIGHT_OK 1
/* Failed before the first byte reached the wire: a plain write is still safe. */
#define FDFLIGHT_NOSEND (-1)
/* Bytes are already on the wire: the caller must NOT re-send, close instead. */
#define FDFLIGHT_PARTIAL (-2)
/* The payload is not something a desync strategy can act on (not TLS/HTTP). */
#define FDFLIGHT_SKIP (-3)

typedef struct {
  int         sent_bytes;       /* payload bytes handed over, incl. inserted headers */
  proto_kind  kind;             /* what proto_inspect() decided                     */
  int         host_len;         /* SNI / Host value length, 0 when absent           */
  int         inserted_records; /* RFC 8446 record headers added                    */
  int         ops_applied;      /* operations in the parsed strategy                */
} fdflight_result;

/*
 * Run `spec` over `payload[0..len)` on the already-connected socket `up`.
 *
 * `payload` must have `cap` bytes of storage with `cap >= len`; TLS record
 * re-framing inserts five bytes per cut and needs `cap >= len + 5 * cuts`.
 * The buffer is modified in place -- it is not given back to the caller, since
 * the bytes have already been sent.
 *
 * `fake_ttl` > 0 overrides the preset TTL for this flight only; 0 inherits.
 * `ttl_generation` 0 means "engine default".
 *
 * `out` may be NULL. Returns one of the FDFLIGHT_* codes.
 */
int fdflight_send_first(sock_t up, int family,
                        uint8_t *payload, int len, int cap,
                        const char *spec,
                        int fake_ttl, uint64_t ttl_generation,
                        fdflight_result *out);

/* Pre-connect TCP_MAXSEG value requested by `spec` (64..1460), or 0 for none. */
int fdflight_desired_mss(const char *spec);

/*
 * Fill `out` (room for `max`) with the preset order a ladder should try and
 * return how many were written. ECH-aware ordering is preserved.
 */
int fdflight_ladder_order(int *out, int max, int ech_present);

/* True when `spec` parses and its operation list is non-empty. */
int fdflight_spec_is_valid(const char *spec);

#endif
