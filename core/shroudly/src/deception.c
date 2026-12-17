#include "deception.h"
#include <stdlib.h>
#include <string.h>

int deception_strategy_supported(const strategy *st) {
  if (!st || st->n_ops < 1 || st->n_ops > MAX_OPS) return 0;
  int fakes = 0;
  for (int i = 0; i < st->n_ops; ++i) {
    switch (st->ops[i].kind) {
      case OP_FAKE:
        if (st->ops[i].ref != POS_ABS || st->ops[i].offset != -1) return 0;
        ++fakes; break;
      case OP_SPLIT: case OP_MSS: case OP_NONE: break;
      default: return 0;
    }
  }
  return fakes == 1 && (st->fmode == FAKE_TTL || st->fmode == FAKE_MD5);
}

static int record_payload(const uint8_t *wire, int length, int at) {
  if (at < 0 || at > length - 5 || wire[at] != 22 || wire[at + 1] != 3) return -1;
  int n = ((int)wire[at + 3] << 8) | wire[at + 4];
  if (n < 1 || n > 18432 || n > length - at - 5) return -1;
  return n;
}

/* Logical ClientHello offsets exclude subsequent TLS record headers. The first header is
 * retained so all semantic strategy anchors and the cover builder keep their usual offsets. */
static int wire_offset(const uint8_t *wire, int length, int logical) {
  if (logical <= 5) return logical;
  int at = 0, payload_at = 5;
  while (at < length) {
    int n = record_payload(wire, length, at);
    if (n < 0) return -1;
    if (logical < payload_at + n) return at + 5 + logical - payload_at;
    if (logical == payload_at + n) return at + 5 + n;
    payload_at += n;
    at += 5 + n;
  }
  return -1;
}

static void add_cut(int *cuts, int *count, int at, int length) {
  if (at <= 0 || at >= length || *count >= MAX_OPS) return;
  int j = 0;
  while (j < *count && cuts[j] < at) ++j;
  if (j < *count && cuts[j] == at) return;
  memmove(cuts + j + 1, cuts + j, (size_t)(*count - j) * sizeof(int));
  cuts[j] = at; ++*count;
}

int deception_send_tls(sock_t socket, int family, const uint8_t *real, int length,
                       const strategy *st, uint64_t generation) {
  if (!real || length < 9 || length > 65536 || !deception_strategy_supported(st)) return -2;
  uint8_t *flat = malloc((size_t)length), *cover_flat = malloc((size_t)length), *decoy = malloc((size_t)length);
  if (!flat || !cover_flat || !decoy) { free(flat); free(cover_flat); free(decoy); return -1; }
  int rc = -2, flat_len = 5, at = 0, records = 0;
  memcpy(flat, real, 5);
  while (at < length) {
    int n = record_payload(real, length, at);
    if (n < 0 || flat_len + n > length) goto done;
    memcpy(flat + flat_len, real + at + 5, (size_t)n);
    flat_len += n;
    at += 5 + n;
    ++records;
  }
  /* The logical record length may span provider records; only it is flattened for parsing.
   * All original on-wire record headers are preserved below, byte for byte. */
  if (flat_len < 9) goto done;
  flat[3] = (uint8_t)((flat_len - 5) >> 8);
  flat[4] = (uint8_t)(flat_len - 5);
  int hello_len = ((int)flat[6] << 16) | ((int)flat[7] << 8) | flat[8];
  if (flat[5] != 1 || hello_len + 9 != flat_len || flat_len < 44 || flat[43] > 32) goto done;
  proto_info pi;
  proto_inspect(flat, (size_t)flat_len, &pi);
  if (pi.kind != PROTO_TLS || pi.host_off < 9 || pi.host_len < 3 || pi.host_len > 251 ||
      pi.host_off > flat_len - pi.host_len) goto done;
  if (!fake_build_deception_preview(cover_flat, flat, flat_len, &pi)) goto done;
  proto_info cover;
  proto_inspect(cover_flat, (size_t)flat_len, &cover);
  memcpy(decoy, real, (size_t)length);
  at = 0; int logical = 5;
  while (at < length) {
    int n = record_payload(real, length, at);
    if (n < 0) goto done;
    memcpy(decoy + at + 5, cover_flat + logical, (size_t)n);
    logical += n; at += 5 + n;
  }
  int cuts[MAX_OPS], count = 0;
  for (int i = 0; i < st->n_ops; ++i) {
    if (st->ops[i].kind != OP_SPLIT) continue;
    int pos = strategy_resolve_pos(&cover, st->ops[i].ref, st->ops[i].offset, flat_len);
    add_cut(cuts, &count, wire_offset(real, length, pos), length);
  }
  /* Preserve provider record boundaries when there is room (the provider may already have
   * split the ClientHello in TLS; don't silently coalesce those on the cover path). */
  if (records > 1) {
    at = 0;
    while (at < length) {
      int n = record_payload(real, length, at);
      if (n < 0) goto done;
      at += 5 + n;
      add_cut(cuts, &count, at, length);
    }
  }
  rc = fake_send_prepared(socket, family, decoy, real, length,
      strategy_fake_ttl(st), st->fmode == FAKE_MD5, generation,
      cuts, count, strategy_desired_mss(st));
done:
  free(decoy); free(cover_flat); free(flat);
  return rc;
}
