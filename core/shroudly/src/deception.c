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

int deception_send_tls(sock_t socket, int family, const uint8_t *real, int length,
                       const strategy *st, uint64_t generation) {
  if (!real || length < 9 || length > 65536 || !deception_strategy_supported(st)) return -2;
  proto_info pi;
  memset(&pi, 0, sizeof(pi));
  proto_inspect(real, (size_t)length, &pi);
  /* Never send a fragment as if it were the independent full cover handshake.
   * Extra records/early data are currently refused, rather than corrupted. */
  int record_len = ((int)real[3] << 8) | real[4];
  int hello_len = ((int)real[6] << 16) | ((int)real[7] << 8) | real[8];
  if (real[0] != 22 || real[1] != 3 || real[5] != 1 || pi.kind != PROTO_TLS ||
      record_len + 5 != length || hello_len + 9 != length ||
      pi.host_off < 9 || pi.host_len < 3 || pi.host_len > 251 ||
      pi.host_off > length - pi.host_len) return -2;
  uint8_t *decoy = malloc((size_t)length);
  if (!decoy) return -1;
  if (!fake_build_deception_preview(decoy, real, length, &pi)) { free(decoy); return -2; }
  proto_info cover;
  memset(&cover, 0, sizeof(cover));
  proto_inspect(decoy, (size_t)length, &cover);
  int cuts[MAX_OPS], count = 0;
  for (int i = 0; i < st->n_ops; ++i) {
    if (st->ops[i].kind != OP_SPLIT) continue;
    int at = strategy_resolve_pos(&cover, st->ops[i].ref, st->ops[i].offset, length);
    int j = 0;
    while (j < count && cuts[j] < at) ++j;
    if (j < count && cuts[j] == at) continue;
    memmove(cuts + j + 1, cuts + j, (size_t)(count - j) * sizeof(int));
    cuts[j] = at; ++count;
  }
  int rc = fake_send_prepared(socket, family, decoy, real, length,
      strategy_fake_ttl(st), st->fmode == FAKE_MD5, generation,
      cuts, count, strategy_desired_mss(st));
  free(decoy);
  return rc;
}
