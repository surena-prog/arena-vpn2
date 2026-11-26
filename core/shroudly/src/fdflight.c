#include "fdflight.h"

#include <stdatomic.h>
#include <string.h>

#include "desync.h"

int fdflight_send_first(sock_t up, int family,
                        uint8_t *payload, int len, int cap,
                        const char *spec,
                        int fake_ttl, uint64_t ttl_generation,
                        fdflight_result *out) {
  if (out) memset(out, 0, sizeof(*out));
  if (up == SOCK_INVALID || !payload || !spec || len <= 0 || cap < len) return FDFLIGHT_NOSEND;

  strategy st;
  memset(&st, 0, sizeof(st));
  if (strategy_parse(spec, &st) != 0 || st.n_ops <= 0) {
    /* An empty or unparseable spec means "change nothing"; the caller writes the
     * payload itself. This is deliberately not an error: a preset table can
     * legitimately resolve to no operations. */
    return FDFLIGHT_SKIP;
  }

  proto_info pi;
  memset(&pi, 0, sizeof(pi));
  proto_inspect(payload, (size_t)len, &pi);

  /* A strategy with only marker-relative operations has nothing to act on for a
   * payload family it does not understand (MTProto, custom obfuscation). Refuse
   * before sending anything rather than split a handshake we misread. */
  if (pi.kind == PROTO_UNKNOWN) {
    int absolute_only = 1;
    for (int i = 0; i < st.n_ops; i++) {
      pos_ref r = st.ops[i].ref;
      if (r == POS_ABS || r == POS_HSHDR) continue;
      absolute_only = 0;
      break;
    }
    if (!absolute_only) return FDFLIGHT_SKIP;
  }

  if (fake_ttl > 0) {
    st.fake_ttl = fake_ttl;
    st.fake_ttl_explicit = 1;
  }

  int inserted = 0;
  for (int i = 0; i < st.n_ops; i++) {
    if (st.ops[i].kind == OP_TLSREC) inserted++;
  }

  _Atomic uint64_t counter = 0;
  int rc = desync_send_first(up, family, payload, len, cap, &pi, &st, &counter, ttl_generation);

  if (out) {
    out->sent_bytes = (rc == 0) ? (len + 5 * inserted) : 0;
    out->kind = pi.kind;
    out->host_len = pi.host_len > 0 ? pi.host_len : 0;
    out->inserted_records = inserted;
    out->ops_applied = st.n_ops;
  }

  /*
   * desync_send_first() returns 0 for "whole payload handed to the kernel" and
   * -1 for any failure, without saying how far a failure got. A failure is
   * therefore always reported as PARTIAL: the caller closes the connection
   * instead of re-sending bytes that may already be on the wire. Claiming
   * "nothing was sent" would risk a duplicated ClientHello, which is far worse
   * than a wasted dial.
   */
  return (rc == 0) ? FDFLIGHT_OK : FDFLIGHT_PARTIAL;
}

int fdflight_desired_mss(const char *spec) {
  if (!spec) return 0;
  strategy st;
  memset(&st, 0, sizeof(st));
  if (strategy_parse(spec, &st) != 0) return 0;
  return strategy_desired_mss(&st);
}

int fdflight_ladder_order(int *out, int max, int ech_present) {
  if (!out || max <= 0) return 0;
  int n = strategy_ladder_order(out, max, ech_present ? 1 : 0);
  if (n < 0) return 0;
  return n > max ? max : n;
}

int fdflight_spec_is_valid(const char *spec) {
  if (!spec) return 0;
  strategy st;
  memset(&st, 0, sizeof(st));
  return strategy_parse(spec, &st) == 0 && st.n_ops > 0;
}
