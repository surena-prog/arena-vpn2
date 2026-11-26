#include "desync.h"
#include "fake.h"
#include <string.h>
#include <stdlib.h>
#include <ctype.h>

/* The resolver itself lives in strategy.c (strategy_resolve_pos) so the anchor
 * maths is unit-tested by core/test/test_shroudly.c without a socket. */
static int resolve_pos(pos_ref ref, int offset, int len, const proto_info *pi) {
  return strategy_resolve_pos(pi, ref, offset, len);
}

/* ── real out-of-order delivery, without raw sockets ───────────────────── */
static int send_disordered(sock_t up, int family, const uint8_t *buf,
                           int a, int mid, int b, int ttl) {
  int saved = sock_get_ttl(up, family);
  if (saved <= 0) saved = 64;
  if (ttl <= 0 || ttl > 8) ttl = 1;
  if (sock_set_ttl(up, family, ttl) != 0) {
    if (sock_send_all(up, buf + a, (size_t)(mid - a), 0) != 0) return -1;
    sock_wait_sent(up, 10);
    return sock_send_all(up, buf + mid, (size_t)(b - mid), 0);
  }
  int rc = sock_send_all(up, buf + a, (size_t)(mid - a), 0);
#ifdef __linux__
  sock_wait_sent(up, 10);
#else
  sleep_ms(10);
#endif
  sock_set_ttl(up, family, saved);
  if (rc != 0) return -1;
  return sock_send_all(up, buf + mid, (size_t)(b - mid), 0);
}

#define MAX_TLSREC_CUTS 6

/* ── Multi-TLSRec fragmentation (RFC 8446 §5.1 + LN-22 tlsver2) ────────── */
static int tls_insert_records(uint8_t *buf, int len, int cap, int rec_total,
                              const int *cuts, int ncuts, int ver2_minor) {
  if (ncuts <= 0 || len < 7 || buf[0] != 0x16) return -1;
  if (rec_total <= 5 || rec_total > len) return -1;
  if (len + 5 * ncuts > cap) return -1;

  int seg[MAX_TLSREC_CUTS + 2];
  seg[0] = 5;
  for (int i = 0; i < ncuts; i++) {
    if (cuts[i] <= seg[i] || cuts[i] >= rec_total) return -1;
    seg[i + 1] = cuts[i];
  }
  seg[ncuts + 1] = rec_total;

  uint8_t rtype = buf[0], vmaj = buf[1], vmin = buf[2];
  uint8_t vmin2 = ver2_minor >= 0 ? (uint8_t)(ver2_minor & 0x07) : vmin;

  if (len > rec_total) {
    memmove(buf + rec_total + 5 * ncuts, buf + rec_total, (size_t)(len - rec_total));
  }

  for (int k = ncuts; k >= 1; k--) {
    int slen = seg[k + 1] - seg[k];
    uint8_t *dst_hdr = buf + seg[k] + 5 * (k - 1);
    memmove(dst_hdr + 5, buf + seg[k], (size_t)slen);
    dst_hdr[0] = rtype;
    dst_hdr[1] = vmaj;
    dst_hdr[2] = vmin2;
    dst_hdr[3] = (uint8_t)((slen >> 8) & 0xff);
    dst_hdr[4] = (uint8_t)(slen & 0xff);
  }

  int first_len = seg[1] - 5;
  buf[3] = (uint8_t)((first_len >> 8) & 0xff);
  buf[4] = (uint8_t)(first_len & 0xff);
  return len + 5 * ncuts;
}

/* ── out-of-band byte (`TH_URG` attached to payload segment) ───────────── */
static int send_oob_at(sock_t up, uint8_t *buf, int len, int pos) {
  if (pos < 1 || pos >= len) return -2;
  sock_set_nodelay(up, 1);
  if (pos <= 2040) {
    uint8_t seg[2048];
    memcpy(seg, buf, (size_t)pos);
    seg[pos] = 0x00; /* RFC 6093 urgent byte stripped by SO_OOBINLINE=0 peers */
    ssize_t sent = send(up, (const char *)seg, (size_t)(pos + 1), MSG_OOB);
    if (sent < 0) return -1;
    if (sent <= pos) {
      /* Kernel accepted only prefix without urgent tail; finish cleanly. */
      if (sent < pos && sock_send_all(up, buf + sent, (size_t)(pos - sent), 0) != 0)
        return -1;
      uint8_t u = 0x00;
      if (send(up, (const char *)&u, 1, MSG_OOB) != 1) return -1;
    }
  } else {
    if (sock_send_all(up, buf, (size_t)pos, 0) != 0) return -1;
    uint8_t urgent = 0x00;
    if (send(up, (const char *)&urgent, 1, MSG_OOB) != 1) return -1;
  }
  sock_wait_sent(up, 12);
  return sock_send_all(up, buf + pos, (size_t)(len - pos), 0);
}

/* ── ByeByeDPI DisOOB (`TTL=1` + single-segment `MSG_OOB`, SH-04) ────────
 * Sends bytes [0..pos-1] + urgent decoy byte `'a'` in ONE TCP segment with
 * `IP_TTL = 1` + `TH_URG`, restores TTL, and transmits `[pos..len-1]` first at
 * the server. When the kernel retransmits `[0..pos]`, the server's TCP stack
 * (`SO_OOBINLINE=0`) strips the urgent byte and reassembles `[0..len-1]`. */
static int send_disoob_at(sock_t up, int family, uint8_t *buf, int len, int pos) {
  if (pos < 1 || pos >= len) return -2;
  int saved = sock_get_ttl(up, family);
  if (saved <= 0) saved = 64;
  if (sock_set_ttl(up, family, 1) != 0) {
    return send_oob_at(up, buf, len, pos);
  }
  sock_set_nodelay(up, 1);

  uint8_t orig_b = buf[pos];
  buf[pos] = (uint8_t)'a';
  ssize_t n = send(up, (const char *)buf, (size_t)(pos + 1), MSG_OOB);
  buf[pos] = orig_b;

#ifdef __linux__
  sock_wait_sent(up, 10);
#else
  sleep_ms(10);
#endif
  sock_set_ttl(up, family, saved);

  if (n != (ssize_t)(pos + 1)) {
    if (n <= 0) return send_disordered(up, family, buf, 0, pos, len, 1);
    /* A partial MSG_OOB write (1 <= n <= pos) marks real byte buf[n-1] as URG,
     * which the server would strip; fail fast so the leg ladder opens a clean leg. */
    return -1;
  }
  return sock_send_all(up, buf + pos, (size_t)(len - pos), 0);
}

static int desync_peer_is_local(sock_t s) {
  struct sockaddr_storage ss;
  socklen_t sl = (socklen_t)sizeof(ss);
  if (s == SOCK_INVALID || getpeername(s, (struct sockaddr *)&ss, &sl) != 0) return 1;
  if (ss.ss_family == AF_INET) {
    uint32_t ip = ntohl(((const struct sockaddr_in *)&ss)->sin_addr.s_addr);
    unsigned a = ip >> 24, b = (ip >> 16) & 255;
    if (a == 127 || a == 10 || a == 0) return 1;
    if (a == 172 && b >= 16 && b <= 31) return 1;
    if (a == 192 && b == 168) return 1;
    if (a == 169 && b == 254) return 1;
    return 0;
  }
  if (ss.ss_family == AF_INET6) {
    const uint8_t *b = ((const struct sockaddr_in6 *)&ss)->sin6_addr.s6_addr;
    int all_zero_15 = 1;
    for (int i = 0; i < 15; i++) if (b[i] != 0) { all_zero_15 = 0; break; }
    if (all_zero_15 && (b[15] == 1 || b[15] == 0)) return 1;
    if ((b[0] & 0xfe) == 0xfc) return 1; /* fc00::/7 ULA */
    if (b[0] == 0xfe && (b[1] & 0xc0) == 0x80) return 1; /* fe80::/10 */
    return 0;
  }
  return 1;
}

static int send_chunked_cap(sock_t up, const uint8_t *buf, int len, int max_seg) {
  if (len <= 0) return 0;
  if (max_seg <= 0 || len <= max_seg) return sock_send_all(up, buf, (size_t)len, 0);
  int cur = 0;
  while (cur < len) {
    int n = len - cur;
    if (n > max_seg) n = max_seg;
    if (sock_send_all(up, buf + cur, (size_t)n, 0) != 0) return -1;
    cur += n;
    if (cur < len) sock_wait_sent(up, 6);
  }
  return 0;
}

/* ── Helper: send `chunk[0..clen)` + appended urgent byte (`0x00`) in ONE
 * `MSG_OOB` syscall so the TCP data segment itself carries `TH_URG=1`
 * (matches `patterniha/Xray-core` `dialmode_oob_conn.go` wire framing). ── */
static int send_segment_with_oob(sock_t up, const uint8_t *chunk, int clen, uint8_t oob_byte) {
  if (clen <= 0) return 0;
  if (clen <= 4094) {
    uint8_t seg[4096];
    memcpy(seg, chunk, (size_t)clen);
    seg[clen] = oob_byte;
    ssize_t sent = send(up, (const char *)seg, (size_t)(clen + 1), MSG_OOB);
    if (sent < 0) return -1;
    if (sent <= clen) {
      if (sent < clen && sock_send_all(up, chunk + sent, (size_t)(clen - sent), 0) != 0)
        return -1;
      if (send(up, (const char *)&oob_byte, 1, MSG_OOB) != 1) return -1;
    }
    return 0;
  }
  if (sock_send_all(up, chunk, (size_t)clen, 0) != 0) return -1;
  return send(up, (const char *)&oob_byte, 1, MSG_OOB) == 1 ? 0 : -1;
}

/* ── Multi-Write MSG_OOB + Stepped Micro-Slicing (`LN-16` / Wave-3 MCI Fix)
 * Sends:
 *  1. Leading slice `buf[0..pos)` + appended `0x00` urgent byte in ONE `MSG_OOB`
 *     TCP segment at normal TTL (zero `TTL=1` packet loss / RTO stall on MCI!);
 *  2. 30ms inter-segment pacing (`sleep_ms(30)`) so the origin TLS stack reads
 *     slice #1 (advancing `urg_seq`) while middleboxes fail urgent-pointer
 *     reassembly across the split boundary;
 *  3. On WAN (`!desync_peer_is_local`), tags the 2nd slice (`oob.0,0`) with
 *     `MSG_OOB` (`0x00`) as well so SNI bytes in slice #2 also carry `TH_URG`
 *     (on synchronous loopback tests where the peer has not called `recv()`
 *     yet, slice #2 uses normal send so unread `urg_seq` is never overwritten). */
static int send_multioob_at(sock_t up, int family, uint8_t *buf, int len,
                            int pos, int step, int max_splits, int max_seg) {
  (void)family;
  if (pos < 1 || pos >= len) return -2;
  sock_set_nodelay(up, 1);

  int is_local = desync_peer_is_local(up);
  if (send_segment_with_oob(up, buf, pos, 0x00) != 0) return -1;
  sock_wait_sent(up, 15);
  if (!is_local) sleep_ms(30);

  int cur = pos;
  int eff_step = step > 0 ? step : 75;
  if (max_seg > 0 && eff_step > max_seg) eff_step = max_seg;
  int cap_splits = max_splits > 0 ? max_splits : 2;

  /* Second write on WAN: tag with `0x00` MSG_OOB (`oob.0,0`) across the
   * remaining ClientHello (when cap_splits <= 2) or next slice, so MCI's SNI
   * parser desyncs on the SNI-bearing segment too. */
  if (!is_local && cap_splits >= 2 && cur < len) {
    int second_len = (cap_splits == 2 || len - cur <= eff_step) ? (len - cur) : eff_step;
    if (send_segment_with_oob(up, buf + cur, second_len, 0x00) != 0) return -1;
    cur += second_len;
    if (cur < len) {
      sock_wait_sent(up, 10);
      return send_chunked_cap(up, buf + cur, len - cur, max_seg);
    }
    return 0;
  }

  int slices_done = 1;
  while (cur < len && slices_done < cap_splits && step > 0 && len - cur > eff_step) {
    if (sock_send_all(up, buf + cur, (size_t)eff_step, 0) != 0) return -1;
    sock_wait_sent(up, 8);
    cur += eff_step;
    slices_done++;
  }
  if (cur < len) return send_chunked_cap(up, buf + cur, len - cur, max_seg);
  return 0;
}

/* HTTP `rmspace` (`hufrea/byedpi -Mr`): `"Host: example.com\r\n"` ->
 * `"Host:example.com\t\r\n"`, preserving exact buffer length. */
static void apply_http_rmspace(uint8_t *payload, int len, const proto_info *pi) {
  if (pi->kind != PROTO_HTTP || pi->http_hdr_off < 0 || pi->host_off <= pi->http_hdr_off + 5)
    return;
  int colon_after = pi->http_hdr_off + 5;
  int spaces = pi->host_off - colon_after;
  if (spaces <= 0) return;
  int line_end = pi->host_off;
  while (line_end < len && payload[line_end] != '\r' && payload[line_end] != '\n') line_end++;
  int val_span = line_end - pi->host_off;
  if (val_span <= 0 || colon_after + val_span + spaces > len) return;
  memmove(payload + colon_after, payload + pi->host_off, (size_t)val_span);
  memset(payload + colon_after + val_span, '\t', (size_t)spaces);
}

int desync_send_first(sock_t up, int family,
                      uint8_t *payload, int len, int cap,
                      const proto_info *pi, const strategy *st,
                      _Atomic uint64_t *desync_counter, uint64_t ttl_generation) {
  if (len <= 0) return 0;

  /* 1. Optional HTTP Host header & domain case-scramble + rmspace + tlsver2/mss. */
  int want_rmspace = 0;
  int ver2_minor = -1;
  int max_seg = strategy_desired_mss(st);
  for (int i = 0; i < st->n_ops; i++) {
    if (st->ops[i].kind == OP_HTTP_CASE && pi->kind == PROTO_HTTP && pi->http_hdr_off >= 0) {
      int o = pi->http_hdr_off;
      if (o + 4 <= len) {
        payload[o]     = 'h';
        payload[o + 1] = 'O';
        payload[o + 2] = 's';
        payload[o + 3] = 'T';
      }
    } else if (st->ops[i].kind == OP_HTTP_DOMCASE && pi->kind == PROTO_HTTP &&
               pi->host_off >= 0 && pi->host_len > 0 && pi->host_off + pi->host_len <= len) {
      for (int k = 0; k < pi->host_len; k++) {
        uint8_t c = payload[pi->host_off + k];
        if ((k & 1) == 0 && c >= 'a' && c <= 'z') payload[pi->host_off + k] = (uint8_t)(c - 32);
      }
    } else if (st->ops[i].kind == OP_HTTP_RMSPACE) {
      want_rmspace = 1;
    } else if (st->ops[i].kind == OP_TLSMINOR && pi->kind == PROTO_TLS &&
               len >= 5 && payload[0] == 0x16 && payload[1] == 0x03) {
      payload[2] = (uint8_t)(st->ops[i].offset & 0x07);
    } else if (st->ops[i].kind == OP_TLSVER2) {
      ver2_minor = st->ops[i].arg;
    }
  }
  if (want_rmspace) apply_http_rmspace(payload, len, pi);

  /* 2. Resolve TCP split/disorder, OOB, DisOOB, MultiOOB, and Fake positions
   *    BEFORE TLS record headers are inserted so semantic markers stay exact. */
  int splits[MAX_OPS]; int nsplits = 0; int disorder = 0;
  int oob_pos = -1, disoob_pos = -1, fake_pos = -1;
  int multioob_pos = -1, multioob_step = 75, multioob_max = 2;
  for (int i = 0; i < st->n_ops; i++) {
    op_kind k = st->ops[i].kind;
    if (k == OP_OOB && oob_pos < 0) {
      oob_pos = resolve_pos(st->ops[i].ref, st->ops[i].offset, len, pi);
      continue;
    }
    if (k == OP_DISOOB && disoob_pos < 0) {
      disoob_pos = resolve_pos(st->ops[i].ref, st->ops[i].offset, len, pi);
      continue;
    }
    if (k == OP_MULTIOOB && multioob_pos < 0) {
      multioob_pos = resolve_pos(st->ops[i].ref, st->ops[i].offset, len, pi);
      multioob_step = st->ops[i].arg;
      multioob_max = st->ops[i].arg2 > 0 ? st->ops[i].arg2 : 2;
      continue;
    }
    if (k == OP_FAKE && fake_pos < 0) {
      fake_pos = resolve_pos(st->ops[i].ref, st->ops[i].offset, len, pi);
      continue;
    }
    if (k != OP_SPLIT && k != OP_DISORDER) continue;
    int p = resolve_pos(st->ops[i].ref, st->ops[i].offset, len, pi);
    int dup = 0;
    for (int j = 0; j < nsplits; j++) if (splits[j] == p) dup = 1;
    if (!dup && nsplits < MAX_OPS) splits[nsplits++] = p;
    if (k == OP_DISORDER) disorder = 1;
  }

  proto_info fake_pi = *pi;

  /* 3. Multi-TLSRec re-framing (up to 7 RFC 8446 §5.1 records; supports tlsver2). */
  if (pi->kind == PROTO_TLS && pi->tls_record_total > 6 && pi->tls_record_total <= len) {
    int rcuts[MAX_TLSREC_CUTS];
    int nrcuts = 0;
    for (int i = 0; i < st->n_ops && nrcuts < MAX_TLSREC_CUTS; i++) {
      if (st->ops[i].kind != OP_TLSREC) continue;
      int pos = resolve_pos(st->ops[i].ref, st->ops[i].offset, pi->tls_record_total, pi);
      if (pos <= 5) pos = 6;
      if (pos >= pi->tls_record_total) pos = pi->tls_record_total - 1;
      if (pos <= 5 || pos >= pi->tls_record_total) continue;
      int dup = 0;
      for (int j = 0; j < nrcuts; j++) if (rcuts[j] == pos) dup = 1;
      if (!dup) rcuts[nrcuts++] = pos;
    }
    for (int i = 1; i < nrcuts; i++) {
      int v = rcuts[i], j = i - 1;
      while (j >= 0 && rcuts[j] > v) { rcuts[j + 1] = rcuts[j]; j--; }
      rcuts[j + 1] = v;
    }
    if (nrcuts > 0) {
      int nl = tls_insert_records(payload, len, cap, pi->tls_record_total, rcuts, nrcuts, ver2_minor);
      if (nl > 0) {
        for (int j = 0; j < nsplits; j++) {
          int orig = splits[j], shift = 0;
          for (int m = 0; m < nrcuts; m++) if (orig > rcuts[m]) shift += 5;
          splits[j] = orig + shift;
        }
        if (oob_pos >= 0) {
          int orig = oob_pos, shift = 0;
          for (int m = 0; m < nrcuts; m++) if (orig >= rcuts[m]) shift += 5;
          oob_pos = orig + shift;
        }
        if (disoob_pos >= 0) {
          int orig = disoob_pos, shift = 0;
          for (int m = 0; m < nrcuts; m++) if (orig >= rcuts[m]) shift += 5;
          disoob_pos = orig + shift;
        }
        if (multioob_pos >= 0) {
          int orig = multioob_pos, shift = 0;
          for (int m = 0; m < nrcuts; m++) if (orig >= rcuts[m]) shift += 5;
          multioob_pos = orig + shift;
        }
        if (fake_pos >= 0) {
          int orig = fake_pos, shift = 0;
          for (int m = 0; m < nrcuts; m++) if (orig > rcuts[m]) shift += 5;
          fake_pos = orig + shift;
          if (fake_pos >= nl) fake_pos = nl - 1;
        }
        /* Keep fake_pi.host_off/host_len aligned and never span across an inserted 5B header. */
        if (fake_pi.host_off >= 0) {
          int orig_hoff = pi->host_off, hshift = 0;
          for (int m = 0; m < nrcuts; m++) {
            if (rcuts[m] <= orig_hoff) {
              hshift += 5;
            } else if (rcuts[m] < orig_hoff + fake_pi.host_len) {
              fake_pi.host_len = rcuts[m] - orig_hoff;
              break;
            }
          }
          fake_pi.host_off = orig_hoff + hshift;
        }
        len = nl;
      }
    }
  }

  /* 4. DisOOB (`TTL=1` + `MSG_OOB` urgent byte, ByeByeDPI `-q`). */
  if (disoob_pos >= 0) {
    int r = send_disoob_at(up, family, payload, len, disoob_pos);
    if (desync_counter) (*desync_counter)++;
    if (r == 0) return 0;
    if (r == -1) return -1;
  }

  /* 4b. Multi-Write MSG_OOB + stepped micro-slicing (`LN-16`). */
  if (multioob_pos >= 0) {
    int r = send_multioob_at(up, family, payload, len, multioob_pos,
                             multioob_step, multioob_max, max_seg);
    if (desync_counter) (*desync_counter)++;
    if (r == 0) return 0;
    if (r == -1) return -1;
  }

  /* 5. Out-of-band urgent decoy byte (`MSG_OOB`). */
  if (oob_pos >= 0) {
    int r = send_oob_at(up, payload, len, oob_pos);
    if (desync_counter) (*desync_counter)++;
    if (r == 0) return 0;
    if (r == -1) return -1;
  }

  /* Sort splits ascending before Fake/Split dispatch. */
  for (int i = 1; i < nsplits; i++) {
    int v = splits[i], j = i - 1;
    while (j >= 0 && splits[j] > v) { splits[j + 1] = splits[j]; j--; }
    splits[j + 1] = v;
  }

  /* 6. Zero-root userspace `vmsplice+splice` Fake-SNI decoy (SH-04). */
  if (fake_pos >= 1 && fake_pos < len && fake_available()) {
    int done = fake_send_first(up, family, payload, fake_pos, &fake_pi,
                               strategy_fake_ttl(st), st->fmode == FAKE_MD5, ttl_generation);
    if (done > 0) {
      if (desync_counter) (*desync_counter)++;
      int cur = done;
      for (int i = 0; i < nsplits; i++) {
        if (splits[i] > cur && splits[i] < len) {
          if (sock_send_all(up, payload + cur, (size_t)(splits[i] - cur), 0) != 0)
            return -1;
          sock_wait_sent(up, 8);
          cur = splits[i];
        }
      }
      if (cur < len)
        return sock_send_all(up, payload + cur, (size_t)(len - cur), 0);
      return 0;
    }
    /* Graceful fallback when peer is local/RFC1918 and no explicit splits exist. */
    if (nsplits == 0) {
      if (desync_counter) (*desync_counter)++;
      return send_disordered(up, family, payload, 0, fake_pos, len, 1);
    }
  }

  if (desync_counter && st->n_ops) (*desync_counter)++;

  int bounds[MAX_OPS + 2]; int nb = 0;
  bounds[nb++] = 0;
  for (int i = 0; i < nsplits; i++)
    if (splits[i] > 0 && splits[i] < len) bounds[nb++] = splits[i];
  bounds[nb++] = len;

  if (nb <= 2) return send_chunked_cap(up, payload, len, max_seg);

  if (disorder) {
    if (send_disordered(up, family, payload, bounds[0], bounds[1], bounds[2],
                        st->fake_ttl) != 0) return -1;
    for (int i = 2; i + 1 < nb; i++) {
      if (bounds[i + 1] > bounds[i]) {
        sock_wait_sent(up, 10);
        if (send_chunked_cap(up, payload + bounds[i],
                             bounds[i + 1] - bounds[i], max_seg) != 0) return -1;
      }
    }
    return 0;
  }

  for (int i = 0; i + 1 < nb; i++) {
    if (bounds[i + 1] > bounds[i]) {
      if (send_chunked_cap(up, payload + bounds[i],
                           bounds[i + 1] - bounds[i], max_seg) != 0) return -1;
      if (i + 2 < nb) sock_wait_sent(up, 10);
    }
  }
  return 0;
}
