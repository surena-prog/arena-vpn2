#include "proto.h"
#include <string.h>
#include <ctype.h>

static int rd16(const uint8_t *p) { return (p[0] << 8) | p[1]; }

int tls_expected_len(const uint8_t *buf, size_t len) {
  if (len < 1 || buf[0] != 0x16) return 0;
  if (len < 5) return 5; /* need the header */
  if (buf[1] != 0x03) return 0;
  int rl = rd16(buf + 3);
  if (rl <= 0 || rl > 16384 + 2048) return 0;
  return 5 + rl;
}

static void parse_tls(const uint8_t *buf, size_t len, proto_info *out) {
  if (len < 6 || buf[0] != 0x16 || buf[1] != 0x03) return;
  int rec_total = 5 + rd16(buf + 3);
  size_t end = (size_t)rec_total < len ? (size_t)rec_total : len;
  if (buf[5] != 0x01) return; /* ClientHello */
  out->kind = PROTO_TLS;
  out->tls_record_total = rec_total;

  size_t p = 5 + 4 + 2 + 32; /* rec hdr + hs hdr + version + random */
  if (p + 1 > end) return;
  int sid_len = buf[p];
  if (sid_len > 0 && sid_len <= 32 && p + 1 + (size_t)sid_len <= end) {
    out->tls_sid_len = sid_len;
    memcpy(out->tls_sid, buf + p + 1, (size_t)sid_len);
  }
  p += 1 + (size_t)sid_len;                 /* session id */
  if (p + 2 > end) return;
  p += 2 + (size_t)rd16(buf + p);           /* cipher suites */
  if (p + 1 > end) return;
  p += 1 + buf[p];                          /* compression */
  if (p + 2 > end) return;
  size_t ext_end = p + 2 + (size_t)rd16(buf + p);
  p += 2;
  if (ext_end > end) ext_end = end;

  while (p + 4 <= ext_end) {
    size_t ext_hdr = p;
    int type = rd16(buf + p);
    size_t elen = (size_t)rd16(buf + p + 2);
    p += 4;
    if (p + elen > ext_end) return;
    if (type == 0x0000 && elen >= 5 && out->host_off < 0) {
      out->sni_ext_off = (int)ext_hdr;
      /* list_len(2) type(1) name_len(2) name */
      if (buf[p + 2] != 0x00) return;
      size_t nlen = (size_t)rd16(buf + p + 3);
      size_t noff = p + 5;
      if (nlen == 0 || noff + nlen > p + elen) return;
      out->host_off = (int)noff;
      out->host_len = (int)nlen;
      size_t c = nlen < sizeof(out->host) - 1 ? nlen : sizeof(out->host) - 1;
      memcpy(out->host, buf + noff, c);
      out->host[c] = 0;
      /* Keep scanning: the ECH (0xfe0d) and ALPN (0x0010) offsets usually come
       * after the SNI extension, and the `ech`/`alpn` anchors need them. The
       * parse so far is unchanged - this used to return here. */
    } else if (type == 0xfe0d && elen > 0 && out->ech_ext_off < 0) {
      out->ech_ext_off = (int)ext_hdr;
    } else if (type == 0x0010 && elen > 0 && out->alpn_ext_off < 0) {
      out->alpn_ext_off = (int)ext_hdr;
    }
    p += elen;
  }
}

static const char *const METHODS[] = {
  "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "TRACE ", NULL
};

int http_is_request(const uint8_t *buf, size_t len) {
  for (int i = 0; METHODS[i]; i++) {
    size_t ml = strlen(METHODS[i]);
    if (len >= ml && memcmp(buf, METHODS[i], ml) == 0) return 1;
  }
  return 0;
}

static void parse_http(const uint8_t *buf, size_t len, proto_info *out) {
  if (!http_is_request(buf, len)) return;
  out->kind = PROTO_HTTP;
  /* scan header lines; stop at end of headers */
  size_t i = 0;
  while (i + 1 < len) {
    /* find next line start */
    while (i + 1 < len && !(buf[i] == '\r' && buf[i + 1] == '\n')) i++;
    if (i + 1 >= len) return;
    i += 2;
    if (i + 1 < len && buf[i] == '\r' && buf[i + 1] == '\n') return; /* end of headers */
    if (i + 5 <= len &&
        tolower(buf[i]) == 'h' && tolower(buf[i + 1]) == 'o' &&
        tolower(buf[i + 2]) == 's' && tolower(buf[i + 3]) == 't' && buf[i + 4] == ':') {
      size_t v = i + 5;
      while (v < len && (buf[v] == ' ' || buf[v] == '\t')) v++;
      size_t ve = v;
      while (ve < len && buf[ve] != '\r' && buf[ve] != '\n') ve++;
      while (ve > v && (buf[ve - 1] == ' ' || buf[ve - 1] == '\t')) ve--;
      /* Strip optional :port for non-IPv6 Host headers so host_len matches strlen(host) */
      size_t host_end = ve;
      if (v < ve && buf[v] != '[') {
        for (size_t k = ve; k > v; k--) {
          if (buf[k - 1] == ':') { host_end = k - 1; break; }
        }
      }
      out->http_hdr_off = (int)i;
      out->host_off = (int)v;
      out->host_len = (int)(host_end - v);
      size_t hl = host_end - v;
      if (hl >= sizeof(out->host)) hl = sizeof(out->host) - 1;
      memcpy(out->host, buf + v, hl);
      out->host[hl] = 0;
      return;
    }
  }
}

static const char *const SLD_PUBLIC_2LD[] = {
  "co.uk","org.uk","ac.uk","gov.uk","com.tr","net.tr","org.tr","gov.tr","edu.tr",
  "com.au","net.au","org.au","co.jp","ne.jp","or.jp","co.kr","or.kr","com.br",
  "co.in","net.in","org.in","com.cn","net.cn","org.cn","com.ru","org.ru","net.ru",
  "co.ir","ac.ir","gov.ir","org.ir","net.ir","id.ir","sch.ir", NULL
};

/* Compute the Second-Level Domain (SLD) span inside the original payload so
 * zapret2-style midsld / endsld cuts always land inside the brand label (e.g.
 * "googlevideo" in rr4---sn-abc.googlevideo.com) rather than an ephemeral
 * CDN prefix. */
static void compute_sld_span(proto_info *out) {
  out->sld_off = -1;
  out->sld_len = 0;
  if (out->host_off < 0 || out->host_len <= 0 || !out->host[0]) return;

  size_t n = strlen(out->host);
  while (n > 0 && out->host[n - 1] == '.') n--;
  if (n == 0 || strchr(out->host, ':') != NULL) return;

  int all_digits_dots = 1;
  int dots[64];
  int nd = 0;
  for (size_t i = 0; i < n; i++) {
    char c = out->host[i];
    if (!(c >= '0' && c <= '9') && c != '.') all_digits_dots = 0;
    if (c == '.' && nd < 64) dots[nd++] = (int)i;
  }
  if (all_digits_dots) return; /* IPv4 literal */

  if (nd == 0) {
    out->sld_off = out->host_off;
    out->sld_len = (int)n;
    return;
  }

  /* Check if the trailing two labels form a multi-part public suffix (e.g. co.uk, ac.ir). */
  int sld_idx = nd - 1; /* default: label immediately before last dot */
  if (nd >= 2) {
    const char *tail2 = out->host + dots[nd - 2] + 1;
    size_t tail2_len = n - (size_t)(dots[nd - 2] + 1);
    for (int i = 0; SLD_PUBLIC_2LD[i]; i++) {
      if (strlen(SLD_PUBLIC_2LD[i]) == tail2_len &&
          memcmp(tail2, SLD_PUBLIC_2LD[i], tail2_len) == 0) {
        sld_idx = nd - 2;
        break;
      }
    }
  }

  int start = (sld_idx > 0) ? (dots[sld_idx - 1] + 1) : 0;
  int end   = dots[sld_idx];
  if (end > start && end <= out->host_len) {
    out->sld_off = out->host_off + start;
    out->sld_len = end - start;
  } else {
    out->sld_off = out->host_off;
    out->sld_len = out->host_len;
  }
}

void proto_inspect(const uint8_t *buf, size_t len, proto_info *out) {
  memset(out, 0, sizeof(*out));
  out->host_off = -1;
  out->sld_off = -1;
  out->sni_ext_off = -1;
  out->ech_ext_off = -1;
  out->alpn_ext_off = -1;
  out->http_hdr_off = -1;
  if (len == 0) return;
  if (buf[0] == 0x16) parse_tls(buf, len, out);
  else parse_http(buf, len, out);
  for (char *c = out->host; *c; c++) *c = (char)tolower((unsigned char)*c);
  compute_sld_span(out);
}

static const uint8_t *mem_istr(const uint8_t *hay, size_t hlen, const char *needle) {
  size_t nlen = strlen(needle);
  if (nlen == 0 || hlen < nlen) return NULL;
  for (size_t i = 0; i + nlen <= hlen; i++) {
    size_t j = 0;
    while (j < nlen && tolower(hay[i + j]) == tolower((unsigned char)needle[j])) j++;
    if (j == nlen) return hay + i;
  }
  return NULL;
}

int http_reply_is_dpi_block(const uint8_t *buf, size_t len, const char *req_host) {
  (void)req_host;
  if (!buf || len < 12) return 0;
  if (memcmp(buf, "HTTP/1.0 ", 9) != 0 && memcmp(buf, "HTTP/1.1 ", 9) != 0) return 0;
  size_t scan = len < 2048 ? len : 2048;

  /* Explicit ISP / national filter block-page markers (Iran / Turkey / Russia). */
  static const char *const SIGNATURES[] = {
    "10.10.34.",
    "2001:4188:2:600:",
    "peyvandha.ir",
    "arian.ir",
    "btk.gov.tr",
    "warning.rt.ru",
    "eais.rkn.gov.ru",
    NULL
  };
  for (int i = 0; SIGNATURES[i]; i++) {
    if (mem_istr(buf, scan, SIGNATURES[i]) != NULL) return 1;
  }

  /* zapret2 HttpReplyLooksLikeDPIRedirect: compact 301/302/303/307 redirect to
   * a private RFC1918 filter gateway (http://10.x.x.x / http://192.168.x.x). */
  int code = (buf[9] - '0') * 100 + (buf[10] - '0') * 10 + (buf[11] - '0');
  if ((code == 301 || code == 302 || code == 303 || code == 307) && len < 640) {
    const uint8_t *loc = mem_istr(buf, scan, "\r\nlocation:");
    if (loc) {
      loc += 11;
      while (loc < buf + scan && (*loc == ' ' || *loc == '\t')) loc++;
      size_t rem = (size_t)(buf + scan - loc);
      if ((rem >= 10 && mem_istr(loc, 10, "http://10.") == loc) ||
          (rem >= 15 && mem_istr(loc, 15, "http://192.168.") == loc)) {
        return 1;
      }
    }
  }
  return 0;
}

int dtls_is_client_hello(const uint8_t *p, int len) {
  /* DTLS 1.0 (0xfeff) / 1.2 & 1.3 record layer (0xfefd):
   * ContentType = Handshake (22 = 0x16), Version = 0xfe 0xff/0xfd,
   * Epoch (2B) + Sequence (6B) + Length (2B) = 13-byte record header,
   * HandshakeType at byte 13 = ClientHello (1 = 0x01). */
  if (!p || len < 25) return 0;
  if (p[0] != 0x16 || p[1] != 0xfe) return 0;
  if (p[2] != 0xff && p[2] != 0xfd) return 0;
  int rlen = (p[11] << 8) | p[12];
  if (rlen < 12 || 13 + 1 > len) return 0;
  return p[13] == 0x01;
}

/* ServerHello header + legacy_session_id_echo, validated once for both
 * predicates below. Returns 0 when the buffer is not a parsable ServerHello. */
static int server_hello_sid(const uint8_t *sr, int sr_len,
                            const uint8_t **sid, int *sid_len) {
  if (!sr || sr_len < 44) return 0;
  if (sr[0] != 0x16 || sr[1] != 0x03 || sr[2] > 0x04 || sr[5] != 0x02) return 0;
  int rec_end = 5 + rd16(sr + 3);
  if (rec_end > sr_len) rec_end = sr_len;
  if (44 > rec_end) return 0;
  int l = sr[43];
  if (l < 0 || l > 32 || 44 + l > rec_end) return 0;
  if (sid) *sid = sr + 44;
  *sid_len = l;
  return 1;
}

int tls_server_hello_echoes_decoy(const proto_info *pi, const uint8_t *sr, int sr_len) {
  if (!pi || pi->kind != PROTO_TLS || pi->tls_sid_len < 4) return 0;
  const uint8_t *sid;
  int sid_len;
  if (!server_hello_sid(sr, sr_len, &sid, &sid_len)) return 0;
  if (sid_len != pi->tls_sid_len) return 0;
  /* The decoy XORs every SessionID byte with SHROUDLY_DECOY_SID_XOR (0x5A). */
  for (int i = 0; i < sid_len; i++)
    if (sid[i] != (uint8_t)(pi->tls_sid[i] ^ SHROUDLY_DECOY_SID_XOR)) return 0;
  return 1;
}

int tls_server_hello_sid_mismatch(const proto_info *pi, const uint8_t *sr, int sr_len) {
  if (!pi || pi->kind != PROTO_TLS || pi->tls_sid_len <= 0) return 0;

  /* 1. Detect leaked OP_FAKE decoy (catches both TLS 1.2 & TLS 1.3). */
  if (tls_server_hello_echoes_decoy(pi, sr, sr_len)) return 1;

  int sr_sid_len;
  if (!server_hello_sid(sr, sr_len, NULL, &sr_sid_len)) return 0;
  int rec_end = 5 + rd16(sr + 3);
  if (rec_end > sr_len) rec_end = sr_len;

  /* 2. Detect spoofed TLS 1.3 ServerHello (hufrea/byedpi neq_tls_sid):
   *    RFC 8446 §4.1.3 requires TLS 1.3 ServerHello (presence of extension
   *    0x002b supported_versions) to echo legacy_session_id identically. */
  int ext_pos = 44 + sr_sid_len + 2 + 1; /* cipher_suite(2) + compression(1) */
  if (ext_pos + 2 <= rec_end) {
    int ext_len = rd16(sr + ext_pos);
    int ext_end = ext_pos + 2 + ext_len;
    if (ext_end > rec_end) ext_end = rec_end;
    int p = ext_pos + 2;
    int has_tls13_ver = 0;
    while (p + 4 <= ext_end) {
      int etype = rd16(sr + p);
      int elen  = rd16(sr + p + 2);
      p += 4;
      if (p + elen > ext_end) break;
      if (etype == 0x002b) { has_tls13_ver = 1; break; }
      p += elen;
    }
    if (has_tls13_ver) {
      if (sr_sid_len != pi->tls_sid_len) return 1;
      if (memcmp(sr + 44, pi->tls_sid, (size_t)sr_sid_len) != 0) return 1;
    }
  }
  return 0;
}
