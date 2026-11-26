#ifndef SHROUDLY_PROTO_H
#define SHROUDLY_PROTO_H

#include <stddef.h>
#include <stdint.h>

typedef enum { PROTO_UNKNOWN = 0, PROTO_TLS = 1, PROTO_HTTP = 2 } proto_kind;

typedef struct {
  proto_kind kind;
  /* TLS: absolute offset/length of the SNI hostname inside the buffer.
   * HTTP: absolute offset/length of the Host header value. -1 if absent. */
  int host_off;
  int host_len;
  /* Second-Level Domain (SLD) label span inside the buffer (zapret2 midsld /
   * endsld anchor, e.g. "googlevideo" inside rr4---sn-abc.googlevideo.com). */
  int sld_off;
  int sld_len;
  /* TLS only: absolute offset of the SNI extension header (type 0x0000). */
  int sni_ext_off;
  /* TLS only: absolute offset of the Encrypted ClientHello extension header
   * (type 0xfe0d), -1 when absent. With ECH the SNI above is the *cover*
   * (public_name): still the right bytes to cut at, but no longer the name the
   * DPI is deciding on. The `ech` anchor resolves here. */
  int ech_ext_off;
  /* TLS only: absolute offset of the ALPN extension header (type 0x0010), -1
   * when absent. Used by the `alpn` anchor when SNI-derived markers are
   * meaningless (ECH) or absent (GREASE / resumption). */
  int alpn_ext_off;
  /* HTTP only: offset of the "Host" header name (start of line). */
  int http_hdr_off;
  /* TLS only: total length of the first TLS record (5 + record length). */
  int tls_record_total;
  /* TLS only: ClientHello legacy_session_id (0..32 bytes) for RFC 8446 §4.1.3
   * ServerHello echo verification & fake-decoy leak detection (SH-04). */
  int tls_sid_len;
  uint8_t tls_sid[32];
  char host[256];
} proto_info;

/* Mask XORed into decoy TLS ClientHello SessionID bytes so read_reply() /
 * BlockCheck can detect with 0% false positives if a low-TTL fake packet
 * accidentally reached a nearby CDN edge. */
#define SHROUDLY_DECOY_SID_XOR 0x5Au

/* Returns how many bytes of a first TLS record are expected given the bytes
 * seen so far: 0 if the buffer does not start a TLS handshake record. */
int  tls_expected_len(const uint8_t *buf, size_t len);

/* Inspect the first client payload. */
void proto_inspect(const uint8_t *buf, size_t len, proto_info *out);

/* True if buf starts an HTTP/1.x request line. */
int  http_is_request(const uint8_t *buf, size_t len);

/* True when an HTTP response matches known ISP / national filter block-page or
 * redirect signatures (e.g. 10.10.34.34..36, peyvandha.ir, raw-IP filter). */
int  http_reply_is_dpi_block(const uint8_t *buf, size_t len, const char *req_host);

/* True only for case (a) of tls_server_hello_sid_mismatch below: the reply
 * echoes the XOR-watermarked decoy SessionID, which can only happen when the
 * low-TTL decoy itself reached the server. The caller uses this as the TTL
 * oracle (the decoy TTL was too high for that destination); the spoofed-
 * ServerHello case must not trigger it. */
int  tls_server_hello_echoes_decoy(const proto_info *pi, const uint8_t *sr, int sr_len);

/* True when a TLS ServerHello either (a) echoes our XOR-watermarked decoy
 * SessionID (meaning a low-TTL OP_FAKE packet reached the server) or (b) is a
 * TLS 1.3 ServerHello (ext 0x002b) whose legacy_session_id_echo mismatches
 * the client's SessionID (spoofed DPI ServerHello, byedpi neq_tls_sid). */
int  tls_server_hello_sid_mismatch(const proto_info *pi, const uint8_t *sr, int sr_len);

/* True when a UDP payload begins a DTLS 1.0/1.2/1.3 ClientHello datagram. */
int  dtls_is_client_hello(const uint8_t *p, int len);

#endif
