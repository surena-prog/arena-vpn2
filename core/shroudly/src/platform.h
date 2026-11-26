/*
 * Shroudly Core — platform abstraction
 * Only OS-provided APIs are used: BSD sockets / Winsock, pthreads / Win32 threads.
 */
#ifndef SHROUDLY_PLATFORM_H
#define SHROUDLY_PLATFORM_H

/* Expose getaddrinfo/addrinfo and friends on glibc/musl/macOS. */
#if !defined(_WIN32)
  #ifndef _GNU_SOURCE
  #define _GNU_SOURCE
  #endif
  #ifndef _DEFAULT_SOURCE
  #define _DEFAULT_SOURCE
  #endif
  #ifndef _DARWIN_C_SOURCE
  #define _DARWIN_C_SOURCE
  #endif
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
  #define WIN32_LEAN_AND_MEAN
  #endif
  #include <winsock2.h>
  #include <ws2tcpip.h>
  #include <windows.h>
  typedef SOCKET sock_t;
  #define SOCK_INVALID INVALID_SOCKET
  #define sock_errno() WSAGetLastError()
  #define SE_CONNRESET WSAECONNRESET
  #define SE_TIMEDOUT  WSAETIMEDOUT
  #define SE_INTR      WSAEINTR
  #define SE_WOULDBLOCK WSAEWOULDBLOCK
  #define SE_INPROGRESS WSAEWOULDBLOCK
  typedef int socklen_t_compat;
  #define SHUT_WR_C SD_SEND
  #define SHUT_RDWR_C SD_BOTH
#else
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <netinet/in.h>
  #include <netinet/tcp.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  #include <poll.h>
  #include <unistd.h>
  #include <errno.h>
  #include <pthread.h>
  typedef int sock_t;
  #define SOCK_INVALID (-1)
  #define sock_errno() errno
  #define SE_CONNRESET ECONNRESET
  #define SE_TIMEDOUT  ETIMEDOUT
  #define SE_INTR      EINTR
  #define SE_WOULDBLOCK EWOULDBLOCK
  #define SE_INPROGRESS EINPROGRESS
  #define SHUT_WR_C SHUT_WR
  #define SHUT_RDWR_C SHUT_RDWR
#endif

/* ── lifecycle ─────────────────────────────────────────────────────────── */
struct addrinfo;
int  plat_init(void);
void plat_cleanup(void);
/* Bounded OS resolution: caps concurrent getaddrinfo calls (1 in router-safe
 * mode, 4 otherwise) so CPE dnsmasq cannot be flooded and session drain cannot
 * deadlock on stacked libc resolver threads. */
int plat_getaddrinfo(const char *host, const char *service,
                     const struct addrinfo *hints, struct addrinfo **out);
unsigned plat_resolver_active(void);
void plat_set_router_safe(int router_safe);
int  plat_is_router_safe(void);

/* ── sockets ───────────────────────────────────────────────────────────── */
void sock_close(sock_t s);
void sock_close_graceful(sock_t s);
int  sock_set_nodelay(sock_t s, int on);
int  sock_set_keepalive(sock_t s);
int  sock_set_nonblock(sock_t s, int on);
int  sock_set_timeouts(sock_t s, int ms);
int  sock_get_ttl(sock_t s, int family);
int  sock_set_ttl(sock_t s, int family, int ttl);
void sock_set_min_ttl(int min_ttl);
int  sock_get_min_ttl(void);
/* Wait until the kernel has transmitted everything queued on s (best effort, max_ms). */
void sock_wait_sent(sock_t s, int max_ms);
/* Like sock_wait_sent, returning 1 only when the kernel confirmed the unsent
 * queue drained to zero (SIOCOUTQNSD == 0), or 0 on timeout / unsupported OS.
 * Callers using zero-copy vmsplice pages MUST check this before mutating the
 * backing page in place (LN-23). */
int  sock_wait_sent_drained(sock_t s, int max_ms);
/* Whether this kernel lets a client socket ask for TCP Fast Open
 * (TCP_FASTOPEN_CONNECT): Linux 4.11+, macOS 10.11+, Windows 10+. Measured once
 * per process on a throwaway socket and remembered — an option the kernel does
 * not know is not an error, and a probe per connection would be a syscall for
 * nothing. The answer is reported in the log at start, so a field report says
 * what the device actually supports instead of what the platform claims. */
int  sock_fastopen_capable(void);
/* Pre-connect TCP_MAXSEG clamp (LN-22). Must be called before connect().
 * Returns verified effective MSS (>0) on success, or -1 if rejected by kernel. */
int  sock_set_maxseg(sock_t s, int mss);
/* Rootless proactive Auto-TTL hop calibration (LN-23): sends bounded parallel
 * non-blocking TCP SYN probes at TTL {4, 7, 10, 14} with IP_RECVERR enabled,
 * harvesting ICMP Time Exceeded from MSG_ERRQUEUE and/or SYN-ACK completion.
 * Returns calibrated safe decoy TTL (2..12), or 0 when indeterminate. */
int  sock_probe_path_ttl(const struct sockaddr *sa, int salen, int max_ms);

/* Kernel-level TCP silent-stall telemetry (LN-01: SIOCOUTQ + TCP_INFO). */
#define SOCK_TCP_STALL_THRESHOLD_MS 2500
#define SOCK_TCP_STALL_MIN_RETRANS  2

typedef struct {
  int      unsent_bytes;    /* SIOCOUTQ: total unacked + unsent bytes in send buffer */
  int      notsent_bytes;   /* SIOCOUTQNSD / tcpi_notsent_bytes */
  uint32_t total_retrans;   /* TCP_INFO tcpi_total_retrans */
  uint32_t rtt_us;          /* TCP_INFO tcpi_rtt (microseconds) */
  uint64_t bytes_acked;     /* TCP_INFO tcpi_bytes_acked (RFC 4898) */
  uint64_t bytes_received;  /* TCP_INFO tcpi_bytes_received */
} sock_tcp_health;

typedef struct {
  int      initialized;
  int      stalled_reported;
  uint64_t last_acked_bytes;
  uint64_t stall_since_ms;
  uint32_t baseline_retrans;
} sock_tcp_stall_tracker;

int  sock_tcp_health_sample(sock_t s, sock_tcp_health *out);
void sock_tcp_stall_reset(sock_tcp_stall_tracker *tr);
/* Pure state-machine step: returns 1 on the transition into a confirmed silent
 * TCP blackhole (unsent_bytes > 0, zero tcpi_bytes_acked progress for >= 2500ms,
 * and >= 2 retransmissions since stall start), 0 otherwise (including healthy
 * one-way uploads where tcpi_bytes_acked continues advancing). */
int  sock_tcp_stall_step(sock_tcp_stall_tracker *tr, const sock_tcp_health *h, uint64_t now_ms_val);

/* Connect with timeout. Returns 0 on success, -2 when timeout_ms ran out with
 * no answer, -1 on any other failure (refused, unreachable, ...). */
int  sock_connect_timeout(sock_t s, const struct sockaddr *sa, int salen, int timeout_ms);
/* Send all bytes; flags passed to send(). Returns 0 on success, -1 on error. */
int  sock_send_all(sock_t s, const uint8_t *buf, size_t len, int flags);
/* 1 when a socket error (sock_errno()) means the other end reset or closed
 * the connection — or something on the path did, posing as it. */
int  sock_err_peer_gone(int err);
/* Poll a single socket for readability. 1 readable, 0 timeout, -1 error. */
int  sock_wait_readable(sock_t s, int timeout_ms);
/* Poll two sockets for readability. Returns bitmask (1 = a, 2 = b), 0 timeout, -1 error. */
int  sock_wait_either(sock_t a, sock_t b, int timeout_ms);
/* Poll up to SOCK_POLL_MAX sockets for readability. ready[i] is set to 1 for
 * each one that is readable, closed or in error (a read then says which), else
 * 0. Returns how many are ready, 0 on timeout, -1 on error. */
#define SOCK_POLL_MAX 16
int  sock_wait_any(const sock_t *s, int n, int timeout_ms, int *ready);
/* Connecting to several addresses side by side. sock_connect_start begins a
 * connect without waiting for it: 0 connected at once, 1 under way (the socket
 * is non-blocking meanwhile), -1 failed. sock_connect_wait waits up to
 * timeout_ms for any of n connects under way (n at most SOCK_POLL_MAX) and sets
 * done[i] to 1 (connected, and back in blocking mode), -1 (failed) or 0 (still
 * going). Returns how many finished, 0 on timeout, -1 on error. */
int  sock_connect_start(sock_t s, const struct sockaddr *sa, int salen);
int  sock_connect_wait(const sock_t *s, int n, int timeout_ms, int *done);

/* ── threads & sync ────────────────────────────────────────────────────── */
typedef void *(*thread_fn)(void *);
int  thread_spawn(thread_fn fn, void *arg, size_t stack_size);

typedef struct {
#ifdef _WIN32
  CRITICAL_SECTION cs;
#else
  pthread_mutex_t m;
#endif
} mutex_t;
void mutex_init(mutex_t *m);
void mutex_lock(mutex_t *m);
void mutex_unlock(mutex_t *m);

/* ── time & LN-27 half-open dial pacer ─────────────────────────────────── */
uint64_t now_ms(void);
void     sleep_ms(int ms);

#define PLAT_HALF_OPEN_WAN_INFLIGHT_MAX      64
#define PLAT_HALF_OPEN_ROUTER_INFLIGHT_MAX   24
#define PLAT_HALF_OPEN_PACE_MS               18u  /* ~55 outbound dials/sec steady-state */
#define PLAT_HALF_OPEN_WAN_BURST_TOKENS      24u
#define PLAT_HALF_OPEN_ROUTER_BURST_TOKENS   12u
#define PLAT_HALF_OPEN_WAN_MAX_QUEUE_MS    4500u
#define PLAT_HALF_OPEN_ROUTER_MAX_QUEUE_MS 3500u

/* Schedules one non-loopback half-open outbound TCP dial (`LN-27` / `FG-08`).
 * Allows an instant zero-wait burst (`24` WAN / `12` router-safe), paces steady
 * storms at ~55 dials/sec (`18ms`), and returns -1 without advancing
 * `*next_dial_ms` when queued delay would exceed the storm cap (`4500ms`/`3500ms`). */
int plat_half_open_schedule(uint64_t now_val, int router_safe,
                            uint64_t *next_dial_ms, uint64_t *out_wait_ms);

#endif
