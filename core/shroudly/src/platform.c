#include "platform.h"
#include <stdatomic.h>
#include <stddef.h>
#include <string.h>
#include <stdlib.h>

#ifndef _WIN32
  #include <fcntl.h>
  #include <signal.h>
  #include <time.h>
  #include <sys/ioctl.h>
  #include <sys/resource.h>
  #ifdef __linux__
    #include <linux/sockios.h>
    #include <linux/errqueue.h>
  #endif
#endif

int plat_init(void) {
#ifdef _WIN32
  WSADATA wsa;
  return WSAStartup(MAKEWORD(2, 2), &wsa) == 0 ? 0 : -1;
#else
  signal(SIGPIPE, SIG_IGN);
  /* Every relayed connection holds two sockets, and one that has to work
   * through its techniques holds a few more for a while. A process often
   * starts with room for only 256 (macOS) or 1024 (Linux): raise that to what
   * the system allows, as Node and the browsers do. Nothing here uses
   * select(), so a high descriptor number is no problem. */
  struct rlimit rl;
  if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY && rl.rlim_cur < 8192) {
    rlim_t want = (rl.rlim_max == RLIM_INFINITY || rl.rlim_max > 8192) ? 8192 : rl.rlim_max;
    if (want > rl.rlim_cur) { rl.rlim_cur = want; setrlimit(RLIMIT_NOFILE, &rl); }
  }
  return 0;
#endif
}

void plat_cleanup(void) {
#ifdef _WIN32
  WSACleanup();
#endif
}

void sock_close(sock_t s) {
  if (s == SOCK_INVALID) return;
#ifdef _WIN32
  closesocket(s);
#else
  close(s);
#endif
}

/* Close a client's connection so that what was last sent to it arrives: a
 * socket closed with unread bytes waiting is reset at once (always on
 * Windows), and a reset can throw away a reply still on its way, such as a
 * refusal. So: no more sending, read what is left for a moment, then close. */
void sock_close_graceful(sock_t s) {
  if (s == SOCK_INVALID) return;
#ifdef _WIN32
  shutdown(s, SD_SEND);
#else
  shutdown(s, SHUT_WR);
#endif
  sock_set_timeouts(s, 100);
  char b[512];
  uint64_t end = now_ms() + 200;
  while (now_ms() < end && recv(s, b, sizeof b, 0) > 0) {}
  sock_close(s);
}

int sock_set_nodelay(sock_t s, int on) {
  int v = on ? 1 : 0;
  return setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&v, sizeof(v));
}

int sock_set_keepalive(sock_t s) {
  int v = 1;
  return setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (const char *)&v, sizeof(v));
}

int sock_set_nonblock(sock_t s, int on) {
#ifdef _WIN32
  u_long m = on ? 1 : 0;
  return ioctlsocket(s, FIONBIO, &m);
#else
  int fl = fcntl(s, F_GETFL, 0);
  if (fl < 0) return -1;
  fl = on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK);
  return fcntl(s, F_SETFL, fl);
#endif
}

int sock_set_timeouts(sock_t s, int ms) {
#ifdef _WIN32
  DWORD t = (DWORD)ms;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof(t));
  return setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof(t));
#else
  struct timeval tv;
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  return setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

int sock_get_ttl(sock_t s, int family) {
  int v = 0;
#ifdef _WIN32
  int len = sizeof(v);
#else
  socklen_t len = sizeof(v);
#endif
  int r;
  if (family == AF_INET6)
    r = getsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (char *)&v, &len);
  else
    r = getsockopt(s, IPPROTO_IP, IP_TTL, (char *)&v, &len);
  if (r != 0 || v <= 0 || v > 255) return 64;
  return v;
}

static _Atomic int g_sock_min_ttl = 1;

void sock_set_min_ttl(int min_ttl) {
  int clamped = min_ttl < 1 ? 1 : (min_ttl > 8 ? 8 : min_ttl);
  atomic_store_explicit(&g_sock_min_ttl, clamped, memory_order_relaxed);
}

int sock_get_min_ttl(void) {
  return atomic_load_explicit(&g_sock_min_ttl, memory_order_relaxed);
}

int sock_set_ttl(sock_t s, int family, int ttl) {
  int floor_ttl = atomic_load_explicit(&g_sock_min_ttl, memory_order_relaxed);
  int v = (floor_ttl > 1 && ttl > 0 && ttl < floor_ttl) ? floor_ttl : ttl;
  if (family == AF_INET6)
    return setsockopt(s, IPPROTO_IPV6, IPV6_UNICAST_HOPS, (const char *)&v, sizeof(v));
  return setsockopt(s, IPPROTO_IP, IP_TTL, (const char *)&v, sizeof(v));
}

int sock_wait_sent_drained(sock_t s, int max_ms) {
#if defined(__linux__) && defined(SIOCOUTQNSD)
  /* Linux: wait until the not-yet-sent queue is empty so that each send()
   * leaves as its own segment (defeats autocorking/coalescing). TCP_NODELAY is
   * already set on the socket; draining SIOCOUTQNSD guarantees the bytes are on
   * the wire before the next chunk is written, so they cannot be coalesced. */
  uint64_t deadline = now_ms() + (uint64_t)(max_ms > 0 ? max_ms : 0);
  int ioctl_ok = 1;
  int drained = 0;
  for (;;) {
    int pending = 0;
    if (ioctl(s, SIOCOUTQNSD, &pending) != 0) { ioctl_ok = 0; break; }
    if (pending <= 0) { drained = 1; break; }
    if (now_ms() >= deadline) break;
    struct timespec ts = {0, 150000}; /* 0.15 ms */
    nanosleep(&ts, NULL);
  }
  /* A final tiny yield so the next send() starts a fresh segment even if the
   * NIC/driver briefly held the queue (or 2 ms fallback if SIOCOUTQNSD unsupported). */
  if (!ioctl_ok) {
    sleep_ms(2);
    return 0;
  }
  if (drained) {
    struct timespec ts = {0, 300000};
    nanosleep(&ts, NULL);
  }
  return drained;
#elif defined(__APPLE__)
  /* macOS has no SIOCOUTQNSD. With TCP_NODELAY set, a short sleep lets the
   * pending small segment leave before the next write, which is enough to keep
   * the SNI split across segments in practice. */
  (void)s;
  (void)max_ms;
  struct timespec ts = {0, 1500000}; /* 1.5 ms */
  nanosleep(&ts, NULL);
  return 0;
#else
  /* Windows: TCP_NODELAY prevents Nagle coalescing of small writes; a brief
   * sleep ensures the previous segment is handed to the stack first. */
  (void)s;
  (void)max_ms;
  sleep_ms(2);
  return 0;
#endif
}

void sock_wait_sent(sock_t s, int max_ms) {
  (void)sock_wait_sent_drained(s, max_ms);
}

int sock_set_maxseg(sock_t s, int mss) {
  if (s == SOCK_INVALID || mss <= 0) return -1;
  int clamped = mss < 64 ? 64 : (mss > 1460 ? 1460 : mss);
#if !defined(_WIN32) && defined(TCP_MAXSEG)
  if (setsockopt(s, IPPROTO_TCP, TCP_MAXSEG, (const char *)&clamped, sizeof(clamped)) != 0)
    return -1;
  int actual = 0;
  socklen_t len = sizeof(actual);
  if (getsockopt(s, IPPROTO_TCP, TCP_MAXSEG, (char *)&actual, &len) == 0 && actual > 0)
    return actual;
  return clamped;
#else
  (void)clamped;
  return -1;
#endif
}

int sock_probe_path_ttl(const struct sockaddr *sa, int salen, int max_ms) {
#if defined(__linux__)
  if (!sa || salen <= 0) return 0;
  if (sa->sa_family != AF_INET && sa->sa_family != AF_INET6) return 0;
  static const int PROBE_TTLS[4] = { 4, 7, 10, 14 };
  sock_t ps[4] = { SOCK_INVALID, SOCK_INVALID, SOCK_INVALID, SOCK_INVALID };
  int state[4] = { 0, 0, 0, 0 }; /* 0 = pending, -1 = TTL expired, 1 = reached */
  int opened = 0;
  for (int i = 0; i < 4; i++) {
    sock_t s = socket(sa->sa_family, SOCK_STREAM, IPPROTO_TCP);
    if (s == SOCK_INVALID) continue;
    int one = 1;
    if (sa->sa_family == AF_INET6) {
      #ifdef IPV6_RECVERR
      (void)setsockopt(s, IPPROTO_IPV6, IPV6_RECVERR, &one, sizeof(one));
      #endif
    } else {
      #ifdef IP_RECVERR
      (void)setsockopt(s, IPPROTO_IP, IP_RECVERR, &one, sizeof(one));
      #endif
    }
    (void)sock_set_ttl(s, sa->sa_family, PROBE_TTLS[i]);
    if (sock_set_nonblock(s, 1) != 0) { sock_close(s); continue; }
    int rc = connect(s, sa, (socklen_t)salen);
    if (rc == 0) {
      state[i] = 1;
      sock_close(s);
      continue;
    }
    if (errno != EINPROGRESS) {
      if (errno == ECONNREFUSED) state[i] = 1;
      sock_close(s);
      continue;
    }
    ps[i] = s;
    opened++;
  }

  uint64_t deadline = now_ms() + (uint64_t)(max_ms > 0 ? max_ms : 180);
  while (opened > 0) {
    uint64_t cur = now_ms();
    if (cur >= deadline) break;
    struct pollfd pfds[4];
    int map[4];
    int nfds = 0;
    for (int i = 0; i < 4; i++) {
      if (ps[i] == SOCK_INVALID) continue;
      pfds[nfds].fd = ps[i];
      pfds[nfds].events = POLLOUT;
      pfds[nfds].revents = 0;
      map[nfds] = i;
      nfds++;
    }
    if (nfds == 0) break;
    int wait_slice = (int)(deadline - cur);
    if (wait_slice > 60) wait_slice = 60;
    int pr;
    do { pr = poll(pfds, (nfds_t)nfds, wait_slice); } while (pr < 0 && errno == EINTR);
    if (pr <= 0) continue;

    for (int k = 0; k < nfds; k++) {
      if (!pfds[k].revents) continue;
      int idx = map[k];
      sock_t s = ps[idx];
      int expired = 0;
      if (pfds[k].revents & POLLERR) {
        char cbuf[256];
        char dbuf[8];
        struct iovec iov = { dbuf, sizeof(dbuf) };
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);
        if (recvmsg(s, &msg, MSG_ERRQUEUE | MSG_DONTWAIT) >= 0) {
          for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
            if ((cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_RECVERR) ||
                (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_RECVERR)) {
              const struct sock_extended_err *ee = (const struct sock_extended_err *)CMSG_DATA(cm);
              if ((ee->ee_origin == SO_EE_ORIGIN_ICMP && ee->ee_type == 11) ||
                  (ee->ee_origin == SO_EE_ORIGIN_ICMP6 && ee->ee_type == 3)) {
                expired = 1;
              }
            }
          }
        }
      }
      int err = 0;
      socklen_t elen = sizeof(err);
      (void)getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &elen);
      if (expired) {
        state[idx] = -1;
      } else if ((pfds[k].revents & POLLOUT) && (err == 0 || err == ECONNREFUSED)) {
        state[idx] = 1;
      } else if (err != 0 && err != EINPROGRESS && err != EALREADY) {
        state[idx] = (err == EHOSTUNREACH || err == ETIMEDOUT) ? -1 : 0;
      } else {
        continue;
      }
      sock_close(s);
      ps[idx] = SOCK_INVALID;
      opened--;
    }
    /* Early exit once we know the lowest TTL that reached the server. */
    int reached_low = -1;
    for (int i = 0; i < 4; i++) {
      if (state[i] == 1) { reached_low = i; break; }
    }
    if (reached_low == 0) break;
    if (reached_low > 0) {
      int all_lower_known = 1;
      for (int j = 0; j < reached_low; j++) {
        if (state[j] == 0) { all_lower_known = 0; break; }
      }
      if (all_lower_known) break;
    }
  }

  for (int i = 0; i < 4; i++) {
    if (ps[i] != SOCK_INVALID) sock_close(ps[i]);
  }

  int min_reached = -1;
  int max_expired_ttl = 0;
  for (int i = 0; i < 4; i++) {
    if (state[i] == 1 && min_reached < 0) min_reached = i;
    if (state[i] == -1 && PROBE_TTLS[i] > max_expired_ttl) max_expired_ttl = PROBE_TTLS[i];
  }
  int floor_ttl = sock_get_min_ttl();
  if (floor_ttl < 2) floor_ttl = 2;
  if (min_reached == 0) return floor_ttl; /* server is <= 4 hops away */
  if (min_reached > 0) {
    int safe = PROBE_TTLS[min_reached - 1];
    if (max_expired_ttl > safe && max_expired_ttl < PROBE_TTLS[min_reached])
      safe = max_expired_ttl;
    if (safe < floor_ttl) safe = floor_ttl;
    if (safe > 12) safe = 12;
    return safe;
  }
  if (max_expired_ttl > 0) {
    int safe = max_expired_ttl > 9 ? 9 : max_expired_ttl;
    return safe < floor_ttl ? floor_ttl : safe;
  }
  return 0;
#else
  (void)sa;
  (void)salen;
  (void)max_ms;
  return 0;
#endif
}

#if defined(__linux__)
/* ABI-exact prefix of Linux UAPI struct tcp_info (linux/tcp.h, Linux 4.2+ and
 * Android API 24+ Bionic). Kept local so <netinet/tcp.h> and <linux/tcp.h>
 * never collide in glibc or NDK builds. */
typedef struct {
  uint8_t  tcpi_u8[8];
  uint32_t tcpi_rto;
  uint32_t tcpi_ato;
  uint32_t tcpi_snd_mss;
  uint32_t tcpi_rcv_mss;
  uint32_t tcpi_unacked;
  uint32_t tcpi_sacked;
  uint32_t tcpi_lost;
  uint32_t tcpi_retrans;
  uint32_t tcpi_fackets;
  uint32_t tcpi_last_data_sent;
  uint32_t tcpi_last_ack_sent;
  uint32_t tcpi_last_data_recv;
  uint32_t tcpi_last_ack_recv;
  uint32_t tcpi_pmtu;
  uint32_t tcpi_rcv_ssthresh;
  uint32_t tcpi_rtt;
  uint32_t tcpi_rttvar;
  uint32_t tcpi_snd_ssthresh;
  uint32_t tcpi_snd_cwnd;
  uint32_t tcpi_advmss;
  uint32_t tcpi_reordering;
  uint32_t tcpi_rcv_rtt;
  uint32_t tcpi_rcv_space;
  uint32_t tcpi_total_retrans;
  uint64_t tcpi_pacing_rate;
  uint64_t tcpi_max_pacing_rate;
  uint64_t tcpi_bytes_acked;
  uint64_t tcpi_bytes_received;
  uint32_t tcpi_segs_out;
  uint32_t tcpi_segs_in;
  uint32_t tcpi_notsent_bytes;
} shroudly_uapi_tcp_info;
#endif

int sock_tcp_health_sample(sock_t s, sock_tcp_health *out) {
  if (!out || s == SOCK_INVALID) return -1;
  memset(out, 0, sizeof(*out));
#if defined(__linux__) && defined(TCP_INFO)
  int outq = 0;
  #ifdef SIOCOUTQ
  if (ioctl(s, SIOCOUTQ, &outq) == 0 && outq > 0) out->unsent_bytes = outq;
  #endif
  int notsent = 0;
  #ifdef SIOCOUTQNSD
  if (ioctl(s, SIOCOUTQNSD, &notsent) == 0 && notsent > 0) out->notsent_bytes = notsent;
  #endif
  shroudly_uapi_tcp_info ti;
  memset(&ti, 0, sizeof(ti));
  socklen_t len = sizeof(ti);
  if (getsockopt(s, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0) return -1;
  if (len < (socklen_t)(offsetof(shroudly_uapi_tcp_info, tcpi_bytes_acked) + sizeof(uint64_t)))
    return -1;
  out->total_retrans = ti.tcpi_total_retrans;
  out->rtt_us = ti.tcpi_rtt;
  out->bytes_acked = ti.tcpi_bytes_acked;
  if (len >= (socklen_t)(offsetof(shroudly_uapi_tcp_info, tcpi_bytes_received) + sizeof(uint64_t)))
    out->bytes_received = ti.tcpi_bytes_received;
  if (out->notsent_bytes == 0 &&
      len >= (socklen_t)(offsetof(shroudly_uapi_tcp_info, tcpi_notsent_bytes) + sizeof(uint32_t))) {
    out->notsent_bytes = (int)ti.tcpi_notsent_bytes;
  }
  return 0;
#else
  return -1;
#endif
}

void sock_tcp_stall_reset(sock_tcp_stall_tracker *tr) {
  if (tr) memset(tr, 0, sizeof(*tr));
}

int sock_tcp_stall_step(sock_tcp_stall_tracker *tr, const sock_tcp_health *h, uint64_t now_ms_val) {
  if (!tr || !h) return 0;
  if (!tr->initialized) {
    tr->initialized = 1;
    tr->stalled_reported = 0;
    tr->last_acked_bytes = h->bytes_acked;
    tr->baseline_retrans = h->total_retrans;
    tr->stall_since_ms = h->unsent_bytes > 0 ? now_ms_val : 0;
    return 0;
  }
  /* Healthy forward ACK progress (including one-way uploads!) or an empty send
   * queue clears any pending stall window immediately. */
  if (h->bytes_acked > tr->last_acked_bytes || h->unsent_bytes <= 0) {
    tr->last_acked_bytes = h->bytes_acked;
    tr->baseline_retrans = h->total_retrans;
    tr->stall_since_ms = h->unsent_bytes > 0 ? now_ms_val : 0;
    tr->stalled_reported = 0;
    return 0;
  }
  if (tr->stall_since_ms == 0) {
    tr->stall_since_ms = now_ms_val;
    tr->baseline_retrans = h->total_retrans;
    return 0;
  }
  uint64_t elapsed = now_ms_val >= tr->stall_since_ms ? (now_ms_val - tr->stall_since_ms) : 0;
  uint32_t retrans_delta = h->total_retrans >= tr->baseline_retrans
      ? (h->total_retrans - tr->baseline_retrans) : 0;
  if (elapsed >= SOCK_TCP_STALL_THRESHOLD_MS && retrans_delta >= SOCK_TCP_STALL_MIN_RETRANS) {
    if (!tr->stalled_reported) {
      tr->stalled_reported = 1;
      return 1;
    }
  }
  return 0;
}

int sock_connect_timeout(sock_t s, const struct sockaddr *sa, int salen, int timeout_ms) {
  if (sock_set_nonblock(s, 1) != 0) return -1;
  int r = connect(s, sa, salen);
  if (r != 0) {
    int e = sock_errno();
#ifdef _WIN32
    if (e != WSAEWOULDBLOCK && e != WSAEINPROGRESS) { sock_set_nonblock(s, 0); return -1; }
#else
    if (e != EINPROGRESS) { sock_set_nonblock(s, 0); return -1; }
#endif
#ifdef _WIN32
    WSAPOLLFD p;
    p.fd = s; p.events = POLLWRNORM; p.revents = 0;
    r = WSAPoll(&p, 1, timeout_ms);
#else
    struct pollfd p;
    p.fd = s; p.events = POLLOUT; p.revents = 0;
    do { r = poll(&p, 1, timeout_ms); } while (r < 0 && errno == EINTR);
#endif
    /* -2: nothing came back in time, which is not the same as a refusal —
     * the caller may have cut the wait short itself. */
    if (r <= 0) { sock_set_nonblock(s, 0); return r == 0 ? -2 : -1; }
    int err = 0;
#ifdef _WIN32
    int len = sizeof(err);
#else
    socklen_t len = sizeof(err);
#endif
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &len) != 0 || err != 0) {
      sock_set_nonblock(s, 0);
      return -1;
    }
  }
  sock_set_nonblock(s, 0);
  return 0;
}

int sock_send_all(sock_t s, const uint8_t *buf, size_t len, int flags) {
  size_t off = 0;
  while (off < len) {
    size_t chunk = len - off;
    if (chunk > 0x40000000) chunk = 0x40000000;
#ifdef _WIN32
    int n = send(s, (const char *)buf + off, (int)chunk, flags);
#else
  #ifdef MSG_NOSIGNAL
    int n = (int)send(s, buf + off, chunk, flags | MSG_NOSIGNAL);
  #else
    int n = (int)send(s, buf + off, chunk, flags);
  #endif
#endif
    if (n < 0) {
      if (sock_errno() == SE_INTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    off += (size_t)n;
  }
  return 0;
}

int sock_err_peer_gone(int err) {
#ifdef _WIN32
  return err == WSAECONNRESET || err == WSAECONNABORTED || err == WSAESHUTDOWN || err == WSAENOTCONN;
#else
  return err == ECONNRESET || err == EPIPE || err == ECONNABORTED || err == ENOTCONN;
#endif
}

int sock_wait_readable(sock_t s, int timeout_ms) {
#ifdef _WIN32
  WSAPOLLFD p;
  p.fd = s; p.events = POLLRDNORM; p.revents = 0;
  int r = WSAPoll(&p, 1, timeout_ms);
  if (r < 0) return -1;
  if (r == 0) return 0;
  return 1;
#else
  struct pollfd p;
  p.fd = s; p.events = POLLIN; p.revents = 0;
  int r;
  do { r = poll(&p, 1, timeout_ms); } while (r < 0 && errno == EINTR);
  if (r < 0) return -1;
  if (r == 0) return 0;
  return 1;
#endif
}

int sock_wait_either(sock_t a, sock_t b, int timeout_ms) {
#ifdef _WIN32
  WSAPOLLFD p[2];
  p[0].fd = a; p[0].events = POLLRDNORM; p[0].revents = 0;
  p[1].fd = b; p[1].events = POLLRDNORM; p[1].revents = 0;
  int r = WSAPoll(p, 2, timeout_ms);
#else
  struct pollfd p[2];
  p[0].fd = a; p[0].events = POLLIN; p[0].revents = 0;
  p[1].fd = b; p[1].events = POLLIN; p[1].revents = 0;
  int r;
  do { r = poll(p, 2, timeout_ms); } while (r < 0 && errno == EINTR);
#endif
  if (r < 0) return -1;
  if (r == 0) return 0;
  int mask = 0;
  if (p[0].revents) mask |= 1;
  if (p[1].revents) mask |= 2;
  return mask;
}

int sock_wait_any(const sock_t *s, int n, int timeout_ms, int *ready) {
  if (n <= 0 || n > SOCK_POLL_MAX) return -1;
#ifdef _WIN32
  WSAPOLLFD p[SOCK_POLL_MAX];
  for (int i = 0; i < n; i++) { p[i].fd = s[i]; p[i].events = POLLRDNORM; p[i].revents = 0; }
  int r = WSAPoll(p, (ULONG)n, timeout_ms);
#else
  struct pollfd p[SOCK_POLL_MAX];
  for (int i = 0; i < n; i++) { p[i].fd = s[i]; p[i].events = POLLIN; p[i].revents = 0; }
  int r;
  do { r = poll(p, (nfds_t)n, timeout_ms); } while (r < 0 && errno == EINTR);
#endif
  if (r < 0) return -1;
  int k = 0;
  for (int i = 0; i < n; i++) { ready[i] = p[i].revents != 0; k += ready[i]; }
  return k;
}

int sock_fastopen_capable(void) {
  static int cached = -1;
  if (cached >= 0) return cached;
  cached = 0;
#if defined(TCP_FASTOPEN_CONNECT)
  sock_t probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (probe != SOCK_INVALID) {
    int one = 1;
    if (setsockopt(probe, IPPROTO_TCP, TCP_FASTOPEN_CONNECT,
                   (const char *)&one, sizeof(one)) == 0) {
      cached = 1;
    }
    sock_close(probe);
  }
#endif
  return cached;
}

int sock_connect_start(sock_t s, const struct sockaddr *sa, int salen) {
  if (sock_set_nonblock(s, 1) != 0) return -1;
  if (connect(s, sa, salen) == 0) { sock_set_nonblock(s, 0); return 0; }
  int e = sock_errno();
#ifdef _WIN32
  if (e == WSAEWOULDBLOCK || e == WSAEINPROGRESS) return 1;
#else
  if (e == EINPROGRESS || e == EINTR) return 1;
#endif
  return -1;
}

/* Whether a connect that has come back from waiting worked. */
static int connect_ok(sock_t s) {
  int err = 0;
#ifdef _WIN32
  int len = sizeof(err);
#else
  socklen_t len = sizeof(err);
#endif
  if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &len) != 0 || err != 0) return 0;
  sock_set_nonblock(s, 0);
  return 1;
}

int sock_connect_wait(const sock_t *s, int n, int timeout_ms, int *done) {
  if (n <= 0 || n > SOCK_POLL_MAX) return -1;
  for (int i = 0; i < n; i++) done[i] = 0;
#ifdef _WIN32
  /* select, not WSAPoll: before Windows 10 2004, WSAPoll does not report a
   * refused connect at all, so it would look like one that never answers. */
  fd_set wr, ex;
  FD_ZERO(&wr); FD_ZERO(&ex);
  for (int i = 0; i < n; i++) { FD_SET(s[i], &wr); FD_SET(s[i], &ex); }
  struct timeval tv;
  tv.tv_sec = timeout_ms / 1000; tv.tv_usec = (timeout_ms % 1000) * 1000;
  int r = select(0, NULL, &wr, &ex, &tv);
  if (r == SOCKET_ERROR) return -1;
  if (r == 0) return 0;
  int k = 0;
  for (int i = 0; i < n; i++) {
    if (FD_ISSET(s[i], &ex)) { done[i] = -1; k++; }
    else if (FD_ISSET(s[i], &wr)) { done[i] = connect_ok(s[i]) ? 1 : -1; k++; }
  }
  return k;
#else
  struct pollfd p[SOCK_POLL_MAX];
  for (int i = 0; i < n; i++) { p[i].fd = s[i]; p[i].events = POLLOUT; p[i].revents = 0; }
  int r;
  do { r = poll(p, (nfds_t)n, timeout_ms); } while (r < 0 && errno == EINTR);
  if (r < 0) return -1;
  int k = 0;
  for (int i = 0; i < n; i++) {
    if (!p[i].revents) continue;
    done[i] = (p[i].revents & POLLOUT) && connect_ok(s[i]) ? 1 : -1;
    k++;
  }
  return k;
#endif
}

/* ── threads ───────────────────────────────────────────────────────────── */

#ifdef _WIN32
typedef struct { thread_fn fn; void *arg; } win_tramp_t;
static DWORD WINAPI win_tramp(LPVOID p) {
  win_tramp_t t = *(win_tramp_t *)p;
  free(p);
  t.fn(t.arg);
  return 0;
}
#endif

int thread_spawn(thread_fn fn, void *arg, size_t stack_size) {
#ifdef _WIN32
  win_tramp_t *t = (win_tramp_t *)malloc(sizeof(*t));
  if (!t) return -1;
  t->fn = fn; t->arg = arg;
  HANDLE h = CreateThread(NULL, stack_size, win_tramp, t, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
  if (!h) { free(t); return -1; }
  CloseHandle(h);
  return 0;
#else
  pthread_attr_t attr;
  pthread_t th;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  if (stack_size) pthread_attr_setstacksize(&attr, stack_size);
  int r = pthread_create(&th, &attr, fn, arg);
  pthread_attr_destroy(&attr);
  return r == 0 ? 0 : -1;
#endif
}

void mutex_init(mutex_t *m) {
#ifdef _WIN32
  InitializeCriticalSection(&m->cs);
#else
  pthread_mutex_init(&m->m, NULL);
#endif
}
void mutex_lock(mutex_t *m) {
#ifdef _WIN32
  EnterCriticalSection(&m->cs);
#else
  pthread_mutex_lock(&m->m);
#endif
}
void mutex_unlock(mutex_t *m) {
#ifdef _WIN32
  LeaveCriticalSection(&m->cs);
#else
  pthread_mutex_unlock(&m->m);
#endif
}

/* Time since boot, plus a day. Shroudly starts at login, a minute after boot:
 * without the day, a time stamp set back by a time-to-live would wrap round to
 * the far future and an expired entry would look brand new. */
#define CLOCK_BASE_MS (24ull * 60 * 60 * 1000)

uint64_t now_ms(void) {
#ifdef _WIN32
  return CLOCK_BASE_MS + (uint64_t)GetTickCount64();
#else
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return CLOCK_BASE_MS + (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
#endif
}

void sleep_ms(int ms) {
#ifdef _WIN32
  Sleep((DWORD)ms);
#else
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  nanosleep(&ts, NULL);
#endif
}

/* Count across all native resolver users, including probes and DNS refresh.
 * Non-blocking concurrency ceiling (1 on router-safe Wi-Fi modems, 4 otherwise)
 * prevents app-burst fallback queries from saturating consumer CPE dnsmasq or
 * piling up uncancellable libc getaddrinfo threads across session drain. */
#define PLAT_RESOLVER_MAX_CONCURRENT      4u
#define PLAT_RESOLVER_ROUTER_SAFE_MAX     1u

static _Atomic unsigned g_resolver_active;
static _Atomic int      g_resolver_router_safe;

unsigned plat_resolver_active(void) { return atomic_load(&g_resolver_active); }
void plat_set_router_safe(int router_safe) {
  atomic_store_explicit(&g_resolver_router_safe, router_safe ? 1 : 0, memory_order_relaxed);
}
int plat_is_router_safe(void) {
  return atomic_load_explicit(&g_resolver_router_safe, memory_order_relaxed);
}

int plat_getaddrinfo(const char *host, const char *service,
                     const struct addrinfo *hints, struct addrinfo **out) {
  if (out) *out = NULL;
  unsigned cap = plat_is_router_safe() ? PLAT_RESOLVER_ROUTER_SAFE_MAX : PLAT_RESOLVER_MAX_CONCURRENT;
  unsigned prev = atomic_fetch_add(&g_resolver_active, 1);
  if (prev >= cap) {
    atomic_fetch_sub(&g_resolver_active, 1);
#ifdef EAI_AGAIN
    return EAI_AGAIN;
#else
    return -1;
#endif
  }
  int rc = getaddrinfo(host, service, hints, out);
  atomic_fetch_sub(&g_resolver_active, 1);
  return rc;
}

int plat_half_open_schedule(uint64_t now_val, int router_safe,
                            uint64_t *next_dial_ms, uint64_t *out_wait_ms) {
  if (out_wait_ms) *out_wait_ms = 0;
  if (!next_dial_ms) return 0;

  uint64_t pace_ms = PLAT_HALF_OPEN_PACE_MS;
  uint64_t burst_tokens = router_safe
      ? PLAT_HALF_OPEN_ROUTER_BURST_TOKENS
      : PLAT_HALF_OPEN_WAN_BURST_TOKENS;
  uint64_t max_queue_ms = router_safe
      ? PLAT_HALF_OPEN_ROUTER_MAX_QUEUE_MS
      : PLAT_HALF_OPEN_WAN_MAX_QUEUE_MS;
  uint64_t burst_window_ms = pace_ms * burst_tokens;

  if (*next_dial_ms > now_val + max_queue_ms + pace_ms) {
    *next_dial_ms = now_val;
  }

  uint64_t floor_ms = now_val > burst_window_ms ? (now_val - burst_window_ms) : 0;
  if (*next_dial_ms < floor_ms) {
    *next_dial_ms = floor_ms;
  }

  uint64_t scheduled = *next_dial_ms;
  uint64_t wait_ms = scheduled > now_val ? (scheduled - now_val) : 0;
  if (wait_ms > max_queue_ms) {
    return -1;
  }

  *next_dial_ms = scheduled + pace_ms;
  if (out_wait_ms) *out_wait_ms = wait_ms;
  return 0;
}
