/*
 * Isolated JNI bridge into shroudly-core (MIT License, Codeshare Technology Ltd)
 * packaged as libshroudlycore_jni.so for Arena VPN's :vpn process.
 *
 * Compiled with -fvisibility=hidden and -DSHROUDLY_NO_MAIN so zero symbols
 * collide with libarena_jni.so (Rust Aether) or libhev-socks5-tunnel.so.
 */
#include <jni.h>

#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "engine.h"
#include "probe.h"

/* LN-31: the embedded desync engine. desync.c, strategy.c and proto.c are
 * already linked into this .so (build-shroudly.sh globs every .c in src) -- they were
 * simply never reachable from Java, so the VLESS engine could only do its two
 * hard-coded splits while Shroudly's whole 37-preset arsenal sat unused next
 * to it. */
#include "desync.h"
#include "deception.h"
#include "strategy.h"
#include "proto.h"
#include "fake.h"

static atomic_int g_arena_shroudly_busy;

#define SHROUDLY_ERR_BUSY      (-100)
#define SHROUDLY_ERR_NO_MEMORY (-101)

static void free_argv_list(char **argv, int n) {
    if (!argv) return;
    for (int i = 0; i < n; i++) {
        free(argv[i]);
    }
    free(argv);
}

/* LN-31 / BUG-2026-234: the address family of a connected socket.
 *
 * `desync_send_first()` forwards this to `sock_get_ttl()` / `sock_set_ttl()`,
 * which pick IP_TTL or IPV6_UNICAST_HOPS from it.
 *
 * The bridge used to pass a hard-coded AF_INET. On an IPv6 socket that is not a
 * clean failure: `setsockopt(IPPROTO_IP, IP_TTL, ...)` *succeeds*, but IP_TTL
 * and IPV6_UNICAST_HOPS are independent stores, so the hop limit the wire
 * carries does not change. Measured on the host used for the test: with only
 * IP_TTL=1 set, a datagram arrived at hop limit 64, while IPV6_UNICAST_HOPS=1
 * arrived at 1.
 *
 * That made the TTL-dependent techniques (disorder, disoob, multioob, fake) not
 * just inert but harmful on IPv6 -- a "fake" ClientHello supposed to die at the
 * first router went all the way to the real destination -- and silent, because
 * `send_disordered()` only degrades when the setsockopt itself errors.
 *
 * The engine derives the family from the resolved `sockaddr` (engine.c:1765,
 * :1798); this bridge only holds a descriptor, so `getsockname()` on the
 * connected socket is the equivalent source of truth -- it reports the family
 * the connection actually uses, which is exactly what the TTL calls need.
 *
 * Falls back to AF_INET (the old behaviour) when the descriptor is unusable, so
 * a probe against a closed socket cannot change the outcome of a send it would
 * have failed anyway. */
/* Visible to the test harness only (SHROUDLY_JNI_TESTING is set by
 * scripts/test-shroudly-jni.sh); the shipping build keeps -fvisibility=hidden,
 * so this changes nothing about what the .so exports. */
#if defined(SHROUDLY_JNI_TESTING)
#define SHROUDLY_TEST_API __attribute__((visibility("default")))
#else
#define SHROUDLY_TEST_API
#endif

SHROUDLY_TEST_API int shroudly_socket_family(int fd) {
    struct sockaddr_storage ss;
    socklen_t sl = (socklen_t)sizeof ss;
    memset(&ss, 0, sizeof ss);
    if (fd < 0 || getsockname(fd, (struct sockaddr *)&ss, &sl) != 0) return AF_INET;
    if (ss.ss_family == AF_INET6 || ss.ss_family == AF_INET) return (int)ss.ss_family;
    return AF_INET;
}

JNIEXPORT jint JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeRun(
    JNIEnv *env,
    jclass cls,
    jobjectArray jargs,
    jint cmd_fd,
    jint event_fd
) {
    (void)cls;
    int expected = 0;
    if (!atomic_compare_exchange_strong(&g_arena_shroudly_busy, &expected, 1)) {
        if (cmd_fd >= 0) close(cmd_fd);
        if (event_fd >= 0) close(event_fd);
        return SHROUDLY_ERR_BUSY;
    }

    int n = jargs ? (*env)->GetArrayLength(env, jargs) : 0;
    int argc = n + 1;
    char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    int ok = argv != NULL;
    if (ok) {
        argv[0] = strdup("shroudly-core");
        ok = argv[0] != NULL;
    }

    for (int i = 0; ok && i < n; i++) {
        jstring s = (jstring)(*env)->GetObjectArrayElement(env, jargs, i);
        const char *c = s ? (*env)->GetStringUTFChars(env, s, NULL) : NULL;
        argv[i + 1] = c ? strdup(c) : NULL;
        if (c) (*env)->ReleaseStringUTFChars(env, s, c);
        if (s) (*env)->DeleteLocalRef(env, s);
        ok = argv[i + 1] != NULL;
    }

    FILE *in = ok ? fdopen(cmd_fd, "r") : NULL;
    FILE *out = in ? fdopen(event_fd, "w") : NULL;
    if (!in || !out) {
        if (in) fclose(in);
        else if (cmd_fd >= 0) close(cmd_fd);
        if (event_fd >= 0) close(event_fd);
        free_argv_list(argv, argc);
        atomic_store(&g_arena_shroudly_busy, 0);
        return SHROUDLY_ERR_NO_MEMORY;
    }

    int rc = engine_main(argc, argv, in, out, 1);

    engine_output_off();
    fclose(out);
    fclose(in);
    free_argv_list(argv, argc);
    atomic_store(&g_arena_shroudly_busy, 0);
    return rc;
}

JNIEXPORT jboolean JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeIsBusy(JNIEnv *env, jclass cls) {
    (void)env;
    (void)cls;
    return (atomic_load(&g_arena_shroudly_busy) != 0 || engine_has_workers() || probe_is_busy())
        ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVersion(JNIEnv *env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, "shroudly-core-embedded-2.10-ln-wave3");
}

/*
 * Wave-3 MCI Anti-DPI JNI Helper: Sends `jbuf[offset .. offset+length)` + appended
 * `urgent_byte` (`0x00`) in ONE `send(..., MSG_OOB)` syscall so the TCP payload
 * segment itself carries `TH_URG=1` (`dialMode = "oob.0,0"` parity for Direct VLESS).
 * Returns payload bytes sent (`0..length`), or `-1` on socket error.
 */
JNIEXPORT jint JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeSendTcpOobSegment(
    JNIEnv *env,
    jclass cls,
    jint fd,
    jbyteArray jbuf,
    jint offset,
    jint length,
    jint urgent_byte
) {
    (void)cls;
    if (fd < 0 || !jbuf || offset < 0 || length < 0 || length > 4094) {
        return -1;
    }
    jsize total = (*env)->GetArrayLength(env, jbuf);
    if (offset > total || length > total - offset) {
        return -1;
    }
    uint8_t seg[4096];
    if (length > 0) {
        (*env)->GetByteArrayRegion(env, jbuf, offset, length, (jbyte *)seg);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            return -1;
        }
    }
    uint8_t u = (uint8_t)(urgent_byte & 0xff);
    seg[length] = u;
    sock_set_nodelay((sock_t)fd, 1);
    ssize_t sent = send((sock_t)fd, (const char *)seg, (size_t)(length + 1), MSG_OOB);
    if (sent < 0) {
        return -1;
    }
    if (sent <= length) {
        if (sent < length &&
            sock_send_all((sock_t)fd, seg + sent, (size_t)(length - sent), 0) != 0) {
            return -1;
        }
        if (send((sock_t)fd, (const char *)&u, 1, MSG_OOB) != 1) {
            return -1;
        }
    }
    return length;
}

/*
 * Fast 64-bit word-aligned RFC 6455 WebSocket XOR frame masker (zero heap copy).
 * `mask32` packs the 4-byte masking key in big-endian byte order:
 *   byte[0] = (mask32 >> 24) & 0xff, ..., byte[3] = mask32 & 0xff.
 */
static void shroudly_ws_xor_mask_bytes(uint8_t *p, size_t len, uint32_t mask32) {
    const uint8_t m[4] = {
        (uint8_t)(mask32 >> 24),
        (uint8_t)(mask32 >> 16),
        (uint8_t)(mask32 >> 8),
        (uint8_t)(mask32)
    };
    size_t i = 0;
    while (i < len && (((uintptr_t)(p + i)) & 7u) != 0u) {
        p[i] ^= m[i & 3u];
        i++;
    }
    if (len - i >= 8u) {
        uint8_t m_rot[8];
        for (size_t j = 0; j < 8u; j++) {
            m_rot[j] = m[(i + j) & 3u];
        }
        uint64_t mask64 = 0;
        memcpy(&mask64, m_rot, sizeof(mask64));
        uint64_t *w = (uint64_t *)(void *)(p + i);
        size_t words = (len - i) >> 3;
        for (size_t k = 0; k < words; k++) {
            w[k] ^= mask64;
        }
        i += words << 3;
    }
    while (i < len) {
        p[i] ^= m[i & 3u];
        i++;
    }
}

JNIEXPORT void JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeWsXorMask(
    JNIEnv *env,
    jclass cls,
    jbyteArray jbuf,
    jint offset,
    jint length,
    jint mask32
) {
    (void)cls;
    if (!jbuf || offset < 0 || length <= 0) return;
    jsize total = (*env)->GetArrayLength(env, jbuf);
    if (offset > total || length > total - offset) return;

    /* Avoid GetPrimitiveArrayCritical so concurrent WebSocket streams never pin ART's GC. */
    uint8_t stack_buf[4096];
    jint pos = offset;
    jint rem = length;
    uint32_t cur_mask = (uint32_t)mask32;
    while (rem > 0) {
        jint chunk = rem > (jint)sizeof(stack_buf) ? (jint)sizeof(stack_buf) : rem;
        (*env)->GetByteArrayRegion(env, jbuf, pos, chunk, (jbyte *)stack_buf);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            return;
        }
        shroudly_ws_xor_mask_bytes(stack_buf, (size_t)chunk, cur_mask);
        (*env)->SetByteArrayRegion(env, jbuf, pos, chunk, (const jbyte *)stack_buf);
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
            return;
        }
        /* chunk (4096) is a multiple of 4, so cur_mask byte phase stays identical */
        pos += chunk;
        rem -= chunk;
    }
}

/*
 * LN-01: Sample Linux/Android socket TCP health (SIOCOUTQ + TCP_INFO) without root.
 * Writes 6 int64 metrics into `jout`:
 *   [0] unsent_bytes (SIOCOUTQ)
 *   [1] notsent_bytes (SIOCOUTQNSD / tcpi_notsent_bytes)
 *   [2] total_retrans (tcpi_total_retrans)
 *   [3] rtt_us (tcpi_rtt)
 *   [4] bytes_acked (tcpi_bytes_acked)
 *   [5] bytes_received (tcpi_bytes_received)
 */
JNIEXPORT jboolean JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeInspectTcpHealth(
    JNIEnv *env,
    jclass cls,
    jint fd,
    jlongArray jout
) {
    (void)cls;
    if (fd < 0 || !jout || (*env)->GetArrayLength(env, jout) < 6) {
        return JNI_FALSE;
    }
    sock_tcp_health h;
    if (sock_tcp_health_sample((sock_t)fd, &h) != 0) {
        return JNI_FALSE;
    }
    jlong vals[6];
    vals[0] = (jlong)h.unsent_bytes;
    vals[1] = (jlong)h.notsent_bytes;
    vals[2] = (jlong)h.total_retrans;
    vals[3] = (jlong)h.rtt_us;
    vals[4] = (jlong)h.bytes_acked;
    vals[5] = (jlong)h.bytes_received;
    (*env)->SetLongArrayRegion(env, jout, 0, 6, vals);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        return JNI_FALSE;
    }
    return JNI_TRUE;
}


/* ── LN-31: embedded desync on the VLESS first flight ───────────────────────
 *
 * The VLESS engine owns a connected TCP socket and the first bytes it wants to
 * send (a ClientHello, or an HTTP request on port 80). Until now its only
 * anti-DPI tool was two fixed split points. These three calls let it use the
 * same machinery the Shroudly engine uses: classify the payload, resolve a
 * preset (or a custom DSL), then send the first flight with the technique
 * applied.
 *
 * They deliberately hold no state: no engine, no config, no globals beyond the
 * desync counters, so nothing here can collide with nativeRun's single engine
 * (the `g_arena_shroudly_busy` flag stays untouched). A VLESS socket is
 * independent of a running Shroudly engine and both may exist at once.
 */

/* Number of built-in presets, so the UI can offer them without a second table
 * that would drift from strategy.c. */
JNIEXPORT jint JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetCount(
    JNIEnv *env,
    jclass cls
) {
    (void)env; (void)cls;
    return (jint)strategy_preset_count();
}

/* The same ordered preset ladder Shroudly uses internally. Returning the
 * strategy.c order (rather than duplicating its ECH/MCI logic in Kotlin) keeps
 * VLESS Auto in lockstep with the native engine as presets evolve. */
JNIEXPORT jstring JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetOrder(
    JNIEnv *env,
    jclass cls,
    jboolean ech_present
) {
    (void)cls;
    int indices[STRATEGY_MAX_PRESETS];
    const int count = strategy_ladder_order(
        indices,
        STRATEGY_MAX_PRESETS,
        ech_present == JNI_TRUE
    );
    char encoded[STRATEGY_MAX_PRESETS * 4 + 1];
    size_t used = 0;
    for (int i = 0; i < count; i++) {
        const int n = snprintf(encoded + used, sizeof(encoded) - used,
                               "%s%d", i == 0 ? "" : ",", indices[i]);
        if (n < 0 || (size_t)n >= sizeof(encoded) - used) return NULL;
        used += (size_t)n;
    }
    encoded[used] = '\0';
    return (*env)->NewStringUTF(env, encoded);
}

/* Human-readable technique name for a preset index, or NULL when out of range.
 * Returned as a Java String, so the editor can show "tlsrec+midsld" instead of
 * a number. */
JNIEXPORT jstring JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetName(
    JNIEnv *env,
    jclass cls,
    jint index
) {
    (void)cls;
    /* strategy_preset() clamps an out-of-range index to preset 0 instead of
     * returning NULL, so the range has to be checked here or a bad index from
     * Java would silently read back as "the first technique". */
    if (index < 0 || index >= strategy_preset_count()) return NULL;
    const strategy *st = strategy_preset((int)index);
    if (!st || !st->name[0]) return NULL;
    return (*env)->NewStringUTF(env, st->name);
}

/* Is `dsl` a strategy the engine can apply? Parsed with the same parser the
 * config file uses, so a spec accepted here is never rejected at send time. */
JNIEXPORT jboolean JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncValidate(
    JNIEnv *env,
    jclass cls,
    jstring jdsl
) {
    (void)cls;
    if (!jdsl) return JNI_FALSE;
    const char *dsl = (*env)->GetStringUTFChars(env, jdsl, NULL);
    if (!dsl) return JNI_FALSE;
    strategy st;
    int ok = strategy_parse(dsl, &st) == 0;
    (*env)->ReleaseStringUTFChars(env, jdsl, dsl);
    return ok ? JNI_TRUE : JNI_FALSE;
}

/* Apply the OP_MSS pre-connect option on a fresh TCP socket. The strategy
 * parser is shared with nativeDesyncFirst, so the editor's accepted DSL and
 * preset table cannot disagree about whether an MSS clamp is needed.
 *
 * Returns the effective MSS (>0) on success, 0 when the strategy has no MSS
 * operator, -1 for a bad descriptor/native socket-option failure, or -2 for
 * an unknown preset / invalid DSL. This must be called before connect(): on
 * Linux, TCP_MAXSEG set after connect only affects later packets, not the SYN
 * whose advertised MSS is the part these strategies need to shape. */
JNIEXPORT jint JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(
    JNIEnv *env,
    jclass cls,
    jint fd,
    jint preset,
    jstring jdsl
) {
    (void)cls;
    if (fd < 0) return -1;
    struct sockaddr_storage peer;
    socklen_t peer_len = (socklen_t)sizeof peer;
    if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) == 0) return -1;

    strategy parsed;
    const strategy *use = NULL;
    if (preset >= 0) {
        if (preset >= strategy_preset_count()) return -2;
        use = strategy_preset((int)preset);
        if (!use) return -2;
    } else {
        if (!jdsl) return -2;
        const char *dsl = (*env)->GetStringUTFChars(env, jdsl, NULL);
        if (!dsl) return -1;
        int ok = strategy_parse(dsl, &parsed) == 0;
        (*env)->ReleaseStringUTFChars(env, jdsl, dsl);
        if (!ok) return -2;
        use = &parsed;
    }

    const int requested = strategy_desired_mss(use);
    if (requested <= 0) return 0;
    const int effective = sock_set_maxseg((sock_t)fd, requested);
    return effective > 0 ? (jint)effective : -1;
}

/* Send the first flight on a connected socket, with the technique applied.
 *
 *   fd       connected TCP socket (the VLESS upstream, or a plain :80 one)
 *   buf      the exact bytes the client would send, consumed in place
 *   offset   start of the payload inside `buf`
 *   length   payload length
 *   preset   index from nativeDesyncPresetCount(), or -1 to use `dsl`
 *   dsl      custom strategy spec, used only when preset < 0
 *
 * Returns the number of payload bytes the peer will see (>= 0), or a negative
 * value: -1 bad argument, -2 the strategy did not parse, -3 the send failed
 * (possibly after partial transmission: the caller MUST close, never replay).
 *
 * The JVM array is read-only to this bridge. A private copy with TLS-record
 * headroom lets desync_send_first rewrite safely without modifying the caller.
 */
static jint desync_first(
    JNIEnv *env,
    jclass cls,
    jint fd,
    jbyteArray jbuf,
    jint offset,
    jint length,
    jint preset,
    jstring jdsl,
    jstring jfake_sni,
    jint fake_ttl,
    int configured
) {
    (void)cls;
    if (fd < 0 || !jbuf || offset < 0 || length <= 0) return -1;

    jsize total = (*env)->GetArrayLength(env, jbuf);
    if (offset > total || length > total - offset) return -1;

    /* desync_send_first fragments in place and can grow the payload by five
     * bytes per added record. Copy into a buffer with headroom rather than
     * writing into the caller's array, so a strategy that needs the room can
     * never overrun it, and so a failed send leaves the caller's bytes as they
     * were. */
    /* desync.c inserts at most MAX_TLSREC_CUTS (6) extra TLS records, five
     * bytes each, so 30 bytes of headroom is the worst case. The engine sizes
     * its own buffer the same way (RELAY_BUF); using the same constant shape
     * here keeps the two from disagreeing if the limit changes. */
    int cap = length + 30;
    uint8_t *payload = (uint8_t *)malloc((size_t)cap);
    if (!payload) return -1;
    (*env)->GetByteArrayRegion(env, jbuf, offset, length, (jbyte *)payload);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        free(payload);
        return -1;
    }

    /* Resolve the strategy exactly the way the engine does. */
    strategy st;
    const strategy *use = NULL;
    if (preset >= 0) {
        /* Same clamp-to-0 trap as above: an unknown preset must be refused,
         * not quietly turned into preset 0 and sent. */
        if (preset >= strategy_preset_count()) { free(payload); return -2; }
        use = strategy_preset((int)preset);
        if (!use) { free(payload); return -2; }
    } else {
        if (!jdsl) { free(payload); return -2; }
        const char *dsl = (*env)->GetStringUTFChars(env, jdsl, NULL);
        if (!dsl) { free(payload); return -1; }
        int ok = strategy_parse(dsl, &st) == 0;
        (*env)->ReleaseStringUTFChars(env, jdsl, dsl);
        if (!ok) { free(payload); return -2; }
        use = &st;
    }

    /* Classify, so anchors (midsld, hshdr, alpn, ...) resolve against the real
     * handshake instead of being skipped for an unknown payload. */
    proto_info pi;
    memset(&pi, 0, sizeof pi);
    proto_inspect(payload, (size_t)length, &pi);

    /* The TTL generation is what makes a fake-packet technique re-derive its
     * TTL after the network changes; 0 would freeze it at the process's first
     * guess. The engine captures it per connection (engine.c:685) for the same
     * reason, so capture it here too rather than passing a constant. */
    static _Atomic uint64_t desync_applied;
    const char *fake_sni = jfake_sni ? (*env)->GetStringUTFChars(env, jfake_sni, NULL) : NULL;
    if (jfake_sni && !fake_sni) { free(payload); return -1; }
    if (configured) fake_thread_override_begin(fake_sni, fake_ttl);
    int rc = desync_send_first((sock_t)fd, shroudly_socket_family(fd), payload, length, cap,
                               &pi, use, &desync_applied, fake_ttl_generation());
    if (configured) fake_thread_override_end();
    if (fake_sni) (*env)->ReleaseStringUTFChars(env, jfake_sni, fake_sni);
    free(payload);
    if (rc != 0) return -3;
    return (jint)length;
}


JNIEXPORT jint JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(
    JNIEnv *env, jclass cls, jint fd, jbyteArray buf, jint offset, jint length, jint preset, jstring dsl
) {
    return desync_first(env, cls, fd, buf, offset, length, preset, dsl, NULL, 0, 0);
}

JNIEXPORT jint JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirstConfigured(
    JNIEnv *env, jclass cls, jint fd, jbyteArray buf, jint offset, jint length, jint preset,
    jstring dsl, jstring fake_sni, jint fake_ttl
) {
    return desync_first(env, cls, fd, buf, offset, length, preset, dsl, fake_sni, fake_ttl, 1);
}

/* Separate transaction: no legacy desync fallback and no process-global engine config. */
JNIEXPORT jint JNICALL
Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVlessDeception(
    JNIEnv *env, jclass cls, jint fd, jbyteArray buf, jstring jdsl, jstring jsni, jint ttl
) {
    (void)cls;
    if (fd < 0 || !buf || !jdsl || !jsni || !(ttl == 0 || (ttl >= 2 && ttl <= 12))) return -2;
    jsize n = (*env)->GetArrayLength(env, buf);
    if (n < 9 || n > 65536) return -2;
    const char *dsl = (*env)->GetStringUTFChars(env, jdsl, NULL);
    if (!dsl) return -1;
    strategy st;
    int valid = strategy_parse(dsl, &st) == 0 && deception_strategy_supported(&st);
    (*env)->ReleaseStringUTFChars(env, jdsl, dsl);
    if (!valid) return -2;
    const char *sni = (*env)->GetStringUTFChars(env, jsni, NULL);
    if (!sni) return -1;
    uint8_t *real = malloc((size_t)n);
    if (!real) { (*env)->ReleaseStringUTFChars(env, jsni, sni); return -1; }
    (*env)->GetByteArrayRegion(env, buf, 0, n, (jbyte *)real);
    if ((*env)->ExceptionCheck(env)) {
        free(real); (*env)->ReleaseStringUTFChars(env, jsni, sni); return -1;
    }
    fake_thread_override_begin(sni, ttl);
    int result = deception_send_tls((sock_t)fd, shroudly_socket_family(fd), real, n, &st, fake_ttl_generation());
    fake_thread_override_end();
    free(real);
    (*env)->ReleaseStringUTFChars(env, jsni, sni);
    return result;
}
