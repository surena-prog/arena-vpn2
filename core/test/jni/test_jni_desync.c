/*
 * Runs the shipped JNI exports in shroudly_jni.c against a fake JNIEnv.
 *
 * This exists because the C suite otherwise tests the *logic* the bridge calls
 * (desync_send_first, strategy_parse) but never the bridge itself, so the guard
 * that turns an out-of-range preset into "refused" instead of "silently send
 * technique 0" had no test that could fail. Restoring the old code here is
 * caught: both range guards removed makes preset n and preset 999 return -3
 * (sent) instead of -2 (refused).
 *
 * jni_stub.h is a signature-faithful stand-in for the NDK's jni.h, which the
 * host toolchain does not ship. It is not a replacement for building against
 * the real NDK -- it only has the entry points these tests drive.
 *
 * Run with: scripts/test-shroudly-jni.sh
 */
/* Runs the REAL nativeDesyncFirst (from shroudly_jni.c) against a fake
 * JNIEnv, so the preset guard and the buffer shape are exercised as shipped
 * rather than as a copy. */
#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#include "strategy.h"
#include "fake.h"

/* ---- fake Java array/string objects -------------------------------- */
typedef struct { jbyte *data; jsize len; } FakeArr;
typedef struct { char *s; } FakeStr;
static char g_new_string_buf[512];
static FakeStr g_new_string;

static jsize f_GetArrayLength(JNIEnv *e, jarray a) { (void)e; return ((FakeArr*)a)->len; }
static void f_GetByteArrayRegion(JNIEnv *e, jbyteArray a, jsize off, jsize n, jbyte *buf) {
    (void)e; memcpy(buf, ((FakeArr*)a)->data + off, (size_t)n);
}
static void f_GetByteArrayElements(JNIEnv *e, jbyteArray a, jboolean *i) { (void)e;(void)a;(void)i; }
static void f_ReleaseByteArrayElements(JNIEnv *e, jbyteArray a, jbyte *p, jint m) { (void)e;(void)a;(void)p;(void)m; }
static void f_SetByteArrayRegion(JNIEnv *e, jbyteArray a, jsize o, jsize n, const jbyte *b){(void)e;(void)a;(void)o;(void)n;(void)b;}
static void f_SetLongArrayRegion(JNIEnv *e, jlongArray a, jsize o, jsize n, const jlong *v){(void)e;(void)a;(void)o;(void)n;(void)v;}
static jboolean f_ExceptionCheck(JNIEnv *e) { (void)e; return JNI_FALSE; }
static void f_ExceptionClear(JNIEnv *e) { (void)e; }
static const char *f_GetStringUTFChars(JNIEnv *e, jstring s, jboolean *i) { (void)e;(void)i; return ((FakeStr*)s)->s; }
static void f_ReleaseStringUTFChars(JNIEnv *e, jstring s, const char *c) { (void)e;(void)s;(void)c; }
static jstring f_NewStringUTF(JNIEnv *e, const char *c) {
    (void)e;
    if (!c) return NULL;
    snprintf(g_new_string_buf, sizeof g_new_string_buf, "%s", c);
    g_new_string.s = g_new_string_buf;
    return (jstring)&g_new_string;
}
static jint f_ThrowNew(JNIEnv *e, jclass c, const char *m) { (void)e;(void)c;(void)m; return 0; }
static jclass f_FindClass(JNIEnv *e, const char *n) { (void)e;(void)n; return NULL; }
static jint f_GetVersion(JNIEnv *e) { (void)e; return 0x00010008; }
static jobject f_GetObjectArrayElement(struct JNINativeInterface_ *e, jobjectArray a, jsize i){(void)e;(void)a;(void)i;return NULL;}
static void f_DeleteLocalRef(struct JNINativeInterface_ *e, jobject o){(void)e;(void)o;}

static struct JNINativeInterface_ g_iface = {
    f_GetVersion, f_FindClass, f_GetArrayLength, f_GetByteArrayElements,
    f_ReleaseByteArrayElements, f_GetByteArrayRegion, f_SetByteArrayRegion,
    f_SetLongArrayRegion, f_ExceptionCheck, f_ExceptionClear,
    f_GetStringUTFChars, f_ReleaseStringUTFChars, f_NewStringUTF, f_ThrowNew,
    f_GetObjectArrayElement, f_DeleteLocalRef
};
static const struct JNINativeInterface_ *g_env = &g_iface;

/* the shipped exports */
JNIEXPORT jint JNICALL Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetCount(JNIEnv*, jclass);
JNIEXPORT jstring JNICALL Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetName(JNIEnv*, jclass, jint);
JNIEXPORT jstring JNICALL Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetOrder(JNIEnv*, jclass, jboolean);
JNIEXPORT jboolean JNICALL Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncValidate(JNIEnv*, jclass, jstring);
JNIEXPORT jint JNICALL Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(JNIEnv*, jclass, jint, jint, jstring);
JNIEXPORT jint JNICALL Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(JNIEnv*, jclass, jint, jbyteArray, jint, jint, jint, jstring);
JNIEXPORT jint JNICALL Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirstConfigured(JNIEnv*, jclass, jint, jbyteArray, jint, jint, jint, jstring, jstring, jint);
JNIEXPORT jint JNICALL Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVlessDeception(JNIEnv*, jclass, jint, jbyteArray, jstring, jstring, jint);
/* BUG-2026-234: exported only when SHROUDLY_JNI_TESTING is defined (see the
 * bridge). Asserting the family decision is the only way to catch this defect:
 * the TTL is restored after each send, so the export's return code is the same
 * with the right and the wrong family. */
int shroudly_socket_family(int fd);

int main(void) {
    JNIEnv env = (JNIEnv)&g_env;
    int fail = 0;
    #define CK(name, got, want) do { long a=(long)(got), b=(long)(want); \
        if (a==b) printf("ok   %s (%ld)\n", name, a); \
        else { printf("FAIL %s: got %ld want %ld\n", name, a, b); fail++; } } while(0)

    jint n = Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetCount(env, NULL);
    printf("preset count = %d\n", (int)n);
    if (n <= 0) { printf("FAIL: no presets\n"); return 1; }

    /* Auto shares strategy.c's exact native ladder order, including the ECH front. */
    jstring plain_order = Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetOrder(env, NULL, JNI_FALSE);
    CK("plain order begins with family-diverse front", plain_order != NULL &&
       strncmp(((FakeStr*)plain_order)->s, "0,36,33,18,1,32,8,14", 20) == 0, 1);
    jstring ech_order = Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetOrder(env, NULL, JNI_TRUE);
    CK("ECH order begins with OOB front", ech_order != NULL &&
       strncmp(((FakeStr*)ech_order)->s, "36,33,", 6) == 0, 1);

    /* out-of-range preset names must be NULL, not clamped to preset 0 */
    CK("name(-1) is NULL",  Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetName(env, NULL, -1) == NULL, 1);
    CK("name(n)  is NULL",  Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncPresetName(env, NULL, n) == NULL, 1);

    /* validate */
    FakeStr good = { "tlsrec(midsld)" }, bad = { "tlsrec(" }, empty = { "" };
    CK("validate(good)",  Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncValidate(env, NULL, (jstring)&good), 1);
    CK("validate(bad)",   Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncValidate(env, NULL, (jstring)&bad), 0);
    CK("validate(empty)", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncValidate(env, NULL, (jstring)&empty), 0);
    CK("validate(NULL)",  Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncValidate(env, NULL, NULL), 0);

    /* the guard under test: an out-of-range preset must be refused (-2),
     * never silently sent as preset 0 */
    unsigned char payload[128]; memset(payload, 0x16, sizeof payload);
    FakeArr arr = { payload, (jsize)sizeof payload };
    CK("preset n  -> -2", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(env,NULL, 0, (jbyteArray)&arr, 0, 64, (jint)n, NULL), -2);
    CK("preset 999-> -2", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(env,NULL, 0, (jbyteArray)&arr, 0, 64, 999, NULL), -2);
    /* bad arguments */
    CK("fd < 0    -> -1", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(env,NULL,-1, (jbyteArray)&arr, 0, 64, 0, NULL), -1);
    CK("len 0     -> -1", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(env,NULL, 0, (jbyteArray)&arr, 0,  0, 0, NULL), -1);
    CK("off > size-> -1", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(env,NULL, 0, (jbyteArray)&arr, 200, 8, 0, NULL), -1);
    CK("len > size-> -1", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(env,NULL, 0, (jbyteArray)&arr, 0, 999, 0, NULL), -1);
    /* preset -1 with no DSL is "nothing configured" */
    CK("preset -1 no dsl -> -2", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirst(env,NULL, 0, (jbyteArray)&arr, 0, 64, -1, NULL), -2);

    /* OP_MSS must be applied on a fresh socket, before connect(), from the
     * exact same parsed preset/DSL as nativeDesyncFirst. */
#if !defined(_WIN32) && defined(TCP_MAXSEG)
    {
        FakeStr mss_dsl = { "mss(88),tlsrec(hshdr)" };
        FakeStr no_mss_dsl = { "tlsrec(hshdr)" };
        FakeStr invalid_dsl = { "mss(99999)" };
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            printf("FAIL cannot create pre-connect MSS socket\n");
            fail++;
        } else {
            CK("MSS DSL returns effective clamp", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(env,NULL,fd,-1,(jstring)&mss_dsl), 88);
            int actual = 0; socklen_t actual_len = (socklen_t)sizeof actual;
            int get_rc = getsockopt(fd, IPPROTO_TCP, TCP_MAXSEG, &actual, &actual_len);
            CK("MSS clamp is installed before connect", get_rc == 0 ? actual : -1, 88);
            struct sockaddr_storage peer; socklen_t peer_len = (socklen_t)sizeof peer;
            CK("MSS test socket remains unconnected", getpeername(fd, (struct sockaddr *)&peer, &peer_len) == -1, 1);
            close(fd);
        }
        CK("strategy without MSS is a no-op", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(env,NULL,0,-1,(jstring)&no_mss_dsl), 0);
        CK("invalid MSS DSL is refused", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(env,NULL,0,-1,(jstring)&invalid_dsl), -2);
        CK("MSS negative fd is refused", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(env,NULL,-1,-1,(jstring)&mss_dsl), -1);

        int mss_preset = -1;
        for (int i = 0; i < strategy_preset_count(); i++) {
            const strategy *st = strategy_preset(i);
            if (st && strcmp(st->name, "mss-hshdr") == 0) { mss_preset = i; break; }
        }
        CK("MSS preset exists", mss_preset >= 0, 1);
        if (mss_preset >= 0) {
            int pfd = socket(AF_INET, SOCK_STREAM, 0);
            if (pfd < 0) {
                printf("FAIL cannot create pre-connect preset MSS socket\n");
                fail++;
            } else {
                CK("MSS preset returns effective clamp", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(env,NULL,pfd,mss_preset,NULL), 88);
                close(pfd);
            }
        }
        CK("out-of-range MSS preset refused", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(env,NULL,0,(jint)n,NULL), -2);

        /* The JNI guard must reject a connected descriptor even if invoked
         * directly, not only rely on the Kotlin caller's state check. */
        int listener = socket(AF_INET, SOCK_STREAM, 0);
        int client = socket(AF_INET, SOCK_STREAM, 0);
        if (listener < 0 || client < 0) {
            printf("FAIL cannot create connected MSS guard sockets\n");
            fail++;
        } else {
            struct sockaddr_in addr; memset(&addr, 0, sizeof addr);
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            socklen_t addr_len = (socklen_t)sizeof addr;
            int setup_ok = bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0 &&
                getsockname(listener, (struct sockaddr *)&addr, &addr_len) == 0 &&
                listen(listener, 1) == 0 &&
                connect(client, (struct sockaddr *)&addr, addr_len) == 0;
            if (!setup_ok) {
                printf("FAIL cannot establish loopback MSS guard connection\n");
                fail++;
            } else {
                CK("connected socket rejected by pre-connect MSS API", Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncSetMssBeforeConnect(env,NULL,client,-1,(jstring)&mss_dsl), -1);

                /* A plain security=none WebSocket Upgrade is an HTTP first
                 * flight too: the same JNI entry must apply the HTTP operators
                 * before the request reaches the local peer. */
                int accepted = accept(listener, NULL, NULL);
                if (accepted < 0) {
                    printf("FAIL cannot accept HTTP first-flight test socket\n");
                    fail++;
                } else {
                    static const char http_request[] =
                        "GET /ws HTTP/1.1\r\nHost: edge.example.com\r\n"
                        "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
                    FakeArr http_arr = { (jbyte *)http_request, (jsize)(sizeof http_request - 1) };
                    FakeStr http_dsl = { "httpcase,domcase,rmspace" };
                    int http_len = (int)sizeof http_request - 1;
                    struct timeval receive_timeout = { 1, 0 };
                    setsockopt(accepted, SOL_SOCKET, SO_RCVTIMEO, &receive_timeout, sizeof receive_timeout);
                    FakeStr scoped_sni = { "profile.example" };
                    fake_configure("global.example", 9);
                    CK("configured JNI refuses invalid strategy without leaking scope",
                       Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirstConfigured(env,NULL,client,(jbyteArray)&http_arr,0,http_len,999,NULL,(jstring)&scoped_sni,4), -2);
                    CK("HTTP first-flight configured JNI sends the full request",
                       Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirstConfigured(env,NULL,client,(jbyteArray)&http_arr,0,http_len,-1,(jstring)&http_dsl,(jstring)&scoped_sni,4),
                       http_len);
                    CK("configured JNI restores thread defaults after send", fake_effective_ttl(SOCK_INVALID, 0), 9);
                    CK("configured JNI send failure is terminal",
                       Java_com_arena_vpn_shroudly_ShroudlyNative_nativeDesyncFirstConfigured(env,NULL,123456,(jbyteArray)&http_arr,0,http_len,-1,(jstring)&http_dsl,(jstring)&scoped_sni,4), -3);
                    CK("configured JNI restores thread defaults after failed send", fake_effective_ttl(SOCK_INVALID, 0), 9);
                    fake_configure(NULL, 0);
                    char received[sizeof http_request + 1];
                    size_t received_len = 0;
                    while (received_len < (size_t)http_len) {
                        ssize_t got = read(accepted, received + received_len, (size_t)http_len - received_len);
                        if (got <= 0) break;
                        received_len += (size_t)got;
                    }
                    received[received_len < sizeof received ? received_len : sizeof received - 1] = 0;
                    CK("HTTP first-flight payload length preserved", received_len, http_len);
                    CK("HTTP Host field case rewritten", strstr(received, "hOsT:") != NULL, 1);
                    CK("HTTP Host value case rewritten", strstr(received, "EdGe.eXaMpLe.cOm") != NULL, 1);
                    CK("HTTP rmspace moves whitespace after Host value", strstr(received, "EdGe.eXaMpLe.cOm\t\r\n") != NULL, 1);
                    /* The NEW transaction, not nativeDesyncFirst with another name. */
                    static const unsigned char real_hello[] = {22,3,1,0,74,1,0,0,70,3,3,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,17,0,0,2,19,1,1,0,0,27,0,0,0,23,0,21,0,0,18,111,114,105,103,105,110,46,101,120,97,109,112,108,101,46,111,114,103};
                    FakeArr hello_arr = { (jbyte *)real_hello, (jsize)sizeof real_hello };
                    FakeStr cover_dsl = { "fake(md5),split(midsld)" }, cover_sni = { "cover.example.org" };
                    CK("independent JNI rejects invalid descriptor",
                       Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVlessDeception(env,NULL,-1,(jbyteArray)&hello_arr,(jstring)&cover_dsl,(jstring)&cover_sni,4), -2);
                    CK("independent JNI rejects invalid TTL",
                       Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVlessDeception(env,NULL,client,(jbyteArray)&hello_arr,(jstring)&cover_dsl,(jstring)&cover_sni,99), -2);
                    CK("independent JNI rejects HTTP without sending",
                       Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVlessDeception(env,NULL,client,(jbyteArray)&http_arr,(jstring)&cover_dsl,(jstring)&cover_sni,4), -2);
                    CK("independent JNI sends full-cover transaction",
                       Java_com_arena_vpn_shroudly_ShroudlyNative_nativeVlessDeception(env,NULL,client,(jbyteArray)&hello_arr,(jstring)&cover_dsl,(jstring)&cover_sni,4), sizeof real_hello);
                    unsigned char actual_hello[sizeof real_hello];
                    size_t hello_received = 0;
                    while (hello_received < sizeof real_hello) {
                      ssize_t got = read(accepted, actual_hello + hello_received, sizeof real_hello - hello_received);
                      if (got <= 0) break;
                      hello_received += (size_t)got;
                    }
                    CK("independent JNI releases exact original TLS bytes", hello_received == sizeof real_hello && !memcmp(actual_hello, real_hello, sizeof real_hello), 1);
                    close(accepted);
                }
            }
            close(client);
            close(listener);
        }
    }
#else
    printf("SKIP native MSS clamp tests: TCP_MAXSEG unavailable\n");
#endif

    /* BUG-2026-234: the bridge must hand desync_send_first() the socket's real
     * family instead of a hard-coded AF_INET.
     *
     * What the bug actually is, measured on this host rather than assumed: on a
     * v6 socket `setsockopt(IPPROTO_IP, IP_TTL=N)` *succeeds* but does not set
     * the hop limit the wire carries -- IP_TTL and IPV6_UNICAST_HOPS are
     * independent stores (a probe measured IP_TTL=3 while IPV6_UNICAST_HOPS
     * still read 7, and a datagram sent with only IP_TTL=1 arrived at hop
     * limit 64). So a fake packet went out at 64 instead of 1, reached the real
     * destination, and the technique was not merely inert but harmful. It also
     * failed silently, because send_disordered() only degrades when setsockopt
     * returns an error, and this one does not.
     *
     * That is why the assertion is on the family decision itself and not on the
     * export's return code: TTL is set and then restored, so both the correct
     * and the incorrect family leave the socket in the same state and the
     * export returns success either way. Asserting the return code would pass
     * against the bug -- it did, before this test was rewritten. */
    {
        int s6 = socket(AF_INET6, SOCK_STREAM, 0);
        int s4 = socket(AF_INET, SOCK_STREAM, 0);
        if (s6 < 0 || s4 < 0) {
            printf("SKIP family test: cannot create sockets here\n");
        } else {
            CK("family(v6 socket) == AF_INET6", shroudly_socket_family(s6), AF_INET6);
            CK("family(v4 socket) == AF_INET",  shroudly_socket_family(s4), AF_INET);
            close(s6);
            close(s4);
            CK("family(closed fd) falls back to AF_INET", shroudly_socket_family(-1), AF_INET);
            /* A v4 socket must not be reported as v6 either: the mirror case
             * matters because a wrong guess in this direction would break the
             * IPv4 techniques that work today. */
            CK("family(garbage fd) falls back to AF_INET", shroudly_socket_family(999999), AF_INET);
        }
    }

    printf(fail ? "\n== %d FAILED ==\n" : "\n== all passed ==\n", fail);
    return fail ? 1 : 0;
}
