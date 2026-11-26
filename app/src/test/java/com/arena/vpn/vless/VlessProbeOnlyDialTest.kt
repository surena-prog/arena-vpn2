package com.arena.vpn.vless

import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * BUG-2026-167: a probe-only engine must be allowed to dial.
 *
 * The scan path builds a `VlessWsEngineSession` that is never `start()`ed -- no listener, no
 * `running` flag -- purely to call `measureCandidateForScanner`. Every WAN dial guard was written
 * as `!running.get()`, so the half-open gate threw `SocketException("Outbound dial aborted")`
 * before a packet left the device, for every candidate. The field log is the evidence:
 * `Passed=0/28` then `0/24` **36 ms** later, while the engine the scan feeds verified the same
 * address in 277 ms.
 *
 * ## Why this test does not use 127.0.0.1
 *
 * `connectWanSocketWithHalfOpenGate` returns *before* the gate for loopback:
 *
 * ```
 * if (isLoopback) { sock.connect(targetAddr, timeoutMs); return }
 * halfOpenLimiter.withHalfOpenSlot(shouldAbort = { !mayDialOutbound() || ... })
 * ```
 *
 * A loopback target therefore never evaluates the guard, and a test that dialled 127.0.0.1 would
 * pass just as happily against the buggy code -- a test that cannot fail. The previous version of
 * this file did exactly that.
 *
 * So the target here is a loopback *listener* reached through a non-loopback address of this host
 * (`getLocalHost`). The address is not `127.0.0.1`, is not `::1`, and does not start with `127.`,
 * so `isLoopback` is false and the gate is genuinely exercised.
 */
class VlessProbeOnlyDialTest {

    /**
     * A non-loopback IPv4 address of this machine, or null when the sandbox has none (some
     * containers only have loopback). `getLocalHost` is deliberately *not* trusted to work; a
     * missing address must skip, not silently pass.
     */
    private fun nonLoopbackIpv4(): String? = runCatching {
        val local = InetAddress.getLocalHost()
        if (local is java.net.Inet4Address && !local.isLoopbackAddress && !local.isLinkLocalAddress) {
            local.hostAddress
        } else {
            InetAddress.getAllByName(local.hostName)
                .filterIsInstance<java.net.Inet4Address>()
                .firstOrNull { !it.isLoopbackAddress && !it.isLinkLocalAddress }
                ?.hostAddress
        }
    }.getOrNull()

    /**
     * Listens on every interface so a connection addressed to the host's LAN IP still arrives, and
     * counts what it gets. It closes each connection at once: the probe only has to *arrive* for
     * the assertion to mean something, and the protocol failure that follows is expected.
     */
    private class CountingServer : AutoCloseable {
        val accepted = AtomicInteger(0)
        private val server = ServerSocket(0, 8, InetAddress.getByName("0.0.0.0"))
        private val stop = CountDownLatch(1)
        val port: Int = server.localPort
        private val thread = Thread {
            try {
                server.soTimeout = 250
                while (!stop.await(0, TimeUnit.MILLISECONDS)) {
                    val s = try {
                        server.accept()
                    } catch (_: SocketTimeoutException) {
                        continue
                    }
                    accepted.incrementAndGet()
                    runCatching { s.close() }
                }
            } catch (_: Throwable) {
                // socket closed under us during teardown
            }
        }.apply {
            isDaemon = true
            start()
        }

        override fun close() {
            stop.countDown()
            runCatching { server.close() }
            runCatching { thread.join(1_000) }
        }
    }

    /**
     * Built through the real parser rather than the constructor, which needs `rawUri`/`uuidHex`
     * with no defaults and would make this file a second, drifting description of the type.
     */
    private fun configTo(host: String, port: Int): VlessWsConfig {
        val authority = if (host.contains(':')) "[$host]" else host
        return VlessWsConfig.parse(
            "vless://d342d11e-d424-4583-b36e-524ab1f0afa4@$authority:$port" +
                "?encryption=none&security=none&type=ws&path=%2F#probe-only-test"
        ).getOrThrow()
    }

    /**
     * The guard itself, stated as a property so it is checked even on a loopback-only machine.
     *
     * This is the decision `shouldAbort` makes, and it is the whole of `BUG-2026-167`: an
     * unstarted session must be refused, a probe-only one must be allowed, and stopping the
     * engine must abort it again.
     */
    @Test
    fun `the dial permission is exactly one flag wide`() {
        val unstarted = VlessWsEngineSession(config = configTo("127.0.0.1", 443))
        assertFalse(
            "a session that was meant to be started, and was not, must not dial",
            unstarted.mayDialOutboundForTest()
        )

        val probeOnly = VlessWsEngineSession(
            config = configTo("127.0.0.1", 443),
            outboundProbeOnly = true
        )
        assertTrue(
            "the scanner's engine binds no listener and must still be able to dial",
            probeOnly.mayDialOutboundForTest()
        )

        // Stopping is not the same as starting: an aborted probe engine keeps the flag but the
        // guard is still what runs, and `abortOutboundProbes` is what stops a dial in flight.
        probeOnly.abortOutboundProbes()
        assertTrue(
            "aborting conservatively must not flip the dial permission itself",
            probeOnly.mayDialOutboundForTest()
        )
    }

    @Test
    fun `a probe-only engine reaches a non-loopback peer`() {
        val host = nonLoopbackIpv4()
        org.junit.Assume.assumeTrue(
            "no non-loopback IPv4 on this machine; the gate cannot be exercised here",
            host != null
        )
        CountingServer().use { server ->
            val session = VlessWsEngineSession(
                config = configTo(host!!, server.port),
                cleanEndpointOverride = "$host:${server.port}",
                connectTimeoutMs = 1_500,
                outboundProbeOnly = true
            )
            try {
                assertFalse(
                    "the test must not start the session, or it stops modelling the scanner",
                    session.isRunning
                )
                val outcome = runCatching {
                    session.measureCandidateForScanner(
                        candidate = VlessDialCandidate(
                            dialHost = host,
                            dialPort = server.port,
                            tlsSni = host,
                            label = "probe-only"
                        ),
                        timeoutMs = 1_500
                    )
                }
                // A plain-TCP server answers nothing the probe wants, so failure is expected. What
                // matters is *where* it failed: if the guard aborted the dial, nothing arrived.
                assertTrue(
                    "the probe should have failed on the protocol, not on the dial: " +
                        outcome.exceptionOrNull(),
                    outcome.isFailure
                )
                assertTrue(
                    "BUG-2026-167: the dial was aborted locally instead of reaching the peer",
                    server.accepted.get() >= 1
                )
            } finally {
                session.abortOutboundProbes()
            }
        }
    }

    @Test
    fun `an unstarted, non-probe session still refuses to dial`() {
        val host = nonLoopbackIpv4()
        org.junit.Assume.assumeTrue(
            "no non-loopback IPv4 on this machine; skipping",
            host != null
        )
        CountingServer().use { server ->
            val session = VlessWsEngineSession(
                config = configTo(host!!, server.port),
                cleanEndpointOverride = "$host:${server.port}",
                connectTimeoutMs = 1_500
            )
            try {
                val outcome = runCatching {
                    session.measureCandidateForScanner(
                        candidate = VlessDialCandidate(
                            dialHost = host,
                            dialPort = server.port,
                            tlsSni = host,
                            label = "not-probe-only"
                        ),
                        timeoutMs = 1_500
                    )
                }
                assertTrue(outcome.isFailure)
                assertEquals(
                    "the fix must not hand every unstarted object a licence to dial",
                    0,
                    server.accepted.get()
                )
            } finally {
                session.abortOutboundProbes()
            }
        }
    }
}
