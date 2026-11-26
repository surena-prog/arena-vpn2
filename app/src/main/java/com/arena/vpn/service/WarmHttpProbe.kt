package com.arena.vpn.service

/**
 * Sprint 1 Slice 18 — Keep-Alive HTTP probe helpers extracted 1:1 from ArenaVpnService.
 *
 * Companion pure functions: ParsedWarmHttpResponse, executeKeepAliveTraceProbe,
 * readHttp11Response, readCrLfLine, readExactBytes. No service state.
 */
object WarmHttpProbe {

    data class ParsedWarmHttpResponse(
        val statusCode: Int,
        val body: String,
        val firstByteNano: Long,
        val canKeepAlive: Boolean
    )

    internal fun executeKeepAliveTraceProbe(
        inp: java.io.InputStream,
        out: java.io.OutputStream,
        hostHeader: String = "one.one.one.one"
    ): ArenaVpnService.QuadExitInfo {
        val keepAliveReq = (
            "GET /cdn-cgi/trace HTTP/1.1\r\n" +
                "Host: $hostHeader\r\n" +
                "User-Agent: Mozilla/5.0\r\n" +
                "Connection: keep-alive\r\n\r\n"
            ).toByteArray(Charsets.ISO_8859_1)
        val closeReq = (
            "GET /cdn-cgi/trace HTTP/1.1\r\n" +
                "Host: $hostHeader\r\n" +
                "User-Agent: Mozilla/5.0\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(Charsets.ISO_8859_1)

        val tReq1 = System.nanoTime()
        out.write(keepAliveReq)
        out.flush()
        val msg1 = readHttp11Response(inp, isHead = false)
        var bestRttMs = ((msg1.firstByteNano - tReq1) / 1_000_000L).coerceAtLeast(1L)

        val map = msg1.body.lineSequence()
            .filter { '=' in it }
            .associate { it.substringBefore('=').trim() to it.substringAfter('=').trim() }
        val ip = map["ip"].orEmpty()
        require(ip.isNotBlank()) { "Empty trace IP (HTTP ${msg1.statusCode})" }
        val warp = map["warp"].let { it == "on" || it == "plus" }

        if (msg1.canKeepAlive) {
            var stillKeepAlive = true
            runCatching {
                val tSample1 = System.nanoTime()
                out.write(keepAliveReq)
                out.flush()
                val s1 = readHttp11Response(inp, isHead = false)
                val ms1 = ((s1.firstByteNano - tSample1) / 1_000_000L).coerceAtLeast(1L)
                bestRttMs = minOf(bestRttMs, ms1)
                stillKeepAlive = s1.canKeepAlive
            }
            if (stillKeepAlive) {
                runCatching {
                    val tSample2 = System.nanoTime()
                    out.write(closeReq)
                    out.flush()
                    val s2 = readHttp11Response(inp, isHead = false)
                    val ms2 = ((s2.firstByteNano - tSample2) / 1_000_000L).coerceAtLeast(1L)
                    bestRttMs = minOf(bestRttMs, ms2)
                }
            }
        }

        return ArenaVpnService.QuadExitInfo(
            ip = ip,
            country = map["loc"].orEmpty(),
            colo = map["colo"].orEmpty(),
            rttMs = bestRttMs,
            warp = warp
        )
    }

    internal fun readHttp11Response(
        inp: java.io.InputStream,
        isHead: Boolean
    ): ParsedWarmHttpResponse {
        val first = inp.read()
        if (first < 0) throw java.io.EOFException("Unexpected EOF waiting for HTTP response")
        val firstByteNano = System.nanoTime()

        val hdrBuf = java.io.ByteArrayOutputStream(512)
        hdrBuf.write(first)
        var state = if (first == '\r'.code) 1 else 0
        while (hdrBuf.size() < 16_384) {
            val b = inp.read()
            if (b < 0) break
            hdrBuf.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else 0
                else -> 0
            }
            if (state == 4) break
        }

        val rawHeaders = hdrBuf.toString(Charsets.ISO_8859_1.name())
        val lines = rawHeaders.split("\r\n")
        val statusLine = lines.firstOrNull().orEmpty()
        val statusCode = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 0
        var contentLength = -1
        var isChunked = false
        var connClose = statusLine.startsWith("HTTP/1.0")

        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val key = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim().lowercase()
            when (key) {
                "content-length" -> contentLength = value.toIntOrNull() ?: -1
                "transfer-encoding" -> if ("chunked" in value) isChunked = true
                "connection" -> if ("close" in value) connClose = true else if ("keep-alive" in value) connClose = false
            }
        }

        if (isHead || statusCode == 204 || statusCode == 304 || statusCode in 100..199) {
            return ParsedWarmHttpResponse(statusCode, "", firstByteNano, !connClose)
        }

        if (isChunked) {
            val bodyOut = java.io.ByteArrayOutputStream(256)
            while (bodyOut.size() < 65_536) {
                val sizeLine = readCrLfLine(inp) ?: break
                val hexPart = sizeLine.substringBefore(';').trim()
                val chunkSize = hexPart.toIntOrNull(16) ?: break
                if (chunkSize == 0) {
                    while (true) {
                        val trailer = readCrLfLine(inp) ?: break
                        if (trailer.isEmpty()) break
                    }
                    break
                }
                readExactBytes(inp, bodyOut, chunkSize)
                readCrLfLine(inp)
            }
            return ParsedWarmHttpResponse(
                statusCode = statusCode,
                body = bodyOut.toString(Charsets.UTF_8.name()),
                firstByteNano = firstByteNano,
                canKeepAlive = !connClose
            )
        }

        if (contentLength >= 0) {
            val capped = contentLength.coerceAtMost(65_536)
            val bodyOut = java.io.ByteArrayOutputStream(capped.coerceAtLeast(16))
            readExactBytes(inp, bodyOut, capped)
            return ParsedWarmHttpResponse(
                statusCode = statusCode,
                body = bodyOut.toString(Charsets.UTF_8.name()),
                firstByteNano = firstByteNano,
                canKeepAlive = !connClose
            )
        }

        val bodyOut = java.io.ByteArrayOutputStream(512)
        val tmp = ByteArray(1024)
        while (bodyOut.size() < 32_768) {
            val n = inp.read(tmp)
            if (n < 0) break
            bodyOut.write(tmp, 0, n)
        }
        return ParsedWarmHttpResponse(
            statusCode = statusCode,
            body = bodyOut.toString(Charsets.UTF_8.name()),
            firstByteNano = firstByteNano,
            canKeepAlive = false
        )
    }

    private fun readCrLfLine(inp: java.io.InputStream): String? {
        val sb = StringBuilder(32)
        var gotAny = false
        while (sb.length < 4096) {
            val b = inp.read()
            if (b < 0) return if (gotAny) sb.toString() else null
            gotAny = true
            if (b == '\n'.code) {
                if (sb.isNotEmpty() && sb[sb.length - 1] == '\r') {
                    sb.setLength(sb.length - 1)
                }
                return sb.toString()
            }
            sb.append(b.toChar())
        }
        return sb.toString()
    }

    private fun readExactBytes(
        inp: java.io.InputStream,
        dest: java.io.ByteArrayOutputStream,
        count: Int
    ) {
        var remaining = count
        val buf = ByteArray(minOf(4096, count.coerceAtLeast(1)))
        while (remaining > 0) {
            val n = inp.read(buf, 0, minOf(buf.size, remaining))
            if (n < 0) throw java.io.EOFException("Truncated HTTP body ($remaining bytes left)")
            dest.write(buf, 0, n)
            remaining -= n
        }
    }
}
