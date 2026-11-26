package hev.htproxy

import java.io.File

/**
 * Exact JNI binding class expected by heiher/hev-socks5-tunnel's src/hev-jni.c (JNI_OnLoad).
 * Do not rename package, class, or method signatures.
 */
class TProxyService {
    companion object {
        @Volatile
        private var loaded = false

        fun ensureLoaded(fallbackLibDir: String? = null): Boolean {
            if (loaded) return true
            return synchronized(this) {
                if (loaded) return@synchronized true
                val primaryOk = runCatching {
                    System.loadLibrary("hev-socks5-tunnel")
                    loaded = true
                    true
                }.getOrDefault(false)
                if (primaryOk) return@synchronized true

                if (!fallbackLibDir.isNullOrBlank()) {
                    val candidate = File(fallbackLibDir, "libhev-socks5-tunnel.so")
                    if (candidate.isFile && candidate.length() > 0L) {
                        return@synchronized runCatching {
                            System.load(candidate.absolutePath)
                            loaded = true
                            true
                        }.getOrDefault(false)
                    }
                }
                false
            }
        }
    }

    external fun TProxyStartService(configPath: String, fd: Int): Boolean
    external fun TProxyStopService(): Boolean
    external fun TProxyIsRunning(): Boolean

    /** Returns [tx_packets, tx_bytes, rx_packets, rx_bytes] */
    external fun TProxyGetStats(): LongArray
}
