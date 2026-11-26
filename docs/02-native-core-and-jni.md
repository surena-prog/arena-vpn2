# 02 — Native Core, Rust JNI Bridge & Binary Packaging

## 1. The Six Native Binaries in `app/src/main/jniLibs/<abi>/`

Every supported Android ABI (`arm64-v8a`, `armeabi-v7a`, `x86_64`) ships six binaries inside `app/src/main/jniLibs/<abi>/`:

| File | Language / Upstream | Role at Runtime |
| :--- | :--- | :--- |
| **`libarena_jni.so`** | Rust (`rust/arena-jni` + `core/aether` @ `d58f9d56` + `core/quiche`) | Loaded via `ArenaNative`. Runs Aether v2.4.0 (`--features tor`), BoringSSL `=5.3.0`/quiche MASQUE (HTTP/3 & HTTP/2), WireGuard (`boringtun`), `smoltcp`, `arti-client` Tor, routing/sniffing, and Zero Trust enrollment. |
| **`libgeph5.so`** | Rust (`core/geph5-relay` — pure-Rust `rustls 0.23.46` + `ring 0.17.14`, zero C/OpenSSL/SQLite, 16 KB page-aligned PIE executable) | Executed as an isolated child process by `GephRelaySession` (`GP-02`..`GP-03.2`). Provides 4-tier CDN/AWS Lambda Domain Fronting, accelerated `MelPoW` + `Mizaru2` blind RSA tokens, `Sosistab3`/`Meeklike`/`ObfsTls` bridges, `PicoMux` multiplexing, `--upstream-socks5` chaining, and `--wifi-modem-guard`. |
| **`libshroudlycore_jni.so`** | C11 (`core/shroudly/src/*.c` + `jni/shroudly_jni.c`, `-fvisibility=hidden`) | Loaded via `ShroudlyNative` (`shroudly-core-embedded-2.8-sh04.1`). Zero-dependency C11 anti-DPI SOCKS5/HTTP/UDP engine with `zapret2` (`SH-03`) + `ByeByeDPI` (`SH-04`) zero-root evasion, C11 AdBlock, and async `BlockCheck`. |
| **`libhev-socks5-tunnel.so`** | C + lwIP (`heiher/hev-socks5-tunnel` @ `2.19.3`) | Loaded via `TProxyService`. Bridges the Android `VpnService` TUN file descriptor to the active engine's local SOCKS5 listener, including Mapped DNS (`198.18.0.2` -> `198.19.0.0/16` RFC 2544). |
| **`liblyrebird.so`** | Go (`lyrebird` @ `fc105a03c0e0`, `CGO_ENABLED=0` static Linux ELF) | Executed as a child process by Arti (`--tor-pt`) to provide `obfs4`, `webtunnel`, `snowflake`, `meek_lite`, `obfs3`, and `scramblesuit` pluggable transports. |
| **`libpsiphon.so`** | Go (`CluvexStudio/psiphon-tunnel-core` @ `83aa73b9`, `CGO_ENABLED=0` static Linux ELF) | Executed as a child process by Aether (`--psiphon-bin`) for `--psiphon`, `--psiphon-reverse`, and `--psiphon-only` modes. |

---

## 2. SELinux W^X Execution & 16 KB Page Size Alignment

### Why `liblyrebird.so` and `libpsiphon.so` Are Named `lib*.so`
Android 10+ (`targetSdk >= 29`) enforces strict SELinux W^X (`execmem` / `app_data_file` noexec): any binary copied to `context.filesDir` or `context.cacheDir` fails with `EACCES (Permission denied)` when spawned via `execve`.

To comply with Android security policy without root:
1. `scripts/build-native.sh` compiles `lyrebird` and `psiphon-tunnel-core` as `GOOS=linux` `CGO_ENABLED=0` static ELFs (static Linux ELFs invoke kernel syscalls directly without glibc/Bionic dynamic linking) and places them in `app/src/main/jniLibs/<abi>/` named `liblyrebird.so` and `libpsiphon.so`.
2. `app/build.gradle.kts` sets `packaging.jniLibs.useLegacyPackaging = true` (and `keepDebugSymbols` for the two Go binaries), while `AndroidManifest.xml` sets `android:extractNativeLibs="true"`.
3. During APK installation, Android's `PackageManager` extracts all `lib*.so` files into `applicationInfo.nativeLibraryDir` labeled `u:object_r:apk_data_file:s0` with `0755` permissions, where `std::process::Command` inside `core/aether` can execute them cleanly.

### Android 15+ 16 KB Page Size Support
- `rust/arena-jni/.cargo/config.toml` passes `-C link-arg=-Wl,-z,max-page-size=16384` for all three Android Rust targets.
- `hev-socks5-tunnel` `2.19.3` sets `APP_SUPPORT_FLEXIBLE_PAGE_SIZES := true` and `-Wl,-z,max-page-size=16384`.

---

## 3. Vendored `core/aether` Modifications & BoringSSL Static `libc++`

1. **Crate Vendoring**:
   - `core/aether` is pinned to `patterniha/Aether` commit `d58f9d568083129ce2c767c85054021eb3ee6a38` (`v2.4.0`).
   - Only one line was added to `core/aether/src/lib.rs`: `#![recursion_limit = "256"]` at line 1. Upstream already had `#![recursion_limit = "256"]` in `src/main.rs` for `webpki-roots` 1.0.9 under `--features tor`, and adding it to `src/lib.rs` is required when compiling `aether` as a library dependency on Rust 1.99+.
2. **Static `libc++` for `boring-sys`**:
   - BoringSSL (`boring = "5.3"` / `quiche`) compiles C++ sources with the NDK toolchain. Without explicit configuration, `boring-sys` links dynamically against `libc++_shared.so`, causing `UnsatisfiedLinkError: dlopen failed: library "libc++_shared.so" not found` at runtime.
   - `scripts/build-native.sh` sets:
     ```bash
     under="$(echo "$rust_target" | tr '-' '_')"
     export "BORING_BSSL_RUST_CPPLIB_${under}=static:-bundle=c++"
     ```
   - Immediately after `cargo ndk` finishes, `scripts/build-native.sh` inspects `readelf -d libarena_jni.so` and fails the build if `libc++_shared.so` appears in `(NEEDED)`.

---

## 4. Rust JNI Bridge (`rust/arena-jni/src/lib.rs` <-> `ArenaNative.kt`)

`rust/arena-jni/src/lib.rs` exposes JNI symbols under `Java_com_arena_vpn_core_ArenaNative_*`:

| Kotlin Method (`ArenaNative.kt`) | Native Implementation Details |
| :--- | :--- |
| `nativeInit(filesDir, cacheDir, nativeLibDir)` | Installs `ArenaLogger` (`log::set_boxed_logger`), sets `HOME=filesDir`, `TMPDIR=cacheDir`, prepends `nativeLibDir` to `PATH`, configures Android CA bundle paths (`SSL_CERT_DIR` -> `/apex/com.android.conscrypt/cacerts:/system/etc/security/cacerts`), and returns `aether::ffi::aether_version()`. |
| `nativeStartCore(argsJson)` | Scrubs all `AETHER_*` env vars from previous runs (`scrub_aether_env()`), re-applies Android paths, resets `LiveCoreStatus` to `"starting"`, and calls `aether::ffi::aether_core_start(c_args)` which spawns an async job and returns `{"ok":true,"job":<u64>}`. |
| `nativePollJob(jobId)` / `nativeCancelJob(jobId)` / `nativeFreeJob(jobId)` | Wraps `aether_job_poll`, `aether_job_cancel`, and `aether_job_free`. |
| `nativeGetTelemetry()` | Combines atomic byte/uptime counters from `aether::stats::snapshot()` with real-time stage/endpoint/exit metadata parsed by `inspect_log_for_state()`. |
| `nativeFetchLogs(sinceSeq, maxLevel)` / `nativeClearLogs()` | Reads incremental entries (`seq > sinceSeq`) from the 1,500-entry `VecDeque<LogEntry>` ring buffer while simultaneously mirroring logs to Android Logcat (`__android_log_write` tag `ArenaCore`). |
| `nativeProbeExit(socksAddr)` | Runs `aether::exitloc::report_through_socks(addr, "arena-probe")` on a dedicated 2-thread Tokio runtime, measuring real HTTP round-trip latency (`rtt_ms`) and parsing Cloudflare `/cdn-cgi/trace` (`ip`, `loc`, `colo`, `warp`). |
| `nativeDiagnoseNetwork(timeoutMs)` | Concurrent (`tokio::join!`) wire-level censorship probe (`<= 1.5s`): races RFC 9000 QUIC Version Negotiation UDP probes, 2-record fragmented TLS 1.3 ClientHello TCP probes (`0x16 0x03` ServerHello check), and UDP:53 bogon/hijack DNS detection to classify `MASQUE_H3`, `MASQUE_H2_FRAGMENT`, `WIREGUARD_NOIZE`, or `EMERGENCY_OVERLAY`. |
| `nativeTeamRequestCode` / `nativeTeamSubmitCode` / `nativeTeamSignIn` / `nativeTeamFreeSession` | Wraps `aether::ffi::aether_team_*` functions for interactive Cloudflare Zero Trust Email OTP and Service Token enrollment. |

### Telemetry Byte Counter Fusion (`ArenaVpnService.kt`)
- In standard MASQUE/WireGuard/Gool/MiM modes, `aether::stats::snapshot()` increments `up` and `down` on every tunnel packet.
- In standalone `--tor-only` or `--psiphon-only` modes, traffic flows through Arti or `psiphon-tunnel-core` rather than Aether's `smoltcp` stack, so `aether::stats` stays `0`.
- Meanwhile, in `TUN_VPN` mode, `TProxyService.TProxyGetStats()` returns `[tx_packets, tx_bytes, rx_packets, rx_bytes]` where `stats[1]` (`stat_tx_bytes`, bytes read from TUN) is **upload** and `stats[3]` (`stat_rx_bytes`, bytes written to TUN) is **download**.
- `ArenaVpnService` computes `upBytes = maxOf(coreUp, tunUp)` and `downBytes = maxOf(coreDown, tunDown)`, guaranteeing accurate real-time speed and byte counters across **all 8 protocols** and **both `TUN_VPN` and `PROXY_ONLY` modes**.

---

## 5. `hev-socks5-tunnel` JNI Contract (`hev/htproxy/TProxyService.kt`)

`libhev-socks5-tunnel.so`'s `JNI_OnLoad` (`src/hev-jni.c`) registers native methods against the hardcoded class name `hev/htproxy/TProxyService`.
- **File**: `app/src/main/java/hev/htproxy/TProxyService.kt`
- **Methods**:
  - `external fun TProxyStartService(configPath: String, fd: Int)`
  - `external fun TProxyStopService()`
  - `external fun TProxyGetStats(): LongArray?`
- **R8 Protection**: `app/proguard-rules.pro` explicitly keeps `hev.htproxy.TProxyService` and `com.arena.vpn.core.ArenaNative` so R8 release shrinking never renames or strips JNI entrypoints.
