# 06 — Build System, 12-Workflow CI/CD Pipeline & Troubleshooting

## 1. Toolchain & Version Matrix

| Component | Pinned Version | Reason / Requirement |
| :--- | :--- | :--- |
| **Android `compileSdk` / `targetSdk`** | `35` (Android 15) | Required for modern edge-to-edge, 16 KB ELF page alignment, and Android 14/15 FGS & Tile APIs. |
| **Android `minSdk`** | `29` (Android 10) | Matches upstream `patterniha/Aether` and `hev-socks5-tunnel` `2.19.3` (`APP_PLATFORM := android-29`). |
| **JDK** | `17` (Temurin) | Required by Android Gradle Plugin `8.7.3` and Kotlin `2.0.21`. |
| **Android NDK** | `r26d` (`26.3.11579264`) | Compiles BoringSSL (`cmake` + `ninja`), `hev-socks5-tunnel` (`ndk-build`), and Rust `cargo-ndk`. |
| **Rust & `boring` Lock** | `stable` + `boring = "=5.3.0"` | Must stay pinned to `=5.3.0` (`boring`, `boring-sys`, `tokio-boring`) because `core/aether/src/tls.rs` binds `SSL_CTX_set_grease_sigalgs_enabled`. |
| **Go** | `1.26.x` | Required by `CluvexStudio/psiphon-tunnel-core` (`shirokhorshid`, pinned `83aa73b9`): its `go.mod` declares `go 1.26.0` / `toolchain go1.26.3`. The historical Go 1.22 pin for `//go:linkname` shims no longer applies — the pinned tree does not use `linkname`. |

---

## 2. Fast Local Build (Zero Rust/NDK Setup via `fetch-native.sh`)

For day-to-day Android/Kotlin/UI development in Android Studio or CLI, fetch the verified prebuilt native `.so` binaries directly from the `arena-native-cache` GitHub Release in seconds:

```bash
# 1. Pull prebuilt arm64-v8a native binaries (~3 seconds; pass --all for all 3 ABIs)
./scripts/fetch-native.sh

# 2. Run unit tests, Lint, and assemble the signed arm64-v8a APK (~90 seconds)
./gradlew testReleaseUnitTest lintVitalRelease assembleRelease -PsplitApks=true -PtargetAbis=arm64-v8a
```

### Full Native Source Build (Only When Modifying `core/` or `rust/`)

```bash
export ANDROID_NDK_HOME=/path/to/android-ndk-r26d
# Build only arm64-v8a for fast iteration, or pass all 3 ABIs:
./scripts/build-native.sh arm64-v8a
```

---

## 3. Persistent Release Signing & Monotonic `versionCode`

- **Persistent Keystore**: `app/signing/arena-release.p12` (PKCS#12, alias `arena`, SHA-256 `CA:AD:7E:FB:15:E6:0B:D5:B2:8B:19:9F:FD:A1:41:12:61:D3:14:9C:5F:E6:8E:F2:4D:DC:FC:2D:72:48:35:DF`, v1/v2/v3 signatures) is used automatically unless overridden by `SIGNING_KEYSTORE_BASE64` / `SIGNING_KEYSTORE_PATH`.
- **In-Place Upgrades**: `versionCode` increments monotonically every 10 seconds from base `24,000,000` (or via `ARENA_VERSION_CODE`), allowing every new APK to upgrade cleanly over existing installations without uninstalling or losing profiles.
- **Build Metadata**: `BuildConfig` exposes `GIT_COMMIT`, `GITHUB_REPO`, `BUILD_TIME_UTC`, and `NATIVE_CORE_STAMP` for the in-app **Build Info & Release Updater** card in `SystemAndStyleScreen`.

---

## 4. Twelve-Workflow GitHub Actions Architecture (`.github/workflows/`)

To keep iteration fast (~1.5–2 minutes per APK build) and avoid GitHub's 500 MB Actions Artifact storage quota, CI is split into **twelve workflows**: five build/test gates, two real-emulator gates, the audit lab, three auxiliary (native builder, SEO, Pages), and one experimental:

1. **`1 • Native Core Builder` (`.github/workflows/native-core.yml`)**:
   - Triggered **manually** (`workflow_dispatch`, choosing `arm64-only` ~12m or `all-abis` parallel matrix ~14m) or on `native-*` / `v*` tags.
   - Compiles and `readelf`-verifies `libarena_jni.so` (16 KB page aligned, zero `UND` BoringSSL/C++ symbols), `libgeph5.so` (pure-Rust `rustls` + `ring`, 16 KB page aligned), `libhev-socks5-tunnel.so`, `liblyrebird.so`, and `libpsiphon.so`.
   - Publishes `jniLibs-<abi>.tar.gz` and `native-manifest.json` — **merge-written through `scripts/native-manifest.py`** with `rust`/`geph5`/`shroudly` source hashes from `scripts/native-src-hash.py`, so the per-file `so_sha256` integrity data and every unknown field survive (a heredoc rewrite here used to wipe `so_sha256` entirely and disable the BUG-2026-047 check for every consumer). The manifest goes to the rolling **`arena-native-cache`** GitHub Release (unlimited storage, zero artifact quota), and optionally triggers `android-apk.yml`.
2. **`2 • Fast APK Build & Release` (`.github/workflows/android-apk.yml`)**:
   - Triggered automatically on pushes to `main`, `arena/**`, and `v*` tags (ignoring `*.md` / `docs/**` / `roadmap/**`), plus `workflow_dispatch`.
     - **Caution — `[skip ci]` follows the tagged commit:** GitHub applies the commit-message skip rule (`[skip ci]` / `[skip actions]` / `skip-checks: true`) to **tag pushes too**, so a tag pointing at a commit whose message carries the marker starts *no* build (observed 2026-12-15: `v1.2.0` on a squash-merge commit containing `[skip ci]` was silently skipped; path filters are *not* evaluated for tags, so this is the only message-level trap). Recovery without moving the tag: `gh workflow run android-apk.yml --ref <tag> -f build_scope=auto -f crash_candidate=false -f vless_test=false -f release_channel=auto`.
   - Restores prebuilt `.so` libraries from `arena-native-cache` via `scripts/fetch-native.sh` in ~3 seconds, compiles fresh 16 KB page-aligned `libshroudlycore_jni.so` in ~2 seconds via `scripts/build-shroudly.sh`, and automatically refreshes & re-caches `libgeph5.so` (`scripts/build-geph5.sh`) whenever `geph5_src_hash` changes, `libshroudlycore_jni.so` whenever `shroudly_src_hash` changes, and `libarena_jni.so` whenever `rust_src_hash` changes — all three hashes computed by the single source of truth `scripts/native-src-hash.py` (an inline recipe in any workflow fails the audit lab).
   - Builds **`Arena-arm64-v8a-release.apk`** on branch commits (`arm64-only`), or all 3 ABIs + Universal APK on `v*` release tags / `all-abis` manual runs.
   - **Branch-Isolated Release Channels**:
     - **`main` branch & `v*` tags** publish signed APKs + `arena-update.json` to **`arena-latest`** (production channel consumed by `InAppUpdateManager.kt`, plus `<tag>` on `v*` pushes).
     - **Feature branches (`arena/**`)** publish experimental APKs + `arena-update.json` to **`arena-vless-lab`** (`prerelease: true`), keeping `arena-latest` untouched until a Pull Request is merged into `main`.
3. **`3 • Quick Check` (`.github/workflows/quick-check.yml`)**:
   - Triggered on `pull_request` and `workflow_dispatch`.
   - Runs `./gradlew testReleaseUnitTest lintVitalRelease -PallowMissingNativeLibs=true` in under 90 seconds with zero NDK overhead.
4. **`4 • Rust Core Tests`, `5 • Shroudly C Tests`, `6 • Contract Checks`**:
   - `5 • Shroudly C Tests` runs `scripts/test-shroudly-c.sh` (57 behaviour tests / 2556 checks) on the host compiler **and** a second job that runs the same suite under **ASan + UBSan** (`scripts/test-shroudly-c.sh --sanitize`): the engine keeps raw-socket buffers, per-connection TLS state and a two-generation DNS cache alive across a lot of pointer arithmetic, and an overrun there corrupts a tunnel silently on a device instead of failing a check.
   - `6 • Contract Checks` runs `scripts/verify-contracts.py --strict` in about two seconds with **no toolchain at all** (twelve checks): JNI symbol parity (Kotlin `external fun` ↔ `Java_*` exports in C and Rust), CLI flags emitted by the host ↔ flags `parse_args` accepts *and the value each of them takes* (a flag appended without its value makes the core read the next flag as that value), every core flag the host never sends classified in `scripts/aether-core-only-flags.txt`,  CLI flags the UI advertises ↔ a parser that actually accepts them, every `AETHER_*` variable read/written ↔ `SESSION_CLI_ENV_VARS` (the per-session reset list the FFI host depends on), `values` / `values-fa` key and `%s` parity, Shroudly preset grammar against the real C11 DSL parser, the Shroudly CLI flags the host sends against the flags its C11 argument loop actually reads, every persisted `ArenaProfile`/`GlobalSettings` field against at least one *read* (a field that is written, exported and shown in the editor but that nothing acts on is a dead control, `docs/39`), the manifest's components against the code (`android:exported` on anything with an intent filter, `foregroundServiceType` on any service that calls `startForeground`, the matching `FOREGROUND_SERVICE_*` permission, and a component base class the manifest forgot), the third-party notices inside the APK against `core/license-inventory.tsv` (the generator is deterministic, so a notice that describes a build that no longer exists fails), relative doc links (advisory), and the three hand-maintained `assets/shroudly/*.txt` lists against the *acceptance rule* of the parser that reads each one — `doh_add_block_ip()` returns early, `conns_detour_add()` returns -1 and the IP-block detector says `continue`, so an unparseable line is a rule nobody can see is dead — including the C-side table caps (`MAX_BLOCK_IPS`, `MAX_BLOCK_NETS`, `CONNS_DETOUR`), which are read out of the sources rather than restated. Every one of those boundaries is an untyped string, and every one of them has broken in this repository at least once.
   - Both gates also run locally: `scripts/preflight.sh` = C suite + contract gate + `-fanalyzer -Werror` at four optimisation levels + the canonical Kotlin inventory.
5. **`7 • Android Emulator Smoke` (`.github/workflows/android-emulator-smoke.yml`)** and **`Network Regression` (`.github/workflows/network-regression.yml`)** — the two gates that run on a **real API-35 x86_64 emulator** (Intel macOS, Hypervisor.framework; hosted Linux has no `/dev/kvm`):
   - Smoke builds the debug APK and verifies launch/UI wiring in a couple of minutes.
   - Network Regression (~35 minutes) drives connect → kill → disconnect → reconnect through `scripts/network-regression.sh` and fails on any phase that strands connectivity. Its FAIL record carries `diag=[…]` — the `orch: diag / aether plan / store loaded / entry` lines that explain *which* ladder step ran and why — because the generic `log=` tail trims session-start lines exactly when they matter.
   - **Native freshness gate**: the workflow fetches with `ARENA_REQUIRE_FRESH=1`; if `arena-native-cache` was built from different `rust`/`geph5`/`shroudly` sources than the checkout (a rust-changing push races `android-apk.yml`'s refresh), `fetch-native.sh` exits 5 with `stale_fields` and the workflow rebuilds exactly those components from source (Rust toolchain + NDK r26d + `cargo-ndk`, `scripts/build-shroudly.sh`, `scripts/build-geph5.sh`) before assembling. Trigger paths include `rust/**` and `core/**`, so a native-only change still runs the emulator.
6. **`🔬 Audit Lab` (`.github/workflows/audit-lab.yml` → `scripts/audit-lab.sh`)** — every gate that needs no emulator and no device, in one workflow (~4 minutes): preflight's 9 gates, shellcheck over every workflow `run:` block **and** every tracked `.sh`, `bash -n`, Python byte-compile, YAML parse of all workflows, trigger-path coverage, version consistency (`CHANGELOG.md ↔ app/build.gradle.kts ↔ android-apk.yml` fallback literal), workflow script references, conflict markers, the single-source native hash recipe rule, docs link integrity (widened to `user-guide/` + root documents), four hardening gates — explicit top-level `permissions:` on every workflow, `timeout-minutes` on every job, commit-SHA pinning of every external `uses:` ref (with `dtolnay/rust-toolchain` as the documented exception: its ref selects the Rust channel), and no `${{ inputs.* }}`/`ref_name`/`event.*` spliced into `run:` blocks (values reach the shell through `env:` only) — and an advisory `arena-native-cache` freshness report. Run it locally with `bash scripts/audit-lab.sh`.
7. **Auxiliary**: `8 • SEO Check` (`.github/workflows/seo-check.yml`), GitHub Pages publish (`.github/workflows/pages.yml`), and the experimental `art-regression` (`.github/workflows/art-regression.yml`, invoked only through Quick Check's `workflow_dispatch` ART experiment).
   - The **canonical Kotlin inventory** (`canonicalMainKt` / `canonicalTestKt` in `app/build.gradle.kts`) is checked in **both directions**, and the failure message names the set to edit plus `bash scripts/preflight.sh`:
     a `.kt` file on disk that the list does not name is unreviewed code that would otherwise compile and ship; a path in the list with no file behind it is a rename or a delete that never reached the list, after which the list describes history instead of the build. Neither is a compile error, so the build refuses at configuration time — before `assemble` — instead of producing an APK nobody accounted for. If the two disagree, either add the path or delete the leftover; do not silence it.

---

## 5. Common Build & Runtime Troubleshooting Reference

| Symptom / Error | Root Cause | Fix |
| :--- | :--- | :--- |
| `dlopen failed: cannot locate symbol "SSL_CTX_set_grease_sigalgs_enabled"` | `boring` / `boring-sys` drifted to `>= 5.4.0` where BoringSSL dropped `SSL_CTX_set_grease_sigalgs_enabled`. | Keep `boring = "=5.3.0"`, `boring-sys = "=5.3.0"`, and `tokio-boring = "=5.3.0"` pinned across `core/aether`, `core/quiche`, and `rust/arena-jni`; `scripts/build-native.sh` enforces zero `UND` `SSL_*` symbols via `readelf -Ws`. |
| `Arena native engine libraries are missing or empty!` in Gradle | `assembleRelease`/`assembleDebug` ran with an empty `app/src/main/jniLibs/`. | Run `./scripts/fetch-native.sh` (fast prebuilt) or `./scripts/build-native.sh` before assembling APKs. |
| `dlopen failed: library "libc++_shared.so" not found` | BoringSSL (`boring-sys`) linked C++ runtime dynamically. | Keep `BORING_BSSL_RUST_CPPLIB_<target>=static:-bundle=c++` in `scripts/build-native.sh`. |
| `psiphon-build.sh` fails with `go: go.mod requires go >= 1.26.0` | The pinned psiphon commit (`83aa73b9`) declares `go 1.26.0` in its `go.mod`; older toolchains refuse before compiling anything. | Install Go `1.26.x` (`go-version: "1.26"` in `native-core.yml` and `android-apk.yml`). The older `linkname must refer to declared function` failure (Go 1.23+ vs legacy `//go:linkname` shims) is historical: the pinned tree no longer uses `linkname`. |
| `fdsan: attempted to close file descriptor ... owned by ParcelFileDescriptor` | Native code closed TUN FD or `tunPfd.close()` ran before `TProxyStopService()`. | Always stop `TProxyStopService()` before closing `tunPfd`. |
| R8 `SerializationException: Serializer for class ... is not found` or enum crash in Release APK | Kotlin 2.0 + `kotlinx-serialization` 1.7 under `isMinifyEnabled = true` (R8 Full Mode) strips synthetic constructors, `$childSerializers`, or enum `values()`. | Keep full `@kotlinx.serialization.Serializable` class/member/enum rules and `Signature, RuntimeVisibleAnnotations` in `app/proguard-rules.pro`. |
| Native `SIGSEGV` (`SEGV_ACCERR`) inside BoringSSL / Conscrypt X.509 handshake on `arm64-v8a` | Custom Java `Thread(..., stackSize = 262_144L)` leaves `<165 KB` after Android ART shadow/guard pages. | Always pass `stackSize = 0L` (OS default ~1 MB virtual stack; Linux only faults touched 4 KB physical pages) for TLS/network worker threads. |
