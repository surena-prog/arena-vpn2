# Validation lab and network regression

This guide distinguishes executable checks from evidence that still requires an Android device or external services. A green check is evidence for the scenarios it actually ran, not certification of every engine or network.

## Local gates

From the repository root:

| Command | Coverage | Prerequisites / limits |
| --- | --- | --- |
| `bash scripts/preflight.sh` | Shroudly C and JNI tests, static analysis, cross-layer contracts, Kotlin imports/layers/inventory, signing hygiene, network harness cleanup and probe tests, and studio simulation | GCC, Python 3 and Node. Tree-sitter Kotlin syntax is reported as skipped when its optional packages are absent. |
| `bash scripts/test-shroudly-c.sh --sanitize` | C tests with ASan and UBSan | Host sanitizer runtime; not a device test. |
| `./gradlew testReleaseUnitTest lintVitalRelease -PallowMissingNativeLibs=true` | Android JVM unit tests and release lint | JDK 17, Android SDK and Gradle dependencies. Missing native libraries are allowed; the resulting build is not a release artifact. |
| `node shroudly-studio/test.cjs` | Simulated studio interactions and preset parity | Does not connect a VPN. |

See `.github/workflows/` for Rust, APK, contract, emulator and release checks. Some run only on selected paths or by dispatch. Consult the actual event, commit and job conclusion rather than assuming a skipped job passed.

## Network Regression

`network-regression.yml` runs on pull requests (against GitHub's synthetic merge commit), relevant pushes and manual dispatch. A PR check is only a merge gate if repository branch protection or rulesets require it. Re-run after updating the base; a successful run on a branch head or an older merge commit does not certify a later merge. Push and PR runs use separate concurrency groups.

The job fetches x86_64 native binaries, builds a debug APK with the native-library checks enabled, boots a hardware-accelerated API 35 emulator, and invokes `scripts/network-regression.sh`. It tests baseline network, connection, traffic, force-stop and disconnect recovery. The main activity is intentionally **skipped** here and covered separately by the emulator smoke workflow. Internet-facing tests depend on the emulator host, DNS and remote services.

On failure, inspect the job summary and the `network-regression-results-<run id>` artifact, especially `network-regression-results.txt`, `logcat-run.txt`, emulator logs and final state. Distinguish app ANRs/crashes from system-server or other guest ANRs; a single sampled stack frame does not prove root cause. The failed PR 36 merge run showed both system and VPN-process ANRs and a missing TUN, but those observations alone do not establish whether starvation, app startup or another failure was decisive. Do not turn a failed connect into a pass merely by increasing timeouts.

The cleanup handler collects final diagnostics on failure and stops the log capture and emulator on exit. `python3 scripts/test-network-regression-cleanup.py` checks the handler without a device; `python3 scripts/test-network-regression-checks.py` checks TUN state and Java-crash attribution. An ADB query failure is not proof of TUN removal. The log check attributes AndroidRuntime Java crashes naming the app or its subprocess; it is not a complete native crash detector. Emulator tests themselves require the configured macOS Intel runner, Android SDK, native binaries and network; the cleanup unit test does not replace them.

## Device and release evidence

Use the [field checklist](master-field-test-checklist-fa.md) for real devices, carriers, engine configurations and lifecycle scenarios; use the [UDP checklist](vless-udp-device-test-report.md) where applicable. Record device/API, APK commit and ABI, profile, network, timestamp, expected and actual outcome, and sanitized logs. Never include credentials, subscription links, private keys or unredacted personal data in artifacts. Release acceptance also requires checking signing, artifacts, upgrades and rollback on real devices; an emulator alone cannot demonstrate carrier or physical-radio behavior.
