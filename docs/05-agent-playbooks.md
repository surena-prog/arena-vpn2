# 05 — Step-by-Step Operational Playbooks for Coding Agents

Follow these step-by-step checklists whenever modifying Arena. Each playbook lists every file in exact dependency order so no serialization default, CLI flag, localization key, R8 rule, or unit test is missed.

---

## Playbook 1: Adding a New Per-Profile Core Option / CLI Flag

Suppose upstream `core/aether` supports a flag (or you add one to `core/aether/src/cli.rs`) that varies **per profile**.

1. **Verify Exact Upstream Flag Syntax (`core/aether/src/cli.rs`)**:
   - Inspect `parse_args()` in `core/aether/src/cli.rs` first. Confirm whether the option is a CLI flag (e.g., `--foo <val>`) or an environment variable (`AETHER_*`), because `parse_args()` returns `Err("unknown option: ...")` for unrecognized flags!
2. **Add Field with Safe Default to `ArenaProfile` (`app/src/main/java/com/arena/vpn/model/ArenaModels.kt`)**:
   - Always provide a default value (e.g., `val myNewFlag: Boolean = false` or `val myParam: String = ""`) so existing users' `arena_store_v1.json` and shared `arena://profile/...` URIs deserialize seamlessly under `kotlinx.serialization`.
3. **Map Field in `AetherCommandBuilder.build()` (`app/src/main/java/com/arena/vpn/core/AetherCommandBuilder.kt`)**:
   - Emit the CLI flag inside `build()` only when active/non-default.
   - If the field contains a secret credential (like a private token), also strip it in `exportProfileUri()` (`profile.copy(...)`).
4. **Add Bilingual Strings (`app/src/main/java/com/arena/vpn/i18n/Strings.kt`)**:
   - If adding a reusable label, add the property to `data class ArenaStrings` and populate both `PersianStrings` and `EnglishStrings`.
5. **Expose Control in `ProfileEditorScreen.kt` (`app/src/main/java/com/arena/vpn/ui/screens/ProfileEditorScreen.kt`)**:
   - Add the UI control to the appropriate tab (`EditorProtocolAndHopsTab`, `EditorAntiDpiAndTlsTab`, `EditorTorAndPsiphonTab`, or `EditorRoutingAndZeroTrustTab`) using `onUpdate { it.copy(myNewFlag = v) }`.
   - Do **NOT** place per-profile flags in `GlobalNetworkScreen.kt`.
6. **Write a Unit Test (`app/src/test/java/com/arena/vpn/core/AetherCommandBuilderTest.kt`)**:
   - Assert that `AetherCommandBuilder.build(...)` emits the exact CLI arguments and that `exportProfileUri` -> `importProfileUri` preserves the new field.

---

## Playbook 2: Adding a Device-Wide Global Setting

Use this playbook when adding a setting that applies to **the Android device as a whole** (e.g., TUN routing, DNS servers, local listening ports, widget behavior, auto-connect).

1. **Add Field with Default to `GlobalSettings` (`app/src/main/java/com/arena/vpn/model/ArenaModels.kt`)**:
   - Always give a default value for backward-compatible JSON deserialization.
2. **Consume Setting in Core / Service**:
   - If it maps to an Aether CLI flag or `hev-socks5-tunnel` YAML directive, wire it in `AetherCommandBuilder.kt`.
   - If it changes `VpnService.Builder` (routes, DNS, MTU, per-app allow/disallow), wire it in `ArenaVpnService.establishAndroidTun()`.
3. **Expose Control in `GlobalNetworkScreen.kt` or `SystemAndStyleScreen.kt`**:
   - Network/TUN/port/identity settings belong in `GlobalNetworkScreen.kt`.
   - Theme/language/widget/boot settings belong in `SystemAndStyleScreen.kt`.
   - Pass `reloadIfConnected = true` to `viewModel.updateSettings(reloadIfConnected = true) { ... }` if changing the setting while connected requires seamlessly restarting the active tunnel.

---

## Playbook 3: Adding or Modifying JNI Methods (`libarena_jni.so`)

1. **Edit Rust Export (`rust/arena-jni/src/lib.rs`)**:
   - Signature must match `#[no_mangle] pub extern "system" fn Java_com_arena_vpn_core_ArenaNative_<methodName>(mut env: JNIEnv, _class: JClass, ...)`.
   - Never `.unwrap()` across an FFI boundary without catching errors; return structured JSON `{"ok":false,"error":"..."}` on failure so Kotlin never suffers an unhandled Rust panic abort (`SIGABRT`).
2. **Declare External Method (`app/src/main/java/com/arena/vpn/core/ArenaNative.kt`)**:
   - Add matching `@JvmStatic external fun <methodName>(...): String`.
3. **Verify R8 Keep Rule (`app/proguard-rules.pro`)**:
   - `ArenaNative` already has `-keep class com.arena.vpn.core.ArenaNative { *; }`. If you introduce any new JNI class or callback class, add an explicit `-keep` rule in `app/proguard-rules.pro`.
4. **Call Only from `:vpn` Process (`ArenaVpnService.kt`)**:
   - Never invoke `ArenaNative.*` directly from `MainActivity` or `ArenaViewModel`! Route the request through `ArenaIpc` (`Intent` to `ArenaVpnService`) and return results via `BROADCAST_OPERATION_RESULT` or `RuntimeTelemetry`.
5. **Rebuild Native `.so` Libraries**:
   - Run `./scripts/build-native.sh` locally or trigger GitHub Actions CI so `libarena_jni.so` is recompiled for `arm64-v8a`, `armeabi-v7a`, and `x86_64`.

---

## Playbook 4: Updating Upstream `core/aether` or Native Submodules

1. **Updating `core/aether`**:
   - Sync source files under `core/aether/`.
   - **Check `core/aether/src/lib.rs` line 1**: Ensure `#![recursion_limit = "256"]` remains present at the crate root so `--features tor` (`webpki-roots`) compiles on modern Rust toolchains.
   - Check `core/aether/Cargo.toml` path dependency `quiche = { path = "../quiche/quiche" }` matches the pinned `core/quiche` commit in `scripts/setup-deps.sh`.
   - Diff `core/aether/src/ffi.rs` and `core/aether/src/cli.rs` against `rust/arena-jni/src/lib.rs` and `AetherCommandBuilder.kt` to ensure all FFI symbols and CLI flags remain aligned.
2. **Updating `hev-socks5-tunnel`, `lyrebird`, or `psiphon-tunnel-core`**:
   - Update commit pins in `scripts/setup-deps.sh`, `core/pt-build.sh`, or `core/psiphon-build.sh`.
   - Note that `CluvexStudio/psiphon-tunnel-core` (`shirokhorshid` branch, pinned `83aa73b9`) requires **Go 1.26** (`go.mod`: `go 1.26.0`; `go-version: "1.26"` in `.github/workflows/native-core.yml` and `.github/workflows/android-apk.yml`). The earlier Go 1.22 / `//go:linkname` constraint no longer applies — the pinned tree does not use `linkname`. Re-verify `psiphon-build.sh` across all three architectures (`arm64`, `arm`, `amd64`) whenever the psiphon pin or the Go minor version moves.

---

## Playbook 5: Modifying Widgets, Notifications, or Quick Settings Tile

Before committing changes to `widget/`, `res/layout/widget_*.xml`, or `service/ArenaTileService.kt`, verify every item below:

1. **RemoteViews XML Restrictions**:
   - Only Android framework RemoteViews-compatible tags are allowed in `res/layout/widget_*.xml` (`LinearLayout`, `RelativeLayout`, `FrameLayout`, `ImageView`, `TextView`, `ProgressBar`). Never use `ConstraintLayout`, custom Views, or Jetpack Compose views directly inside classic `AppWidgetProvider` XML layouts.
   - Every reflective `RemoteViews.setInt(viewId, methodName, value)` call MUST target a method annotated with `@RemotableViewMethod` in AOSP (e.g., `ImageView.setImageAlpha`, NOT `View.setBackgroundAlpha`).
2. **PendingIntent Mutability Flags (Android 12+ / API 31+)**:
   - Every `PendingIntent` MUST explicitly specify `PendingIntent.FLAG_IMMUTABLE` (or `FLAG_MUTABLE` only where required by OS inline replies), combined with `PendingIntent.FLAG_UPDATE_CURRENT`.
3. **TileService Activity Launches (Android 14+ / API 34+)**:
   - Always check `if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE)` and call `startActivityAndCollapse(pendingIntent)` instead of the deprecated `Intent` overload.

---

## Playbook 6: Pre-Push Verification & CI Inspection

1. **Check for Stale Symbols, `canonicalMainKt` Allowlist & Clean Git Status**:
   - If you created or removed any `.kt` file under `app/src/main` or `app/src/test`, update `canonicalMainKt` / `canonicalTestKt` in `app/build.gradle.kts`.
   - If you modified `core/shroudly/`, run the C11 `-Wall -Wextra -Werror` + `ASan/UBSan/TSan` recipes in [`../scripts/test-shroudly-c.sh`](../scripts/test-shroudly-c.sh).
   - Run `git status` and ensure no scratch artifacts, build caches (`core/quiche`, `native/`, `.gradle`), or secrets are tracked.
2. **Verify 3-Workflow CI (`gh run list` / `gh run watch`)**:
   - After pushing to the active branch, monitor `.github/workflows/android-apk.yml` (`2 • Fast APK Build & Release`):
     - Fetches prebuilt Rust/Go/hev `.so` libraries from `arena-native-cache` (~3s), compiles a fresh `libshroudlycore_jni.so` via `scripts/build-shroudly.sh` (~2s), runs `testReleaseUnitTest lintVitalRelease assembleRelease`, signs the APK, and publishes to `arena-latest`.
   - Note for restricted sandboxes: If `gh run view --log-failed` cannot reach Azure blob storage (`results-receiver.actions.githubusercontent.com`), inspect step outcomes and structured error annotations directly via:
     ```bash
     gh api repos/<owner>/<repo>/actions/runs/<run_id>/jobs --jq '.jobs[] | {id, name, conclusion, steps: [.steps[] | {name, conclusion}]}'
     gh api repos/<owner>/<repo>/check-runs/<job_id>/annotations
     ```
   - Note for PR updates: Use `gh api -X PATCH repos/<owner>/<repo>/pulls/<num> -f title=... -f body=...` rather than `gh pr edit` (which hits GitHub's deprecated GraphQL `projectCards` field).

---

## Playbook 7: Prototyping & Modifying Compose UI / Bidirectional (BiDi) Screens

When redesigning or adding UI components in `ui/screens/` or `ui/components/` (see [`10-cosmic-aurora-v2-and-obsidian-halo-ui.md`](10-cosmic-aurora-v2-and-obsidian-halo-ui.md)):

1. **Prototype Significant Layout Changes in `ui-studio/` First**:
   - `/ui-studio/` is git-ignored in `.gitignore`. Link `ui-studio/fonts -> ../app/src/main/res/font` and serve via `python3 -m http.server 8080 --bind 0.0.0.0` so visual changes can be previewed interactively before modifying `.kt` files.
2. **Preserve `Obsidian Halo v2.1` Home Screen Guardrails**:
   - Keep `ObsidianHaloCore` free of inner text (only the center state icon belongs inside the tactile disc).
   - Keep operational status, session timer (`⏱`), and tappable exit IP (`🇩🇪`) inside the **Unified Framed Glass Status Card** directly below the Connect Button.
   - Maintain both Download (`↓`) and Upload (`↑`) `ObsidianTrafficBox` cells, the dual-series `TrafficSparkline`, the top-bar `EN`/`فا` toggle, and the bottom compact `Leak Tests` strip.
3. **Preserve `HorizontalPager` + `LocalSubPageTracker` Gesture Coordination**:
   - Any nested sub-page inside Tab 1 (`ProfilesScreen`) or Tab 2 (`GlobalNetworkScreen`) MUST be hosted via `ArenaSubPageHost` (which registers with `LocalSubPageTracker`) so `HorizontalPager.userScrollEnabled` automatically pauses while the sub-page is open.
4. **Enforce Bidirectional (BiDi) & Kotlin 2.0 Rules**:
   - Use `ArenaStepPath` (`hopSteps()`) instead of raw `←`/`→` arrows in mixed Persian/Latin strings.
   - Wrap numeric/IP/timer pills (`HH:MM:SS`, `MB/s`, `IP:Port`, `DNS ✓`) in `CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr)`.
   - Never inject `\u200F`/`\u200E` into `ArenaProfile.summaryBadge()`, `ArenaProfile.effectiveGatewayDisplay()`, `VlessConnectionMode.shortBadge`, or `ChainedSessionPlan.profileNameEn`.
   - Verify zero duplicate `import ` lines across all `.kt` files before committing (Kotlin 2.0 fails `:app:compileReleaseKotlin` on duplicate imports).

---

## Playbook 8: Responsible Issue Reporting

Track reproducible defects in GitHub Issues without publishing private user data, credentials, VPN profiles, personal network identifiers, or unredacted device logs. Include only the affected version, a minimal reproduction, expected/actual behavior, and sanitized diagnostics. Keep security-sensitive reports private through the repository's security disclosure channel.
