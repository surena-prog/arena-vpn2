# 10 — Cosmic Aurora v2 & Obsidian Halo v2.1 UI/UX Architecture (`UI-01` .. `UI-03`)

This document specifies the **Cosmic Aurora v2** multi-hub navigation architecture and the **Obsidian Halo v2.1** Home cockpit implemented in a pre-public development build, including swipeable `HorizontalPager` tab navigation, BiDi-safe route step-path chips, the framed glass Status/Timer/IP pod, dual Download/Upload telemetry, compact Leak Shield strip, and one-time first-launch OS locale auto-detection.

---

## 1. Architectural Goals & Anti-Clutter Guardrails

1. **Alive Yet Calm Minimal Cockpit (`Obsidian Halo v2.1`)**:
   - Keep the top of the Home screen clean and uncluttered: **no** 3-segment engine bar across the header, **no** `Simple/Pro` mode toggles, and **no** multi-line warning banners when idle.
   - Concentrate engine, server, and 6-topology switching inside a single **Unified Tactile Glass Dock Card** backed by a `ModalBottomSheet` Quick-Switch drawer.
   - Give the Home screen living energy through hardware-accelerated single-Canvas animations (`ObsidianHaloCore` + dual cosmic nebula backdrop + smooth Bezier `TrafficSparkline`) without hurting 60/120 Hz frame pacing on mid-range devices.
2. **Strict Separation of Button Emblem vs. Operational Text**:
   - **Never** render timers, phase labels, IPs, or operational strings inside the circular Connect Button.
   - `ObsidianHaloCore` displays **only** a pure glowing state emblem (`PowerSettingsNew` when idle/error, rotating `Sync` while connecting, `VerifiedUser` when connected).
   - Operational status, live session timer, and exit IP live directly underneath the Connect Button inside a structured **Unified Framed Glass Status Pod** (`Model 1`) — never as unframed raw text floating on the background.
3. **Isolated Web Prototyping First (`ui-studio/`)**:
   - Major visual/layout iterations are prototyped in the git-ignored `/ui-studio/` directory (symlinked to `app/src/main/res/font/vazirmatn_*.ttf`) for interactive browser preview and user sign-off before touching production `.kt` files.

---

## 2. `OrbitalHomeScreen.kt` — Component Anatomy (Top to Bottom)

| Layer | Component & File | Behavior & Visual Contract |
| :--- | :--- | :--- |
| **0. Backdrop** | `Modifier.drawBehind` (`OrbitalHomeScreen.kt`) | Dual layered radial nebula blobs: primary phase-colored aura (`0.50f, 0.23f`) + secondary warm violet/cyan glow (`0.86f, 0.68f`) smoothly animated via `animateColorAsState`. |
| **1. Top Header** | Minimal Header Row (`OrbitalHomeScreen.kt`) | **Start**: `"Arena"` title + `ArenaStatusDotPill` (pulsing dot when connecting). **End**: Tappable Geo/Engine Quick-Switch pill (`🇩🇪 FRA ▾` when connected with geo, else `VLESS ▾` / `Shroudly ▾` / `Aether ▾`) + compact `26.dp` frosted glass **`EN` / `فا`** language toggle button. |
| **2. Smart Banners** | `AnimatedVisibility` banners (`OrbitalHomeScreen.kt`) | `0.dp` height unless actively triggered: (a) `needsReconnect` prompt, (b) Android Private DNS (`DoT:853`) conflict alert in Shroudly mode, or (c) `Shroudly` IP-block relay suggestion. |
| **3. Living Core** | `ObsidianHaloCore` (`OrbitalPowerCore.kt`) | `198.dp` single-Canvas animated core + `122.dp` 3D glass tactile disc with spring press scale (`0.92f`, `dampingRatio = 0.55f`, `stiffness = 450f`). Renders dual staggered expanding sonar ripples, counter-rotating sweep-gradient orbital arcs + glowing satellite comet head (`ORBITAL_RINGS`, plus `MINIMAL_RING` and `PULSE_CORE` styles), and a pure glowing center icon. |
| **4. Status Pod** | Unified Framed Glass Status Card (`OrbitalHomeScreen.kt`) | `Surface(shape = RoundedCornerShape(18.dp))` with state-reactive border & vertical top glow. **Top row**: `8.dp` live dot + bold status/AutoPilot/scan headline. **Bottom row**: when `CONNECTED`, two LTR bordered glass pills side-by-side (`⏱ HH:MM:SS` emerald timer chip + tappable `🇩🇪 Exit IP` cyan chip that copies the IP to `ClipboardManager` with haptic tick); when `CONNECTING` / `DISCONNECTED` / `ERROR`, a bordered `⚡` endpoint/stage or coral error pill. |
| **5. Unified Dock** | Glass Dock Card + `ModalBottomSheet` (`OrbitalHomeScreen.kt`) | `RoundedCornerShape(20.dp)` card with subtle horizontal aura gradient, flag/engine icon box, active profile/server title, arrow-free numbered `ArenaStepPath` (`① Aether ◂ ② VLESS`), and `Switch ▾` (`تغییر ▾`) pill. Tapping opens the Quick-Switch sheet (3-engine segmented picker, `TUN`/`PROXY` toggle, saved profiles, 6 `VlessConnectionMode` topologies, Aether relay hop, and 1-tap `vless://` clipboard paste). |
| **6. Telemetry Card** | `ObsidianTrafficBox` x2 + `TrafficSparkline` + Ping (`OrbitalHomeScreen.kt`, `OrbitalPowerCore.kt`) | Side-by-side **`↓ Download`** (emerald) and **`↑ Upload`** (cyan) boxes showing live speed (`FormatUtils.formatSpeed`) and cumulative session bytes (`FormatUtils.formatBytes`), followed by a `46.dp` dual-series smooth cubic-Bezier `TrafficSparkline` (rendering a calm glowing horizon line when idle) and an Exit Node + warm **`⚡ 1-RTT` Real Ping** button (`onProbeExit`). |
| **7. Leak Strip** | Compact Bottom Leak Shield Bar (`OrbitalHomeScreen.kt`) | Always-visible `RoundedCornerShape(16.dp)` bottom strip showing `Leak Tests:` (`تست نشت:`), three LTR `ObsidianLeakPill` badges (`DNS ✓`, `IPv4 ✓`, `IPv6 ✓` mapped from `LeakCheckBadge`), and a `26.dp` `↻` quick re-test button (`onRunLeakTest`); tapping the bar navigates directly to `NetworkHubPage.LEAK_AND_KILLSWITCH`. |

---

## 3. Swipeable 4-Tab `HorizontalPager`, Floating Capsule Nav & `LocalSubPageTracker`

### 3.1 `HorizontalPager` + `ArenaFloatingNavBar` Synchronization (`MainActivity.kt`)
- Root navigation uses `rememberPagerState(initialPage = 0, pageCount = { 4 })` paired with `HorizontalPager` and the floating glass capsule bottom bar (`ArenaFloatingNavBar` in `ArenaDesignSystem.kt`):
  - **Tab 0**: `OrbitalHomeScreen` (`Home` / `خانه`)
  - **Tab 1**: `ProfilesScreen` (`Profiles` / `پروفایل‌ها`)
  - **Tab 2**: `GlobalNetworkScreen` (`Network` / `شبکه`)
  - **Tab 3**: `SystemAndStyleScreen` (`System` / `سیستم`)
- **Real-Time Pill Tracking**: `ArenaFloatingNavBar` binds `selectedTab = pagerState.targetPage` so the active capsule indicator updates immediately once a drag crosses the snap threshold or when a tab icon is tapped (`pagerState.animateScrollToPage(target)`).
- **Bidirectional Gesture Parity**: Because `ArenaTheme` provides `LocalLayoutDirection` (`Rtl` for `PERSIAN`, `Ltr` for `ENGLISH`), Compose's `HorizontalPager` automatically mirrors swipe direction to match the visual tab order in both Persian and English.
- **Tactile Settle Haptics & Root Back Navigation**:
  - A `LaunchedEffect(pagerState.settledPage)` emits `HapticFeedbackConstants.CLOCK_TICK` (when `settings.hapticsEnabled`) whenever the user settles onto a new tab.
  - A root `BackHandler(enabled = pagerState.currentPage != 0 && editorSession == null && !anyNestedSubPageOpen)` smoothly animates back to Tab 0 (`Home`) instead of exiting the Activity.

### 3.2 Gesture Conflict Prevention via `LocalSubPageTracker` (`ArenaDesignSystem.kt`)
Both `ProfilesScreen` (`VlessCleanScannerScreen`) and `GlobalNetworkScreen` (all 6 dedicated network sub-pages) host nested pages via `ArenaSubPageHost<T>`.
To prevent outer tab swipes from stealing horizontal slider drags or Android's predictive system edge-back gesture inside nested sub-pages—even when two adjacent `HorizontalPager` pages are briefly composed simultaneously:

```kotlin
val LocalSubPageTracker = staticCompositionLocalOf<((key: Any, isOpen: Boolean) -> Unit)?> { null }
```

- Each `ArenaSubPageHost` allocates a unique `val hostKey = remember { Any() }` and reports `(hostKey, currentPage != null)` inside `DisposableEffect` (cleaning up with `(hostKey, false)` in `onDispose`).
- `MainActivity` aggregates active hosts in `val openSubPageHosts = remember { mutableStateMapOf<Any, Boolean>() }` and passes:
  ```kotlin
  userScrollEnabled = editorSession == null && !openSubPageHosts.values.any { it }
  ```
  into `HorizontalPager`. Outer horizontal tab swiping suspends automatically whenever any sub-page or `ProfileEditorScreen` is open, and resumes the instant the user returns to the main hub.

---

## 4. Bidirectional (BiDi) Typography & Unit-Test Invariants

Compose's `Text` defaults to `TextDirection.FirstStrong`. Mixing Persian RTL words, Latin protocol names (`VLESS`, `Aether`, `Shroudly`), numbers, colons, and raw text arrows (`←` / `→`) causes Android's Unicode BiDi algorithm to scramble hop order.

Follow these strict rules across all UI files:
1. **Use `ArenaStepPath` Instead of Raw Text Arrows**:
   - Represent multi-hop chains with structured numbered chips (`①` `②` `③` via `VlessConnectionMode.hopSteps()` and `ShroudlyChainMode.hopSteps()` in `ArenaDesignSystem.kt`), which render a direction-aware chevron (`◂` in RTL, `▸` in LTR) between discrete `Surface` pills.
2. **Wrap Pure Numeric / Endpoint Telemetry in `LayoutDirection.Ltr`**:
   - Speeds (`4.8 MB/s`), byte counters (`342 MB`), timers (`⏱ 00:14:28`), IPv4/port endpoints (`🇩🇪 104.21.48.192`, `162.159.152.4:443`), ping pills (`⚡ 28 ms`), and leak pills (`DNS ✓`) MUST wrap their `Text` / `Row` in `CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr)`.
3. **Never Inject BiDi Control Characters Into Model/Domain Methods**:
   - Do **NOT** place `\u200F` (`RLM`) or `\u200E` (`LRM`) inside `ArenaProfile.summaryBadge()`, `ArenaProfile.effectiveGatewayDisplay()`, `VlessConnectionMode.shortBadge`, or `ChainedSessionPlan.profileNameEn` — unit tests assert exact ASCII/clean substrings on those domain properties.

---

## 5. One-Time First-Launch OS Locale Auto-Detection (`UI-03`)

Implemented across `ArenaModels.kt`, `ArenaRepository.kt`, `MainActivity.kt`, `SystemAndStyleScreen.kt`, and `ArenaVpnService.kt`:

1. **Detection Rule (`ArenaRepository.resolveInitialLanguageFromCode`)**:
   - Inspects the device's OS primary locale via `Resources.getSystem().configuration.locales[0]` (falling back to `context.resources.configuration.locales[0]` and `Locale.getDefault()`).
   - Extracts the normalized primary language subtag (`cleaned.substringBefore('-').substringBefore('_')`):
     - `"fa"`, `"pes"`, or `"prs"` -> `AppLanguage.PERSIAN` (`RTL`, `Vazirmatn`).
     - **Any other language** (`"en"`, `"de"`, `"tr"`, `"ar"`, `"fr"`, empty, etc.) -> `AppLanguage.ENGLISH` (`LTR`).
2. **Strictly First-Run Execution (`GlobalSettings.languageInitialized`)**:
   - On a **brand-new install** (`!arena_store_v1.json.exists()`), `ArenaRepository.loadStore(context)` calls `detectSystemLanguage(context)` once, builds `createStarterStore(initialLanguage)` (which localizes the 8 starter Aether profile names in Persian or English to match `initialLanguage` and sets `languageInitialized = true`), and atomically saves `arena_store_v1.json`.
   - On **every subsequent launch**, `arena_store_v1.json` already exists (`languageInitialized == true`), so `loadStore(context)` returns the persisted store directly without re-running OS locale detection.
   - Whenever the user manually toggles language (via the top-bar `EN`/`فا` button on `OrbitalHomeScreen` or the language `FilterChip`s in `SystemAndStyleScreen`), `languageInitialized = true` is persisted alongside the chosen `AppLanguage`, ensuring manual user preference is never overwritten.
   - Note: `AndroidManifest.xml` sets `android:allowBackup="false"`, guaranteeing clean first-run detection after an uninstall + reinstall.
