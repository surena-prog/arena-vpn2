# 04 — UI Architecture, Navigation, Theme, Widgets & QS Tile

## 1. Root Navigation, Cosmic Aurora v2 Hub Architecture & Strict State Separation

`MainActivity.kt` hosts the root edge-to-edge scaffold with **Cosmic Aurora v2** + **Obsidian Halo v2.1** shared navigation primitives (`ui/components/ArenaDesignSystem.kt`: `ArenaFloatingNavBar`, `ArenaSubPageHost` + `LocalSubPageTracker`, `ArenaSubPageScaffold` with `BackHandler`, `ArenaStepPath`, `ArenaStatusDotPill`, `ArenaStatusPill`):

```text
MainActivity.kt (HorizontalPager + ArenaFloatingNavBar)
 ├── Swipeable 4-Page HorizontalPager (auto-suspended via LocalSubPageTracker when any nested sub-page is open)
 │    ├── Tab 0: OrbitalHomeScreen.kt         (Obsidian Halo v2.1 Cockpit: Top Bar + EN/فا Toggle, Living ObsidianHaloCore,
 │    │                                          Framed Glass Status/Timer/IP Pod, Unified Glass Dock + Quick-Switch Sheet,
 │    │                                          Download + Upload Boxes + Bezier Sparkline + 1-RTT Ping, Bottom Leak Strip)
 │    ├── Tab 1: ProfilesScreen.kt            (Unified Aether | VLESS segments, universal clipboard import, Smart Scan, + VlessCleanScannerScreen.kt sub-page)
 │    ├── Tab 2: GlobalNetworkScreen.kt       (6-Card Network Hub opening 6 dedicated Back-navigable sub-pages:
 │    │                                          1. Split Tunneling & Run Mode
 │    │                                          2. Shroudly Anti-DPI, DoH, AdBlock & BlockCheck
 │    │                                          3. Leak Self-Test & OS Kill-Switch
 │    │                                          4. AutoPilot AI & Per-ISP Cache
 │    │                                          5. TUN Interface, Local Ports & DNS
 │    │                                          6. WARP & MASQUE Identities)
 │    └── Tab 3: SystemAndStyleScreen.kt      (Upfront Cosmic Theme/Palette/Language/Orb + 4 dedicated sub-pages:
 │                                               1. Live Core Console & CLI [log stream active ONLY while open]
 │                                               2. Battery Guard & Auto-Boot
 │                                               3. Home Screen Widgets
 │                                               4. App Update & Build Info)
 │
 └── AnimatedVisibility Full-Screen Overlay (when editorSession != null)
      └── ProfileEditorScreen.kt              (4-tab transactional Manual Create / Edit Aether Profile page)
```

For full details on the `Obsidian Halo v2.1` Home screen, `HorizontalPager` + `LocalSubPageTracker` gesture coordination, BiDi-safe `ArenaStepPath` chips, and first-launch OS locale detection, see **[`10-cosmic-aurora-v2-and-obsidian-halo-ui.md`](10-cosmic-aurora-v2-and-obsidian-halo-ui.md)**.

### Crucial UX Contract: `ProfileEditorScreen` vs `GlobalNetworkScreen`
1. **Manual Creation & Profile Editing NEVER switch bottom tabs**:
   - Clicking **"+ New Manual Profile"** in `ProfilesScreen` opens `ProfileEditorScreen(isCreateMode = true)` over the current screen, initialized with clean defaults (and 1-tap starter templates: *MASQUE H3*, *MASQUE H2 TCP*, *WireGuard*, *Gool 2-Hop*, *MiM 2-Hop*, *Tor*, *Psiphon*) plus an *"Activate immediately on save"* switch.
   - Clicking **"Edit"** on any profile card in `ProfilesScreen` (even a non-active profile!) or clicking the **Edit pencil icon** on the active profile card in `OrbitalHomeScreen` opens `ProfileEditorScreen(isCreateMode = false)` for that specific profile **without mutating `activeProfileId`**.
2. **Transactional Draft State**:
   - All edits inside `ProfileEditorScreen` mutate a local `draft: ArenaProfile` state.
   - Pressing system Back or the top-left Close button checks `hasUnsavedChanges` (`draft != baselineSnapshot`). If modified, an unsaved-changes confirmation dialog lets the user **Save**, **Discard**, or **Continue Editing**.
   - Pressing **Save** invokes `ArenaViewModel.saveCreatedProfile(draft, activateOnSave)` or `ArenaViewModel.saveEditedProfile(draft)` (which triggers live tunnel reload ONLY if the edited profile is currently connected and active) and immediately closes `ProfileEditorScreen`, returning the user to the exact tab and scroll position they came from.
3. **`GlobalNetworkScreen` (Bottom Tab 2)**:
   - Contains **only device-wide settings** stored in `GlobalSettings` (`vpnMode`, `splitTunnelMode` + `SplitTunnelDialog`, `socksPort`, `httpProxyPort`, `torBindPort`, `psiphonBindPort`, `allowLan`, `tunMtu`, `tunIpv6`, `dnsPrimary`, `dnsSecondary`, `fakeDnsEnabled`, `perfProfile`, and WARP/MASQUE identity key files).

---

## 2. The 4 Tabs Inside `ProfileEditorScreen.kt`

| Tab Index | Title | Controls Included |
| :---: | :--- | :--- |
| **0** | **Protocol & Hops** | Starter templates (in Create mode), Profile Name, Notes, `activateOnSave` toggle, `AetherProtocol` grid, `ScanMode`, `IpFamily`, `quickReconnect`, manual endpoint overrides (`--peer`, `--wg-peer`, `--h2-peer`), and Two-Hop (`GOOL` / `GOOL_CLASSIC` / `MASQUE_IN_MASQUE`) outer/inner peer controls. |
| **1** | **Anti-DPI & TLS** | `NoizeProfile` UDP obfuscation, TLS SNI (`customSni` / `omitSni`), `quicV2`, TLS ClientHello Fragmentation (`fragmentSize`, `fragmentDelay`, `tlsRecordSize`, `tcpSegmentSize`), ECH (`EchMode`, `echDomain`, `echDoh`), Browser `TlsFingerprint`, ALPN, `tlsVerify`, and collapsible Advanced BoringSSL parameters. |
| **2** | **Tor & Psiphon** | `TorChainMode` (`OFF`, `CHAIN_INSIDE_TUNNEL`, `REVERSE_OUTSIDE_TUNNEL`), `TorBridgeMode` + multiline `obfs4`/`webtunnel`/`snowflake` bridge editor, `torRelays`/`torRelayPorts`, `PsiphonChainMode`, `psiphonRegion` ISO picker, `psiphonFrontingMode`, and `psiphonCdnSets`/`psiphonCdnIps`/`psiphonCdnSni`. |
| **3** | **Routing & Zero Trust** | Exit country policy (`--exit-loc`, `--exit-loc-secs`), `.ir` domestic direct bypass, ad/tracker & SMTP blocker, custom `--route-direct` / `--route-block` lists, `--upstream` proxy, WARP API overrides, and Cloudflare Zero Trust (`--team`, Service Token vs Email OTP enrollment wired to `viewModel.ztTokenEvents`, `--gateway`). |

Additionally, the top bar of `ProfileEditorScreen` includes a **Terminal (`>_`) icon** that opens a live **CLI Command Preview** modal (`viewModel.previewCliForProfile(draft)`) with one-tap clipboard copy.

---

## 3. Cosmic Aurora Design System & Bilingual RTL/LTR (`ArenaTheme.kt`, `Strings.kt`)

- **Theme Modes (`AppThemeMode`)**: `COSMIC_DARK` (deep obsidian `#070A12`), `AMOLED_BLACK` (pure `#000000` OLED power-saving), `AETHER_LIGHT` (`#F4F7FC`), and `SYSTEM`.
- **Aura Accent Palettes (`AccentAura`)**: `AETHER_CYAN`, `SOLAR_GOLD`, `NEBULA_VIOLET`, `EMERALD_PULSE`, `CRIMSON_FLARE`, and `DYNAMIC_MATERIAL` (Android 12+ Material You wallpaper colors).
- **GPU-Light `ObsidianHaloCore` & `TrafficSparkline` (`OrbitalPowerCore.kt`)**:
  - `ObsidianHaloCore` renders dual staggered expanding sonar ripples, counter-rotating sweep-gradient orbital arcs + glowing satellite comet head (`ORBITAL_RINGS`, `MINIMAL_RING`, `PULSE_CORE`), a 3D tactile glass power disc with spring press physics, and a pure glowing center icon (zero inner text) inside a single Compose `Canvas` (`rememberInfiniteTransition`, automatically paused by Compose lifecycle `onStop`).
  - `TrafficSparkline` renders smooth cubic-Bezier curves (`cubicTo`) for both Download (`connectedGlow`) and Upload (`primary`), falling back to a calm horizontal gradient horizon when idle.
- **Bilingual Localization & First-Launch OS Locale Auto-Detection (`AppLanguage`, `ArenaRepository.kt`)**:
  - `PERSIAN` (`fa`, `LayoutDirection.Rtl`, bundled **Vazirmatn** fonts in `res/font/`) and `ENGLISH` (`en`, `LayoutDirection.Ltr`).
  - On first launch after installation (`!arena_store_v1.json.exists()`), `ArenaRepository.detectSystemLanguage()` checks `Resources.getSystem().configuration.locales`: if the device OS primary language is Persian (`fa`/`pes`/`prs`), Arena initializes in `PERSIAN`; otherwise it initializes in `ENGLISH` (with localized starter profile names) and persists `languageInitialized = true`. Subsequent launches and manual switches (`EN`/`فا` header toggle or `SystemAndStyleScreen` chips) permanently preserve the user's choice.
  - Controlled dynamically via `CompositionLocalProvider(LocalLayoutDirection provides layoutDir, LocalArenaStrings provides strings)` in `ArenaTheme.kt`—switching languages takes effect instantaneously with zero Activity recreation flicker.

---

## 4. Home Screen Widgets & Quick Settings Tile

### Home Screen Widgets (`app/src/main/java/com/arena/vpn/widget/`)
1. **`ArenaControlWidgetProvider` (4x2 Resizable Control Panel)**:
   - Displays current connection badge, active profile & protocol chip, live download/upload speeds (`↓` / `↑`), exit flag + IP/colo, **Connect/Disconnect** button, and **Cycle Profile (`⟳`)** button.
   - Configurable on placement (or later from `SystemAndStyleScreen`) via `ArenaWidgetConfigActivity`: supports Cosmic Dark / Pure Black / Frost Light styles, user-adjustable background opacity (`35%..100%`), optional speed counters, and exit IP privacy masking (`•••.•••.•••.•••`).
   - **Important RemoteViews Rule**: Widget background opacity MUST be applied via `views.setImageViewResource(R.id.widget_bg_layer, bgRes)` + `views.setInt(R.id.widget_bg_layer, "setImageAlpha", alpha255)` on `<ImageView android:id="@+id/widget_bg_layer">` in `res/layout/widget_arena_control.xml`. Never call `"setBackgroundAlpha"` via reflection on a `LinearLayout`/`RelativeLayout` (not a `@RemotableViewMethod`, throws `RemoteViews$ActionException`).
2. **`ArenaCompactWidgetProvider` (2x1 Minimal Pill)**:
   - Ultra-compact 1-tap toggle pill with active profile name and live tunnel status.

### Quick Settings Tile (`ArenaTileService.kt`)
- Syncs tile state (`Tile.STATE_ACTIVE` / `Tile.STATE_INACTIVE`), label, and subtitle (`Connected • 1.2 MB/s`, `Connecting…`, or active profile name) directly from `ArenaRepository.loadTelemetry()` and `ArenaRepository.loadStore()`.
- Tapping toggles the VPN directly if VPN permission is already granted (or in `PROXY_ONLY` mode), or opens `VpnPermissionLaunchActivity` via API-34-safe `startActivityAndCollapse(PendingIntent)` on first run.
