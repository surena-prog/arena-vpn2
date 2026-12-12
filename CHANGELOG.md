# Changelog

All notable changes to Arena VPN are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/) for the user-facing
`versionName`; CI appends `-r<run>` (e.g. `1.1.0-r87`) to pre-releases.

## [1.1.0] - 2026-12-12

The **connectivity-survival release**: the app can no longer take the
device's mobile data down with it, and every claim below is enforced by
the emulator network-regression suite that now runs on each change.

### Fixed

- **Mobile-data / modem death (field report: "the app kills my SIM data")**
  — the crash chain was the app's own process storm plus main-thread
  binder stalls into a jammed `system_server`. Notification-channel
  creation moved off `Application.onCreate`, widget/QS-tile refreshes
  moved off the service main thread, and watcher registrations moved to
  the service scope. Verified in CI by flapping mobile data *while the
  tunnel is up*: data returns, the app survives, no `arena.vpn` fatal.
- **Silent connect hang** — duplicate `CONNECT` intents used to cancel
  the in-flight orchestration, so the tunnel never finished coming up.
  Identical targets now join the running session instead of restarting it.
- **App startup ANR storm** — `createNotificationChannel` (a binder call
  plus store load) could block `handleBindApplication` past the 5 s ANR
  budget on a congested device, killing and respawning every process.
- **`ServiceWatchersManager` main-thread registrations** — connectivity
  and state watchers now register on `Dispatchers.IO`.
- **Blocking `FileChannel.lock()`** in the update-store path — replaced
  with a bounded policy so a stale lock can no longer wedge saves.
- **Localized notification channel** — channel name/description follow
  the in-app language (FA/EN) and name the engine family generically,
  so system settings match the UI.

### Added

- **Network-regression suite** (`scripts/network-regression.sh` +
  `.github/workflows/network-regression.yml`): installs the debug APK on
  an API-35 emulator and walks **connect → through-tunnel DNS/TCP →
  mobile-data flap while connected → force-stop → reconnect →
  disconnect**, asserting after every step that connectivity survives.
  A missing native library, a stranded tun, or a radio that does not
  come back all fail the build instead of shipping.
- **Orchestrator logcat breadcrumbs** (`orch: …`) — one line per connect
  step boundary so field logcat captures name the stall instead of
  guessing; log fields keep the *newest* bytes of the tail.
- **Prebuilt native fetch for emulator builds** — CI now pulls verified
  `libarena_jni.so` (and companions) from the `arena-native-cache`
  release and hard-fails if the package would ship without them.
- Owner-only history scrub tool (`scrub-owner-only-history.sh`).
- Issue templates (bug / feature), security policy, privacy policy,
  contributor guide, and Pages-based docs with sitemap + SEO checks.

### Changed

- Version line restarted at `1.0.0` (previous `2.4.x`); `versionCode`
  stays above the old line so in-place upgrades keep working.
- Memory diet (disable Bluetooth role churn, drop caches) runs **before**
  the baseline probe, not at connect time, so it can no longer seed the
  permission/role congestion it was meant to measure.

### CI

- All six required workflows green on the merge commit: contracts,
  unit+lint, APK build, emulator smoke, **network regression**, and
  Shroudly C (ASan + host).
- `::error` annotations are single-line and uniquely positioned so the
  checks API stops overwriting them; `::warning` carries the durable
  diagnostics lane.

## [1.0.0] - 2026-12-09

First public release.

- Four-engine stack in one APK: **Aether × Shroudly × Geph5 × VLESS-WS**,
  no root, no Xray.
- AutoPilot per-network memory (remembers what worked on each carrier).
- On-device-only storage: no server-side logs, no account.
- Bilingual UI (FA/EN), Persian-first user guide, privacy policy.

[1.1.0]: https://github.com/surena-prog/arena-vpn2/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/surena-prog/arena-vpn2/releases/tag/v1.0.0
