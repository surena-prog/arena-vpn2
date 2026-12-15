# Changelog

All notable changes to Arena VPN are documented in this file.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versioning: [Semantic Versioning](https://semver.org/) for the user-facing
`versionName`; CI appends `-r<run>` (e.g. `1.1.0-r87`) to pre-releases.

## [Unreleased]

### Fixed

- **Pages workflow degrades honestly while the site is disabled** — every
  `pages.yml` run used to die in `Setup Pages` (`Resource not accessible by
  integration`: GitHub Pages is not enabled for the repo, an admin setting no
  workflow token can flip). `configure-pages` is now non-fatal, the build job
  exports `pages_setup` and emits a `:warning: PagesNotEnabled`, and the deploy
  job skips (not fails) until an admin enables Pages — deploys resume with no
  workflow change.

- **Network Regression FAIL record carries the device's network identity** —
  `vpn-connect` failures now include `netid=` (last `net identity` log lines)
  and `netstate=` (validated default-network snapshot), so "app/tunnel bug"
  is distinguishable from "the device was offline" (the 2026-12-14 red runs
  failed with `strategy=EMERGENCY_OVERLAY` while Android itself reported no
  validated physical network).

- **README install-section link pinned to an explicit anchor** — GitHub's real
  slug for the install heading keeps the emoji's U+FE0F as a leading invisible
  character and the ZWNJ inside the text; the hand-written fragment pointed at
  a heading that no longer exists. Now `<a id="install-30s">` + `(#install-30s)`.

- **Network Regression: a cached false-blackout verdict now gets re-verified
  before it reorders the ladder** — `TunnelCascadeOrchestrator` re-probes a
  `cfEdge=false` verdict with the mid-SNI rescue (Log-5 path, ≤3 s) right
  before `buildCascadeSteps`. Previously the verdict was cached for 10 minutes
  and `shouldRunProbe` requires `diagnosis == null`, so one diagnosis computed
  on a starved host (run 49224122304: post-install dex2oat + phone/systemui
  ANR storm) poisoned every later session: the deliberate 180 s
  `PSIPHON_ONLY`-first emergency step burned the connect window and
  `vpn-connect` failed with no tun in 90 s. Logs `orch: diag-recheck …`.

- **Service create no longer pays heavy class-init under the 20 s executing
  budget** — `ArenaApplication` warms `TelemetryManager()`/`RuntimeTelemetry`
  `<clinit>` on the existing `arena-channel-init` daemon thread at process
  start; the merge-run ANR was
  `RuntimeTelemetry.<clinit> ← TelemetryManager.<init> ← handleCreateService`
  (state=R, 1.25 s CPU in 20 s wall), which starved `startService` and got
  `:vpn` bg-ANR-killed four times.

- **Native cache freshness is now gated, not assumed** — `fetch-native.sh`
  gains `ARENA_REQUIRE_FRESH=1`: integrity (per-file sha256, BUG-2026-047)
  proves the cache is internally consistent but cannot see a source change, so
  a rust-changing push racing `android-apk.yml`'s refresh could hand the
  emulator yesterday's `.so` files to test against today's JNI. The gate exits
  5 with `stale_fields`, and `network-regression.yml` rebuilds exactly those
  components (rust/geph5/shroudly) from source before assembling. Trigger
  paths now include `rust/**` and `core/**`.

- **`native-core.yml` manifest publishing restored the integrity data it was
  wiping** — the heredoc manifest dropped `so_sha256` (disabling the BUG-2026-047
  check for every consumer until the next android-apk run) and its inline hash
  recipe had already drifted (no `Cargo.lock`). It now merge-writes through
  `native-manifest.py` with hashes from the shared helper.

### Added

- **🔬 Audit Lab** — `scripts/audit-lab.sh` + `.github/workflows/audit-lab.yml`:
  one entry point for every non-emulator gate (preflight's 9 gates, workflow
  `run:`-block shellcheck, YAML parse, trigger-path coverage, version
  consistency `CHANGELOG ↔ gradle ↔ android-apk`, workflow script references,
  conflict markers, single-source native hash recipes, docs link integrity
  widened to `user-guide/` + root documents, advisory native-cache freshness
  report).

- **`scripts/native-src-hash.py`** — single source of truth for the
  `rust`/`geph5`/`shroudly` source-tree hashes recorded in
  `native-manifest.json` (`shroudly_src_hash` is a new field; a C-only change
  now refreshes the cache instead of serving the previous version's
  `libshroudlycore_jni.so`).

- **Netreg ladder evidence in the FAIL record** — `diag=[…]` captures
  `orch: diag / aether plan / store loaded / entry` lines from logcat; the
  3000-byte `log=` tail used to trim exactly the lines that explain why
  `PSIPHON_ONLY` ran first.

- **README rewrite** — rebuilt structure with CI badge row, three-layer gate
  table (preflight / audit lab / contracts+tests+emulator), native freshness
  row, and an expanded English section.

### Security

- **Workflow hardening pass (audit lab gates 12–15)** — four new permanent
  gates plus the fixes they enforce:
  - **Least-privilege tokens**: every workflow declares a top-level
    `permissions:` block (`seo-check.yml` had none).
  - **Bounded jobs**: every job sets `timeout-minutes` (nine jobs — including
    the Fast APK build and the native matrix — previously ran toward GitHub's
    6-hour default).
  - **Pinned actions**: every external `uses:` ref is now a 40-char commit
    SHA (was: moving tags, including `lukka/get-cmake@latest`); Dependabot's
    `github-actions` ecosystem maintains the pins. Documented exception:
    `dtolnay/rust-toolchain@stable`, whose ref selects the Rust channel.
  - **No code-injection surface**: dispatch inputs and ref names no longer
    get spliced into `run:` blocks (GitHub expands `${{ }}` before bash
    parses, so a quote in an input would become shell). Values now reach the
    shell through `env:` / the runner's `GITHUB_REF_NAME` and
    `GITHUB_EVENT_NAME` variables — 11 sites across `android-apk.yml` and
    `native-core.yml`.

## [1.2.0] - 2026-12-07

The **LN-31 correctness + v2.5.0 exposure release**: the Shroudly x VLESS
desync integration now persists what it learns, `tlssplit=engine` means
what it says, and the one genuinely missing official v2.5.0 capability
(`--handshake-via`) reaches Android.

### Fixed

- **LN-31: disk persistence now feeds the live desync learner**
  — the per-network engine-preset store (`NetworkCacheStore.enginePresets`,
  `net:<hash>|<origin>`, 24 h TTL) was installed into `EmbeddedDesync`, a
  523-line parallel implementation with no production callers, while the
  Auto ladder the dial path actually runs (`VlessDesyncAutoMemory`) was
  RAM-only — so a proven preset still died with the process (BUG-2026-197
  unfixed in practice). The learner now owns `DiskLoader`/`DiskWriter`
  hooks: seed-on-cold-start before the first trial, write-through on a new
  winner, forget on demotion, and a throwing store that can never fail a
  dial. `EmbeddedDesync.kt` is deleted.

- **`tlssplit=engine` was a silent no-op** — the mode (aliases
  `embedded`/`desync`/`l31`) parsed into `TlsRecordSplitMode.ENGINE` and
  then died at the ladder (`ENGINE -> UNSPLIT`, desync fields empty), so an
  imported link degraded to an unsplit handshake. `usesEmbeddedDesync` now
  includes ENGINE: the session runs the native Auto ladder exactly as if
  `desync=auto` were written, the warm-pool heuristic treats it like
  `desyncAuto`, and the editor's OFF chip also retires a lingering
  `tlssplit=engine` instead of clearing only `?desync=`.

### Added

- **v2.5.0 `--handshake-via <CC|url>` exposed on Android** — the HTTP/3
  handshake goes through a helper abroad (a two-letter region starts
  psiphon there; `socks5://`/`http://` uses that proxy) and the connection
  migrates to this line at full speed; upstream's own help names Iran as a
  network it is for. New `ArenaProfile.h3HandshakeVia` reaches the argv
  only on commands that really select h3 (masque/gool/mim without a
  reverse overlay), with an editor field beside `--exit-loc`, and
  `AETHER_NATIVE_LIB_DIR` re-applied per session so `psiphon::binary()`
  finds `libpsiphon.so` in `nativeLibraryDir` — the Android discovery path
  upstream added for exactly this, previously dead because the variable is
  session-scoped and the host never set it.

- **Connect-path ANR under notification/channel lock (netreg seq=5/9)**
  — `ServiceNotificationManager.createChannel` held its channel monitor
  while calling `ArenaRepository.loadStore`, which acquires the store's
  cross-process monitor that connect-path writers keep for seconds (strict
  cross-process file lock, contended between the main process and `:vpn`).
  Service creation piled up behind that window and the main thread ANR'd
  before any tun could come up. The localized channel name and the
  `NotificationManager` are now resolved *before* the monitor; only the
  idempotent `createNotificationChannel` call + memoize run inside it.
  Verified in CI: `promoteToForeground done` now logs immediately and the
  netreg ANR-frame capture went from a blocked main thread to `anr=[]`.

- **Native bootstrap Go toolchain (CI)** — `libpsiphon.so` builds failed
  with `go.mod requires go >= 1.26.0` against the pinned Go 1.22;
  `native-core.yml` and the `android-apk.yml` first-run bootstrap now
  install Go 1.26 (lyrebird unaffected). Surfaced by dispatching every
  workflow manually during the 2026-12-13 repo-wide verification pass.

### Changed

- **Repository hygiene (CI)** — per-run `arena-build-*` pinned releases
  are now created only for `main` builds (branch builds already publish
  to `arena-vless-lab` plus 14-day run artifacts, and `v*` tags mint
  their own versioned release); the 69 stale pinned releases and their
  69 tags were purged on 2026-12-13 along with 277 obsolete workflow
  runs and 7 stale branches, leaving the canonical `v1.0.0`, `v1.1.0`,
  `arena-latest`, `arena-vless-lab`, `arena-native-cache` and
  `arena-crash-candidate` releases.

- **Aether core updated from official v2.4.0 (`d58f9d56`) to v2.5.0
  (`88393a6`)** — upstream's typed-error refactor, `modes/` split,
  settings-in-process work, ECH retry-config pinning, and trailing-dot DNS
  resolution, union-merged with all Arena fixes (MASQUE connect-ip lease
  guard, QUIC anti-DPI first-flight reorder + KeptOpen, psiphon SOCKS
  forwarding, reporter/uptime session fixes, strict TLS-verify gating).
  Host surface: `--insecure`, `--nat64`, `--native-lib-dir` and
  `--opener` remain declared desktop-only in
  `scripts/aether-core-only-flags.txt` (the defaults already cover the
  useful behaviour on Android, and `--insecure` is never exposed), while
  `--handshake-via` is now sent for profiles that ask for it (see the
  1.2.0 entry above); the six new `AETHER_*` session variables are
  cleared between sessions.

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
- **Shroudly-direct "connected but dead" black-hole** (field log
  2026-12-12, BUG-2026-264) — the engine's local socks `Ready` was enough
  to take over routing, so when the upstream desync path was DPI-blocked
  ALL device traffic died until a manual disconnect (3–6 s in the field).
  A full exit probe (Cloudflare trace → ipinfo.io fallback) must now
  succeed **before** the tun is established; failure aborts with ERROR
  and leaves the physical network untouched.
- **False `OFFLINE` network verdict** (BUG-2026-263) — SENSE probed only
  `1.1.1.1`/`8.8.8.8`, the most DPI-interfered anycast addresses, so a
  live network whose resolver anycast was intercepted read `OFFLINE`
  (gateway answered in 2 ms in the same log). Added speed.cloudflare.com,
  Fastly and Quad9 anycast probes — racing in parallel inside the same
  430 ms budget — so `OFFLINE` now means "no route to ANY well-known
  anycast".
- **Leak-test false alarm on DPI'd links** — the physical-IP baseline
  chain (Cloudflare trace/HTTP + ipinfo + ipify) could be blocked as a
  whole and log "all probes failed" on a live tunnel (309 KiB mid-test);
  `checkip.amazonaws.com` and `icanhazip.com` plain-HTTP echoes were
  added as fallbacks.
- **Storage-rewrite compile regression** — `RandomAccessFile`/`FileLock`
  imports used by the read-path lock were dropped during the cross-process
  lock rewrite; restored.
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
- **Cross-process store hardening** — `CrossProcessFileLocks` bounded
  try-lock (20 × 50 ms, interrupt-safe) backs the strict/write paths,
  `AtomicFileWriter` performs crash-safe replaces, `NetworkCacheStore`
  writes run inside explicit transaction boundaries, and
  `StarterProfileFactory` unifies the nine starter presets.
- **Connect-budget & DPI-fingerprint diagnostics** — `ConnectBudgets`
  staleness guards, `DpiFingerprint` capture for DPI-scoped routing, and
  `verify-release-emulator.sh` for post-build emulator verification.
- Dependabot configuration (GitHub Actions + Gradle update PRs) and a
  single bilingual pull-request template (the two divergent templates
  were merged).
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
