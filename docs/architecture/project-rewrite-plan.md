# Staged project rewrite plan

## Goal

Modernize Arena without breaking existing users, profiles, engine protocols, or stored data. The rewrite is intentionally incremental: each stage preserves its external contracts and can be reviewed and validated independently. It does **not** replace the four VPN engines with stubs or discard existing features.

## Compatibility invariants

- Keep Aether, Shroudly, Geph5, and VLESS available while their internals are migrated.
- Preserve profile URIs, JNI exports, native CLI/environment contracts, and tunnel/TUN ownership unless a separately tested migration is approved.
- Keep existing persisted JSON readable; schema changes require migration and recovery tests before old code is removed.
- Maintain the privacy model: user profiles and diagnostics stay on-device unless the user explicitly exports them.
- Keep Persian RTL and English LTR behavior covered while presentation code changes.

## Stages

### 0. Establish a reliable local baseline

- Make local verification entry points work on a fresh checkout.
- Record which checks are runnable without Android or Rust toolchains.
- Fix the local preflight script invocation discovered during this rewrite.

### 1. Persistence and process coordination — current stage

- Centralize cross-process file-lock behavior used by the store and network cache.
- Bound lock waits, refuse writes without a lock, preserve interrupt state, and test failure/recovery paths.
- Centralize staged atomic file replacement for profile, runtime, and network-cache JSON; a failed publish must leave the previous target intact.
- Extract idempotent starter-profile migrations from repository I/O into a pure policy with compatibility tests.
- Next, separate JSON encoding, backup recovery, and remaining schema migration behind small internal components without changing file formats.

### 2. Domain and repository boundaries

- Separate profile/settings rules from Android framework access.
- Starter profile construction and one-time starter migrations now live in pure components with focused tests; continue extracting remaining transformations.
- Physical-network cache key canonicalization is isolated from Android APIs and covered by normalization, collision-boundary, and digest tests.
- Android route discovery sits behind a dedicated adapter while the legacy repository APIs remain stable. Equal-score route candidates previously depended on `allNetworks` iteration order; selection now has a deterministic handle tie-break with pure regression tests.
- Move pure transformations into small, deterministic components and retain golden tests for old persisted fixtures.
- Keep repository APIs stable while call sites migrate.

### 3. VPN service lifecycle and orchestration

- Make lifecycle transitions and resource ownership explicit before changing orchestration internals.
- Keep TUN creation/teardown, foreground-service rules, IPC actions, reconnect semantics, and leak-prevention invariants under regression tests.
- Migrate one orchestrator at a time; do not combine unrelated engine behavior changes.

### 4. Native and protocol boundaries

- Treat JNI, C command-line, Rust FFI, VLESS wire formats, and third-party upstream behavior as compatibility boundaries.
- Refactor one engine at a time with contract checks and protocol-level tests; do not rewrite vendored upstream code as part of unrelated cleanup.

### 5. UI, navigation, and localization

- Separate screen state from rendering and navigation incrementally.
- Preserve accessibility, RTL layout, existing profile flows, and bilingual string parity.

### 6. Consolidation

- Remove temporary adapters only after every caller has moved and tests prove behavioral parity.
- Update architecture and user documentation from the final source of truth.

## Definition of done for each stage

1. The change is limited to one architectural boundary and is split into reviewable commits.
2. A regression test covers each discovered defect; compatibility fixtures cover persisted or wire-format behavior.
3. `git diff --check`, the canonical Kotlin inventory, cross-layer contracts, and the applicable local tests pass.
4. Any check that cannot run in the current environment is recorded explicitly; it is never described as passing.
5. No stage silently removes an existing feature or weakens a security, privacy, or tunnel-safety invariant.
