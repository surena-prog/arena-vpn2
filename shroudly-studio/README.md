# Shroudly UI Studio

Interactive Persian/RTL **mobile** prototype of the Shroudly suite, based on the existing `ArenaSubPageScaffold`, `ArenaSectionCard`, floating navigation, and colors/fonts in the Android app. The proposal preserves the existing single-scroll settings page and shows the improvements from `docs/12-shroudly-engine-ui-gap-audit-fa.md` in context.

It is **not** connected to the VPN, native engine, real diagnostics, real scans, or app settings. All connection status and scan results are sample data. Custom-domain probe, cancel, and learned-state controls demonstrate proposed interactions, not necessarily current Android capabilities.

Run from the repository root:

```sh
python3 shroudly-studio/server.py
```

Open `http://localhost:4173/`. Set `PORT` to change the port. The server exposes only the preview assets and the three existing Vazirmatn font files, not the rest of the repository. It listens on all interfaces, so use it only on a trusted network. No third-party packages or network requests are needed. State is in memory and resets on refresh. This prototype is separate from the Android app and does not imply approval or implementation of the proposals.

Run the server security regression tests with `python3 -m unittest discover -s shroudly-studio -p 'test_server.py'`.

## What the preview covers

- Existing controls remain in a mobile, single-scroll Shroudly settings page, with proposed effective configuration, selected-vs-running state and chain policy summaries.
- All 32 native preset names/formulas are browsable. Choosing one fills a custom formula in the **simulation**; it is not a direct native preset binding. The full native DSL is not validated by the browser.
- The lab's expandable scenario panel simulates scan success, no result, timeout, network change, missing exact mapping, silent stall, engine death, idle, physical outage and DNS delay. Apply has a review step. None of these states are real diagnostics or repairs.
- Sample learned hosts can be removed individually, without touching real data. Private DNS, DNS/IPv6 leakage and LAN warnings explicitly describe limits rather than certify safety.
- `watch`, block IP and UDP repeat controls are explicitly design proposals. They do not imply that the Android build safely supports exposing every native flag. Full runtime/device verification, silent-stall recovery and network/worker fixes remain outside this prototype.

Run the dependency-free UI and native preset parity smoke tests:

```sh
node shroudly-studio/test.cjs
```
