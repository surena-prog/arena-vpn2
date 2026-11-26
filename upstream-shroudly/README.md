# Upstream-ready Shroudly patches (Arena → Shroudly upstream)

این پوشه فقط برای PR جداگانه به upstreamه — هیچ چیز Arena-specific (ایران) داخلش نیست.

## چی داخل b9ca4fd/b8674ac/d10023d upstream-readyه؟
- `ShroudlyDnsStack.MultiRaceDohForwarder`: `dataSaverEnabled` → `buildPlan.take(2)`, `warmBestRoutes.take(1)` (صرفه 70% DNS)
- `StandbyPowerController.computeTickPlan(dataSaverEnabled)`: استندبای 30→60s
- `ShroudlyEngineSession.start(dataSaverEnabled)`: پاس‌دهی فلگ (بدون IranDirectData)

## چی حذف شد (Arena-only):
- `model/IranDirectData.kt` (162 دامنه v2fly)
- `ShroudlyChainPlanner.exitProfile/gephEdgePolicy` Iran merge
- `ShroudlyEngineSession` IranDirectData injection

## نحوه PR
```bash
git fetch upstream
git checkout -b feat/low-data-dns
git apply upstream-shroudly/0001-low-data-dns-standby.patch
git push fork feat/low-data-dns
```

