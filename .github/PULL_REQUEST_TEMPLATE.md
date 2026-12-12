## چی شد / What changed
<!-- چرا بهتر است (با عدد اگر داری) — Why better (with numbers if you have) -->

## Type / نوع
- [ ] Bug fix
- [ ] Feature / improvement
- [ ] CI / tests / scripts
- [ ] Docs / release

## Verification / راستی‌آزمایی
<!-- How it was proven. CI job names, local gates, repro steps. -->
- [ ] `scripts/preflight.sh` سبز / green
- [ ] `python3 scripts/verify-contracts.py` (13/13)
- [ ] `python3 scripts/check-kotlin-imports.py`
- [ ] `python3 scripts/check-kotlin-layering.py`
- [ ] فایل .kt جدید در `canonicalMainKt` ثبت شد / new .kt registered in `canonicalMainKt`
- [ ] `user-guide/` اگر رفتار کاربر عوض شد آپدیت شد / user-guide updated if behavior changed
- [ ] Unit tests + Android lint (Quick Check)
- [ ] Network regression (required for app/service/script changes)

## Notes for the reviewer / یادداشت برای منتقد
<!-- Risks, follow-ups, screenshots for UI changes. -->

## زبان / Language
<!-- فارسی یا English؟ -->
