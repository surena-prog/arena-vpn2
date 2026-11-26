<div align="center">

# 🛡️ امنیت — Security

**Arena v1.0.0 · پاسخ ۷۲ ساعته · Coordinated disclosure**

</div>

## گزارش آسیب‌پذیری

1. **ترجیح:** GitHub → Security → Report a vulnerability (خصوصی)
2. یا Issue با label `security` بدون جزئیات عمومی — ما خصوصی می‌کنیم

> عمومی منتشر نکن — ۷ سال زندان برای افشای باگ نداریم، ولی آبرویت می‌رود 😉

## چه ممیزی می‌شود

| چک | نتیجه |
|---|---|
| `verify-contracts.py` 13/13 هر مرز JNI/CLI/env | ✅ 0 warning |
| C11 Shroudly `ASan+UBSan+TSan+fanalyzer` | ✅ 2639 چک، 0 خطا |
| Kotlin `119/50` + Rust `aether` + `geph5-relay` | ✅ CI سبز |
| SBOM پین `native-manifest.json` | ✅ قابل بازتولید |

Scope: TUN isolation, `fdsan` fix, `mapdns`, Ed25519, PBKDF2+AES-GCM vault.

## فارسی
باگ امنیتی پیدا کردی؟ خصوصی بگو، ۷ روزه پچ + CVE می‌دهیم. AGPL-3.0
