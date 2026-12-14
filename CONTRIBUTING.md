<div align="center">

# 🤝 چطور Arena را بهتر کنیم

**هر PR که یک فیلتر را دور بزند، یک نفر را آزاد می‌کند 💙**

</div>

## ۶۰ ثانیه شروع

```bash
./scripts/fetch-native.sh                # 3s — .so های آماده
python3 scripts/verify-contracts.py --verbose  # 0.6s — باید 13/13
bash scripts/preflight.sh                 # کل گیت — سبز که شد پوش کن
```

## قبل پوش چک کن

| اگر ... اضافه کردی | باید ... هم بزنی | وگرنه |
|---|---|---|
| `--flag` در Kotlin | arm در `core/aether/src/cli.rs` | `verify-contracts` می‌زندت |
| فیلد `ArenaProfile` | کدی که *می‌خواندش* (نه فقط نمایش) | `verify-contracts` |
| فایل `.kt` جدید | ثبت در `canonicalMainKt` در `app/build.gradle.kts` | Gradle کانفیگ می‌شکند |
| کامپوننت manifest | `android:exported` + permission | `verify-contracts` |

راهنمای قدم‌به‌قدم: [`docs/05-agent-playbooks.md`](docs/05-agent-playbooks.md)

## PR خوب چطوره؟

- **چرا** را بنویس، نه چی — عدد بده: "MCI تهران ۴۲٪→۸۹٪"
- یک PR = یک ویژگی
- تست اضافه کن (Fuzz suites)

## اولین Issue های خوب

- `user-guide/images/` — تصویرها تولیدشده‌اند؛ بعد از تغییرِ UI با `python3 scripts/gen-ui-figures.py` بازتولید کن (دروازهٔ `check-figures.py` انحراف را می‌گیرد)
- `docs/validation/master-field-test-checklist-fa.md` — نتیجه FT-* برای اپراتور خودت اضافه کن

> فارسی هم بنویس، انگلیسی هم — هر دو خوش‌آمد.

