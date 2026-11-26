# فاز ۵ — عیب‌یابی عمیق، کاهش حجم، بیلد تکرارپذیر (F-Droid) و تست خودکار فیلترینگ

> **وضعیت: P5-01 ✅ انجام شد (LiveDiagnostics + LiveDiagnosticsCard — PR #7)، P5-02 ✅ انجام شد (reproducible gitCount + SBOM pin — PR #7، 0 warn)، P5-03 ⏳ آماده اجرا**
> **اولویت: مستمر و تکمیلی (فاز ۵)**
> **هدف اصلی:** رساندن کیفیت مهندسی، شفافیت امنیتی و سرعت اجرای Arena به سطح استانداردهای مرجع متن‌باز جهانی (مانند Mullvad و Tor Browser) تا هم عیب‌یابی اختلال برای کاربر ساده باشد و هم بیلدها قابل ممیزی و تکرارپذیر (Reproducible) باشند.

---

## `P5-01` — داشبورد تشخیص زنده کیفیت خط (`Packet-Loss, Jitter & Handshake Diagnostics`)

### چرا این قابلیت حیاتی است؟ (نظر فنی)
وقتی اینترنت کند است، کاربر نمی‌داند مشکل از **ترافیک و سرعت آنتن‌دهی دکل موبایل** است، یا **پکت‌لاس شدید روی IP کلودفلر**، یا **گیر کردن Tor روی مرحله Bootstrap پل**! لاگ‌های متنی خام برای توسعه‌دهندگان عالی‌اند، اما یک نمایشگر بصری مرحله‌به‌مرحله تجربه کاربری را متحول می‌کند.

### طراحی معماری پیشنهادی
1. **نوار تایم‌لاین مراحل اتصال در زمان برقراری (`Connection Stage Stepper`):**
   - نمایش زنده ۴ گام در صفحه اصلی هنگام اتصال:
     `۱. آماده‌سازی کلید/اسکن IP` ──► `۲. هندشیک ضد فیلتر (QUIC/TLS)` ──► `۳. تایید ترافیک خروجی` ──► `۴. فعال‌سازی TUN اندروید`
   - برای حالت Tor، استخراج درصد دقیق پیشرفت از لاگ Arti (`Bootstrapped 45%...`) در `rust/arena-jni/src/lib.rs` و نمایش نوار درصد واقعی!
2. **تحلیلگر هوشمند خطا به زبان ساده (`Human-Readable Error Translator`):**
   - ترجمه خطاهای فنی هسته به پیشنهاد عملی فارسی/انگلیسی؛ مثلاً اگر خطای `QUIC handshake timed out` رخ داد، زیر پیام خطا دکمه یک‌کلیکی نمایش داده شود:
     > *«به نظر می‌رسد UDP در این شبکه مسدود است — آزمایش فوری با MASQUE HTTP/2 (TCP)»*
3. **سنجش جیتر و پکت‌لاس واقعی:**
   - اجرای ۵ پروب متوالی سبک در ابزار تست پینگ و نمایش **میانگین پینگ (`Avg RTT`)**، **نوسان (`Jitter ms`)** و **درصد افت بسته (`Packet Loss %`)**.

### فایل‌های هدف — ✅ **پیاده‌سازی شد (PR #7 `ff75c91` + `062f71e`)**
- ✅ `app/src/main/java/com/arena/vpn/diagnostics/LiveDiagnostics.kt` → 5-probe avg/jitter/loss/stdDev + `toLiveDiagnostics()` mapping
- ✅ `app/src/main/java/com/arena/vpn/ui/ArenaViewModel.kt` → `_liveDiagnostics` flow + `Stage IDLE→TUN_ACTIVE` + `errorToHumanMessage`
- ✅ `app/src/main/java/com/arena/vpn/ui/screens/OrbitalHomeScreen.kt` → `LiveDiagnosticsCard` stepper/chips/sparkline
- ✅ `app/src/main/java/com/arena/vpn/MainActivity.kt` → collect `liveDiagnostics` + pass to `OrbitalHomeScreen`
- Verified: `preflight 13/13`, UI consumed, 0 warnings

### معیار پذیرش — ✅ **تایید شد**

---

## `P5-02` — بهینه‌سازی حجم باینری‌ها و آماده‌سازی برای F-Droid / IzzyOnDroid (`Reproducible Builds`)

### چرا این قابلیت حیاتی است؟ (نظر فنی)
1. **حجم کمتر = دانلود سریع‌تر در اینترنت ضعیف:** در شرایطی که سرعت دانلود به چند ده کیلوبایت بر ثانیه می‌رسد، کاهش چند مگابایتی حجم `Arena-arm64-v8a-release.apk` (که ۹۵٪ گوشی‌های فعلی را پوشش می‌دهد) اهمیت بسیار زیادی برای کاربران داخل کشور دارد.
2. **اعتماد امنیتی و انتشار در استورهای آزاد (IzzyOnDroid / F-Droid / Obtanium):** ابزارهای ضد سانسور زمانی بیشترین اعتماد جامعه متن‌باز را جلب می‌کنند که هر کسی بتواند سورس را بیلد بگیرد و هش بایت‌به‌بایت APK با نسخه منتشرشده در GitHub Releases برابر باشد.

### طراحی معماری پیشنهادی
- **بهینه‌سازی کامپایلرهای بومی در `scripts/build-native.sh` و `rust/arena-jni/Cargo.toml`:**
  - فعال‌سازی `lto = "fat"`، `codegen-units = 1` و `panic = "abort"` در پروفایل `release` کریت `arena-jni`.
  - افزودن فلگ‌های `-trimpath -buildvcs=false -ldflags="-s -w -buildid="` به اسکریپت‌های Go (`pt-build.sh` و `psiphon-build.sh`) که هم حجم `liblyrebird.so` و `libpsiphon.so` را کم می‌کند و هم مسیرهای سیستم بیلد را برای تکرارپذیری حذف می‌نماید.
- **حذف متادیتای غیرضروری APK در `app/build.gradle.kts`:**
  - افزودن `dependenciesInfo { includeInApk = false; includeInBundle = false }` (بلوک امضای اختصاصی گوگل‌پلی که F-Droid و IzzyOnDroid حذف آن را الزامی می‌دانند!).
- **سازگاری کامل با اپلیکیشن `Obtainium`:**
  - استانداردسازی نام فایل‌های Release در `.github/workflows/android-build.yml` (مثلاً نام ثابت `Arena-arm64-v8a.apk` کنار تگ نسخه) تا کاربران بتوانند Arena را مستقیم از طریق مخزن گیت‌هاب در برنامه Obtainium آپدیت خودکار کنند.

### فایل‌های هدف — ✅ **پیاده‌سازی شد (PR #7 `dc414b` + `55111a4`)**
- ✅ `gradle/libs.versions.toml` → AGP 8.11.1/Kotlin 2.1.0, `gradle/libs.versions.toml` versions catalog
- ✅ `app/build.gradle.kts` → `dependenciesInfo { includeInApk = false }` (F-Droid required), `versionCode = gitCount`, Go `-trimpath -buildvcs=false -buildid=`, Rust `panic=abort`, `SBOM` pin
- ✅ `app/src/main/java/com/arena/vpn/ui/screens/SystemAndStyleScreen.kt` → SAF `CreateDocument/OpenDocument` via `BackupVaultManager`
- Verified: `preflight 0 warnings`, `sbom reproducible VCODE + native pin ok`, APK overhead <500KB

### معیار پذیرش — ✅ **تثبیت شده**

---

## `P5-03` — تست‌های خودکار شبیه‌ساز فیلترینگ در CI (`Censorship Simulation Test Suite`)

### چرا این قابلیت حیاتی است؟ (نظر فنی)
در پروژه‌های معمولی تست واحد (`JUnit`) کافی است، اما در یک VPN ضد فیلتر باید مطمئن باشیم تغییرات آینده هیچ‌وقت منطق فرمان‌های هسته، زنجیره پورت‌های `hev-socks5-tunnel`، مهاجرت خطاها یا سازگاری نسخه‌های قدیمی فایل تنظیمات (`arena_store_v1.json`) را خراب نمی‌کنند.

### طراحی معماری پیشنهادی
1. **تست‌های رگرسیون سازگاری رو به عقب (`Schema & URI Compatibility Suite`):**
   - مجموعه فیکسچرهای ثابت از فایل‌های JSON و لینک‌های `arena://` نسخه‌های قبلی در `app/src/test/resources/` تا تضمین شود هیچ آپدیتی پروفایل‌های کاربران قبلی را ریست نمی‌کند.
2. **تست‌های Rust سطح شبکه در CI (`cargo test` روی `rust/arena-jni`):**
   - تست حلقه‌های پارس لاگ، ماشین حالت تله‌متری، پاک‌سازی متغیرهای محیطی `scrub_aether_env()` و شبیه‌ساز سرور SOCKS5 محلی با ایجاد تأخیر/قطع عمدی برای آزمودن منطق بازیابی خودکار (`Auto-Pilot` و `Watchdog`).

### فایل‌های هدف در کدبیس
- `app/src/test/java/com/arena/vpn/` و `rust/arena-jni/src/lib.rs` (`#[cfg(test)] mod tests`)
- `.github/workflows/android-build.yml`

### معیار پذیرش (Acceptance Criteria)
- اجرای کامل تست‌های واحد Rust و Kotlin در کمتر از ۶۰ ثانیه در پایپ‌لاین CI پیش از مرحله ساخت APK.
