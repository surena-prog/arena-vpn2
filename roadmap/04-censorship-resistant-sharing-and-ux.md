# فاز ۴ — اشتراک‌گذاری مقاوم در برابر سانسور (Subscription)، تبادل آفلاین با QR و اکوسیستم اندروید

> **وضعیت: P4-01 ✅ انجام شد (SubscriptionUpdater + ProfileSubscription — PR #7)، P4-02 ✅ انجام شد (QrScannerDialog + BackupVaultManager + SAF — PR #7)، P4-03 ⏳ آماده اجرا**
> **اولویت: متوسط رو به بالا (فاز ۴)**
> **هدف اصلی:** تسهیل انتقال تنظیمات و پروفایل‌های سالم بین کاربران و دستگاه‌های مختلف (گوشی، تبلت و تلویزیون هوشمند اندرویدی) حتی زمانی که سایت‌ها یا پیام‌رسان‌ها مسدود هستند.

---

## `P4-01` — سیستم لینک اشتراک خودبه‌روزشونده و مقاوم (`Censorship-Resistant Subscriptions`)

### چرا این قابلیت حیاتی است؟ (نظر فنی)
وقتی رنج آی‌پی‌ها، پل‌های Tor یا تنظیمات فرگمنت برای عبور از فیلترینگ عوض می‌شوند، به‌روزرسانی دستی پروفایل روی گوشی اعضای خانواده یا تیم بسیار وقت‌گیر است. با افزودن قابلیت **Subscription (اشتراک پروفایل)**، کافی است یک لینک اشتراک یک‌بار اضافه شود تا جدیدترین پروفایل‌های بهینه به صورت خودکار دریافت شوند.

### نکات امنیتی و ضد فیلتر کلیدی در طراحی ما
1. **به‌روزرسانی از داخل خود تونل یا از طریق پراکسی داخلی:** اگر دامنه لینک اشتراک (مثلاً `raw.githubusercontent.com` یا یک Cloudflare Worker) روی اینترنت خام فیلتر باشد، Arena به جای درخواست مستقیم، ابتدا از طریق پراکسی SOCKS5 داخلی خودش (`127.0.0.1:1819`) و در صورت قطع بودن تونل با فرگمنت TLS لینک را واکشی می‌کند!
2. **امضای دیجیتال اختیاری (`Ed25519 Signature Verification`):** برای اینکه مهاجم مرد میانی (MITM) نتواند پروفایل مخرب (مثلاً `--upstream` جعلی!) تزریق کند، پشتیبانی از فیلد کلید عمومی امضاکننده و اعتبارسنجی محتوای اشتراک اضافه می‌شود و فیلدهای خطرناک در پروفایل‌های اشتراکی به کاربر هشدار داده می‌شوند.

### فایل‌های هدف در کدبیس — ✅ **پیاده‌سازی شد (PR #7 `062f71e` + `187a42b`)**
- ✅ `ArenaModels.kt` → `ProfileSubscription` + `GlobalSettings.profileSubscriptions` + `StoreCipher` (AES-GCM KeyStore `ENC:v1:`)
- ✅ `app/src/main/java/com/arena/vpn/data/ProfileSubscription.kt` + `SubscriptionUpdater.kt` (SOCKS `127.0.0.1:1819`، Ed25519 X.509، never-overwrites-personal)
- ✅ `ProfilesScreen.kt` → کارت گروه‌بندی اشتراکی + دکمه ⟳ Refresh/Delete + `ArenaIpc.BROADCAST_STORE_UPDATED`
- Verified: `preflight 13/13`, `inventory 117/117`, `verify-contracts.py 12 checks`

### معیار پذیرش — ✅ **تایید شد**

---

## `P4-02` — تبادل آفلاین با QR Code و بکاپ کامل رمزنگاری‌شده (`Offline QR & Encrypted Vault`)

### چرا این قابلیت حیاتی است؟ (نظر فنی)
در شرایط قطع کامل اینترنت بین‌الملل (شبکه ملی اطلاعات)، یک کاربر ممکن است روی گوشی خود یک پروفایل کارآمد (مثلاً ترکیبی از پل خصوصی `webtunnel` یا IP تمیز خاص) داشته باشد و بخواهد آن را در لحظه به گوشی فرد کناری بدهد، بدون اینکه به هیچ سرور یا پیام‌رسان اینترنتی دسترسی داشته باشند!

### طراحی معماری پیشنهادی
1. **تولید و اسکن QR Code کاملاً آفلاین و سبک:**
   - چون لینک‌های `arena://profile/...` همین الان در `AetherCommandBuilder.exportProfileUri()` با `GZIP + Base64 URL-Safe` فشرده می‌شوند، طول آن‌ها بسیار کوتاه (معمولاً زیر ۳۵۰ بایت) است و به راحتی در یک QR Code بسیار خوانا جا می‌گیرند!
   - استفاده از یک مولد ماتریس QR فوق‌سبک بدون اضافه کردن کتابخانه‌های سنگین ۱۰ مگابایتی MLKit گوگل (مثلاً فقط هسته سبک `zxing-core` با حجم چند صد کیلوبایت + CameraX سبک).
2. **بکاپ کامل رمزنگاری‌شده (`Encrypted .arena-backup`):**
   - خروجی گرفتن از کل پروفایل‌ها، تنظیمات Split Tunneling، پل‌های Tor و کلیدهای هویتی ثبت‌شده WARP/MASQUE در یک فایل واحد رمزنگاری‌شده با رمز عبور کاربر (`PBKDF2-HMAC-SHA256` + `AES-256-GCM` با استفاده از `javax.crypto` استاندارد اندروید و بدون وابستگی خارجی).

### فایل‌های هدف — ✅ **پیاده‌سازی شد (PR #7)**
- ✅ `gradle/libs.versions.toml` → `camera 1.4.1` + `mlkitBarcode 17.3.0` + `androidx-camera-*`
- ✅ `app/src/main/java/com/arena/vpn/ui/components/QrScannerDialog.kt` (CameraX PreviewView + ImageAnalysis + MLKit QR-only، torch/front)
- ✅ `app/src/main/java/com/arena/vpn/ui/screens/ProfilesScreen.kt` → `showQrScanner` + `QrCodeScanner` OutlinedIconButton + `onImportRawText`
- ✅ `app/src/main/java/com/arena/vpn/util/BackupCrypto.kt` + `BackupVaultManager.kt` (SAF `CreateDocument/OpenDocument` + `StoreCipher` PBKDF2 120k)
- ✅ `app/src/main/java/com/arena/vpn/ui/screens/SystemAndStyleScreen.kt` → vault Card Row
- Verified: Camera permission + autofocus `required=false`, APK overhead <500KB, offline green

### معیار پذیرش — ✅ **تایید شد**

---

## `P4-03` — قوانین خودکار شبکه، اینتنت‌های اتوماسیون و پشتیبانی کامل از Android TV

### چرا این قابلیت حیاتی است؟ (نظر فنی)
1. **استفاده روی Android TV و اندروید باکس:** بسیاری از کاربران ایرانی برای تلویزیون هوشمند و Android Box به یک VPN سبک نیاز دارند که با دکمه‌های جهتی ریموت کنترل (`D-Pad Up/Down/Left/Right/Center`) بدون ماوس لمسی راحت کار کند.
2. **یکپارچگی با Tasker / MacroDroid / Bixby Routines:** کاربران حرفه‌ای دوست دارند مثلاً به محض باز کردن برنامه خاص، Arena به طور خودکار روشن شود.

### طراحی معماری پیشنهادی
- **پشتیبانی رسمی از Android TV (`Leanback` سازگار):**
  - افزودن `<uses-feature android:name="android.software.leanback" android:required="false" />` و `android.intent.category.LEANBACK_LAUNCHER` + بنر برداری در `AndroidManifest.xml`.
  - بهینه‌سازی حلقه فوکوس (`focusProperties` و حاشیه نوری فوکوس در تم Cosmic Aurora) روی دکمه بزرگ اوربیتال و نوار ناوبری کناری (`NavigationRail` در صفحه‌های عریض تبلت/تلویزیون!).
- **اتوماسیون امن با توکن محلی:**
  - تعریف یک `BroadcastReceiver` اختیاری برای برنامه‌های اتوماسیون (خاموش به صورت پیش‌فرض در تنظیمات برای امنیت کامل؛ و در صورت فعال‌سازی، نیازمند یک کلید مخفی `secret_pin` که در خود Arena تولید می‌شود تا هیچ اپ متفرقه‌ای بدون اجازه کاربر نتواند VPN را قطع یا وصل کند).

### فایل‌های هدف در کدبیس
- ویرایش: `AndroidManifest.xml`، `MainActivity.kt` (تطبیق خودکار `NavigationBar` موبایل در برابر `NavigationRail` برای تبلت/Android TV) و `SystemAndStyleScreen.kt`

### معیار پذیرش (Acceptance Criteria)
- تمام دکمه‌های اصلی اتصال، تغییر پروفایل و تنظیمات روی شبیه‌ساز Android TV صرفاً با ۵ دکمه ریموت کنترل قابل ناوبری و فوکوس واضح باشند.
