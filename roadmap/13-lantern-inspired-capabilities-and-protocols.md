# فاز ۱۳ — نقشه راه قابلیت‌ها و پروتکل‌های نسل جدید ضد-DPI و ضدسانسور (`LN-01` تا `LN-33`)

این سند نقشهٔ راه اجرایی و گام‌به‌گام برای پیاده‌سازی **بهترین قابلیت‌های سیستمی، تکنیک‌های ضد-DPI و پروتکل‌های دورزدن فیلترینگ** استخراج‌شده از پنج موج تحقیقاتی و ممیزی در پروژهٔ **Arena** است:
این نقشه‌راه بر پایهٔ بررسی‌های فنی گذشته و منابع بالادستی تدوین شده است؛ گزارش‌های ممیزی و تحویل داخلی در بستهٔ عمومی منتشر نمی‌شوند.

تمام تسک‌ها به‌گونه‌ای طراحی شده‌اند که با معماری سبک، دوپروسه‌ای (`main` و `:vpn`)، بدون روت و کم‌حجم Arena صددرصد هم‌خوانی داشته باشند و هر زمان تصمیم به اجرا گرفتید، تنها با اشاره به کد تسک (مثلاً *«تسک `LN-15` را پیاده‌سازی کن»*) قابل پیاده‌سازی و تست باشند.

> **یادآوری مهم معماری بیلد هنگام افزودن فایل جدید کاتلین:** در `app/build.gradle.kts` لیست سفید صریح فایل‌های کاتلین (`canonicalMainKt` و `canonicalTestKt`) وجود دارد؛ در هر تسکی که فایل `.kt` جدیدی ساخته می‌شود، نام آن باید هم‌زمان در `app/build.gradle.kts` نیز ثبت شود.

---

## جدول خلاصه و تفکیک نیاز به سرور شخصی (`LN-01` تا `LN-33`)

| کد تسک | عنوان قابلیت / پروتکل | نیاز به سرور شخصی؟ | تنظیمات لازم توسط کاربر | افزایش حجم APK | اولویت |
| :---: |---| :---: |---|---:| :---: |
| **`LN-01`** ✅ | تشخیص قطعی خاموش سطح کرنل (`TCP_INFO` + `SIOCOUTQ`) و هیسترزیس تعویض ۳۰٪ / ۱۰۰ms *(پیاده‌سازی شد در PR #27 — [`docs/20` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** (کاملاً خودکار) | `~ 0 KB` | ✅ **اجرا شد (PR #27)** |
| **`LN-02`** ✅ | حالت مسیریابی هوشمند ترکیبی (`HYBRID_SMART` — ضد-DPI مستقیم + عبور انتخابی تحریم با `WARP`/`Geph5`/`VLESS` + پشتیبانی SNI روی `TUN_VPN` و `--detour-blackhole`) *(پیاده‌سازی شد در PR #30)* | **خیر (بدون سرور)** | انتخاب حالت اختیاری «هیبرید هوشمند» با ۱ کلیک | `~ 15 KB` | ✅ **اجرا شد (PR #30)** |
| **`LN-03`** | موتور Bootstrap چندمسیره (`Kindling`-Style) و رلهٔ آپدیت ضدسانسور پیش از تونل | **خیر (بدون سرور)** | **صفر** (کاملاً خودکار) | `~ 10 KB` | ⭐⭐⭐⭐⭐ (فوری ۳) |
| **`LN-04`** | حالت استتار ظاهری زمان اجرا (`Runtime Stealth Mode`: آیکون، نام اپ، نوتیفیکیشن و کاشی) | **خیر (بدون سرور)** | انتخاب پوسته از تب سیستم و استایل | `~ 15 KB` | ⭐⭐⭐⭐ |
| **`LN-05`** ✅ | بستهٔ `Fake-SNI` با اثرانگشت بومی خود گوشی (الهام از `Twiddle`) + شکستن آستانهٔ ۱۵–۲۰KB و جیتر (الهام از `Samizdat`) *(پیاده‌سازی شد در PR #30 — `docs/25` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** (فعال به‌صورت پیش‌فرض) | `~ 5 KB` | ✅ **اجرا شد (PR #30)** |
| **`LN-06`** | تشخیص آفلاین ناحیهٔ سانسور (`TimeZone` / `MCC`) و امتیازدهی محلی اپراتور (`UCB1 Local Bandit`) | **خیر (بدون سرور)** | **صفر** (کاملاً خودکار) | `~ 5 KB` | ⭐⭐⭐⭐ |
| **`LN-07`** | کلاینت سبک Rust برای `VLESS + REALITY` (+ `XHTTP` + `uTLS` روی BoringSSL موجود + نگهبان `SNI→DNS`) | **بله — VPS استاندارد** (`3x-ui` / `Marzban` / `sing-box` بدون نیاز به دامنه و CDN) | فقط ایمپورت لینک `vless://...security=reality...` | `~ 40–80 KB` | ⭐⭐⭐⭐⭐ (پروتکل ۱) |
| **`LN-08`** | تونل DNS چندمسیرهٔ فوق‌سریع `Soar` (`soar-rs` در Rust خالص) برای شرایط اینترنت ملی | **بله — VPS با پورت ۵۳ + رکورد `NS` دامنه** (`soar-server`) | وارد کردن `zone` و `pubkey` در پروفایل اضطراری DNS | `~ 150–250 KB` | ⭐⭐⭐⭐ (پروتکل ۲ — اضطراری) |
| **`LN-09`** ✅ | تبدیل `ClientHelloSplitSocket` از برش اجباری به `Adaptive Split` (`AUTO_ADAPTIVE`) علیه مسدودساز فرگمنت ایران *(پیاده‌سازی و بیلد شد — جزئیات و تست‌های میدانی باز در `docs/19` (historical/internal reference omitted from public package))* | **خیر (بهبود `VLESS-WS` و Bootstrap)** | **صفر** (کاملاً خودکار) | `~ 0 KB` | ✅ **اجرا شد (PR #26)** |
| **`LN-10`** ✅ | تست اصالت چندبسته‌ای (`11` پکت `C→S` + `7` پکت `S→C` پس از هندشیک) علیه تلهٔ «سقف ۶ پکت» اپراتورهای ایران *(پیاده‌سازی و بیلد شد — جزئیات و تست‌های میدانی باز در `docs/19` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** (غربال خودکار آی‌پی‌های خاکستری) | `~ 5 KB` | ✅ **اجرا شد (PR #26)** |
| **`LN-11`** ✅ | ارتقای `core/geph5-relay`: `override_dns` ضد مسمومیت + `tunneled_broker` + کش دیسکی `0-RTT` مسیر امضاشده + چرخش کد حساب با ۷ روز پاداش Plus *(پیاده‌سازی شد در PR #30)* | **خیر (شبکهٔ رسمی Geph5)** | **صفر** (۱ دکمهٔ اختیاری ارتقای کد حساب برای ۷ روز Plus) | `~ 15 KB` | ✅ **اجرا شد (PR #30)** |
| **`LN-12`** | پدینگ توانی `Power-of-Two` (الهام از `Sosistab3`) + کنترل ازدحام ضد-بافربلوت `BDP Debloat` (الهام از `PicoMux`) در `VLESS-WS` | **خیر (سازگار با سرورهای فعلی VLESS)** | **صفر** | `~ 5 KB` | ⭐⭐⭐⭐ |
| **`LN-13`** | امضای دیجیتال آفلاین `Ed25519 / Minisign` روی `arena-update.json` + فرانتینگ `SAN-Pinned` (`MMDF`) روی ۴ شبکهٔ CDN | **خیر (بدون سرور)** | **صفر** | `~ 5 KB` | ⭐⭐⭐⭐ |
| **`LN-14`** ✅ | سوییچ سریع ضد-اختلال UDP به TCP پس از قطعی‌های ایران (`FOCI 2026`: پنجرهٔ ۳ ساعتهٔ `MASQUE H2` + `Geph5 --force-tcp-bridges`) *(پیاده‌سازی شد در PR #27 — `docs/20` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** | `~ 0 KB` | ✅ **اجرا شد (PR #27)** |
| **`LN-15`** ✅ | **افزودن پیشوند مسمومیت DNS در IPv6 ایران (`2001:4188:2:600::/64`) به تمام لایه‌های ضد-نشت، C11، DoH و VLESS** *(پیاده‌سازی و بیلد شد — جزئیات و تست‌های میدانی باز در `docs/19` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** (رفع فوری شکاف امنیتی IPv6 روی همراه اول/ایرانسل) | `~ 0 KB` | ✅ **اجرا شد (PR #26)** |
| **`LN-16`** ✅ | **عملگر چندمرحله‌ای `Multi-Write MSG_OOB` (`multioob`) + ماسک ادغام بافر `TCP Merge` علیه بازچینی TCP نوامبر ۲۰۲۶ ایران** *(پیاده‌سازی شد در PR #27 — `docs/20` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** (پریست پیش‌فرض جدید ضد-بازچینی ایران) | `~ 5 KB` | ✅ **اجرا شد (PR #27)** |
| **`LN-17`** ✅ | **پورت و ارتقای ماژول `conns.c` جدول زندهٔ دامنه‌ها + دستورات زندهٔ `DETOUR`/`UNDETOUR`/`BLOCK`/`UNBLOCK`/`ONLY-MODE` در C11 و UI تک‌کلیکی** *(پیاده‌سازی شد در PR #30)* | **خیر (بدون سرور)** | کنترل ۱-کلیکی زندهٔ `Direct / Detour / Block / ONLY` کنار هر دامنه | `~ 15 KB` | ✅ **اجرا شد (PR #30)** |
| **`LN-18`** ✅ | **مسیر پشتیبان دانلود آپدیت از طریق `GitHub Release Asset ID API` (`Accept: application/octet-stream`) + کش دیسکی آخرین تگ** *(پیاده‌سازی شد در PR #27 — `docs/20` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** | `~ 2 KB` | ✅ **اجرا شد (PR #27)** |
| **`LN-19`** ✅ | **پشتیبانی فوق‌سبک از پروتکل `JVLESS` (`0x78` version-byte swap) در موتور بومی `VLESS` برای سازگاری با `GFW-knocker/3x-ui`** *(پیاده‌سازی شد در PR #27 — `docs/20` (historical/internal reference omitted from public package))* | **بله — پنل `GFW-knocker/3x-ui`** (اختیاری) | فقط ایمپورت لینک `jvless://` | `~ 1 KB` | ✅ **اجرا شد (PR #27)** |
| **`LN-20`** | **مشتق‌سازی چرخشی شناسه‌ها با `Keyed BLAKE3 Epoch` (الهام از `myleshorton/warren`) برای اشتراک‌های ضدسانسور آینده** | **خیر برای کاربر نهایی** | وارد کردن لینک اشتراک کانال‌محور | `~ 5 KB` | ⭐⭐⭐ |
| **`LN-21`** ✅ | **مجهز کردن `VLESS-WS` به `TLS 1.3 ECH` واقعی روی BoringSSL موجود + بازیابی بدون DNS کلید روز (`SSL_get0_ech_retry_configs`) + سپر `TYPE=65`** *(پیاده‌سازی شد در PR #30)* | **خیر (بدون تغییر سرور CDN/کلودفلر)** | **صفر** (فعال خودکار برای مقاصد مجهز به ECH) | `~ 10 KB` | ✅ **اجرا شد (PR #30)** |
| **`LN-22`** ✅ | **`Handshake-Header Straddling` (`tlsrec(hshdr)`) + نسخهٔ نامتقارن رکورد `tlsver2` + کلمپ کرنلی بررسی‌شدهٔ `TCP_MAXSEG` در شرادلی** *(پیاده‌سازی شد در PR #27 — `docs/20` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** | `~ 3 KB` | ✅ **اجرا شد (PR #27)** |
| **`LN-23`** ✅ | **کالیبراسیون پیش‌دستانهٔ فاصلهٔ روترها (`Auto-TTL`: `IP_RECVERR` + کاوش موازی `TCP SYN`) + تضمین تخلیهٔ `sock_wait_sent` در `fake.c`** *(پیاده‌سازی شد در PR #27 — `docs/20` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** | `~ 5 KB` | ✅ **اجرا شد (PR #27)** |
| **`LN-24`** ✅ | **تشخیص بدون روتِ `TCP RST` جعلی فایروال از `RST` سرور خارجی با تفاضل تأخیر (`RTT-Delta Forensics`: `rst_dt < 0.45 * syn_rtt`)** *(پیاده‌سازی شد در PR #27 — `docs/20` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** | `~ 2 KB` | ✅ **اجرا شد (PR #27)** |
| **`LN-25`** ✅ | **کلید پساکوانتومی `X25519MLKEM768` در `CHROME_GROUPS` (`tls.rs`) + ارسال معکوس ۲ بستهٔ اول `QUIC Initial` + فریب UDP کم-TTL بدون روت** *(پیاده‌سازی شد در PR #30 — `docs/25` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** | `~ 5 KB` | ✅ **اجرا شد (PR #30)** |
| **`LN-26`** ✅ | **شکل‌دهندهٔ آنتروپی ۲۵۶ بایت اول در `noize.rs` علیه `QDPI / Geedge TSG` + مهاجرت امن پورت مبدأ در `quic.rs` (با GC سوکت و شرط DCID)** *(پیاده‌سازی شد در PR #30 — `docs/25` (historical/internal reference omitted from public package))* | **خیر (بدون سرور)** | **صفر** | `~ 5 KB` | ✅ **اجرا شد (PR #30)** |
| **`LN-27`** ✅ | **مدارشکن طوفان اتصالات نیمه‌باز (`Half-Open Dial Rate Limiter`) در لبهٔ SOCKS5 + `GODEBUG=multipathtcp=0` + پخش بار بالای `24 MB/s`** *(پیاده‌سازی شد در PR #30)* | **خیر (بدون سرور)** | **صفر** | `~ 3 KB` | ✅ **اجرا شد (PR #30)** |
| **`LN-28`** | **چرخش نرم و پیش‌دستانهٔ سوکت حامل (`Graceful Striped Carrier Rotation` با حالت `DRAINING`) در `VLESS-WS` و `MASQUE-H2`** | **خیر (بدون سرور)** | **صفر** | `~ 5 KB` | ⭐⭐⭐⭐ |
| **`LN-29`** | **مسابقهٔ موازی ۲۵۰ms بین خانوادهٔ پروتکل‌ها (`Cross-Transport Happy Eyeballs: UDP vs TCP`) در `AutoPilot` + خزانهٔ بلیت `TLS 1.3 PSK`** | **خیر (بدون سرور)** | **صفر** | `~ 5 KB` | ⭐⭐⭐⭐ |
| **`LN-30`** | **راه‌انداز بدون بازخورد با کدهای فواره‌ای (`Luby Transform Fountain Codes` در Rust) برای دریافت آی‌پی تمیز در پکت‌لاس ۸۵٪** | **خیر (بدون سرور)** | **صفر** | `~ 10 KB` | ⭐⭐⭐ |
| **`LN-31`** | **موتور ضد-DPI تعبیه‌شدهٔ تمام‌عیار شرادلی درون سوکت VLESS (`Embedded Full-Arsenal Desync`: هر ۳۷ استراتژی TLS/ECH/TCP/Fake-SNI/OOB + لایهٔ HTTP پورت ۸۰ + `Front SNI` + فورواردر محلی `SNI Spoof`)** | **خیر (سازگار با همهٔ کانفیگ‌های VLESS)** | **۱۰۰٪ انتخابی برای کاربر** (`Off / Auto 37-Preset / Preset / Custom DSL`) | `~ 5 KB` | ⭐⭐⭐⭐⭐ (اولویت بالا) |
| **`LN-32`** | **چرخش هوشمند آی‌پی تمیز با انقضای ۱۰ دقیقه‌ای (`ExpiringEndpointSet`) + گزارش فوری آی‌پی سوخته (`onEndpointBlocked`) + میراث‌بری تکنیک `--site-hint` + آمار تکنیک برنده در `Flight-Recorder v2`** | **خیر (بدون سرور)** | **صفر** (کاملاً خودکار) | `~ 2 KB` | ⭐⭐⭐⭐⭐ |
| **`LN-33`** | **بستهٔ سخت‌سازی هم‌زمانی ARM64 در UDP و سقف کش `Geph5`، نشانگر ساخت‌یافتهٔ `[STAGE]` آتر، رمزنگاری سخت‌افزاری `StoreCipher` (`AndroidKeyStore`) و احراز هویت پورت لوپ‌بک** | **خیر (بدون سرور)** | **صفر** (کاملاً خودکار) | `~ 5 KB` | ⭐⭐⭐⭐ |

---

## جزئیات طراحی فنی تک‌تک تسک‌ها

---

### تسک `LN-01`: تشخیص قطعی خاموش سطح کرنل (`TCP_INFO` + `SIOCOUTQ`) و هیسترزیس تعویض سرور (`30% / 100ms`)

- **نیاز به سرور شخصی و تنظیمات:** **صفر** — ۱۰۰٪ سمت کلاینت و بدون نیاز به روت یا تنظیم کاربر.
- **هدف مهندسی:** حل قطعی محدودیت باز `SOPEN-01` (ثبت‌شده در `docs/12` و `docs/13`) بدون ارسال پکت پراب اضافه روی شبکه، تشخیص فوری قفل ۱۶–۲۰ کیلوبایتی اپراتورها در کمتر از ۳ ثانیه، و جلوگیری از نوسان (Flapping) بین سرورهای هم‌پینگ در `AutoPilot` و `VLESS`.
- **فایل‌های هدف:**
  - `core/shroudly/src/engine.c` و `core/shroudly/src/tcpdpi.c`
  - `app/src/main/java/com/arena/vpn/shroudly/ShroudlyEngineSession.kt`
  - `app/src/main/java/com/arena/vpn/service/ShroudlyDirectStallMonitor.kt`
  - `app/src/main/java/com/arena/vpn/service/AutoPilotSupervisor.kt`
  - `app/src/main/java/com/arena/vpn/vless/VlessWsEngineSession.kt`
- **طراحی دقیق پیاده‌سازی:**
  1. **بازرسی کرنل در C11 (`engine.c`):** روی سوکت‌های فعال upstream لینوکس/اندروید (`#ifdef __linux__`)، در حلقهٔ نظارت دوره‌ای با `ioctl(upstream_fd, SIOCOUTQ, &unsent_bytes)` حجم بایت‌های تاییدنشده در بافر کرنل و با `getsockopt(upstream_fd, IPPROTO_TCP, TCP_INFO, &info, &len)` فیلدهای `tcpi_bytes_acked`، `tcpi_total_retrans` و `tcpi_ca_state` خوانده شوند.
  2. **شرط دقیق سیاه‌چالهٔ خاموش (`Kernel Stall`):** اگر روی یک جریان پس از تکمیل هندشیک، `unsent_bytes > 0` باشد، در بازهٔ `>= 2500ms` مقدار `tcpi_bytes_acked` هیچ افزایشی نداشته باشد و `tcpi_total_retrans >= 2` ثبت شود، آن جریان به‌عنوان `KERNEL_STALL` شمارش و در تله‌متری JSON شرادلی (`kernelStalledStreams`) به لایهٔ کاتلین گزارش شود (بدون اینکه آپلود سالم یک‌طرفه که در آن `tcpi_bytes_acked` پیوسته جلو می‌رود، هشدار کاذب تولید کند).
  3. **هیسترزیس تعویض (`Switch Tolerance`):** در `AutoPilotSupervisor.kt` و انتخابگر اندپوینت گرم `VlessWsEngineSession.kt` (مشابه منطق `mutableautoselect.go` در لنترن)، تعویض مسیر فعال سالم به کاندید جدید تنها زمانی مجاز باشد که هم `RTT_current - RTT_candidate >= 100ms` و هم بهبود نسبی حداقل **۳۰٪** باشد.
- **تست و معیار پذیرش:**
  - تست C11 در `core/test/` با سوکت Loopback که خوانندهٔ طرف مقابل عمداً داده را نخواند / مسدود شود و صحت گزارش `SIOCOUTQ` و `TCP_INFO` بررسی گردد.
  - به‌روزرسانی `ShroudlyDirectStallMonitorTest.kt` برای تایید عدم هشدار کاذب در آپلود یک‌طرفهٔ سالم و تشخیص قطعی واقعی.

---

### تسک `LN-02`: حالت مسیریابی هوشمند ترکیبی (`HYBRID_SMART` — ضد-DPI مستقیم + عبور انتخابی تحریم و IP-Block)

- **نیاز به سرور شخصی و تنظیمات:** **بدون نیاز به سرور شخصی** — به‌طور پیش‌فرض از `WARP` یا `Geph5` رایگان داخلی به عنوان کانال کمکی تحریم‌شکن استفاده می‌کند (و در صورت تمایل کاربر، قابلیت اتصال کانال کمکی به پروفایل `VLESS` شخصی نیز وجود خواهد داشت). تنظیم کاربر صرفاً انتخاب گزینهٔ یک‌کلیکی `هوشمند ترکیبی (ضد-DPI + تحریم‌شکن)` است.
- **هدف مهندسی:** حفظ سرعت کامل و پینگ بومی `Shroudly Direct` برای وب‌گردی، ویدیو و شبکه‌های اجتماعی، و در عین حال باز شدن یکپارچهٔ تمام سرویس‌های تحریمی و IP-Blocked (`ChatGPT`, `Claude`, `Gemini`, `GitHub Copilot`, `Docker`, `Spotify`, `Cursor` و ...) بدون نیاز به روشن و خاموش کردن دستی موتورها.
- **فایل‌های هدف:**
  - `app/src/main/java/com/arena/vpn/model/ArenaModels.kt` (افزودن حالت مسیریابی `HYBRID_SMART` و انتخابگر کانال کمکی `WARP_AUTO` / `GEPH_AUTO` / `SAVED_VLESS`)
  - `app/src/main/java/com/arena/vpn/shroudly/ShroudlyChainPlanner.kt`
  - `app/src/main/java/com/arena/vpn/shroudly/ShroudlyEngineSession.kt` و `ShroudlyIpBlockDetector.kt`
  - `core/shroudly/src/engine.c` (پشتیبانی از فوروارد انتخابی مقصد به `--detour-socks5 127.0.0.1:<port>` فقط برای دامنه‌ها/آی‌پی‌های علامت‌گذاری‌شده، در حالی که سایر اتصال‌ها مستقیماً با ضد-DPI شرادلی خارج می‌شوند)
  - `app/src/main/java/com/arena/vpn/ui/screens/GlobalNetworkScreen.kt` و `Strings.kt`
- **طراحی دقیق پیاده‌سازی:**
  1. راه‌اندازی هم‌زمان `Shroudly` به‌عنوان ورودی اصلی ترافیک TUN و یک نشست سبک پس‌زمینهٔ `Aether WARP` یا `Geph5` روی پورت لوپ‌بک کمکی (با مصرف باتری نزدیک به صفر در حالت بیکار به کمک `StandbyPowerController`).
  2. تطبیق SNI/Host در سطح C11 (`engine.c`) با لیست فشردهٔ دامنه‌های تحریمی (`sanctioned-domains.txt` در `assets/shroudly/` + دامنه‌های اضافه‌شده توسط کاربر) و جدول پویا‌ی آی‌پی‌های مسدودشده در `ShroudlyIpBlockDetector`:
     - اگر مقصد عادی یا فیلترشده با DPI باشد ← خروج مستقیم و سریع با تکنیک‌های ضد-DPI شرادلی (پینگ بومی ایران).
     - اگر مقصد جزو لیست تحریم یا دارای تایم‌اوت اتصال TCP (`IP Blackhole`) باشد ← هدایت خودکار همان استریم به سوکت لوپ‌بک `--detour-socks5` بدون قطع سایر اتصال‌های کاربر.
- **تست و معیار پذیرش:**
  - تست C11 در `scripts/test-shroudly-c.sh` برای تایید تفکیک هم‌زمان استریم مستقیم و استریم Detour روی یک نمونهٔ واحد موتور.
  - تست واحد در `ShroudlySuiteTest.kt` برای برنامه‌ریزی پورت‌ها و عدم حلقهٔ مسیریابی (`Routing Loop`).

---

### تسک `LN-03`: موتور Bootstrap چندمسیره (`Kindling`-Style) و رلهٔ آپدیت ضدسانسور پیش از تونل

- **نیاز به سرور شخصی و تنظیمات:** **صفر** — کاملاً خودکار و متکی بر زیرساخت عمومی موجود (`jsDelivr`، برش TLS و DoH چندمسیره).
- **هدف مهندسی:** تضمین دریافت فایل آپدیت برنامه (`arena-update.json` و دانلود فایل APK)، همگام‌سازی استخر ابری ۶ ساعتهٔ `ProxyIP` در `VlessCleanIpScanner.kt` و دانلود لیست‌های `ShroudlyAdBlocker.kt` حتی زمانی که کاربر هنوز به هیچ فیلترشکنی وصل نیست و دامنه‌های `github.com` / `raw.githubusercontent.com` روی خط او مسدود یا دچار مسمومیت DNS هستند.
- **فایل‌های هدف:**
  - ساخت کلاس مشترک `app/src/main/java/com/arena/vpn/core/CensorshipResistantFetcher.kt` (+ ثبت در `canonicalMainKt` در `app/build.gradle.kts`)
  - `app/src/main/java/com/arena/vpn/ui/ArenaViewModel.kt` (بخش بررسی آپدیت در خطوط `1622–1655`) و `app/src/main/java/com/arena/vpn/update/InAppUpdateManager.kt`
  - `app/src/main/java/com/arena/vpn/vless/VlessCleanIpScanner.kt` (`syncPoolFromCloud`)
  - `app/src/main/java/com/arena/vpn/shroudly/ShroudlyAdBlocker.kt`
- **طراحی دقیق پیاده‌سازی:**
  1. **مسابقهٔ پله‌ای چندمسیره (`Staggered Happy-Eyeballs Fetch`):**
     - مسیر ۰ (اگر تونل فعال است): عبور از پروکسی محلی تونل فعال (`127.0.0.1:socksPort`).
     - مسیر ۱ (بدون تونل — مستقیم ضد-DPI): حل نام دامنه از طریق `ShroudlyDnsStack` (۱۴ مسیر DoH برای دورزدن DNS جعلی اپراتور) + برقراری اتصال HTTPS از طریق `ClientHelloSplitSocket` (برش رکورد `ClientHello` در مرز SNI).
     - مسیر ۲ (تبدیل خودکار به میرور CDN): تبدیل هوشمند آدرس‌های `raw.githubusercontent.com/<org>/<repo>/<branch>/<path>` به میرورهای CDN مانند `https://cdn.jsdelivr.net/gh/<org>/<repo>@<branch>/<path>` به همراه برش TLS.
  2. **رلهٔ محلی دانلود APK با پشتیبانی از `HTTP Range` (الهام از `updaterelay/relay.go` لنترن):** بالا آوردن یک سوکت موقت روی `127.0.0.1:0/<ephemeral-token>/update.apk` هنگام دانلود آپدیت درون‌برنامه‌ای تا دانلودر استاندارد با پشتیبانی از ادامهٔ دانلود قطع‌شده و بررسی هش `SHA-256` از دل سوکت ضد-DPI عبور کند.
- **تست و معیار پذیرش:**
  - تست واحد JUnit با سرور محلی Mock که اتصال عادی را Reset می‌کند اما اتصال برش‌خورده یا میرور دوم را می‌پذیرد + تایید بررسی اجباری هش `SHA-256`.

---

### تسک `LN-04`: حالت استتار ظاهری برنامه در زمان اجرا (`Runtime Stealth Mode`)

- **نیاز به سرور شخصی و تنظیمات:** **صفر** — فعال‌سازی اختیاری توسط کاربر در تب «سیستم و استایل».
- **هدف مهندسی:** حفاظت از حریم خصوصی و امنیت فیزیکی کاربر روی گوشی با مخفی‌سازی نام، آیکون، نوتیفیکیشن لاک‌اسکرین و کاشی تنظیمات سریع، **بدون تغییر `applicationId`** تا آپدیت درون‌برنامه‌ای و داده‌های ذخیرهٔ کاربر کاملاً حفظ شوند.
- **فایل‌های هدف:**
  - `app/src/main/AndroidManifest.xml` (تعریف ۳ `<activity-alias>` غیرفعال پیش‌فرض برای `MainActivity` با نام‌ها و آیکون‌های برداری خنثی: «پایشگر شبکه / NetStat»، «ماشین‌حساب / Calculator»، «یادداشت / Memos»)
  - `app/src/main/java/com/arena/vpn/model/ArenaModels.kt` (`StealthAppIconMode` و `stealthNotificationEnabled: Boolean` در `GlobalSettings`)
  - `app/src/main/java/com/arena/vpn/ui/screens/SystemAndStyleScreen.kt`
  - `app/src/main/java/com/arena/vpn/service/ArenaVpnService.kt` و `ArenaTileService.kt`
- **طراحی دقیق پیاده‌سازی:**
  1. تغییر آیکون و نام لانچر با `PackageManager.setComponentEnabledSetting(..., DONT_KILL_APP)` به‌صورت اتمیک (تضمین اینکه همیشه دقیقاً یک ورودی لانچر فعال باشد تا آیکون اپ از صفحهٔ گوشی ناپدید نشود).
  2. در صورت فعال بودن `stealthNotificationEnabled`، نوتیفیکیشن سرویس `:vpn` با `VISIBILITY_SECRET` و متن کاملاً خنثی (مثلاً `Background sync active` بدون نمایش Exit IP، نام پروتکل یا سرعت تونل) ساخته شود.
- **تست و معیار پذیرش:**
  - تست واحد برای منطق انتخاب کامپوننت فعال (تضمین فعال ماندن دقیقاً ۱ alias در تمام حالات مهاجرت تنظیمات).

---

### تسک `LN-05` ✅: تولید بستهٔ فیک منطبق با TLS بومی گوشی (الهام از `Twiddle`) + شکستن آستانهٔ ۱۵–۲۰ کیلوبایت و جیتر (الهام از `Samizdat`) *(پیاده‌سازی شد در PR #30)*

- **نیاز به سرور شخصی و تنظیمات:** **صفر** — ۱۰۰٪ سازگار با تمام سایت‌ها در `Shroudly` و تمام سرورهای فعلی در `VLESS-WS`.
- **هدف مهندسی:**
  1. حذف تفاوت اثرانگشت JA3/JA4 بین بستهٔ جعلی `Fake-SNI` شرادلی و بستهٔ واقعی تولیدشده توسط همان گوشی اندرویدی.
  2. عبور از قوانین پیشرفتهٔ DPI که جریان‌های مشکوک را در پنجرهٔ **۱۵ تا ۲۰ کیلوبایت ابتدایی** شناسایی و Silent-Drop می‌کنند.
- **فایل‌های هدف:**
  - `core/shroudly/src/fake.c` و `fake.h` + `app/src/main/java/com/arena/vpn/shroudly/ShroudlyEngineSession.kt`
  - `app/src/main/java/com/arena/vpn/vless/VlessWsProtocol.kt`
- **طراحی دقیق پیاده‌سازی:**
  1. **برداشت `ClientHello` واقعی Conscrypt گوشی در حافظه:** هنگام بالا آمدن سرویس `:vpn`، یک سوکت محلی Loopback در کاتلین باز شده و یک هندشیک آزمایشی از `SSLSocketFactory.getDefault()` خود اندروید روی آن اجرا می‌شود؛ فقط اولین رکورد خام `ClientHello` خوانده شده (و بلافاصله سوکت بسته می‌شود) و به عنوان قالب پایهٔ دستگاه به `fake.c` داده می‌شود تا در زمان ساخت بستهٔ فیک، فقط آفست نام دامنه (`SNI`) و مقادیر تصادفی (`Random` / `SessionID`) جایگزین شوند و ترتیب دقیق اکستنشن‌های همان نسخهٔ اندروید حفظ گردد.
  2. **توسعهٔ `ObfsParams` در `VlessWsProtocol.kt`:** گسترش پنجرهٔ برش فریم‌های خروجی WebSocket از چند فریم اول به **کل بازهٔ `20,480` بایت ابتدایی هر استریم** به همراه تزریق تاخیر تصادفی بسیار ریز (`1..12ms` فقط روی ۸ فریم اول تا پینگ و سرعت دانلود تحت تاثیر قرار نگیرد).
- **تست و معیار پذیرش:**
  - تست C11 در `core/test/` برای جایگزینی ایمن طول‌های مختلف SNI داخل `ClientHello` برداشت‌شده با بازمحاسبهٔ دقیق طول رکورد TLS و طول اکستنشن‌ها (`ASan` + `UBSan` سبز).
  - تست واحد در `VlessWsSuiteTest.kt` برای صحت بازسازی بایت‌به‌بایت جریان داده پس از برش ۲۰ کیلوبایت ابتدایی.

---

### تسک `LN-06`: تشخیص آفلاین ناحیهٔ سانسور (`Offline Region Signal`) و امتیازدهی محلی اپراتور (`Local Bandit`)

- **نیاز به سرور شخصی و تنظیمات:** **صفر** — کاملاً آفلاین، محلی و بدون ارسال هیچ داده‌ای به بیرون.
- **فایل‌های هدف:**
  - `app/src/main/java/com/arena/vpn/service/AutoPilotSupervisor.kt`
  - `app/src/main/java/com/arena/vpn/data/NetworkCacheStore.kt`
  - `app/src/main/java/com/arena/vpn/geph/GephRelaySession.kt`
- **طراحی دقیق پیاده‌سازی:**
  1. استفاده از سیگنال آفلاین منطقهٔ زمانی (`TimeZone.getDefault().id == "Asia/Tehran"`) و کد کشور اپراتور سیم‌کارت (`TelephonyManager.networkOperator` با پیشوند `432`) در اولین اتصال پیش از وجود کش، برای اولویت دادن فوری به پروفایل‌های دارای `Noize`، فرگمنت و مسیرهای CDN سازگار با شبکهٔ ایران.
  2. ثبت نرخ موفقیت، زمان برقراری هندشیک و تعداد رخداد `Kernel Stall` به تفکیک هر `(networkScope, engine, strategy)` در `NetworkCacheStore.kt` با الگوریتم سبک `UCB1 / Thompson Sampling` محلی تا بهترین روش روی هر اپراتور (همراه اول، ایرانسل، رایتل، مخابرات) همیشه در راس انتخاب قرار گیرد.

---

### تسک `LN-07`: افزودن کلاینت بومی و سبک `VLESS + REALITY` (+ `XHTTP`) بدون Xray

- **نیاز به سرور شخصی و تنظیمات:**
  - **نیاز به سرور:** بله — یک **VPS معمولی خارج از کشور** با یکی از پنل‌های استاندارد و رایج کاربران (`3x-ui`، `Marzban`، `Hiddify` یا `sing-box`). **مزیت کلیدی: نیازی به خرید دامنه، CDN کلودفلر یا گواهی SSL ندارد.**
  - **تنظیمات در پنل سرور:** ساخت یک Inbound از نوع `VLESS`، انتخاب Security روی `REALITY`، انتخاب یک سایت مجاز خارجی/پیرشده در فیلد `Target/SNI`، و کپی کردن لینک خروجی `vless://`.
  - **تنظیمات در اپ Arena:** صفر تنظیم دستی؛ صرفاً Paste کردن لینک استاندارد `vless://...security=reality&pbk=...&sid=...&sni=...&fp=chrome` در بخش پروفایل‌های VLESS.
- **هدف مهندسی:** پر کردن بزرگ‌ترین جای خالی پروتکلی Arena در بخش سرورهای شخصی (مشابه پروتکل `Samizdat` لنترن اما با استاندارد جهانی `REALITY` که هزاران سرور آماده دارد) بدون اضافه‌کردن هستهٔ ۳۰ مگابایتی Xray-core.
- **فایل‌های هدف:**
  - توسعهٔ مدل `VlessWsConfig` (تعمیم به `VlessProfileConfig` با حفظ سازگاری کامل JSON قبلی) در `VlessWsProtocol.kt` و `ArenaModels.kt` برای پشتیبانی از پارامترهای `security=reality` (`pbk`، `sid`، `spx`، `flow=xtls-rprx-vision` و ترنسپورت‌های `tcp` / `xhttp`).
  - پیاده‌سازی لایهٔ هندشیک کلاینت `REALITY` (`X25519` با کلید عمومی سرور + جاسازی توکن احراز هویت رمزنگاری‌شده با `HKDF-SHA256 + AES-GCM` در فیلد ۳۲ بایتی `ClientHello.SessionID` روی BoringSSL موجود در `core/aether` / `rust/arena-jni`، و تایید گواهی موقت امضاشدهٔ Ed25519 سرور).
- **افزایش حجم APK:** تنها **`~50 KB` تا `180 KB`** (به‌دلیل استفادهٔ مجدد از BoringSSL و رمزنگاری موجود در `libarena_jni.so`).
- **تست و معیار پذیرش:**
  - تست واحد پارسر لینک‌های `vless://` برای هر دو حالت `ws` و `reality` + تست سازگاری کامل با پروفایل‌های ذخیره‌شدهٔ قبلی کاربران.
  - تست یکپارچگی هندشیک واقعی در برابر سرور استاندارد `xray-core` / `sing-box` در CI.

---

### تسک `LN-08`: ادغام تونل DNS چندمسیرهٔ فوق‌سریع `Soar` (`soar-rs`) برای شرایط اینترنت ملی

- **نیاز به سرور شخصی و تنظیمات:**
  - **نیاز به سرور:** بله — مخصوص شرایط بحرانی **قطعی کامل اینترنت بین‌الملل (اینترنت ملی)** که تمام پورت‌ها به‌جز پورت ۵۳ DNS مسدود شده‌اند:
    1. یک VPS خارج از کشور با پورت آزاد `53` (UDP و TCP) که باینری سبک و تک‌فایلهٔ متن‌باز `soar-server` روی آن اجرا شود:
       ```sh
       soar-server keygen > soar.key
       soar-server pubkey soar.key   # نمایش کلید عمومی برای قرار دادن در اپ
       soar-server -zone t.example.com -key-file soar.key -listen :53
       ```
    2. یک دامنه که در تنظیمات DNS آن یک رکورد `NS` برای ساب‌دامنه (مثلاً `t.example.com`) به سمت رکورد `A` آی‌پی همان سرور اشاره کند.
  - **تنظیمات در اپ Arena:** وارد کردن نام زون (`t.example.com`) و کلید عمومی سرور (`pubkey`) یا لینک `soar://<pubkey>@t.example.com`؛ کشف Resolverهای سالم داخل ایران به‌طور کاملاً خودکار توسط موتور داخلی انجام می‌شود.
- **هدف مهندسی:** تجهیز Arena به تنها سلاح واقعی عبور از «قطعی کامل بین‌الملل / وایت‌لیست پورت ۵۳» با استفاده از کتابخانهٔ رسمی Rust تیم لنترن (`getlantern/soar-rs` با لایسنس کاملاً آزاد `Apache-2.0` و سازگار با `AGPL-3.0-only`).
- **فایل‌های هدف:**
  - افزودن ماژول/وابستگی `soar` (`Apache-2.0`) به `core/geph5-relay` یا `rust/arena-jni` (با اشتراک کامل Crateهای موجود `tokio`، `chacha20`، `poly1305`، `x25519-dalek`، `ed25519-dalek`، `sha2`، `hkdf`، `socket2` و لیست داخلی `resolvers/ir.txt`).
  - قرار دادن یک لیسنر محلی `SOCKS5` روی `127.0.0.1:<port>` که استریم‌های TCP را به `soar::client::Client::connect` متصل می‌کند و قابلیت زنجیره‌سازی اختیاری (مثلاً راه انداختن هندشیک اولیه یا پیام‌رسان متنی/مرورگر سبک از دل تونل DNS) را فراهم می‌سازد.
  - افزودن گزینهٔ پروتکل اضطراری `SOAR_DNS` در `ArenaModels.kt` و `AutoPilotSupervisor.kt` (به‌عنوان آخرین پلهٔ نجات در صورت مسدود بودن ۱۰۰٪ مسیرهای UDP/TCP مستقیم و CDN).
- **افزایش حجم APK:** تنها **`~150 KB` تا `250 KB`** به ازای هر معماری.
- **تست و معیار پذیرش:**
  - اجرای کامل تست‌وکتورهای رسمی `vectors.json` و تست ارتباطی Loopback بین `ClientCore` و `ServerCore` در `cargo test`.

---

### تسک `LN-09`: تبدیل `ClientHelloSplitSocket` از برش اجباری به `Adaptive Split` علیه مسدودساز فرگمنت ژوئیه ۲۰۲۶ ایران

- **نیاز به سرور شخصی و تنظیمات:** **صفر** — اصلاح مستقیم موتور `VLESS-WS` بدون نیاز به تغییر سرور.
- **علت بحرانی بودن (گزارش‌های میدانی `net4people #628` و `#640` در ژوئیه–اوت ۲۰۲۶):** فایروال‌های اپراتورهای ایران اکنون هم بازچینی سگمنت‌های TCP را انجام می‌دهند و هم **خودِ الگوی تکه‌تکه بودن `TLS ClientHello` را حتی برای دامنه‌های تمیز و غیرمسدود شناسایی و قطع می‌کنند**. بنابراین برش بی‌قیدوشرط در `VlessWsEngineSession.kt:56–83` می‌تواند باعث از کار افتادن دامنه‌های سالم VLESS شود.
- **فایل‌های هدف:**
  - `app/src/main/java/com/arena/vpn/vless/VlessWsEngineSession.kt` (`ClientHelloSplitSocket` و دیالر مسابقه‌ای)
  - `app/src/main/java/com/arena/vpn/vless/VlessWsProtocol.kt` (افزودن سیاست `TlsSplitMode`: `AUTO_ADAPTIVE` پیش‌فرض، `NEVER`، `ALWAYS`)
- **طراحی دقیق پیاده‌سازی:**
  - در حالت پیش‌فرض `AUTO_ADAPTIVE`، مسیر اول استخر مسابقه‌ای (`Staggered Race`) هندشیک TLS را **بدون برش رکورد** ارسال کند تا دامنه‌های جدید/تمیز و ECH بدون تحریک فیلتر فرگمنت عبور کنند؛ تنها پس از خطای هندشیک (`RST` / تایم‌اوت ۱۵۰–۲۵۰ms) مسیر موازی با ضد-DPI وارد مدار شود و نتیجه در کش اپراتور (`NetworkCacheStore.kt`) یاد گرفته شود.

---

### تسک `LN-10`: تست اصالت چندبسته‌ای (`Multi-Packet Burst / ConnTest`) علیه تلهٔ «سقف ۶ پکت» اپراتورهای ایران

- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **هدف مهندسی:** خنثی‌سازی قانون سال ۲۰۲۶ فایروال ایران (`net4people #626`) که به SNIهای خارج از لیست سفید اجازهٔ تکمیل هندشیک می‌دهد اما اتصال را دقیقاً در **بستهٔ ششم** قطع می‌کند (با الهام از `libraries/sillad-conntest` در Geph5).
- **فایل‌های هدف:**
  - `app/src/main/java/com/arena/vpn/vless/VlessCleanIpScanner.kt` (`verifySingleEndpoint`)
  - `app/src/main/java/com/arena/vpn/service/AutoPilotSupervisor.kt`
- **طراحی دقیق پیاده‌سازی:**
  - برای کاندیدهای برتر اسکن آی‌پی تمیز (Top-N)، به‌جای اکتفا به کد `101 Switching Protocols` یا ۱ پینگ کوتاه، حداقل **۸ تا ۱۰ فریم متوالی پینگ/داده (مجموعاً بیش از ۸ بستهٔ TCP پس از هندشیک)** مبادله شود تا آی‌پی‌ها و SNIهای مشمول سقف ۶ پکت پیش از معرفی به کاربر حذف گردند.

---

### تسک `LN-11`: ارتقای `core/geph5-relay` به قابلیت‌های جدید بالادست `geph-official/geph5` (`2026-11-08`)

- **نیاز به سرور شخصی و تنظیمات:** **صفر** (متصل به زیرساخت رسمی Geph5؛ همراه با دکمهٔ اختیاری ارتقای کد حساب برای دریافت ۷ روز `Geph Plus` رایگان).
- **فایل‌های هدف:**
  - `core/geph5-relay/src/broker_front.rs`، `session_loop.rs`، `auth_tokens.rs`، `state_store.rs` و `cli.rs`
  - `app/src/main/java/com/arena/vpn/geph/GephRelaySession.kt` و صفحهٔ تنظیمات Geph در UI
- **طراحی دقیق پیاده‌سازی (۴ ارتقای هم‌زمان):**
  1. **`override_dns` و حل آدرس از طریق DoH تمیز در `broker_front.rs`:** جلوگیری از شکست ۴ مسیر Domain Fronting بروکر در حالت `GEPH_ONLY` هنگامی که DNS اپراتور دامنه‌های `fonts.bunny.net`، `cdn77.com` و `gcore.com` را به `10.10.34.*` مسموم کرده است.
  2. **کانال `tunneled_broker` (`https://broker.geph.io` از دل سشن فعال `PicoMux`):** انجام تمام تمدیدهای بعدی توکن‌های `Mizaru2` و `bw_token` از داخل خودِ تونل رمزنگاری‌شده پس از برقراری اتصال اولیه (مشابه `broker/tunneled_http.rs` در بالادست).
  3. **ذخیرهٔ پایدار مسیر امضاشدهٔ `ExitRouteDescriptor` روی دیسک:** اتصال آنی `0-RTT` به آخرین Bridge معتبر امضاشده (تا پیش از سررسید `expiry`) در شروع مجدد اپ، حتی اگر هر ۴ مسیر بروکر موقتاً قطع باشند.
  4. **پشتیبانی از متدهای جدید `get_account_secret_status` و `rotate_account_secret`:** امکان ارتقای کدهای ۲۴ رقمی قدیمی (پیشوند `9`) به کدهای جدید (پیشوند `8`) و دریافت خودکار **۷ روز اشتراک رایگان `Geph Plus`** که سرور رسمی Geph اعطا می‌کند.

---

### تسک `LN-12`: پدینگ توانی `Power-of-Two` (الهام از `Sosistab3`) + کنترل ازدحام `BDP Debloat` (الهام از `PicoMux`) در `VLESS-WS`

- **نیاز به سرور شخصی و تنظیمات:** **صفر** (کاملاً سازگار با سرورهای فعلی `VLESS` در لایهٔ فریم‌بندی و زمان‌بندی ارسال کلاینت).
- **فایل‌های هدف:** `VlessWsProtocol.kt` و `VlessWsEngineSession.kt`.
- **طراحی دقیق پیاده‌سازی:**
  1. گرد کردن اندازهٔ فریم‌های کنترلی/ابتدایی کوچک‌تر از `2000` بایت به توان ۲ بعدی به علاوهٔ نویز `0..10` بایت (مشابه `sillad-sosistab3/src/state.rs:70`) برای شکستن امضاهای طول بسته در فایروال `Geedge TSG` و مدل‌های ML سال ۲۰۲۶.
  2. افزودن تخمین‌گر سبک `BwEstimate` (مشابه `picomux/src/bdp.rs`) برای سقف‌گذاری پویا روی بافر ارسال سوکت مالتی‌پلکس `VLESS-WS` و جلوگیری از پرش پینگ (`TCP-over-TCP Bufferbloat`) هنگام دانلود سنگین.

---

### تسک `LN-13`: امضای دیجیتال آفلاین `Ed25519 / Minisign` روی آپدیتر + فرانتینگ `SAN-Pinned` (`MMDF`)

- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `InAppUpdateManager.kt`، `CensorshipResistantFetcher.kt` (از `LN-03`) و `.github/workflows/android-apk.yml`.
- **طراحی دقیق پیاده‌سازی:**
  1. امضای فایل `arena-update.json` در CI با کلید `Ed25519` و بررسی اجباری امضا در کلاینت پیش از پذیرش نسخهٔ جدید (مشابه `geph5-client/src/updates.rs`) تا دانلود آپدیت از طریق هر میرور یا رلهٔ ضدسانسور از نظر امنیتی ۱۰۰٪ غیرقابل جعل باشد.
  2. پشتیبانی از اعتبارسنجی `SAN` گواهی (`verifyPeerCertByName` مطابق یافته‌های مه ۲۰۲۶ `patterniha/MMDF`) برای فرانتینگ بدون سرور روی لبه‌های Google، Fastly، Vercel و CloudFront در فچر ضدسانسور.

---

### تسک `LN-14`: سوییچ هوشمند ضد-اختلال UDP به TCP پس از قطعی‌ها (`FOCI 2026`) و رصد `unbounded-rs`

- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `AutoPilotSupervisor.kt` و `StandbyPowerController.kt`.
- **طراحی دقیق پیاده‌سازی:**
  - بر اساس یافته‌های مقالهٔ `FOCI 2026` مبنی بر اختلال شدید و پایدار UDP (~۸۹٪ اتلاف) در روزها و هفته‌های پس از قطعی اینترنت ایران در حالی که TCP سالم است، اگر نرخ شکست یا Packet Loss در `MASQUE H3 (UDP)` یا `WireGuard` از آستانه عبور کرد، `AutoPilotSupervisor` امتیاز مسیرهای مبتنی بر TCP (`MASQUE H2`، `Geph5 --force-tcp-bridges` و `VLESS-WS`) را برای آن شبکه به مدت چند ساعت در صدر نگه دارد تا زمان اتصال کاربر تلف نشود.

---

### تسک `LN-15`: مسدودسازی پیشوند مسمومیت DNS نسل جدید IPv6 ایران (`2001:4188:2:600::/64`) + اولویت هوشمند IPv6

- **نیاز به سرور شخصی و تنظیمات:** **صفر** — رفع فوری یک شکاف واقعی کشف‌شده در کد فعلی Arena.
- **علت بحرانی بودن:** ممیزی کد در موج سوم نشان داد تمام لایه‌های فعلی Arena (`ShroudlyDnsStack.kt`، `TunnelLeakSelfTester.kt`، `VlessWsEngineSession.kt`، `block-ips.txt` و `core/shroudly/src/proto.c`) فقط بازهٔ IPv4 فیلترینگ ملی (`10.10.34.0/24`) را مسدود می‌کنند، در حالی که روی همراه اول و ایرانسل پاسخ‌های مسموم `AAAA` در بازهٔ **`2001:4188:2:600::/64`** (شرکت ارتباطات زیرساخت) برمی‌گردند!
- **فایل‌های هدف:**
  - `app/src/main/assets/shroudly/block-ips.txt`
  - `app/src/main/java/com/arena/vpn/shroudly/ShroudlyDnsStack.kt`
  - `app/src/main/java/com/arena/vpn/service/TunnelLeakSelfTester.kt`
  - `app/src/main/java/com/arena/vpn/vless/VlessWsEngineSession.kt` (`isUsablePublicEndpointIp`)
  - `core/shroudly/src/doh.c` و `core/shroudly/src/proto.c`
- **طراحی دقیق پیاده‌سازی:**
  1. شناسایی و رد قطعی هر آدرس IPv6 با ۶۴ بیت ابتدایی `2001:4188:0002:0600` (بایت‌های `[0x20, 0x01, 0x41, 0x88, 0x00, 0x02, 0x06, 0x00]`) در تمامی لایه‌های حل نام و تست نشت DNS دقیقاً مشابه `10.10.34.0/24`.
  2. افزودن گزینهٔ اولویت‌دهی هوشمند به IPv6 سالم (`prioritizeIpv6WhenAvailable`) در دیالر مسابقه‌ای زمانی که اینترفیس موبایل دارای IPv6 سراسری معتبر است (مطابق تجربهٔ میدانی `Serverless-for-Iran v59` که نرخ عبور ضد-DPI روی IPv6 در ایران بسیار بالاتر است).
- **تست و معیار پذیرش:** افزودن تست‌های واحد برای `2001:4188:2:600::10:10:34:36` در `ResilienceAndLeakSuiteTest.kt` و `VlessWsSuiteTest.kt`.

---

### تسک `LN-16`: عملگر چندمرحله‌ای `Multi-Write MSG_OOB` (`oob(0,0)` / `oob(0,_,12)`) + ماسک ادغام بافر `TCP Merge`

- **نیاز به سرور شخصی و تنظیمات:** **صفر** — ارتقای هستهٔ بدون سرور ضد-DPI علیه فایروال بازچینی TCP ایران.
- **هدف مهندسی:** پیاده‌سازی دقیق تکنیک نوامبر ۲۰۲۶ مخزن `patterniha/Xray-core v26.11.1` (کامیت‌های `f9903959` و `e37118b5`) که بدون نیاز به روت، هم از مسدودساز فرگمنت ژوئیه ۲۰۲۶ ایران عبور می‌کند و هم موتور بازچینی TCP فایروال را دچار خطای Urgent-Pointer می‌سازد.
- **فایل‌های هدف:**
  - `core/shroudly/src/desync.c`، `core/shroudly/src/strategy.c` و `core/shroudly/src/tcpdpi.c`
  - `app/src/main/java/com/arena/vpn/vless/VlessWsEngineSession.kt` (گزینهٔ سوکت ضد-DPI در حالت Adaptive)
- **طراحی دقیق پیاده‌سازی:**
  1. **ماسک `TCP Merge` (معکوس فرگمنت):** بافر کردن نوشتن‌های اولیهٔ کلاینت تا `delayMs = 30ms` یا `maxBytes = 16384` تا نوشتن‌های ریزِ کتابخانهٔ TLS ناخواسته شبیه فرگمنت مصنوعی نشوند.
  2. **برش کنترل‌شده (`75` بایت، `maxSplit = 2`) همراه با `Multi-Write MSG_OOB`:** ارسال گام‌به‌گام قطعات اولیه که در هر گام یا بدون دستکاری (`_`) ارسال می‌شود یا یک بایت Urgent (`0x00`..`0xFF`) با فلگ `send(..., MSG_OOB)` به انتهای آن قطعه چسبیده می‌شود (`oob(0,0)` یا `oob(0,_,12)`).

---

### تسک `LN-17`: پورت ماژول‌های نوامبر ۲۰۲۶ بالادست `umutxyp/Shroudly v2.6.66` (`conns.c` + لیست‌های `DETOUR` و `ONLY-MODE`)

- **نیاز به سرور شخصی و تنظیمات:** **صفر** (امکان افزودن دامنه‌های تحریمی با ۱ کلیک توسط کاربر در صورت تمایل).
- **هدف مهندسی:** بهره‌گیری از کد آمادهٔ C11 که در تاریخ `2026-11-08` (کامیت `11c0d93`) به بالادست `umutxyp/Shroudly` اضافه شد — دقیقاً در پاسخ به باگ گزارش‌شده از ایران برای سایت‌های تحریمی مانند `build.nvidia.com` که کد `403` برمی‌گردانند!
- **فایل‌های هدف:**
  - `core/shroudly/src/conns.c`، `conns.h`، `engine.c`، `engine.h` و `main.c`
  - `app/src/main/java/com/arena/vpn/shroudly/ShroudlyEngineSession.kt` و UI اتصال‌های زنده
- **طراحی دقیق پیاده‌سازی:**
  1. ادغام `conns.c` برای نمایش زندهٔ دامنه‌های در حال اتصال، حجم مصرفی و دامنه‌های دچار خطا در رابط کاربری Arena.
  2. اتصال دستور `TOR <domain>` موتور C11 به خروجی SOCKS5 تونل فعال Arena (`WARP` / `Geph5` / `VLESS`) تحت عنوان عمومی `DETOUR <domain>` و پشتیبانی از `ONLY-MODE 1` برای کاربرانی که می‌خواهند ضد-DPI **فقط روی سایت‌های فهرست‌شده** اعمال شود و بقیهٔ ترافیک ۱۰۰٪ دست‌نخورده عبور کند.

---

### تسک `LN-18`: مسیر پشتیبان دانلود آپدیت از طریق `GitHub Release Asset ID API` + کش دیسکی آخرین تگ

- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `app/src/main/java/com/arena/vpn/update/InAppUpdateManager.kt` و `CensorshipResistantFetcher.kt`.
- **طراحی دقیق پیاده‌سازی:**
  - الهام از کامیت‌های `70c3695` و `8b8fc6d` در `umutxyp/Shroudly`: ذخیرهٔ `id` عددی هر فایل APK از پاسخ JSON ریلیز گیت‌هاب؛ اگر دانلود از `browser_download_url` (`github.com` / `release-assets.githubusercontent.com`) مسدود شد یا خطای `5xx`/SSL داد، دانلود خودکار باینری با هدر `Accept: application/octet-stream` از `GitHub API release asset endpoint (asset ID: <id>)` انجام شود.

---

### تسک `LN-19`: پشتیبانی فوق‌سبک از پروتکل `JVLESS` (`0x78` Version Swap) برای سازگاری با پنل‌های `GFW-knocker/3x-ui`

- **نیاز به سرور شخصی:** فقط در صورتی که کاربر از قبل کانفیگ `jvless://` از پنل `GFW-knocker/3x-ui` داشته باشد (پروتکل ۱۰۰٪ اختیاری با هزینهٔ کدی ~۱۰ خط).
- **فایل‌های هدف:** `VlessWsProtocol.kt` و `VlessWsConfigParser.kt`.
- **طراحی دقیق پیاده‌سازی:**
  - در صورت ایمپورت لینک `jvless://` (مطابق کامیت `da863757` مخزن `GFW-knocker/Xray-core`)، بایت اول هدر درخواست VLESS و بایت اول پاسخ سرور بین `0x00` و `0x78` جابه‌جا (`swap`) شود.

---

### تسک `LN-20`: چرخش شناسهٔ کور `Keyed-BLAKE3 Epoch` (الهام از `myleshorton/warren`) برای اشتراک‌های ضدسانسور آینده

- **نیاز به سرور شخصی برای کاربر نهایی:** **صفر** (مخصوص لینک‌های اشتراک `P4-01`).
- **فایل‌های هدف:** ماژول آیندهٔ `SubscriptionManager` (`P4-01`).
- **طراحی دقیق پیاده‌سازی:**
  - پیاده‌سازی فرمول چرخش زمانی `BLAKE3_keyed(derive_key(ctx, channel_psk), resource_id || epoch)` با پنجرهٔ هم‌پوشان `(epoch, epoch - 1)` از معماری `myleshorton/warren` تا مسیرهای دریافت کانفیگ در برابر خزش و مسدودسازی خودکار مصون بمانند.

---

### تسک `LN-21`: مجهز کردن `VLESS-WS` به `TLS 1.3 ECH` واقعی روی BoringSSL موجود + بازیابی بدون DNS کلید روز + سپر `TYPE=65`

- **منبع و ممیزی:** `docs/18-forensic-evaluation-nd-idea-fg-reports-fa.md` (historical/internal reference omitted from public package) (`FG-01` + `FG-02` + `ND-05` با رعایت دام ۶).
- **نیاز به سرور شخصی جدید یا تنظیمات:** **صفر** — به صورت خودکار برای مقاصد پشت Cloudflare/CDN مجهز به ECH فعال می‌شود و برای سرورهای مستقیم بدون ECH بدون خطا به TLS عادی (`LN-09`) برمی‌گردد.
- **فایل‌های هدف:** `core/aether/src/{tls.rs,dns.rs}`، `rust/arena-jni/src/lib.rs`، `ShroudlyDnsStack.kt` و `VlessWsEngineSession.kt`.
- **طراحی دقیق پیاده‌سازی:**
  1. استفاده از توابع آمادهٔ `SSL_set1_ech_config_list` و `SSL_get0_ech_retry_configs` در BoringSSL 5.3.0 موجود در `libarena_jni.so` برای برقراری هندشیک `ECH` در مسیر `VLESS-WS` (صفر کیلوبایت کتابخانهٔ اضافه).
  2. قرار دادن کلید بذر توکار `cloudflare-ech.com` برای بازیابی خودکار کلید روز از `HelloRetryRequest / EncryptedExtensions` حتی زمانی که DNS کاملاً مسدود است (`RFC 9460 §6.1`).
  3. فیلتر کردن پاسخ‌های جعلی و مسموم `HTTPS RR (TYPE=65)` فاقد پارامتر `ech=` یا دارای `ipv4hint`/`ipv6hint` در بازه‌های `10.10.34.0/24` و `2001:4188:2:600::/64`.

---

### تسک `LN-22`: `Handshake-Header Straddling` (`tlsrec(7)`) + نسخهٔ نامتقارن رکورد `tlsver2` + کلمپ کرنلی `TCP_MAXSEG`

- **منبع و ممیزی:** `docs/18` (historical/internal reference omitted from public package) (`ND-02` + `IDEA-01`).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `core/shroudly/src/{strategy.h,strategy.c,desync.c,platform.c}`.
- **طراحی دقیق پیاده‌سازی:**
  1. افزودن لنگر `POS_HSHDR` (برش رکورد TLS در آفست `7` درون فیلد ۳ بایتی طول پیام `ClientHello`) و عملگر `tlsver2(v)` برای نوشتن نسخهٔ رکورد متفاوت روی رکورد دوم به بعد در یک `send()` واحد بدون تکه‌تکه کردن مصنوعی TCP.
  2. افزودن عملگر `mss(n)` پیش از `connect()` با بررسی مقدار واقعی پذیرفته‌شده توسط کرنل از طریق `getsockopt(TCP_MAXSEG)`.

---

### تسک `LN-23`: کالیبراسیون پیش‌دستانهٔ فاصلهٔ روترها بدون روت (`Auto-TTL`) + تضمین تخلیهٔ `sock_wait_sent` در `fake.c`

- **منبع و ممیزی:** `docs/18` §۲ دام ۲ و §۳ (historical/internal reference omitted from public package) (`ND-01` اصلاح‌شده).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `core/shroudly/src/{fake.c,platform.c,probe.c}`.
- **طراحی دقیق پیاده‌سازی:**
  1. کالیبراسیون فاصلهٔ گام مقصد ($H$) بدون روت از طریق `IP_RECVERR / MSG_ERRQUEUE` و کاوش موازی ۴ سوکت `TCP SYN` با TTLهای `{4, 7, 10, 14}` در `BlockCheck` تا بستهٔ فریب هرگز پیش از رسیدن به DPI منقضی نشود.
  2. اصلاح `sock_wait_sent` در `fake.c:519` تا پیش از اجرای `memcpy(pages, real, n)` از تخلیهٔ واقعی صف ارسال کرنل اطمینان حاصل شود و صفحهٔ فریب زودتر از موعد با SNI واقعی بازنویسی نگردد.

---

### تسک `LN-24`: تشخیص بدون روتِ `TCP RST` جعلی فایروال از `RST` سرور خارجی با تفاضل تأخیر (`RTT-Delta Forensics`)

- **منبع و ممیزی:** `docs/18` (historical/internal reference omitted from public package) (`IDEA-06`).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `core/shroudly/src/{platform.c,engine.c}`.
- **طراحی دقیق پیاده‌سازی:**
  - اندازه‌گیری `syn_rtt_ms` در لحظهٔ تکمیل `connect()`؛ اگر پس از ارسال `ClientHello` خطای `ECONNRESET` در زمانی کمتر از `0.45 * syn_rtt_ms` دریافت شود، قطعاً تزریق فایروال میانی است (ادامهٔ پلکان ضد-DPI)؛ و اگر `>= 0.9 * syn_rtt_ms` باشد، پاسخ خودِ سرور خارجی است (عبور فوری به IP تمیز بعدی یا تونل بدون اتلاف وقت روی ۲۸ پریست).

---

### تسک `LN-25` ✅: کلید پساکوانتومی `X25519MLKEM768` در `CHROME_GROUPS` + جابه‌جایی ۲ بستهٔ اول `QUIC Initial` + فریب UDP کم-TTL بدون روت *(پیاده‌سازی شد در PR #30)*

- **منبع و ممیزی:** `docs/18` §۲ دام ۳ (historical/internal reference omitted from public package) (`FG-04` + `ND-04` اصلاح‌شده).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `core/aether/src/{tls.rs,quic.rs}` و `core/shroudly/src/{udpdpi.c,engine.c}`.
- **طراحی دقیق پیاده‌سازی:**
  1. افزودن `X25519MLKEM768` به `CHROME_GROUPS` در `core/aether/src/tls.rs:100` تا اثرانگشت با Chrome 2026 یکسان شده و پیام `ClientHello` به طور طبیعی به ۲ بستهٔ `QUIC Initial` شکسته شود.
  2. بدون فورک کردن `quiche`، گرفتن دو بستهٔ خروجی اول `conn.send()` در `quic.rs` و ارسال بستهٔ دوم ۱ میلی‌ثانیه پیش از بستهٔ اول روی سوکت UDP.
  3. فعال‌سازی ارسال ۱–۲ بستهٔ `Fake QUIC Initial` کم-TTL روی سوکت غیرروت `SOCK_DGRAM` در `quic.rs` و مسیر `SOCKS5 UDP Associate` شرادلی.

---

### تسک `LN-26` ✅: شکل‌دهندهٔ آنتروپی ۲۵۶ بایت اول در `noize.rs` علیه `QDPI` + مهاجرت امن پورت مبدأ در `quic.rs` *(پیاده‌سازی شد در PR #30)*

- **منبع و ممیزی:** `docs/18` §۲ دام ۴ (historical/internal reference omitted from public package) (`FG-05` + `FG-03` اصلاح‌شده).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `core/aether/src/{noize.rs,aethernoize.rs,quic.rs}`.
- **طراحی دقیق پیاده‌سازی:**
  1. جایگزینی بایت‌های تصادفی یکنواخت در ۲۵۶ بایت اول بسته‌های پیش‌هندشیک `noize.rs` با قالب‌های پروتکلی دارای نسبت بیت هفتم (`MSB`) کنترل‌شده (۱۲٪ تا ۲۸٪) علیه تابع ۴متغیرهٔ `Qosmos ixEngine / Geedge TSG`.
  2. فراخوانی دوره‌ای `do_migrate` در `quic.rs` برای صفر کردن سهمیهٔ ۴-تایی فایروال، **اکیداً مشروط به `conn.available_dcids() >= 2`** و همراه با بستن و آزادسازی سوکت‌های قدیمی ۵ ثانیه پس از تایید مسیر جدید.

---

### تسک `LN-27` ✅: مدارشکن طوفان اتصالات نیمه‌باز (`Half-Open Dial Rate Limiter`) + `GODEBUG=multipathtcp=0` + پخش بار بالای `24 MB/s` *(پیاده‌سازی شد در PR #30)*

- **منبع و ممیزی:** `docs/18` §۲ دام ۵ (historical/internal reference omitted from public package) (`FG-08` + `FG-07`).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های پیاده‌سازی‌شده:** `core/aether/src/{consts.rs,bridges.rs,tor.rs,psiphon.rs,socks.rs}`، `rust/arena-jni/src/lib.rs`، `core/geph5-relay/src/{session_loop.rs,route_dialer.rs}`، `core/shroudly/src/{platform.h,platform.c,engine.h,engine.c}`، `core/test/test_shroudly.c`، `VlessWsEngineSession.kt`، `VlessLn27PacingAndSpreadingTest.kt`، `ShroudlyEngineSession.kt` و `GephRelaySession.kt`.
- **خلاصهٔ پیاده‌سازی انجام‌شده:**
  1. تزریق thread-safe متغیر `GODEBUG=multipathtcp=0` (با حفظ سایر فلگ‌های `GODEBUG` از طریق `godebug_without_mptcp`) در پروسس `:vpn` (`arena-jni`)، زیرپروسه‌های `liblyrebird.so` و `libpsiphon.so` (`bridges.rs`، `tor.rs`، `psiphon.rs`) و لانچر `GephRelaySession.kt`.
  2. پیاده‌سازی مدارشکن و پیسر توکن‌باکت اتصالات نیمه‌باز خروجی (`~24.4 dials/sec` با فاصلهٔ `41ms`، جهش آنی ۸ توکنی بدون تأخیر، سقف ۲۴ اتصال نیمه‌باز هم‌زمان روی شبکهٔ موبایل و ۸/۱۲ روی `Wi-Fi Modem Guard`، و سقف صف طوفان `1,200ms` با معافیت کامل `loopback`) در هر ۴ لبهٔ خروجی: `core/aether/src/socks.rs`، هستهٔ C11 شرادلی (`plat_half_open_schedule` + شمارندهٔ تلمتری `half_open_throttled`)، `core/geph5-relay/src/session_loop.rs` و `VlessWsEngineSession.kt`.
  3. فعال‌سازی خودکار پخش بار چندمسیره (`50/50`) هنگام عبور نرخ ترافیک غلتان از `24 MiB/s` (با هیسترزیس بازگشت زیر `16 MiB/s`): در `VlessWsEngineSession.kt` روی دومین آی‌پی تمیز تاییدشده (`clean-backup-*` / Anycast تمیز با fallback آنی به مسیر اول در صورت خطا) و در `core/geph5-relay` با بیدارسازی پویا و چرخش سبد بریج (`resolve_for_slot`) روی دومین نشست `PicoMux` مستقل حتی زیر `Wi-Fi Modem Guard`.

---

### تسک `LN-28`: چرخش نرم و پیش‌دستانهٔ سوکت حامل (`Graceful Striped Carrier Rotation`)

- **منبع و ممیزی:** `docs/18` (historical/internal reference omitted from public package) (`ND-08`).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `VlessWsEngineSession.kt` و `core/aether/src/masque_h2.rs`.
- **طراحی دقیق پیاده‌سازی:** قرار دادن سوکت حامل در وضعیت `DRAINING` در ۷۵٪ آستانهٔ عمر/بایت یادگرفته‌شده و هدایت استریم‌های جدید به سوکت آمادهٔ `Warm Pool` بدون قطع استریم‌های در حال دانلود.

---

### تسک `LN-29`: مسابقهٔ موازی ۲۵۰ms بین خانوادهٔ پروتکل‌ها (`Cross-Transport Happy Eyeballs`) + خزانهٔ `TLS 1.3 PSK`

- **منبع و ممیزی:** `docs/18` (historical/internal reference omitted from public package) (`IDEA-05` + `IDEA-04`).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** `AutoPilotSupervisor.kt`، `core/aether/src/tls.rs` و `NetworkCacheStore.kt`.
- **طراحی دقیق پیاده‌سازی:** شروع هم‌زمان مسیر پشتیبان TCP تنها `250ms` پس از شروع مسیر UDP در `AutoPilot` (کاهش زمان اتصال در شبکه‌های مسدودکنندهٔ UDP به زیر ۱٫۵ ثانیه) و ذخیرهٔ رمزنگاری‌شدهٔ Session Ticketهای TLS 1.3 به تفکیک شبکه.

---

### تسک `LN-30`: راه‌انداز بدون بازخورد با کدهای فواره‌ای (`Luby Transform Fountain Codes`) در شرایط نیمه‌قطعی شدید

- **منبع و ممیزی:** `docs/18` (historical/internal reference omitted from public package) (`FG-09`).
- **نیاز به سرور شخصی و تنظیمات:** **صفر**.
- **فایل‌های هدف:** ماژول کمکی در `core/aether` / `CensorshipResistantFetcher.kt`.
- **طراحی دقیق پیاده‌سازی:** بازسازی پیام ۲ کیلوبایتی امضاشده با `Ed25519` (حاوی آخرین آی‌پی‌های تمیز و کلید ECH) از هر زیرمجموعهٔ ۲۰تایی از سمبل‌های ۱۰۰ بایتی بدون نیاز به ACK حتی در پکت‌لاس ۸۵ درصدی.

---

### تسک `LN-31`: موتور ضد-DPI تعبیه‌شدهٔ تمام‌عیار شرادلی درون سوکت VLESS (`Embedded Full-Arsenal Desync + Port-80 HTTP + Front SNI`)

- **منبع و سند معماری کامل:** `docs/26` §۲.۱ و §۳ (historical/internal reference omitted from public package).
- **نیاز به سرور شخصی و مدل کاربری:** **بدون نیاز به سرور جدید — ۱۰۰٪ انتخابی برای کاربر در پروفایل VLESS** (حفظ کامل حالت کلاسیک قبلی و توپولوژی `Shroudly → VLESS` در کنار گزینه‌های جدید `Embedded Shroudly Auto`، انتخاب هر یک از ۳۷ پریست یا `Custom DSL`، فیلد اختیاری `Front SNI` و حالت فورواردر محلی `SNI Spoof`).
- **فایل‌های هدف:** `core/shroudly/jni/shroudly_jni.c`، `ShroudlyNative.kt`، `VlessWsProtocol.kt`، `VlessWsEngineSession.kt`، `VlessTlsSupport.kt`، `ArenaModels.kt` و `ProfileEditorScreen.kt`.
- **طراحی دقیق پیاده‌سازی و قیود عدم تداخل:**
  1. **پل بدون حالت JNI روی `desync_send_first`:** فراخوانی مستقیم `proto_inspect` + `strategy_parse` / `strategy_preset` + `desync_send_first(fd, ...)` (به‌همراه اعمال `TCP_MAXSEG` پیش از `connect()` برای استراتژی‌های دارای `OP_MSS`) صرفاً روی اولین پرواز خروجی سوکت مستقیم VLESS و کنار رفتن کامل از بایت دوم هندشیک به بعد (حفظ سرعت مستقیم، استخر گرم و پخش بار دوکانالهٔ بالای `24 MiB/s`).
  2. **پوشش کامل هر ۴ لایهٔ پروتکلی شرادلی:** شامل تمام استراتژی‌های TLS (`tlsrec`, `hshdr`, `tlsminor`, `tlsver2`, `midsld`, `alpn`)، تمام استراتژی‌های کرنلی TCP و جعل SNI (`fake` با `vmsplice` + قالب واقعی `Conscrypt` گوشی + `Auto-TTL`، `disorder`, `oob`, `disoob`, `multioob`), تمام ۴ پریست اختصاصی `ECH` (`POS_ECH` با `decoy_ech_guard`)، و **تمام عملگرهای لایهٔ HTTP** (`http_case`, `domcase`, `rmspace`, `fake-http`) برای کانفیگ‌های VLESS غیر-TLS پورت ۸۰ (`security=none`).
  3. **تفکیک اختیاری `Front SNI` از `WS Host` و فورواردر محلی `127.0.0.1:PORT`:** امکان تعیین دامنهٔ پوششی هندشیک مجزا از هدر `Host` وب‌سوکت + پورت فورواردر شفاف محلی به سبک `SNI Spoof`.
  4. **قفل‌های عدم تداخل:** عدم دست‌زدن به `engine_main` / `g_arena_shroudly_busy`؛ غیرفعال‌سازی خودکار هنگام `shroudlyFrontPort > 0` (حذف خطر دوبار برش یا ارسال بستهٔ کم-TTL روی لوپ‌بک)؛ و رعایت گارد `BUG-2026-116` روی هدر `Early-Data`.

---

### تسک `LN-32`: چرخش هوشمند آی‌پی تمیز با انقضای ۱۰ دقیقه‌ای (`ExpiringEndpointSet`) + `--site-hint` + آمار تکنیک برنده در `Flight-Recorder`

- **منبع و سند معماری کامل:** `docs/26` §۲.۲ و §۳ (historical/internal reference omitted from public package) (گلچین مهندسی `PR #32`).
- **نیاز به سرور شخصی و تنظیمات:** **صفر** (کاملاً خودکار).
- **فایل‌های هدف:** `core/shroudly/src/{engine.h,engine.c,main.c}`، `ShroudlyEngineSession.kt`، `ArenaVpnService.kt` و `ArenaDiagnostics.kt`.
- **طراحی دقیق پیاده‌سازی و قیود عدم تداخل:**
  1. جایگزینی `sessionAvoidEndpoints` با `ExpiringEndpointSet` ده دقیقه‌ای (`10 min TTL`) تا آی‌پی‌های تمیز در نوسانات موقت شبکهٔ موبایل برای همیشه نسوزند + کال‌بک `onEndpointBlocked(address, port)` برای چرخش نرم آی‌پی تمیز بدون قطع `tun0`.
  2. افزودن فلگ `--site-hint <domain>` در `engine.c` (صرفاً فعال در حالت پل تک‌سرورهٔ `Shroudly → VLESS` و خالی در `Shroudly Direct` / `HYBRID_SMART` برای صفر تداخل) تا تکنیک ضد-DPI کشف‌شده به آی‌پی‌های تمیز بعدی همان پروفایل به ارث برسد.
  3. افزودن بخش آماری `[Active DPI technique]` (`technique_bypasses=...` + ۳۰ خط آخر رویدادهای سانسورزدایی‌شدهٔ DPI) به گزارش `Flight-Recorder v2`.

---

### تسک `LN-33`: بستهٔ سخت‌سازی هم‌زمانی ARM64 در UDP و سقف کش `Geph5`، نشانگر `[STAGE]` آتر و رمزنگاری `StoreCipher`

- **منبع و سند معماری کامل:** `docs/26` §۲.۳ و §۳ (historical/internal reference omitted from public package) (گلچین مهندسی `PR #22`).
- **نیاز به سرور شخصی و تنظیمات:** **صفر** (کاملاً خودکار).
- **فایل‌های هدف:** `GephRelaySession.kt`، `ArenaVpnService.kt`، `StoreCipher.kt` *(ثبت هم‌زمان در `canonicalMainKt` در `app/build.gradle.kts`)*، `ArenaRepository.kt`، `ProfileEditorScreen.kt`، `core/aether/src/*` و `rust/arena-jni/src/lib.rs`.
- **طراحی دقیق پیاده‌سازی و قیود عدم تداخل:**
  1. تبدیل `clientUdpAddr` در `GephRelaySession.kt:841` به `AtomicReference<InetSocketAddress?>` (رفع باگ دیده‌نشدن حافظه روی ARM64) + پرچم `socksReplySent` برای حذف بایت خطای اضافهٔ `0x04` هنگام بسته شدن سوکت.
  2. اعمال حذف قدیمی‌ترین رکوردها تا سقف `480` در `dohCache` (`GephRelaySession.kt:1167`) + گارد جلوگیری از اجرای بی‌مصرف رلهٔ Geph هنگام فعال بودن `Tor/Psiphon Reverse` + نشان چسبان `WARP` در Zero Trust.
  3. انتشار نشانگر استاندارد `[STAGE] <token>` از هستهٔ Rust آتر به `arena-jni` با حفظ تطبیق رشته‌های قدیمی به‌عنوان پشتیبان.
  4. رمزنگاری شفاف فایل `arena_store_v1.json` و `.bak` با کلید سخت‌افزاری `AndroidKeyStore AES-256-GCM` (`ARENA-ENC1:`) مشترک بین دو پروسهٔ `main` و `:vpn`، با ارتقای بی‌صدای فایل‌های قدیمی و fallback امن به متن ساده در صورت خطای Keystore کاستوم‌رام‌ها + ماسک فیلدهای توکن و احراز هویت زمان-ثابت پورت HTTP محلی هنگام خاموش بودن `LAN Share`.




