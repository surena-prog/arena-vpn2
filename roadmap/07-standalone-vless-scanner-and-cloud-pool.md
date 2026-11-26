# ۰۷ — معماری موتور مستقل VLESS-WS، زنجیره‌سازی ۶-گانه، اسکنر آی‌پی تمیز، استخر ابری خودبروزرسان و پینگ واقعی (`VL-01` تا `VL-05`)

> **وضعیت: تکمیل، سخت‌سازی، تاییدشده روی دستگاه واقعی + تجزیه ماژولار ۵۹۴۴→۳۹۰۶ خط (`✅ انجام شد` — `pre-public development build` با Wave 6-7، `1→22` فایل در `vless/`، `r50→r91` به‌روز شد)**

این سند معماری کامل سومین موتور اصلی **Arena** یعنی **`CoreEngineMode.VLESS_ENGINE`** (بدون هیچ‌گونه وابستگی به هسته‌های سنگین `Xray-core` یا `v2ray-core` و با تقریباً **صفر مگابایت** افزایش حجم باینری)، ۶ توپولوژی مسیریابی و زنجیره‌سازی با `Aether` و `Shroudly`، اسکنر دوحالته آی‌پی تمیز (`VlessCleanIpScanner`)، استخر ابری خودبروزرسان ۶ ساعته `ProxyIP` همراه با بازگشت خودکار به استخر داخلی، و موتور پینگ واقعی **`1-RTT Keep-Alive`** هم‌تراز با Speedtest را مستند می‌کند.

---

## فاز ۱: موتور مستقل و فوق‌سبک `VLESS v0 + WebSocket` (`VL-01` — ✅ انجام شد)

1. **پیاده‌سازی بومی بدون Xray (`VlessWsProtocol.kt`، `VlessWsEngineSession.kt`، `shroudly_jni.c`)**:
   - پشتیبانی کامل از لینک‌های استاندارد `vless://` (`type=ws`، `security=tls` یا `none`، `sni`، `host`، `path`، پشتیبانی از پسوندهای `?ed=`، `alpn`، `fp` و `allowInsecure`).
   - پیاده‌سازی پروتکل باینری `VLESS v0` برای جریان‌های **TCP (`CMD_TCP = 0x01`)**، بسته‌های **UDP (`CMD_UDP = 0x02`)** (شامل `SOCKS5 UDP ASSOCIATE` و رله محلی `DNS-over-VLESS` روی پورت UDP) و مبدل فریم‌های `RFC 6455 WebSocket` با شتاب‌دهنده ۶۴ بیتی C11 (`ShroudlyNative.wsXorMask` / `nativeWsXorMask`).
2. **ضد-مسمومیت DNS و برش بدون روت `ClientHello` حتی در حالت `Direct` خالص**:
   - **رزولور ضد-فیلتر داخلی (`resolveCleanHostIp`)**: استعلام دامنه سرور از طریق **DoH رمزنگاری‌شده (`RFC 8484`)** روی `1.1.1.1`، `8.8.8.8` و `9.9.9.9` همراه با فیلتر کردن آی‌پی‌های مسموم (`10.10.34.*`، رنج‌های خصوصی و لوپ‌بک).
   - **سوکت برش‌دهنده SNI (`ClientHelloSplitSocket`)**: شکستن اولین رکورد هندشیک TLS (`0x16 0x03 ...`) دقیقاً از وسط نام دامنه `SNI` به **۲ رکورد قانونی RFC 8446** روی شبکه بدون مصرف هیچ File Descriptor اضافی و با پیاده‌سازی کامل تمام ۱۸ متد تنظیمی `java.net.Socket` برای سازگاری ۱۰۰٪ با `ConscryptEngineSocket` اندروید.

---

## فاز ۲: سیستم چندپروفایلی و ۶ توپولوژی کامل اتصال + جداسازی کانال ریلیز (`VL-02` — ✅ انجام شد)

1. **مدیریت چندگانه پروفایل‌های VLESS (`SavedVlessProfile` در `ArenaModels.kt`)**:
   - امکان افزودن، نام‌گذاری، ویرایش، انتخاب سریع و حذف نامحدود کانفیگ‌های `vless://` از کارت اختصاصی صفحه اصلی (`OrbitalHomeScreen`).
   - نگهداری **دو آی‌پی تمیز مستقل** برای هر پروفایل:
     - `cleanEndpoint` + `cleanRttMs`: مخصوص اتصال مستقیم از اینترنت اپراتور (`Direct`).
     - `tunnelCleanEndpoint` + `tunnelCleanRttMs`: مخصوص اتصال از دل تونل پیش‌نیاز (`Aether` یا `Shroudly`)، تا تعویض حالت هرگز بهترین آی‌پی حالت دیگر را پاک نکند.
2. **پوشش کامل هر ۶ حالت مسیریابی (`VlessConnectionMode`)**:
   - **`DIRECT` (`مستقیم VLESS`)**: `App/TUN -> VLESS-WS -> Internet` (کمترین پینگ، همراه با DoH داخلی و برش رکورد TLS).
   - **`AETHER_TO_VLESS` (`ابتدا Aether ← سپس VLESS`)**: عبور اتصال VLESS از دل تونل رمزنگاری‌شده Aether (مناسب مواقعی که پورت‌ها یا CDNهای VLESS روی اپراتور مسدود یا به شدت کند شده‌اند، با حفظ آی‌پی ثابت سرور VLESS در خروجی نهایی).
   - **`SHROUDLY_TO_VLESS` (`ابتدا Shroudly ← سپس VLESS`)**: اعمال تکنیک‌های پیشرفته C11 شرادلی (`Fake-SNI`، `Multi-TLSRec`، `DisOOB`) روی هندشیک بیرونی VLESS بدون افزودن پینگ سرور واسط.
   - **`SHROUDLY_AETHER_VLESS` (`Shroudly ← Aether ← VLESS`)**: زنجیره سه‌لایه برای عبور از شدیدترین اختلالات DPI و محدودیت پروتکلی.
   - **`VLESS_TO_AETHER` (`ابتدا VLESS ← سپس Aether`)**: استفاده از سرور VLESS به عنوان سکوی پرتاب به سمت خروجی تمیز WARP / Psiphon / Tor (`upstreamProxy`) برای باز کردن سایت‌های حساس به آی‌پی دیتاسنتر.
   - **`SHROUDLY_VLESS_AETHER` (`Shroudly ← VLESS ← Aether`)**: سپر سه‌مرحله‌ای کامل ضد-DPI در ورود و آی‌پی WARP/Aether در خروج.
3. **جداسازی کانال انتشار آزمایشی و پایدار (`.github/workflows/android-apk.yml`)**:
   - کامیت‌های شاخه‌های توسعه (`arena/**`) به طور خودکار روی ریلیز آزمایشی **`arena-vless-lab`** منتشر می‌شوند و تنها پس از تایید نهایی و Merge در `main`، کانال رسمی **`arena-latest`** بروزرسانی می‌شود.

---

## فاز ۳: اسکنر دوحالته آی‌پی تمیز و چندپورت CDN (`VL-03` — ✅ انجام شد)

کلاس **`VlessCleanIpScanner.kt`** امکان یافتن سریع‌ترین آی‌پی تمیز واقعی را با تست کامل هندشیک **TCP + TLS SNI + WebSocket `101` + پاسخ واقعی جریان `VLESS v0`** فراهم می‌کند:

1. **اسکن هوشمند در هر دو بستر (`Dual-Context Scanning`)**:
   - در حالت‌های مستقیم (`!hasPreVlessTunnel`): اسکن مستقیم روی اینترنت فیزیکی گوشی با محافظت `VpnService.protect(sock)`.
   - در حالت‌های دارای تونل پیش‌نیاز (`hasPreVlessTunnel == true`): هدایت خودکار اسکن از داخل پورت محلی SOCKS5 تونل اول (`activePreVlessUpstreamPort`) تا دقیقاً سریع‌ترین لبهٔ CDN نسبت به خروجی همان تونل پیدا شود!
2. **آپشن‌های کامل تنظیمی کاربر در `GlobalSettings` و پنل اسکنر**:
   - **سیاست اسکن (`VlessScanPolicy`)**: `AUTO_ON_FAIL` (اتصال سریع و اسکن خودکار فقط در صورت خطا)، `ALWAYS_FAST` (اسکن سریع پیش از اتصال) و `MANUAL_ONLY` (فقط دستی).
   - **انتخاب استخر CDN (`VlessCleanPoolScope`)**: `AUTO_BEST`، `CLOUDFLARE`، `FASTLY`، `GCORE`، `CLOUDFRONT` و `CUSTOM_ONLY`.
   - **اسکن چندپورت (`vlessScanMultiPort`)**: تست هم‌زمان پورت‌های استاندارد TLS کلودفلر (`443`, `2053`, `2083`, `2087`, `2096`, `8443`).
   - **ورودی رنج و آی‌پی سفارشی (`vlessCustomCleanIps`)**: پشتیبانی از تک‌آی‌پی، رنج‌های `CIDR` (مانند `104.18.22.0/24:2053`) و دامنه‌های تمیز.

---

## فاز ۴: استخر ابری خودبروزرسان ۶ ساعته `ProxyIP` و بازگشت خودکار به استخر داخلی (`VL-04` — ✅ انجام شد)

1. **همگام‌سازی خودکار و دستی با مخزن `xgonce/Cloudflare_IP` (`vless_clean_pool_v1.json`)**:
   - دریافت خودکار هر ۶ ساعت (`FEED_AUTO_SYNC_INTERVAL_MS`) + دکمه بروزرسانی آنی دستی (`ACTION_SYNC_VLESS_POOL`) در صفحه اصلی، با قابلیت دانلود هم از داخل تونل فعال SOCKS5 (در صورت فیلتر بودن GitHub روی اپراتور) و هم مستقیم با DoH ضد-مسمومیت.
   - پارس ستون‌های سرعت، کشور و دیتاسنتر (`FRA`, `AMS`, `ARN`, `LHR`, `CDG`, `WAW`, ...)، تنوع‌بخشی هوشمند (حداکثر ۲ آی‌پی از هر رنج `/24` و اولویت‌دهی به دیتاسنتر هم‌مسیر `preferredColo`) و ذخیره اتمیک تا ۱۶۰ سرور برتر داخل حافظه داخلی برنامه (`filesDir/vless_clean_pool_v1.json`) تا استخر داخلی همیشه با آخرین آی‌پی‌های سالم بروز بماند.
2. **نگهبان امنیتی سخت‌گیرانه TLS (`canUseProxyIpEntries`)**:
   - از آنجا که `ProxyIP`ها رله‌های فوروارد TCP شخص ثالث به سمت کلودفلر هستند، اسکنر آن‌ها را **منحصراً زمانی فعال می‌کند که `config.useTls && !config.allowInsecure` برقرار باشد** (اعتبارسنجی کامل گواهی X.509 و `SNI`)؛ روی کانفیگ‌های غیرامن (`security=none` یا `allowInsecure=1`) هرگز از `ProxyIP` استفاده نمی‌شود.
3. **مکانیزم بازگشت خودکار دو مرحله‌ای به استخر داخلی (`Two-Wave Internal Pool Fallback`)**:
   - **در صورت عدم دسترسی به فید ابری**: اسکنر بدون هیچ خطایی از آخرین کش ذخیره‌شده در دیسک (`vless_clean_pool_v1.json`) یا مستقیماً از رنج‌های Anycast داخلی استفاده می‌کند.
   - **در صورت از کار افتادن یا مسدود بودن آی‌پی‌های ابری روی اپراتور**: اگر موج اول اسکن (ترکیب استخر ابری و داخلی) به هیچ پاسخ زنده‌ای نرسد (`hits.isEmpty()`)، اسکنر **به‌طور کاملاً خودکار موج دوم (`internalOnlyFallbackWave = true`)** را صرفاً روی استخر Anycast داخلی (`Cloudflare / Fastly / GCore / CloudFront`) اجرا می‌کند تا کاربر هرگز بدون آی‌پی تمیز نماند.

---

## فاز ۵: سخت‌سازی کامل ضدکرش در اندروید ۱۲ تا ۱۵ و پینگ واقعی `1-RTT Keep-Alive` (`VL-05` — ✅ انجام شد)

## فاز ۶: تجزیه ماژولار موتور VLESS — از God Object به ۲۲ فایل تخصصی (`Wave 6-7` — ✅ انجام شد `pre-public development build`)

> **این بخش شکاف اصلی مستند↔کد که کاربر اشاره کرد را پر می‌کند:** `VlessWsEngineSession.kt` که روز اول ۵۹۴۴ خط God Object بود، در PR #3 و #4 به **۷ موتور تخصصی** شکسته شد — `VlessWarmDialer` (warm TLS ladder)، `VlessUdpRelay`/`VlessSocksCodec`، `VlessRelayEngine` (relayTcpToVless)، `VlessListenerEngine` (bindLocalListener) و ... + `VlessCandidateManager`/`StreamPool`/`WarmPool` — **۳۹۰۶ خط (-۳۴%)** با ۱:۱ تست‌های `VlessFuzzTest 2100` و `preflight 13/13`. در `main` اکنون **۲۲ فایل Kotlin در `vless/`** (به‌جای ۳ فایل توصیف‌شده در نقشه قدیمی) فعال است؛ نگاشت کامل در `docs/09-vless-engine-clean-scanner-and-cloud-pool.md` به‌روز شد.

1. **حذف کامل عوامل کرش در بیلد Release (`proguard-rules.pro`، `ArenaApplication.kt`، `ArenaIpc.kt`، `ArenaViewModel.kt`، `VlessWsEngineSession.kt`)**:
   - افزودن قوانین کامل R8 Full Mode برای حفظ تمام کلاس‌های `@Serializable`، سازنده‌های مصنوعی `$$serializer` / `$childSerializers`، امضاهای جنریک و متدهای `enum` در Kotlin 2.0 + محافظت کامل `saveStore` و `saveRuntime`.
   - تغییر سایز استک تردهای کاری و اسکنر از `256 KB` به مقدار پیش‌فرض سیستم‌عامل (`0L` معادل ~۱ مگابایت فضای مجازی در اندروید ۶۴ بیتی) برای حذف کامل کرش سطح Native (`SIGSEGV`) در BoringSSL هنگام بررسی زنجیره گواهی TLS.
   - افزودن `CoroutineExceptionHandler` سراسری در UI و `:vpn`، لایه محافظ `startForegroundVpnSafely` در برابر محدودیت‌های Foreground Service اندروید ۱۲–۱۵، ایمن‌سازی ویجت‌ها و ثبت‌کننده هوشمند `CrashGuard` در `ArenaApplication`.
2. **یکپارچه‌سازی پینگ واقعی `1-RTT Keep-Alive` هم‌تراز با Speedtest در کل برنامه (`ArenaVpnService.kt` و `TunnelLeakSelfTester.kt`)**:
   - پیاده‌سازی `executeKeepAliveTraceProbe` و پارسر دقیق `HTTP/1.1` (`Content-Length` و `Transfer-Encoding: chunked`): درخواست اول مسیر تونل و نشست TLS را گرم کرده و آی‌پی/کشور/دیتاسنتر را استخراج می‌کند و بلافاصله روی **همان سوکت باز و گرم**، زمان دقیق ارسال درخواست تا دریافت **اولین بایت پاسخ (`1 × RTT` واقعی)** را اندازه می‌گیرد.
   - تثبیت پینگ واقعی در `latestWarmProbeRttMs` برای هر سه موتور (**`Aether`**، **`VLESS`** و **`Shroudly`**) تا حلقه تله‌متری ۱ ثانیه‌ای آن را با زمان هندشیک سرد اولیه بازنویسی نکند.
   - جداسازی زمان ارتقای سرد WebSocket (`wsUpgradeMs`) از پینگ واقعی جریان (`streamRttMs`) در اسکنر VLESS.
   - افزودن **`tunnelPingMs`** به `LeakTestReport` و نمایش پینگ گرم واقعی تونل در کارت **تشخیص نشت‌ها** (`OrbitalHomeScreen`، `GlobalNetworkScreen` و اعلان تست نشت) به جای زمان کل اجرای موازی تست‌ها (`elapsedMs`)، همراه با ۳ برابر سریع‌تر شدن خودِ تست نشت.
