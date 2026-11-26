# ۱۰ — معماری یکپارچه‌سازی مسیر اضطراری `Geph5` در `Aether` و ارتقای `0-RTT` و ضد-اثرانگشت موتور `VLESS-WS` (`GP-01` تا `GP-03`)

> **وضعیت: تمام فازهای اجرایی (`GP-01`، `GP-02`، `GP-03`، `GP-03.1` و `GP-03.2`) پیاده‌سازی، ممیزی و تایید CI شدند (`✅ تکمیل شد` — a pre-public development build, `899c44c`)**
> **تاریخ تدوین نقشه راه:** `2026-11-03` (`۱۲ آبان ۱۴۰۵`)
> **منبع ممیزی فنی:** بررسی خط‌به‌خط سورس `geph-official/geph5` (`v0.5.0`، شاخه `master`) و تطبیق کامل با معماری نسخه پایدار a pre-public Arena development build

این سند نقشه راه کامل مهندسی، جزئیات فایل‌به‌فایل و برنامه عملیاتی ساخت دو ارتقای مکمل در **Arena** را مشخص می‌کند:

1. **رویکرد ۲ (فاز اول اجرا — `GP-01`)**: استخراج بهترین تکنیک‌های ضد-تشخیص و کاهش تأخیر از کریت‌های `sillad-conntest`، `sillad-sosistab3` (`ObfsParams`)، `fronted_http` و `priority_race` در پروژه Geph5 و پیاده‌سازی بومی آن‌ها داخل موتور پرسرعت **`VLESS + WS`** خودمان (`VlessWsProtocol.kt` و `VlessWsEngineSession.kt`) — **با حفظ سازگاری ۱۰۰٪ با تمام سرورهای استاندارد `Xray-core` و ورکرهای کلودفلر فعلی کاربران (بدون نیاز به هیچ تغییری در سمت سرور).**
2. **رویکرد ۱ (فازهای دوم و سوم اجرا — `GP-02` و `GP-03`)**: افزودن شبکه رسمی ضدسانسور **`Geph5`** (شامل حالت **رایگان بدون کپچا با اثبات کار `MelPoW` و امضای کور `mizaru2`** + پشتیبانی اختیاری از اکانت **`Plus`** و سرورهای شخصی **`Direct Exit`**) به عنوان یک رله نیتیو کاملاً ایزوله (`libgeph5.so`) در خانواده **`Aether`** هم‌ردیف با `Psiphon` و `Tor`، همراه با قابلیت زنجیره شدن (`Tunnel Chaining`) کامل با **`Shroudly C11`**، **`VLESS + WS`** و **`WARP / MASQUE / Gool`**.

---

## ۱. منطق استراتژیک و قوانین طلایی معماری (حفظ ۱۰۰٪ پایداری فعلی)

### ۱.۱. چرا این دو رویکرد دقیقاً مکمل طلایی سه‌ضلعی فعلی Arena هستند؟

| موتور فعلی در Arena | نقطه قوت اصلی | خلأ استراتژیک در شرایط فیلترینگ شدید | نحوه پوشش توسط `GP-01` تا `GP-03` |
| :--- | :--- | :--- | :--- |
| **`Shroudly Direct` (`C11`)** | پینگ بومی، صفر سرور، عبور از DPI سطح TLS/UDP | روی سرویس‌های تحریمی یا مقصدهای `IP-Blocked` نیاز به تانل خروجی دارد | زنجیره‌سازی مستقیم **`Shroudly ➔ Geph5`** (`ShroudlyChainMode.GEPH` و `CHAIN_GEPH`) برای شکستن هم‌زمان فیلتر SNI و تحریم IP بدون وابستگی به کلودفلر |
| **`Aether` (`WARP/MASQUE` + `Psiphon` + `Tor`)** | رایگان، بدون نیاز به سرور شخصی | در اختلال‌های سراسری روی رنج‌های Cloudflare، گاهی `Tor` روی دیتای موبایل در Bootstrap می‌ماند و `Psiphon` روی برخی خطوط محدود می‌شود | افزودن **`Geph5`** با ۴ مسیر Domain Fronting کاملاً متفاوت (`AWS Lambda`، `Bunny CDN`، `CDN77`، `Gcore`) و استخر بریج‌های اختصاصی ایران (`country == "IR"`) |
| **`VLESS + WS` بومی** | بالاترین سرعت دانلود/آپلود و استریم | تأخیر هندشیک اولیه `TCP + TLS + WS 101` به ازای هر جریان جدید + اندازه قابل پیش‌بینی هدر ارتقا و فریم اول؛ و از کار افتادن در صورت مسدود شدن هم‌زمان IP سرور و Cloudflare | **`GP-01`** تأخیر شروع جریان را با استخر گرم به ~`0ms` می‌رساند و اثرانگشت سایز پکت را حذف می‌کند؛ **`GP-03`** مسیر نجات **`Geph5 ➔ VLESS`** را اضافه می‌کند |

### ۱.۲. سازگاری حقوقی و مجوز متن‌باز (`License Compatibility`)
بر اساس ممیزی دقیق فایل‌های `Cargo.toml` مخزن `geph-official/geph5`:
- کتابخانه‌های پروتکلی (`sillad`، `sillad-sosistab3`، `sillad-meeklike`، `sillad-conntest`، `picomux`، `mizaru2`، `nanorpc-sillad`، `geph5-broker-protocol`) دارای مجوز **`ISC`** هستند.
- کدهای کلاینت (`geph5-client`) دارای مجوز **`MPL-2.0`** هستند.
- هر دو مجوز `ISC` و `MPL-2.0` به طور کامل و ۱۰۰٪ با مجوز **`AGPL-3.0`** پروژه Arena سازگارند. متون مجوز آن‌ها در `core/license-texts/` مستند خواهد شد.

### ۱.۳. رعایت بی‌کم‌وکاست تمام ۷ قانون طلایی پروژه (`Golden Invariants`)
1. **دست‌نخورده ماندن ۱۰۰٪ هسته `core/aether/` و `libarena_jni.so`**: سورس `patterniha/Aether v2.4.0` (`d58f9d568083129ce2c767c85054021eb3ee6a38`) و قفل `boring = "=5.3.0"` در `rust/arena-jni` حتی یک خط هم تغییر نمی‌کنند. رله `Geph5` در یک فضای کاری Cargo کاملاً جداگانه (`core/geph5-relay/`) با `rustls` خالص کامپایل شده و به صورت باینری اجرایی مستقل **`libgeph5.so`** بسته‌بندی می‌شود.
2. **اجرای انحصاری در پردازش `:vpn`**: اجرای `libgeph5.so` و استخر گرم VLESS منحصراً در پردازش پس‌زمینه `ArenaVpnService` (`:vpn`) انجام می‌شود و پردازش UI کاملاً سبک و ۶۰/۱۲۰ فریم باقی می‌ماند.
3. **قانون طلایی `fdsan` اندروید ۱۲–۱۵ در زمان قطع اتصال**: در تمام مسیرهای جدید (شامل `GEPH_ONLY` و زنجیره‌های ترکیبی)، همواره ابتدا `tProxy.TProxyStopService()` اجرا می‌شود، سپس رله‌های محلی (`GephRelaySession` / `VlessWsEngineSession` / `ShroudlyEngineSession`) بسته می‌شوند و در آخرین مرحله `tunPfd.close()` فراخوانی می‌گردد.
4. **رعایت سیاست `SELinux W^X` اندروید ۱۰ تا ۱۶**: باینری `libgeph5.so` با ترازبندی صفحه ۱۶ کیلوبایتی (`max-page-size=16384`) داخل `app/src/main/jniLibs/<abi>/libgeph5.so` قرار می‌گیرد تا توسط سیستم‌عامل با مجوز اجرایی `0755` (`apk_data_file`) در `applicationInfo.nativeLibraryDir` استخراج شود.
5. **حذف کامل حلقه روتینگ (`Zero-Root Loop-Free Routing`)**: از آنجا که `ArenaVpnService` در هر دو حالت `DisallowApps` و `AllowOnlyApps` همیشه پکیج `com.arena.vpn` را خارج از رابط `tun0` نگه می‌دارد، پردازش فرزند `libgeph5.so` (که هم‌UID با اپلیکیشن است) به صورت کرنلی مستقیم از شبکه فیزیکی خارج می‌شود و هرگز داخل `tun0` حلقه نمی‌زند.
6. **حفظ زبان طراحی آرام `Obsidian Halo v2.1`**: هدر مینیمال، دکمه اتصال انیمیشنی `ObsidianHaloCore` بدون متن داخلی، کارت شیشه‌ای یکپارچه زیر دکمه (`Model 1`)، ۳ موتور اصلی در شیت انتخاب سریع (`Aether` | `Shroudly` | `VLESS`) و عدم تزریق کاراکترهای کنترلی یونیکد در `summaryBadge()` یا `effectiveGatewayDisplay()` کاملاً حفظ می‌شوند.
7. **ثبت الزامی تمام فایل‌های `.kt` جدید در `app/build.gradle.kts`**: تمام فایل‌های کاتلین جدید در لیست‌های نگهبان `canonicalMainKt` و `canonicalTestKt` ثبت می‌شوند.

---

## ۲. معماری جایگاه `Geph5` در بخش `Aether` و ماتریس کامل زنجیره‌سازی (`Tunnel Chaining`)

### ۲.۱. چرا `Geph5` دقیقاً در خانواده `Aether` کنار `Tor` و `Psiphon` قرار می‌گیرد؟
- در مدل ذهنی کاربران Arena، بخش **`Aether`** مرکز «شبکه‌های آماده و بدون نیاز به سرور شخصی» (`MASQUE H3/H2`، `WireGuard`، `Gool`، `MiM`، `Psiphon`، `Tor` و اکنون **`Geph5`**) و بخش **`VLESS`** مرکز «سرورهای شخصی و اشتراکی `vless://`» است.
- قرار دادن `Geph5` به عنوان `AetherProtocol.GEPH_ONLY` (به همراه `GephChainMode` برای زنجیره با WARP/MASQUE) باعث می‌شود بدون افزودن تب یا شلوغی اضافه به صفحه اصلی، شبکه Geph5 به صورت بومی با **پروفایل‌ها (`aether://`)**، **ویجت‌های صفحه اصلی**، **کاشی تنظیمات سریع (`QS Tile`)**، **تستر نشت (`TunnelLeakSelfTester`)**، **`Split Tunneling`**، **`AdBlock`** و **عبور مستقیم سایت‌های `.ir`** یکپارچه شود.

### ۲.۲. نقشه پورت‌های محلی (`Loopback Port Topology`)
برای جلوگیری از هرگونه تداخل پورت در زنجیره‌های چندلایه، پورت پیش‌فرض اختصاصی Geph5 در کنار پورت‌های فعلی تعریف می‌شود:
- `1819`: پورت اصلی `SOCKS5` خروجی `Aether` (`settings.socksPort`)
- `1820`: پورت `HTTP Proxy` اختیاری (`settings.httpProxyPort`)
- `1822`: پورت داخلی رله `Tor` (`settings.torBindPort`)
- `1823`: پورت داخلی رله `Psiphon` (`settings.psiphonBindPort`)
- **`1824` (جدید)**: پورت داخلی رله `Geph5` (`settings.gephBindPort`) — ثبت‌شده در `ShroudlyChainPlanner.reservedPortsFor(settings)` تا تخصیص‌دهنده پورت‌های پویا هرگز با آن برخورد نکند.

### ۲.۳. ماتریس کامل ۸ توپولوژی اتصال و زنجیره‌سازی `Geph5` با سایر موتورهای Arena

| ردیف | نام توپولوژی در Arena | مسیر دقیق حرکت بسته‌ها در `:vpn` | کاربرد عملیاتی در شرایط فیلترینگ ایران | وضعیت سرعت خروجی |
| :---: | :--- | :--- | :--- | :--- |
| **۱** | **`Aether: Geph5 Only`** (`AetherProtocol.GEPH_ONLY`) | `tun0` ➔ `hev-socks5-tunnel` ➔ `GephRelaySession` (`libgeph5.so` + DoH محلی روی TCP:443) ➔ بریج‌های `IR` (`PlainTls`/`Meeklike` + `Sosistab3`) ➔ اینترنت آزاد | اینترنت اضطراری رایگان و بدون نیاز به سرور شخصی زمانی که هم رنج‌های Cloudflare/WARP و هم Psiphon/Tor دچار اختلال شدید هستند | رایگان: ~`1.5 Mbps` / اکانت `Plus` یا `Direct`: تمام‌سرعت |
| **۲** | **`Shroudly ➔ Geph5`** (`ShroudlyChainMode.GEPH` یا `useShroudlyFrontEnd = true`) | `tun0` ➔ `GephRelaySession` (`--upstream-socks5 127.0.0.1:<shroudlyPort>`) ➔ هسته C11 `Shroudly` (`Fake-SNI` / `Multi-TLSRec` / `DisOOB`) ➔ بروکر و بریج‌های Geph5 | اگر اپراتور SNI دامنه‌های CDN بروکر (`bunny`/`cdn77`/`gcore`) یا TLS بریج‌های Geph5 را مسدود کند، سپر ضد-DPI شرادلی هندشیک بیرونی را عبور می‌دهد | بدون افت سرعت اضافه نسبت به حالت ۱ |
| **۳** | **`Geph5 ➔ VLESS + WS`** (`AETHER_TO_VLESS` با `VlessAetherHop.GEPH_AUTO` یا پروفایل فعال Geph) | `tun0` ➔ `VlessWsEngineSession` ➔ پورت SOCKS5 رله `Geph5` (`1824`) ➔ سرور شخصی `VLESS` ➔ اینترنت با IP سرور خودتان | **پل نجات سرورهای شخصی در وضعیت نیمه‌وایت‌لیست:** وقتی IP سرور VLESS و کلودفلر مستقیم بسته شده، ترافیک از دل Geph5 به سرور VLESS شما می‌رسد | در حالت رایگان محدود به گلوگاه لایه اول (~`1.5 Mbps`)؛ در `Plus` تمام‌سرعت |
| **۴** | **`Shroudly ➔ Geph5 ➔ VLESS`** (`SHROUDLY_AETHER_VLESS` با هاپ Geph5) | `tun0` ➔ `VLESS` ➔ `Geph5` ➔ `Shroudly C11` ➔ اینترنت | زنجیره سه‌لایه حداکثری برای عبور از شدیدترین فیلترینگ ترکیبی SNI + مسدودیت IP سرور شخصی | مشابه ردیف ۳ |
| **۵** | **`VLESS + WS ➔ Geph5`** (`VLESS_TO_AETHER` با پروفایل فعال Geph5) | `tun0` ➔ `GephRelaySession` (`--upstream-socks5 127.0.0.1:<vlessFrontPort>`) ➔ سرور شخصی `VLESS` ➔ خروجی ناشناس `Geph5` | **حریم خصوصی دوپله‌ای (`Anonymous Double-VPN`):** سرور VLESS مقصد شما را نمی‌بیند و سرور خروج Geph5 با امضای کور `mizaru2` هویت شما را نمی‌شناسد | رایگان: ~`1.5 Mbps` / `Plus`: تمام‌سرعت |
| **۶** | **`Geph5 ➔ WARP / MASQUE`** (`GephChainMode.REVERSE_OUTSIDE_TUNNEL`) | `tun0` ➔ `Aether Core` (`MASQUE H2` / `Gool H2` با `--upstream socks5://127.0.0.1:1824`) ➔ `GephRelaySession` ➔ خروجی تمیز WARP | باز کردن قفل اتصال به WARP روی خطوطی که تمام پورت‌ها و اندپوینت‌های مستقیم WARP مسدود شده‌اند، با دریافت IP تمیز کلودفلر در خروج | در حالت رایگان محدود به ~`1.5 Mbps` |
| **۷** | **`WARP / MASQUE ➔ Geph5`** (`GephChainMode.CHAIN_INSIDE_TUNNEL`) | `tun0` (`tunTargetPort = 1824`) ➔ `GephRelaySession` (`--upstream-socks5 127.0.0.1:1819`) ➔ تونل `Aether WARP` ➔ خروجی اروپایی/کانادایی Geph5 | تغییر کشور خروجی از IP نزدیک WARP به یکی از ۵ کشور اروپایی/آمریکای شمالی Geph (`DE`, `NL`, `FR`, `PL`, `CA`) بدون سرور شخصی | رایگان: ~`1.5 Mbps` / `Plus`: تمام‌سرعت |
| **۸** | **`Auto-Pilot` & `IP-Block Fallback`** (`ShroudlyFallbackAction.CHAIN_GEPH`) | سوییچ خودکار بدون دخالت دست | اگر `Shroudly Direct` با مسدودیت IP مقصد مواجه شود یا در `AutoPilotSupervisor` پله‌های `WARP` و `Psiphon` شکست بخورند، به صورت خودکار روی پله اضطراری `Geph5` سوییچ می‌کند | خودکار |

### ۲.۴. حل مهندسی محدودیت پورت‌های UDP/DNS در لایه رایگان Geph5
در بررسی سورس سرورهای رسمی Geph (`geph5-exit/src/allow.rs`) مشخص شد که در اکانت‌های `Free`، فایروال خروجی سرور (`free_port_whitelist`) ترافیک خام UDP و بسیاری از پورت‌های غیر وب را محدود می‌کند، در حالی که پورت `TCP 443` کاملاً باز است.
- **راهکار تعبیه‌شده در Arena:** در حالت `GEPH_ONLY` (مشابه استراتژی موفق `TOR_ONLY` و `PSIPHON_ONLY`)، ترافیک `hev-socks5-tunnel` در مد `udp: tcp` تنظیم شده و استعلام‌های DNS به یک فورواردر محلی **`DoH-over-SOCKS5`** هدایت می‌شوند که کوئری‌های DNS را روی بستر استاندارد **`HTTPS` (پورت مجاز `TCP 443`)** از دل تونل Geph5 به سرورهای `1.1.1.1` / `8.8.8.8` / `9.9.9.9` ارسال کرده و پاسخ را در کش محلی ذخیره می‌کند.
- **نتیجه:** صفر نشت DNS به اپراتور داخلی، صفر خطای مسدودیت پورت در سرور رایگان Geph5، و باز شدن سریع سایت‌ها.

---

## ۳. فاز اول اجرا (`GP-01`): ارتقای موتور بومی `VLESS + WS` با تکنیک‌های `0-RTT` و ضد-اثرانگشت `Geph5`

> **مزیت کلیدی فاز `GP-01`:** این فاز خالصاً در لایه کاتلین موتور `VLESS + WS` اجرا می‌شود، نیاز به هیچ کامپایل هسته نیتیو جدیدی ندارد، با **۱۰۰٪ کانفیگ‌های فعلی کاربران** کار می‌کند و بلافاصله سرعت باز شدن اپ‌ها و مقاومت در برابر تشخیص آماری DPI را ارتقا می‌دهد.

### ۳.۱. زیرسیستم اول: استخر هوشمند دوحالته کانال‌های گرم (`Adaptive 0-RTT Warm Pool` با الهام از `sillad-conntest`)

#### چالش فنی ظریف بین Cloudflare Workers و سرورهای شخصی Xray-core
- در **Cloudflare Workers** (`edgetunnel`، `BPB` و غیره)، پس از تکمیل هندشیک `TCP + TLS + HTTP 101 WebSocket Upgrade`، سوکت ارتقایافته در حالت رویدادمحور منتظر اولین فریم باینری می‌ماند و تا ~`30–40` ثانیه بسته نمی‌شود. بنابراین می‌توان کل WebSocket را از قبل گرم کرد (**`0-RTT` مطلق**).
- اما در **سرورهای شخصی `Xray-core`** با تنظیمات پیشفرض (`policy.system.handshake = 4s`)، به محض تمام شدن `HTTP 101 Upgrade`، سرور حداکثر ۴ ثانیه منتظر هدر ۲۴ بایتی VLESS می‌ماند و اگر هدر نرسد سوکت WebSocket را می‌بندد؛ در حالی که اگر اتصال را در مرحله **`TCP + TLS 1.3 Handshake Completed`** (دقیقاً پیش از ارسال `GET /ws HTTP/1.1`) گرم نگه داریم، Nginx/Caddy/Xray تا ۱۵ الی ۶۰ ثانیه سوکت TLS گرم را باز نگه می‌دارد!

#### طراحی مهندسی دو سطحی (`VlessWarmPoolMode` در `VlessWsEngineSession.kt`)
کلاس داخلی جدید **`VlessWarmConnectionPool`** در `VlessWsEngineSession.kt` با سقف حافظه بسیار پایین (`targetWarmCount = 2`، حداکثر `3` کانال آماده) به صورت تطبیقی عمل می‌کند:
1. **حالت اول — `FULL_WS_0RTT` (پیش‌فرض اولیه در زمان عدم نیاز به `?ed=` اجباری):**
   - یک ترد سبک پس‌زمینه (`arena-vless-warmer`) اتصال `TCP` + برش `ClientHelloSplitSocket` + هندشیک `TLS` + ارتقای `HTTP 101` را از پیش کامل کرده و کانال آماده را با برچسب زمانی ایجاد (`createdAtMonoNs`) در صف `ConcurrentLinkedDeque` قرار می‌دهد (`maxIdleAgeMs = 18_000L`).
   - هنگام ورود جریان جدید از برنامه (مثلاً تلگرام یا مرورگر)، قبل از تحویل کانال گرم، سلامت سوکت بررسی می‌شود (`!sock.isClosed && sock.isConnected && !sock.isInputShutdown`). اگر سالم بود، در **`0 ms` بدون هیچ انتظار شبکه‌ای** هدر VLESS + دیتای اولیه به عنوان فریم باینری ارسال می‌شود و بلافاصله دستور شارژ یک کانال جایگزین در پس‌زمینه صادر می‌گردد.
2. **تشخیص خودکار حساسیت سرور و سوییچ هوشمند به حالت دوم — `PRE_TLS_WARM`:**
   - اگر یک کانال `FULL_WS_0RTT` در کمتر از `5_500 ms` از زمان ساخت، توسط سرور با `EOF` یا فریم `Close (0x08)` بسته شده باشد (نشانه تایم‌اوت ۴ ثانیه‌ای `handshake` در `Xray-core`)، یا اگر کانفیگ کاربر دارای `?ed=2048` باشد و سرور داده اولیه را در هدر ارتقا ترجیح دهد، استخر برای آن نشست به صورت خودکار روی مد **`PRE_TLS_WARM`** قرار می‌گیرد.
   - در مد `PRE_TLS_WARM`، دو سنگین‌ترین مرحله تأخیر یعنی **`TCP Connect` (`1 RTT`) + `TLS 1.3 Handshake با ClientHelloSplit` (`1–2 RTT`)** از قبل در پس‌زمینه انجام و آماده نگه داشته می‌شوند (`maxIdleAgeMs = 22_000L`) و به محض ورود جریان برنامه، تنها درخواست `GET /ws HTTP/1.1` (همراه با داده `0-RTT Early-Data` در `Sec-WebSocket-Protocol` در صورت فعال بودن `maxEarlyData > 0`) ارسال می‌شود.
3. **حفاظت ۱۰۰٪ باتری و همگام‌سازی با `StandbyPowerController` و Hot-Swap:**
   - متد جدید `VlessWsEngineSession.setStandbyMode(standby: Boolean)` به `ArenaVpnService` متصل می‌شود: به محض خاموش شدن صفحه نمایش گوشی (`Screen-Off`)، شارژ پس‌زمینه کاملاً متوقف شده و سوکت‌های بیکار تخلیه می‌شوند (**`Zero-Wakeup Standby`**). به محض روشن شدن صفحه یا ورود اولین پکت جدید، پیش‌گرمایش مجدداً فعال می‌گردد.
   - در زمان فراخوانی `updateCleanEndpointOverride(newEndpoint)` یا `stop()`، تمام سوکت‌های داخل استخر گرم به صورت اتمیک بسته و با آی‌پی تمیز جدید جایگزین می‌شوند.

### ۳.۲. زیرسیستم دوم: مبهم‌سازی طول هدر و برش تصادفی فریم‌های اولیه (`ObfsParams-Inspired Anti-Fingerprinting` در `VlessWsProtocol.kt`)

با الهام مستقیم از مکانیزم `X-Padding` در `fronted_http.rs` و `ObfsParams` در `sillad-sosistab3` پروژه Geph5، سه لایه کاملاً منطبق با استاندارد **`RFC 6455`** (بدون نیاز به هیچ تغییری در سرور مقصد) اضافه می‌شود:

1. **پدینگ تصادفی هدر ارتقای HTTP 101 (`upgradeHeaderJitter`):**
   - در `VlessWebSocketConnection.performClientUpgrade(...)`، به جای تولید درخواست HTTP با طول بایت ثابت و قابل پیش‌بینی، یک هدر استاندارد و بی‌اثر با طول تصادفی متغیر (`16` تا `288` کاراکتر Base64URL ایمن بدون کاراکترهای کنترلی، مانند `X-Pad` / هدرهای مرورگری متنوع) تزریق می‌شود تا اندازه رکورد رمزنگاری‌شده TLS 1.3 مربوط به ارتقای WebSocket روی هر اتصال کاملاً متفاوت باشد.
2. **برش تصادفی فریم‌های ابتدایی جریان (`First-Burst Frame Slicing`):**
   - در حال حاضر اولین فریم باینری ارسالی روی هر جریان VLESS حاوی `[هدر ۲۴+ بایتی VLESS + رکورد TLS ClientHello سایت مقصد]` با یک اندازه مشخص (~`540` بایت) است.
   - در `VlessWebSocketConnection` یک شمارنده سبک به نام `obfsBurstFramesRemaining` (مقدار اولیه: `3` نوشتن اول یا تا عبور از `1_536` بایت اول جریان) اضافه می‌شود:
     - در طول این ۳ نوشتن ابتدایی، اگر داده بزرگ‌تر از `48` بایت باشد، بافر خروجی در **۲ تا ۳ نقطه برش تصادفی** (قطعه اول `13..41` بایت دقیقاً برای شکستن مرز هدر VLESS و رکورد TLS داخلی، قطعه دوم `52..180` بایت، و قطعه سوم مابقی بایت‌ها) به فریم‌های مستقل و کاملاً قانونی `FIN=1, Opcode=0x02` شکسته شده و هر کدام با کلید ماسک ۳۲ بیتی تصادفی جدید توسط شتاب‌دهنده ۶۴ بیتی `ShroudlyNative.wsXorMask` ماسک می‌شوند.
     - به صورت تصادفی (`~50%` احتمال در شروع جریان)، یک فریم کنترلی استاندارد **`WebSocket PING` (`Opcode = 0x09, FIN = 1`)** با طول تصادفی **`12..96` بایت** بین قطعات اولیه تزریق می‌شود. طبق استاندارد RFC 6455 بخش ۵.۵.۲، هر سرور WebSocket (اعم از Cloudflare Edge، `gorilla/websocket` در Xray، یا `sing-box`) فریم کنترلی `PING` را در لایه WebSocket مصرف کرده و هرگز بایت‌های آن را وارد جریان داده `VLESS` نمی‌کند، اما از دید DPI بیرونی، توزیع آماری طول رکوردهای TLS کاملاً درهم می‌شکند!
   - **صفر افت سرعت در دانلود/آپلود حجیم:** به محض اتمام ۳ نوشتن اول (`obfsBurstFramesRemaining == 0`)، متد ارسال مستقیماً روی مسیر سریع بدون تخصیص حافظه (`sendBinaryFrameInPlace`) قفل می‌شود تا سرعت استریم، تست سرعت و دانلودهای سنگین حتی ۱٪ هم افت نکند.
3. **میکرو-جیتر زمانی اختیاری در هندشیک (`0..5 ms` فقط روی تردهای کارگر `:vpn`):**
   - امکان درج مکث میکروسکوپی تصادفی `1..5 ms` صرفاً بین دو قطعه اول در شروع جریان (هرگز روی جریان داده اصلی و هرگز روی ترد UI) جهت خنثی‌سازی تحلیلگران زمانی پیشرفته DPI.

### ۳.۳. زیرسیستم سوم: دیالر مسابقه‌ای پله‌ای (`Staggered Happy-Eyeballs Dialer` با الهام از `priority_race.rs`)
- در `VlessWsEngineSession.openVlessWebSocket(...)`، زمانی که بیش از یک کاندیدای اتصال معتبر وجود دارد (مثلاً `cleanEndpointOverride` به عنوان کاندیدای اول و یک کاندیدای پشتیبان از استخر تمیز یا آدرس اصلی سرور به عنوان کاندیدای دوم):
  - به جای انتظار ترتیبی تا اتمام کامل تایم‌اوت `9_000 ms` کاندیدای اول در زمان پکت‌لاس لحظه‌ای دکل موبایل، کاندیدای شماره ۱ در لحظه `t = 0 ms` استارت می‌خورد.
  - اگر تا **`staggerDelayMs` (`550 ms` در حالت مستقیم / `1_100 ms` در حالت زنجیره‌ای)** هنوز هندشیک کاندیدای اول کامل نشده باشد، کاندیدای شماره ۲ به صورت موازی در پس‌زمینه استارت می‌خورد.
  - به محض برنده شدن هر یک از دو کاندیدا، سوکت کاندیدای دیگر فوراً بسته می‌شود (`closeQuietly`) تا هیچ سوکت باز اضافه‌ای باقی نماند.

### ۳.۴. فایل‌های هدف و معیارهای پذیرش فاز `GP-01`
- **فایل‌های ویرایشی و جدید:**
  - `app/src/main/java/com/arena/vpn/model/ArenaModels.kt`: افزودن تنظیمات روشن و سبک در `GlobalSettings` (`vlessWarmPoolEnabled: Boolean = true`، `vlessWsObfsPaddingEnabled: Boolean = true`، `vlessStaggeredRaceEnabled: Boolean = true` — هر سه به صورت پیش‌فرض فعال با امکان کنترل توسط کاربر در تنظیمات پیشرفته VLESS).
  - `app/src/main/java/com/arena/vpn/vless/VlessWsProtocol.kt`: افزودن پدینگ تصادفی هدر ارتقای HTTP 101 و موتور `First-Burst Frame Slicing + Control Ping Obfuscation` در `VlessWebSocketConnection`.
  - `app/src/main/java/com/arena/vpn/vless/VlessWsEngineSession.kt`: پیاده‌سازی `VlessWarmConnectionPool` دوحالته تطبیقی (`FULL_WS_0RTT` / `PRE_TLS_WARM`)، اتصال به `StandbyPowerController` و دیالر مسابقه‌ای پله‌ای.
  - `app/src/main/java/com/arena/vpn/service/ArenaVpnService.kt`: پاس دادن فلگ‌های `GlobalSettings` و سیگنال `StandbyPowerController` (خاموش/روشن شدن صفحه) به نشست فعال `VlessWsEngineSession`.
  - `app/src/main/java/com/arena/vpn/ui/screens/GlobalNetworkScreen.kt` و `OrbitalHomeScreen.kt` و `Strings.kt`: افزودن کلیدهای کنترلی تمیز دوزبانه در بخش تنظیمات شبکه VLESS.
  - `app/src/test/java/com/arena/vpn/VlessZeroRttAndObfsTest.kt` (+ ثبت در `canonicalTestKt` داخل `app/build.gradle.kts`): تست‌های واحد کامل شامل تایید یکپارچگی ۱۰۰٪ جریان بایت در سرور مقصد هنگام برش تصادفی و فریم‌های `PING`، تایید تحویل `0-RTT` از استخر گرم، تایید سوییچ خودکار به `PRE_TLS_WARM` در برابر سرورهای دارای تایم‌اوت ۴ ثانیه‌ای، تایید تخلیه کامل سوکت‌ها در مد `Standby` و تست دیالر مسابقه‌ای پله‌ای.

---

## ۴. فاز دوم اجرا (`GP-02`): ساخت رله نیتیو ایزوله و فوق‌سبک `libgeph5.so` (`core/geph5-relay`)

### ۴.۱. معماری کاملاً ایزوله بدون OpenSSL و بدون SQLite
در ممیزی سورس رسمی `geph5-client` سه مانع برای اندروید شناسایی شد که در `core/geph5-relay/` به صورت ریشه‌ای مهندسی و برطرف می‌شوند:

| چالش در `geph5-client` خام بالادستی | راهکار مهندسی در `core/geph5-relay/` (اختصاصی Arena) | نتیجه فنی |
| :--- | :--- | :--- |
| وابستگی به **`native-tls` (`OpenSSL`)** صرفاً برای اتصال به بریج‌های `PlainTls` | نوشتن ماژول سبک داخلی **`sillad_rustls.rs`** بر پایه **`rustls` + `tokio-rustls` + `webpki-roots`** با پشتیبانی از `ServerName` سفارشی (`sni_domain` ارسالی بروکر برای ایران) و تاییدگر سفارشی گواهی لایه بیرونی (زیرا احراز هویت واقعی توسط کوکی `sosistab3` و کلیدهای Ed25519/X25519 سرور خروج `c2e`/`e2c` انجام می‌شود) | حذف ۱۰۰٪ OpenSSL، بیلد کاملاً استاتیک و تمیز در تمام ۳ معماری اندروید، صفر تداخل با BoringSSL |
| وابستگی به **`sqlx` + `SQLite`** و `ipstack-geph` و لیست دامنه‌های چین | حذف کامل SQLite و پشته TUN تکراری؛ ذخیره‌سازی اتمیک کلید اکانت، توکن‌های روزانه امضای کور `mizaru2` و کش بریج‌ها در فایل سبک JSON (`filesDir/geph5-state/state.json`) | کاهش ~`6 MB` از حجم باینری، حذف کامل قفل شدن دیتابیس در پس‌زمینه اندروید |
| **نبود پشتیبانی از پراکسی بالادستی (`Upstream SOCKS5`)** در کلاینت رسمی Geph5 | پیاده‌سازی دیالر پایه دوحالته (`DirectOrSocks5Dialer`) زیر تمام لایه‌های `Sillad` (`Sosistab3`، `PlainTls`، `Meeklike`، `Hex`، `Conntest`) + تنظیم `reqwest::Proxy::all("socks5h://...")` روی کلاینت Domain Fronting بروکر هنگام ارسال فلگ `--upstream-socks5` | فعال شدن بی‌نقص زنجیره‌های **`Shroudly ➔ Geph5`**، **`WARP ➔ Geph5`** و **`VLESS ➔ Geph5`** |

### ۴.۲. اجزای داخلی کریت `core/geph5-relay/`
1. **`broker_front.rs` (کلاینت رقابتی ضدسانسور بروکر با قابلیت آپدیت از JSON):**
   - اجرای هم‌زمان و رقابتی (`Race`) روی ۴ مسیر پیش‌فرض بروکر رسمی Geph5:
     1. `AWS Lambda` (`us-east-1` با امضای `AWS SigV4`)
     2. `Bunny CDN` (فرانت روی دامنه تمیز `fonts.bunny.net`)
     3. `CDN77` (فرانت روی `www.cdn77.com`)
     4. `Gcore` (فرانت روی `gcore.com`)
   - پشتیبانی از فلگ اختیاری `--fronting-config <path/to/geph_broker_fronting_v1.json>` تا اگر در آینده تیم Geph آدرس یکی از CDNها را تغییر داد، اپلیکیشن بتواند بدون نیاز به کامپایل مجدد هسته نیتیو آن را به‌روز کند.
   - تایید امضای دیجیتال Ed25519 بروکر (`MASTER_PK` رسمی Geph5) روی تمام لیست‌های سرور خروجی و توکن‌ها برای جلوگیری کامل از حمله مرد میانی (`MITM`).
2. **`auth_tokens.rs` (حل خودکار پازل `MelPoW` + توکن‌های امضای کور `mizaru2`):**
   - اگر کاربر کد ۲۴ کاراکتری اکانت (`Free` قبلی یا `Plus` خریداری‌شده) را وارد کرده یا از قبل در `geph5-state/state.json` کش شده باشد، مرحله ثبت‌نام رد شده و مستقیماً توکن روزانه امضای کور RSA (`mizaru2`) دریافت یا از کش خوانده می‌شود.
   - در اولین اتصال رایگان (`Account Secret` خالی): برنامه پازل `get_puzzle()` را از بروکر دریافت کرده، رویداد JSON `{"stage":"solving_pow","progress":...}` را روی `stdout` گزارش می‌دهد، پازل Blake3 `melpow` را به صورت چندنخی روی پردازنده گوشی در ~`2–4` ثانیه حل می‌کند، کلید مخفی اکانت را ثبت و به صورت اتمیک ذخیره می‌نماید.
3. **`route_dialer.rs` (مسیریاب هوشمند بریج‌های ویژه ایران + `PicoMux`):**
   - ارسال کد کشور `IR` در درخواست `get_routes_v2` تا بروکر به صورت اختصاصی استخر بریج‌های ویژه ایران (پوشش‌داده‌شده با `PlainTls` یا `Meeklike` به جای `Sosistab3` خام قابل شناسایی) را تحویل دهد.
   - باز کردن نشست مالتی‌پلکس `PicoMux` روی بهترین مسیر برنده (`sillad-conntest` + تأخیرسنجی زنده)، راه‌اندازی Keepalive هوشمند و احراز هویت رمزنگاری‌شده در برابر سرور خروج (`DE`، `NL`، `FR`، `PL`، `CA` یا `Auto`؛ و تمام کشورها در حالت `Plus`؛ یا اتصال مستقیم بدون بروکر در حالت `--direct-exit ip:port/pubkey`).
4. **`local_proxy.rs` (سرور محلی `SOCKS5` + `HTTP CONNECT` و گزارشگر تله‌متری JSON):**
   - گوش دادن روی `127.0.0.1:<socks-port>` (و اختیاری `127.0.0.1:<http-port>`) و تبدیل هر اتصال ورودی به یک جریان سبک `0-RTT` روی نشست باز `PicoMux` بدون نیاز به هندشیک مجدد.
   - چاپ خطوط وضعیتی استاندارد JSON روی `stdout` برای `GephRelaySession.kt`:
     - `{"event":"stage","stage":"solving_pow"}`
     - `{"event":"stage","stage":"fetching_routes"}`
     - `{"event":"stage","stage":"connecting_bridge"}`
     - `{"event":"connected","socks":"127.0.0.1:1824","exit_country":"DE","exit_city":"Frankfurt","tier":"free","bridge_proto":"plaintls"}`
     - `{"event":"stats","tx_bytes":...,"rx_bytes":...,"ping_ms":...}`
   - پایش بسته شدن `stdin` والد (`EOF Watchdog`): اگر پردازش `:vpn` به هر دلیلی توسط سیستم‌عامل کشته شود، بسته شدن پایپ `stdin` باعث خروج فوری و تمیز `libgeph5.so` در کمتر از ۵۰ میلی‌ثانیه می‌شود تا هیچ پردازش یتیمی (`Orphan Process`) یا پورت اشغال‌شده‌ای در پس‌زمینه باقی نماند!

### ۴.۳. یکپارچه‌سازی با اسکریپت‌های بیلد و کش سریع CI (`arena-native-cache`)
1. **`scripts/build-geph5.sh` (جدید):**
   - کامپایل کریت `core/geph5-relay` برای معماری‌های هدف (`arm64-v8a`، `armeabi-v7a`، `x86_64`) با `cargo ndk --platform 29 build --release` و فلگ‌های بهینه‌سازی حجم و ترازبندی ۱۶ کیلوبایتی اندروید ۱۵/۱۶:
     - `CARGO_TARGET_<TRIPLE>_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"`
     - پروفایل ریلیز: `opt-level = "z"`، `lto = "thin"`، `codegen-units = 1`، `panic = "abort"`، `strip = "symbols"`.
   - کپی خروجی به `app/src/main/jniLibs/<abi>/libgeph5.so` با مجوز `chmod 0755`.
   - **نگهبان سخت‌گیرانه `readelf` در زمان بیلد:**
     - تایید معماری ELF (`AArch64` / `ARM` / `X86-64`) و نوع `DYN (Position-Independent Executable)`.
     - تایید ترازبندی `0x4000` (۱۶ کیلوبایت) سگمنت‌های `LOAD`.
     - تایید اینکه لیست `NEEDED` صرفاً شامل کتابخانه‌های استاندارد کرنل/بیونیک اندروید (`libc.so`، `libm.so`، `libdl.so`، `liblog.so`) است و هیچ وابستگی خارجی به `libc++_shared.so` یا `libssl.so` وجود ندارد.
2. **به‌روزرسانی `scripts/build-native.sh`، `scripts/fetch-native.sh`، `.github/workflows/native-core.yml` و `.github/workflows/android-apk.yml`:**
   - افزودن `core/geph5-relay` به محاسبه `RUST_SRC_HASH` در `native-core.yml` و `android-apk.yml` تا با اولین پوش کدهای فاز ۲، ورک‌فلوی CI به صورت خودکار `libgeph5.so` را برای هر ۳ معماری ساخته و داخل آرشیوهای `jniLibs-<abi>.tar.gz` در ریلیز کش `arena-native-cache` ذخیره کند.
   - پس از کش شدن در `arena-native-cache`، تمام بیلدهای بعدی کاتلین بدون کامپایل مجدد Rust همچنان در همان ~۲ دقیقه سریع انجام می‌شوند.

---

## ۵. فاز سوم اجرا (`GP-03`): یکپارچه‌سازی کامل در `Aether`، زنجیره‌سازها و رابط کاربری `Obsidian Halo v2.1`

### ۵.۱. گسترش مدل‌های داده و تنظیمات (`ArenaModels.kt`)
تمام فیلدهای جدید دارای مقادیر پیش‌فرض کاملاً سازگار با نسخه‌های قبلی (`Backward-Compatible kotlinx.serialization Defaults`) خواهند بود تا پروفایل‌ها و تنظیمات فعلی کاربران بدون هیچ خطایی بارگذاری شوند:
1. **`AetherProtocol`:** افزودن مقدار جدید **`GEPH_ONLY`** (`usesStandaloneOverlay = true`) در کنار `TOR_ONLY` و `PSIPHON_ONLY`.
2. **`GephChainMode` (جدید — هم‌تراز با `PsiphonChainMode`):**
   - `OFF` (خاموش — پیش‌فرض)
   - `CHAIN_INSIDE_TUNNEL` (`ابتدا تونل Aether ← سپس Geph5`)
   - `REVERSE_OUTSIDE_TUNNEL` (`ابتدا Geph5 ← سپس تونل WARP/MASQUE`)
3. **فیلدهای جدید در `ArenaProfile`:**
   - `gephChainMode: GephChainMode = GephChainMode.OFF`
   - `gephRegion: String = ""` (`""` معادل `Auto`، یا کدهای استاندارد رایگان `DE`, `NL`, `FR`, `PL`, `CA` و سایر کشورها در حالت `Plus`)
   - `gephPlusSecret: String = ""` (کد اختیاری ۲۴ کاراکتری اکانت `Plus`؛ در صورت خالی بودن، از اکانت رایگان خودکار `MelPoW` استفاده می‌شود)
   - `gephDirectExit: String = ""` (فیلد اختیاری پیشرفته `ip:port/<pubkey>` برای اتصال مستقیم تمام‌سرعت به سرور شخصی `geph5-exit`)
   - `gephForceTcpBridges: Boolean = false` (اجبار به استفاده از `PlainTls`/`Meeklike` در شبکه‌هایی که پورت‌های غیرمعمول را می‌بندند)
4. **گسترش زنجیره‌سازهای `Shroudly` و `VLESS` و وضعیت‌های تونل:**
   - `ShroudlyChainMode.GEPH` (`سپر Shroudly + شبکه Geph5`) و `ShroudlyChainTarget.GephRelay(socksPort: Int, region: String)`.
   - `ShroudlyFallbackAction.CHAIN_GEPH` (`+ تغییر IP با Geph5`).
   - `VlessAetherHop.GEPH_AUTO` (`پل رایگان خودکار Geph5`) در کنار `WARP_AUTO` و `ACTIVE_PROFILE` — تا کاربر در تب VLESS بتواند با یک لمس ساده زنجیره `Geph5 ➔ VLESS` را بدون نیاز به ساخت دستی پروفایل فعال کند.
   - `TunnelPhase.SOLVING_GEPH_POW` و `TunnelPhase.STARTING_GEPH` برای نمایش دقیق وضعیت اتصال در کارت وضعیت زیر دکمه.
5. **فیلدهای سراسری در `GlobalSettings`:**
   - `gephBindPort: Int = 1824` (قابل تنظیم در صفحه پورت‌های محلی `GlobalNetworkScreen` همراه با اعتبارسنجی عدم تداخل پورت‌ها).

### ۵.۲. سریالایزر پروفایل‌ها و لینک‌های اشتراک (`AetherCommandBuilder.kt`)
- پشتیبانی کامل رفت‌وبرگشتی (`Round-Trip Lossless`) در `toAetherUri`، `parseAetherUri`، `toArenaUri`، `parseArenaUri` و نمایشگر فلگ‌های CLI:
  - پروتکل مستقل: `aether://profile?proto=geph-only&geph_region=DE...` و فلگ معادل `--geph-only`.
  - حالت‌های زنجیره‌ای با WARP/MASQUE: پارامترهای `geph=chain` / `geph=reverse` و فلگ‌های `--geph` / `--geph-reverse`.
  - **نکته امنیتی مهم در اشتراک‌گذاری پروفایل (`Privacy Guard`):** هنگام خروجی گرفتن لینک اشتراک (`Export aether://`)، کد خصوصی اکانت پولی `gephPlusSecret` به صورت پیش‌فرض در لینک عمومی افشا نمی‌شود (یا صرفاً در بکاپ شخصی حفظ می‌گردد) تا اشتراک اکانت کاربر ناخواسته لو نرود.
  - رعایت کامل قانون عدم تزریق کاراکترهای مخفی یونیکد (`\u200E` / `\u2066`) در `ArenaProfile.summaryBadge()`، `effectiveGatewayDisplay()` و `ChainedSessionPlan.profileNameEn`.

### ۵.۳. سرپرست چرخه حیات `GephRelaySession.kt` و یکپارچه‌سازی در `ArenaVpnService.kt`
کلاس جدید **`app/src/main/java/com/arena/vpn/geph/GephRelaySession.kt`** مسئولیت مدیریت کامل پردازش `libgeph5.so` و فورواردر محلی DNS را بر عهده می‌گیرد:
1. اجرای `ProcessBuilder` روی `File(context.applicationInfo.nativeLibraryDir, "libgeph5.so")` با پایپ باز `stdin` (نگهبان ضد پردازش یتیم) و خواننده غیرمسدودکننده خطوط JSON در `stdout`.
2. راه‌اندازی هم‌زمان فورواردر محلی **`DoH-over-SOCKS5`** روی یک پورت UDP لوکال جهت پاسخ‌گویی بدون نشت و بدون مسدودیت پورت به تمام استعلام‌های DNS ترافیک `tun0` از طریق پورت مجاز `TCP 443` سرور خروج Geph5.
3. یکپارچه‌سازی با:
   - **`ArenaVpnService.kt`**: پشتیبانی کامل از `GEPH_ONLY`، زنجیره‌های `GephChainMode` با `Aether`، زنجیره‌های `Shroudly ➔ Geph5`، زنجیره‌های ۶-گانه `VLESS` (`Geph5 ➔ VLESS` و `VLESS ➔ Geph5`)، پروب گرم `1-RTT Keep-Alive` (`executeKeepAliveTraceProbe`) برای نمایش دقیق پینگ واقعی و کشور/آی‌پی خروج Geph5 در کارت وضعیت زیر دکمه، و مهاجرت نرم هنگام تغییر شبکه وای‌فای/موبایل (`P3-01`).
   - **`AutoPilotSupervisor.kt`**: افزودن گام پشتیبان نهایی `geph5_lifeline` در آبشار خودکار (`Adaptive Fallback Cascade`) زمانی که هم مسیرهای مستقیم WARP/MASQUE و هم Psiphon روی اپراتور با شکست مواجه شوند.
   - **`ArenaRepository.kt`**: افزودن یک پروفایل استارتر آماده و بهینه به نام **`Geph5 Lifeline (Auto)`** در لیست پیش‌فرض پروفایل‌های `Aether` (بدون برهم زدن پروفایل‌های قبلی کاربران فعلی در زمان آپدیت).

### ۵.۴. طراحی تجربه کاربری آرام و شفاف در `Obsidian Halo v2.1`
1. **شفافیت صادقانه درباره سرعت رایگان (`Honest Speed Badge`):**
   - در کارت پروفایل و ویرایشگر `ProfileEditorScreen.kt`، هنگامی که `gephPlusSecret` و `gephDirectExit` خالی هستند (حالت رایگان)، یک بج شیشه‌ای ظریف و شفاف نمایش داده می‌شود:
     - فارسی: **`مسیر اضطراری رایگان • ~۱.۵ مگابیت (بدون نیاز به سرور)`**
     - انگلیسی: **`Free Lifeline • ~1.5 Mbps (Serverless)`**
   - به محض وارد کردن کد ۲۴ کاراکتری `Plus` یا `Direct Exit`، بج به **`Geph5 Plus • تمام‌سرعت`** تغییر می‌کند.
2. **انتخابگر تمیز ۵ کشور رایگان + حالت خودکار در `ProfileEditorScreen.kt`:**
   - چیپ‌های انتخاب سریع کشور برای حالت رایگان: **`Auto (بهترین)`**، **`🇩🇪 DE`**، **`🇳🇱 NL`**، **`🇫🇷 FR`**، **`🇵🇱 PL`**، **`🇨🇦 CA`** (با امکان تایپ کد دوحرفی سایر کشورها در حالت `Plus`).
   - فیلد امن (ماسک‌شونده با دکمه نمایش/مخفی) برای کد اختیاری اکانت ۲۴ کاراکتری `Plus` و بخش تاشوی پیشرفته برای `Direct Exit`.
3. **بازخورد زنده در کارت شیشه‌ای وضعیت زیر دکمه اتصال (`Model 1`):**
   - دکمه مرکزی `ObsidianHaloCore` همچنان کاملاً بدون متن داخلی باقی می‌ماند؛ در بار اول اتصال (۲ تا ۴ ثانیه حل پازل)، متن وضعیت در کارت شیشه‌ای زیر دکمه عبارت گویای **`در حال ساخت کلید ناشناس Geph5...`** (`Minting Geph5 PoW key...`) را نشان می‌دهد و در اتصال‌های بعدی مستقیماً وارد مرحله اتصال سریع می‌شود.

---

## ۶. بودجه عملکردی، امنیتی و نگهداری پروژه

| شاخص کلیدی | مقدار هدف و تضمین مهندسی |
| :--- | :--- |
| **مصرف RAM و باتری در زمان عدم استفاده از Geph5** | **`0 MB RAM` و `0.0% CPU`** (باینری `libgeph5.so` تا لحظه انتخاب کاربر اصلاً لود یا اجرا نمی‌شود) |
| **مصرف باتری استخر گرم VLESS در زمان خاموشی صفحه (`Screen-Off`)** | **`0 بیداری پردازنده (Zero-Wakeup)`** به واسطه اتصال مستقیم به `StandbyPowerController` |
| **افزایش حجم APK** | حجم نهایی به ABI، بهینه‌سازی و اجزای native وابسته است؛ اندازهٔ هر انتشار را از روی APK واقعی همان Release گزارش کنید. |
| **زمان بیلد عادی CI (`android-apk.yml`) پس از کش شدن فاز ۲** | بدون تغییر (~**۲ تا ۳ دقیقه** با بازیابی آنی `libgeph5.so` از `arena-native-cache`) |
| **سازگاری با اندروید ۱۰ تا ۱۶ و دستگاه‌های ۱۶ کیلوبایتی** | **۱۰۰٪ سازگار** (`minSdk = 29`، `targetSdk = 35`، ترازبندی `max-page-size=16384` روی تمامی فایل‌های `.so`) |
| **گزارش باگ‌ها** | گزارش‌های عمومی باید از مسیر GitHub Issues ثبت شوند و هیچ کلید، پروفایل VPN یا اطلاعات شناسایی کاربر را در بر نداشته باشند |

---

## ۷. برنامه زمان‌بندی و چک‌لیست اجرایی ۳ فازی

برای حفظ بالاترین کیفیت کد، تست‌پذیری مستقل در هر مرحله و امکان دریافت بیلد آزمایشی در کانال `arena-vless-lab` پس از هر گام، ساخت به این ترتیب انجام می‌شود:

| کد فاز | عنوان فاز اجرایی | خروجی قابل تحویل و تست | پیش‌نیاز | وضعیت |
| :---: | :--- | :--- | :---: | :---: |
| **`GP-01`** | **ارتقای موتور `VLESS + WS` با استخر دوحالته گرم `0-RTT`، مبهم‌سازی هدر/فریم `ObfsParams` و دیالر پله‌ای `Staggered Race`** | کاهش محسوس تأخیر باز شدن اپ‌ها و صفحات روی تمام کانفیگ‌های VLESS فعلی + حذف اثرانگشت سایز فریم‌های اولیه + تست‌های واحد کامل در `VlessZeroRttAndObfsTest` | ندارد (شروع فوری) | ✅ انجام شد |
| **`GP-02`** | **ساخت رله نیتیو ایزوله `core/geph5-relay` (`libgeph5.so`) با `rustls` خالص، حل خودکار پازل `MelPoW`، امضای کور `mizaru2`، ۴ مسیر Fronting و پشتیبانی بومی `--upstream-socks5`** | کامپایل تمیز در هر ۳ معماری اندروید (`arm64-v8a`, `armeabi-v7a`, `x86_64`)، تایید نگهبان `readelf` و ترازبندی ۱۶ کیلوبایتی، و ذخیره خودکار در کش `arena-native-cache` | تکمیل `GP-01` | ✅ انجام شد |
| **`GP-03`** | **یکپارچه‌سازی کامل `Geph5` در `Aether`، زنجیره‌سازی ۸-گانه با `Shroudly` / `VLESS` / `WARP`، فورواردر `DoH-over-SOCKS5`، رابط `Obsidian Halo v2.1` و مستندات کامل `docs/`** | اضافه‌شدن کامل `Geph5` به پروفایل‌های `Aether`، شیت انتخاب سریع، زنجیره‌های `Shroudly` و `VLESS` (`GEPH_AUTO`)، آبشار `Auto-Pilot`، ویجت‌ها و تست‌های واحد جامع | تکمیل `GP-02` | ✅ انجام شد |

---

### وضعیت نهایی اجرای فاز ۱۰ (`GP-01` تا `GP-03.2` — تکمیل و تایید CI ۱۰۰٪)
- **فاز `GP-01` تکمیل شد (`2026-11-03` — `pre-public development build`، کامیت `fab33d8`)**: استخر دوحالته هوشمند `0-RTT` (`FULL_WS_0RTT` با بازرسی ۱ میلی‌ثانیه‌ای `CLOSE_WAIT`/`0x08` و سوییچ خودکار به `PRE_TLS_WARM`)، پدینگ هدر ارتقای `HTTP 101` و برش فریم‌های اولیه سازگار با ورکرهای کلودفلر و `Xray-core` به همراه فریم‌های پدینگ `PING (0x09)`، دیالر مسابقه‌ای پله‌ای (`Staggered Happy-Eyeballs`)، کنترل‌های زنده بدون قطع اتصال (`ACTION_REFRESH_VLESS_TUNING`) و سوییت تست `VlessZeroRttAndObfsTest.kt` به طور کامل پیاده‌سازی شدند.
- **فاز `GP-02` تکمیل شد (`2026-11-03` — `pre-public development build`، کامیت `6c4df67`)**: کریت نیتیو ایزوله `core/geph5-relay` با `rustls` خالص (بدون `OpenSSL` و بدون `SQLite`)، فرانتینگ ۴ مسیره `PriorityRace` (`Bunny CDN`، `CDN77`، `Gcore`، `AWS Lambda SigV4`)، پازل خودکار `MelPoW`، امضای کور `mizaru2`، مسیریاب بریج‌های ایران (`5.200.0.0`)، `--direct-exit`، `--upstream-socks5` (`socks5h://`)، پروکسی محلی چندجریانه `SOCKS5 TCP + UDP ASSOCIATE` و نگهبان `stdin EOF` ساخته شد، تمام `15/15` تست واحد و E2E در Rust + `85/85` تست واحد اندروید پاس شدند، و `libgeph5.so` برای هر ۳ معماری با ترازبندی ۱۶ کیلوبایت در کش `arena-native-cache` ذخیره گردید (تنها `+1.68 MB` افزایش حجم کل APK!).
- **فاز `GP-03` تکمیل شد (`2026-11-03` — a pre-public development build، کامیت `e36c7ca`، بیلد سبز `CI #41559865610`)**: سرپرست دوحالته `GephRelaySession.kt` (همراه با مسیریاب لبه `DoH-over-SOCKS5` استاندارد RFC 8484 روی `TCP:443`، عبور مستقیم دامنه‌ها و بانک‌های `.ir` با مستثنی‌سازی رنج قدیمی `100.64.0.0/10` مربوط به `mapdns` (که در `GP-03.2` به رنج ایزوله `198.19.0.0/16` منتقل شد)، مسدودساز تبلیغات، احراز هویت `ShroudlySocksAuth` و ایزوله‌سازی کامل کلید `ARENA_GEPH5_SECRET` از `argv` و لینک‌های اشتراک `aether://`)، تمامی ۸ توپولوژی زنجیره‌سازی (`GEPH_ONLY`، `Shroudly ➔ Geph5`، `Geph5 ➔ VLESS`، `Shroudly ➔ Geph5 ➔ VLESS`، `VLESS ➔ Geph5`، `Geph5 ➔ WARP`، `WARP ➔ Geph5` و آبشار خودکار `AutoPilotSupervisor` + `CHAIN_GEPH`)، پروفایل آماده `preset-geph5-lifeline` با مهاجرت غیرمخرب، کنترل‌های آرام دو زبانه `Obsidian Halo v2.1` (بدون متن درون دکمه اتصال)، سوییت تست `GephRelaySuiteTest.kt` (`89/89` تست واحد سبز) و خروجی امضاشده `Arena-arm64-v8a-release.apk` (`28,367,857` بایت / `27.05 MB` در کانال `arena-vless-lab`) تحویل و مستندسازی گردید.
- **فاز تکمیلی `GP-03.1` (مقاوم‌سازی میدانی، شتاب‌دهی `MelPoW` و پشتیبان‌گیری/پیش‌ساخت اکانت ۲۴ رقمی — `BUG-2026-022..026`)**: بر پایه لاگ تست واقعی روی شبکه ایران، قفل تک‌پروازی `AuthManager` + انتظار ورکر دوم `SessionPool` (`BUG-2026-022`)، بهینه‌سازی `opt-level = 3` اختصاصی کریت‌های رمزنگاری و `Blake3`/`MelPoW` (`BUG-2026-023`)، ذخیره آنی `free_secret` بلافاصله پس از `register_user_secret` و مهلت زمانی هوشمند حساس به پیشرفت `Pow` (`BUG-2026-024`)، ایزوله‌سازی پورت `1824` در حالت `TUN_VPN` و مهار ایمن `EOFException` در `Edge Router` (`BUG-2026-025`)، تطبیق دقیق کلید `SPKI DER` با برگ مرکل `PKCS#1 DER` در `Mizaru2` (`BUG-2026-026`)، و نمایش/کپی کد ۲۴ رقمی پشتیبان اکانت به همراه پیش‌ساخت بی‌صدا در پس‌زمینه (`--prewarm-account`) پیاده‌سازی شدند.
- **فاز تکمیلی `GP-03.2` (رفع بن‌بست مسیر داده، یکپارچه‌سازی `UDP/QUIC` و محافظت مودم وای‌فای هنگام قطع اتصال — `BUG-2026-027..030`)**: تفکیک استخرهای `workerPool` و `downlinkPool` با `SynchronousQueue` و تردهای دیمن اختصاصی، انتظار Half-Close بدون سقف ثابت و ثبت byte counter با رابطه `happens-before` (`BUG-2026-027`)، پذیرش `DST.PORT = 0` در `SOCKS5 UDP ASSOCIATE`، پشتیبانی `STUN/TURN` در سطح Free و حذف آنی `UDP :443` (`QUIC`) (`BUG-2026-028`)، مهاجرت رنج `mapdns` از `100.64.0.0/10` به `198.19.0.0/16` (`BUG-2026-029`)، و افزودن `--wifi-modem-guard` شبکه‌آگاه به `libgeph5.so` به همراه خاموشی چهارمرحله‌ای و cushion وای‌فای `220ms` (`BUG-2026-030`).
- **تایید نهایی و انتشار a pre-public development build (`2026-11-03`)**: `CI #41630104340` پاس کرد: `17/17` تست Rust + `--self-test` + ساخت و کش `libgeph5.so` برای ۳ ABI؛ `CI #41631633749` پاس کرد: `92/92` تست JUnit (`GephRelaySuiteTest` `7/7`)، `lintRelease`، R8 Full Mode و بررسی ABI/صفحه ELF. APK امضاشده روی کانال `arena-vless-lab`: دانلود مستقیم Arena-arm64-v8a-release.apk (historical GitHub link omitted) (`28,415,864` بایت / `27.10 MB`, commit `899c44c`).
