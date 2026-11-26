# نقشه مسیر DNS و TUN در سه موتور (`Aether` / `Shroudly` / `VLESS-WS`)

**وضعیت:** بررسی منبع‌محور (`2026-11-04`) — **بدون تست روی دستگاه، بدون بازتولید، بدون باگ تأییدشده و بدون تغییر کد.** همه‌ی گزاره‌های این سند از کد فعلی روی کامیت `7764f2d` خوانده شده‌اند. در بخش «مشاهدات»، واقعیت طراحی از فرضیه‌ی آزمون‌نشده جدا شده است.

**دلیل وجود این سند.** گزارش افت کیفیت ویدیوی اینستاگرام در Arena به یک موتور خاص محدود نشد و بنابراین تمرکز به لایه‌ی مشترک `TUN` / `DNS` / `hev-socks5-tunnel` منتقل شد. این نقشه ثبت می‌کند که آن مسیر مشترک در کد دقیقاً چه می‌کند، تا گام بعدی یک **اندازه‌گیری** باشد، نه یک تنظیم دیگر.

---

## ۱. دامنه و روش

- مرور فقط-خواندنی `ArenaVpnService.kt`، `AetherCommandBuilder.kt`، `ShroudlyEngineSession.kt`، `ShroudlyDnsStack.kt`، `VlessWsEngineSession.kt`، `VlessWsProtocol.kt`، `GephRelaySession.kt`، `rust/arena-jni/src/lib.rs` و `core/aether/src/{socks,sysprofile}.rs`.
- رفتار `mapdns` در `hev-socks5-tunnel` با سورس بالادست `heiher/hev-socks5-tunnel` (فایل `src/hev-mapped-dns.c`) تطبیق داده شد؛ سورس این کتابخانه در مخزن Arena وندور نشده است.
- هیچ اجرایی روی دستگاه انجام نشد. شماره‌خط‌ها فقط لنگر تقریبی‌اند؛ مرجع پایدار، نام تابع است.

---

## ۲. مسیر داده مشترک

```
socket برنامه
   │  (به‌طور پیش‌فرض بدون استثنای برنامه: SplitTunnelMode.ALL_APPS)
   ▼
tun0  (VpnService.Builder، آدرس 198.18.0.1/24، روت 0.0.0.0/0، اختیاری fc00::1)
   │  DNS تحویل‌شده به اندروید: 198.18.0.2  (بخش ۴-۲)
   ▼
libhev-socks5-tunnel.so   (پشته‌ی lwIP در فضای کاربر، باینری مشترک هر سه موتور)
   │  SOCKS5 روی 127.0.0.1:<enginePort>، احراز هویت اختیاری
   ▼
سرور SOCKS موتور:  aether-core │ shroudly-core │ VlessWsEngineSession
   ▼
نود خروج
```

`tun0` توسط سه سازنده‌ی جداگانه ساخته می‌شود، اما ساختار یکسان است:

| سازنده | موتورها | `MTU` | DNS | `udp:` در YAML |
| :--- | :--- | :--- | :--- | :--- |
| `ensureTunAndHevConfigured` | `Aether`، `Geph5` | `plan.effectiveTunMtu` | شرطی (بخش ۴-۲) | `udp` یا `tcp` برای overlayهای فقط-TCP |
| `ensureTunAndHevForLocalSocks` | `Shroudly Direct` | `8500` | همیشه `198.18.0.2` | `udp` |
| `ensureTunAndHevForVless` | توپولوژی‌های `VLESS` | `1380` مستقیم / `1280` زنجیره‌ای | همیشه `198.18.0.2` | `udp` |

سیاست مشترک در هر سه: `addRoute("0.0.0.0", 0)`، `setMetered(false)` در اندروید Q به بالا، `IPv6` اختیاری (`fc00::1` و `::/0`)، اعمال Split Tunnel، و نگه‌داشتن `UID` خود Arena **بیرون** از `tun0` (`applySplitTunnelToBuilder`) تا سوکت‌های خود برنامه همیشه از شبکه‌ی فیزیکی بروند.

---

## ۳. معنای `mapdns` در `hev-socks5-tunnel` (تأییدشده از بالادست)

این بخش از هر جزئیات دیگری مهم‌تر است، چون هر سه موتور به‌طور پیش‌فرض `mapdns` را فعال می‌کنند.

بر پایه‌ی `src/hev-mapped-dns.c`:

1. پرس‌وجوی DNS ارسال‌شده به آدرس نگاشت‌شده (`198.18.0.2:53`) **به‌صورت محلی** با یک رکورد `A` مصنوعی به آدرس `network | index` و `TTL = 1` پاسخ داده می‌شود.
2. **فقط پرس‌وجوهای `A` (نوع ۱، کلاس ۱) پاسخ می‌گیرند.** پرس‌وجوی `AAAA` پاسخ بدون رکورد می‌گیرد.
3. **هیچ resolver بالادستی فراخوانی نمی‌شود.** تونل هیچ lookup واقعی برای این نام‌ها انجام نمی‌دهد.
4. وقتی جریانی به آدرس نگاشت‌شده وصل می‌شود، تونل به‌جای آن **نام دامنه** را جایگزین و درخواست `SOCKS5` با `ATYP=0x03` ارسال می‌کند.

نتیجه: با فعال بودن `mapdns`، دستگاه **هیچ DNS واقعی** برای نام‌های نگاشت‌شده انجام نمی‌دهد. انتخاب `CDN` کاملاً به resolverی بستگی دارد که موتور یا نود خروج استفاده می‌کند — نه resolver اپراتور، و نه فیلد `Tunnel DNS` مگر اینکه آن فیلد به همان resolver برسد.

---

## ۴. DNS: چه کسی واقعاً resolve می‌کند

### ۴-۱. نقطه‌ی دید هر موتور

| موتور | هویت resolver | محل اجرا | نقطه‌ی دید برای انتخاب `CDN` |
| :--- | :--- | :--- | :--- |
| **`Aether`** | `AETHER_DNS` از `--dns <settings.tunnelDns>` (پیش‌فرض `1.1.1.1,1.0.0.1`) | `core/aether/src/socks.rs` در `resolve()` / `dns_resolve()` پرس‌وجو را از داخل netstack و **داخل تونل** می‌فرستد | نود خروج |
| **`Shroudly`** | `MultiRaceDohForwarder` روی `127.0.0.1:<random>`؛ `shroudly-core` با `--doh --doh-port` از آن استفاده می‌کند | ۱۲ مسیر از ۱۴ مسیر پیش‌فرض DoH **مستقیماً از گوشی** باز می‌شوند؛ ۲ مسیر با SNI-split از `shroudly-core` می‌گذرند | عمدتاً **اپراتور گوشی**، نه نود خروج (مشاهده `OBS-04`) |
| **`VLESS-WS`** | هر resolverی که سرور `VLESS` دارد | `VlessWire.encodeRequestHeader` با `ATYP_DOMAIN`؛ سرور نام را resolve می‌کند | سرور `VLESS` |

نکته‌ها:

- `ShroudlyCustomDnsClient` (DoH/DoT سفارشی) از طریق پورت SOCKS شاردلی باز می‌شود، پس resolver سفارشی نقطه‌ی دید خروج را دارد؛ اما نوع `tcp` مستقیم و نوع `udp` هم مستقیم است.
- `resolveCleanDomainIp()` در `VLESS` فقط برای مسیر **endpoint / Clean IP** و هاست‌های direct-bypass استفاده می‌شود، نه برای مقصدهای عبوری از پروکسی.

### ۴-۲. انتخاب DNS تونل

```kotlin
// ArenaVpnService.ensureTunAndHevConfigured
val useMapDns = settings.fakeDnsEnabled || plan.exitIsTcpOnlyOverlay || isGephOuter
if (useMapDns) builder.addDnsServer("198.18.0.2")
else settings.tunnelDns.split(',', ' ').forEach { builder.addDnsServer(it) }
```

- **`Aether` / `Geph5`:** DNS نگاشت‌شده، مگر `fakeDnsEnabled=false` و نه overlay فقط-TCP و نه hop بیرونی `Geph` فعال باشد. در حالت `fakeDnsEnabled=false` اندروید همان سرورهای واقعی `tunnelDns` را می‌پرسد و بسته‌ها از `tun0` → `HEV` → موتور می‌روند (نشت به اپراتور رخ نمی‌دهد).
- **`Shroudly`:** همیشه `198.18.0.2`.
- **`VLESS`:** همیشه `198.18.0.2`.

این مقدار در امضای `TUN` قرار دارد؛ بنابراین تغییر `fakeDnsEnabled` یا `tunnelDns` در `Aether` باعث بازسازی `tun0` در اتصال بعدی می‌شود. سازنده‌های `Shroudly` و `VLESS` اصلاً DNS را در امضا ندارند، چون هرگز تغییر نمی‌کند.

### ۴-۳. دامنه‌ی اثر تنظیمات DNS

| تنظیم (UI) | `Aether` | `Shroudly` | `VLESS-WS` |
| :--- | :---: | :---: | :---: |
| `Tunnel DNS (--dns)` | ✅ `--dns` و DNS واقعی تونل | ❌ | ❌ |
| `Mapped DNS (FakeDNS 198.18.0.2)` | ✅ | ❌ (همیشه نگاشت‌شده) | ❌ (همیشه نگاشت‌شده) |
| `shroudlyDnsMode` / DoH / DoT سفارشی | ❌ | ✅ | ❌ |
| `shroudlyDnsStrict` | ❌ | ✅ | ❌ |

---

## ۵. `MTU`

| موتور | مقدار | توضیح |
| :--- | :--- | :--- |
| `Aether` | `computeEffectiveTunMtu`: مقدار `tunMtu` (پیش‌فرض `1280`) با کف `1120` (با `IPv6`: `1280`) و سقف `9000`، و در حالت HD با سقف پروتکل | سقف‌ها: `GOOL/GOOL_CLASSIC/MASQUE_IN_MASQUE` = `1160` (با `IPv6`: `1280`)، `MASQUE_H3/WIREGUARD` = `1280`، `GEPH_ONLY` = `1360`، `MASQUE_H2/TOR_ONLY/PSIPHON_ONLY` = `1400` |
| `Shroudly Direct` | `8500` | ثابت در `ensureTunAndHevForLocalSocks` |
| `VLESS-WS` | `1380` مستقیم / `1280` زنجیره‌ای | ثابت در `ensureTunAndHevForVless` |

با `tunMtu = 1280` پیش‌فرض، حالت HD برای بیشتر پروتکل‌ها `MTU` را تغییر نمی‌دهد و فقط مقداری را که کاربر بالاتر از سقف پروتکل برده باشد محدود می‌کند. تنها استثنا `GOOL` / `GOOL_CLASSIC` / `MASQUE_IN_MASQUE` بدون `IPv6` است که سقفش `1160` است و Boost مقدار پیش‌فرض `1280` را به `1160` **کاهش** می‌دهد.

`misc.tcp-buffer-size` در `HEV` برای `Aether` و `VLESS` برابر `262144` است؛ YAML شاردلی آن را تنظیم نمی‌کند (نمونه‌ی بالادست `65536` است).

---

## ۶. سیاست `QUIC` / `UDP:443`

| موتور | رفتار | کلید |
| :--- | :--- | :--- |
| `Aether` | حذف همه‌ی `UDP:443` در رله‌ی `UDP` | فقط با فعال بودن HD Boost؛ `JNI` مقدار `--arena-hd-stream` را به `AETHER_BLOCK_QUIC_UDP=1` در شروع هسته تبدیل می‌کند |
| `Shroudly` | `--drop-quic` (پیش‌فرض) یا `--smart-quic` | `shroudlyDropQuic` / `shroudlySmartQuic` |
| `VLESS-WS` | حذف `UDP:443` و `UDP:80` در رله‌ی `SOCKS UDP` | `dropQuicOnWs` (پیش‌فرض `true`)؛ در مسیر پل `Shroudly → VLESS` به‌صورت ثابت `true` |
| `Geph5` | حذف `UDP:443` برای مقصدهای تونل | همیشه |
| `Tor`/`Psiphon` | اصلاً `UDP` ندارد (`udp: 'tcp'` در `HEV`) | توپولوژی |

---

## ۷. سوئیچ «بهینه‌سازی کیفیت ویدیو و استریم HD» در واقع چه می‌کند

| اثر | `Aether` | `Shroudly` | `VLESS-WS` |
| :--- | :---: | :---: | :---: |
| `--arena-hd-stream` → `AETHER_BLOCK_QUIC_UDP=1`، `AETHER_ROUTE_SNIFF_MS=120` و بافرهای بزرگ‌تر netstack | ✅ | ❌ | ❌ |
| سقف `MTU` تونل (بخش ۵) | ✅ | ❌ | ❌ |
| `setUnderlyingNetworks(null)` روی لینک metered | ✅ | ✅ | ✅ |

این تنظیم در زمان اتصال خوانده می‌شود (`currentOptimizeStreaming` در چهار مسیر اتصال تازه‌سازی می‌شود)؛ پس تغییر آن روی یک نشست فعال تا اتصال مجدد هیچ اثری ندارد — و در `Shroudly`/`VLESS` تنها تفاوت رفتاری پس از اتصال مجدد، همان فراخوانی شبکه‌ی زیرین است.

---

## ۸. گزارش `metered` و شبکه‌ی زیرین

```kotlin
val underlying = when {
    primary == null -> null
    currentOptimizeStreaming && !isPrimaryUnmetered -> null
    else -> arrayOf(primary)
}
```

- هر سه موتور روی `tun0` مقدار `setMetered(false)` را اعمال می‌کنند (`API 29+`)؛ یعنی برنامه‌ها شبکه را unmetered می‌بینند.
- با Boost روشن و لینک فیزیکی metered، `setUnderlyingNetworks(null)` باعث می‌شود اندروید برای `VPN` هیچ transport زیرینی اعلام نکند.
- هر دو مورد، اطلاعاتی را تغییر می‌دهند که اندروید به برنامه‌ها می‌دهد (`isActiveNetworkMetered` و قابلیت‌های transport) — همان سطحی که برنامه‌ای مثل اینستاگرام برای انتخاب کیفیت اولیه‌ی ویدیو نگاه می‌کند.

---

## ۹. مشاهدات

سطح اطمینان مربوط به **گزاره‌ی کد** است، نه به باگ کیفیت.

| شناسه | مشاهده | اطمینان | وضعیت |
| :--- | :--- | :--- | :--- |
| `OBS-01` | با روشن بودن `mapdns` (پیش‌فرض)، هیچ‌یک از سه موتور نام‌های نگاشت‌شده را روی دستگاه resolve نمی‌کند؛ این کار در/پشت نود خروج انجام می‌شود. | **بالا** | واقعیت طراحی |
| `OBS-02` | کنترل `Tunnel DNS (--dns)` فقط به `Aether` می‌رسد؛ `Shroudly` و `VLESS` آن را نادیده می‌گیرند. | **بالا** | واقعیت طراحی / شکاف UX |
| `OBS-03` | سوئیچ HD فقط در `Aether` سه چیز را عوض می‌کند: مسدودسازی `QUIC`، `MTU` و بافرهای netstack؛ روی `Shroudly`/`VLESS` تنها فراخوانی شبکه‌ی زیرین تغییر می‌کند. | **بالا** | واقعیت طراحی / شکاف UX |
| `OBS-04` | مسیرهای پیش‌فرض DoH شاردلی عمدتاً **مستقیماً از گوشی** باز می‌شوند؛ پس پاسخ می‌تواند بر اساس موقعیت اپراتور انتخاب شود در حالی که مسیر ویدیو از نود خروج می‌رود. علاوه بر آن، رکوردهای `A` با `RTT` مستقیم `TCP:443` از گوشی مرتب می‌شوند. | **متوسط-بالا** | فرضیه با تست تمیز (§۱۰ ت۴) |
| `OBS-05` | `QUIC` در همه‌ی موتورها مسدود است (کلیدهای متفاوت، همه پیش‌فرض روشن). پس همه‌ی ویدیو روی `TCP` از تونل می‌رود. | **بالا** به‌عنوان واقعیت | علت اثبات‌نشده؛ عبور از `TCP` به‌خودی‌خود سقف پهنای‌باند نیست |
| `OBS-06` | همه‌ی موتورها `VPN` را unmetered گزارش می‌کنند و HD Boost روی لینک metered شبکه‌ی زیرین را هم حذف می‌کند. | **بالا** به‌عنوان واقعیت | علت اثبات‌نشده؛ نیازمند `dumpsys` روی دستگاه |
| `OBS-07` | `tun0` در `Shroudly` با `MTU = 8500` بالا می‌آید، در حالی که `Aether`/`VLESS` روی `1280`–`1380` هستند. | **بالا** به‌عنوان واقعیت | شاهدی بر اثر نیست؛ بزرگ‌ترین تفاوت در پشته‌ی مشترک |
| `OBS-08` | لیست `AdBlock` دامنه‌ی `instagram.com` را مجاز می‌داند اما `cdninstagram.com` و `fbcdn.net` را نه؛ یک لیست ثالث می‌تواند هاست‌های `CDN` ویدیو را بگیرد. پیش‌فرض خاموش است. | **متوسط** | قابل تست (§۱۰ ت۶) |
| `OBS-09` | `mapdns` فقط `A` پاسخ می‌دهد؛ `AAAA` پاسخ خالی می‌گیرد و `TTL` برابر `1` است. | **بالا** | آسیب آشکاری ندارد؛ برای مسیرهای `IPv6` مرتبط است |
| `OBS-10` | مسیر پل `Shroudly → VLESS` مقدار `dropQuicOnWs = true` را ثابت می‌گذارد و `shroudlyDropQuic = false` را نادیده می‌گیرد. | **بالا** | نقص هم‌خوانی، بی‌ارتباط با کیفیت |

هیچ‌یک از موارد بالا شاهد آن نیست که Arena باعث افت گزارش‌شده می‌شود.

---

## ۱۰. برنامه‌ی تست روی دستگاه

تنها مبنای غایب: **همان ویدیوی اینستاگرام، همان شبکه، با Arena کاملاً متوقف.** این اندازه‌گیری هنوز ثبت نشده است؛ اول همان را بگیرید، چون بقیه‌ی تست‌ها فقط نسبت به آن معنا دارند.

قواعد همه‌ی اجراها:

- همان حساب، همان ویدیو/ریل، همان شبکه، همان سرور/خروج.
- بین اجراها اینستاگرام را `force-stop` کنید تا تصمیم کیفیت قبلی را دوباره استفاده نکند.
- برای هر اجرا سه عدد ثبت کنید: زمان تا اولین فریم، رزولوشن پایدار پس از ۳۰ تا ۶۰ ثانیه، و اینکه کیفیت بالا می‌رود یا نه.
- هر پیکربندی را ۳ بار تکرار کنید؛ `ABR` اینستاگرام نویزی است.

| شناسه | مقایسه | روش | تفسیر |
| :--- | :--- | :--- | :--- |
| **ت۰** | Arena کاملاً خاموش در برابر روشن (یک موتور) | سرویس را ببندید، نبودن `tun0` را تأیید کنید (`adb shell ip link`)، پخش کنید | اگر با Arena خاموش هم کیفیت پایین است، علت تونل Arena نیست |
| **ت۱** | `Aether` در برابر `Shroudly` در برابر `VLESS` با خروج یکسان | سه اجرا با همان ویدیو | جداکردن رفتار مشترک از رفتار موتور |
| **ت۲** | HD Boost روشن/خاموش، **فقط `Aether`**، با اتصال مجدد کامل | تغییر، قطع، اتصال | روی `Shroudly`/`VLESS` فقط شبکه‌ی زیرین عوض می‌شود (`OBS-03`) |
| **ت۳** | `fakeDnsEnabled` روشن/خاموش، **فقط `Aether`** | تغییر، اتصال مجدد؛ DNS تونل به `tunnelDns` واقعی می‌رسد | جداکردن رفتار DNS نگاشت‌شده از resolver واقعی |
| **ت۴** | DoH پیش‌فرض Multi-Race در برابر **DoH سفارشی + strict** در `Shroudly` | DoH سفارشی از پورت SOCKS شاردلی می‌رود، یعنی نقطه‌ی دید خروج | اگر کیفیت بهتر شد، `OBS-04` مرتبط است |
| **ت۵** | `dropQuic=false` در `Shroudly` در برابر پیش‌فرض | خاموش‌کردن `Drop QUIC` (مسیر `--smart-quic`) | آزمون اینکه عبور اجباری از `TCP` روی این خروج هزینه دارد یا نه |
| **ت۶** | `AdBlock` خاموش/روشن | فقط اگر `AdBlock` روشن باشد | رد کردن `OBS-08` |
| **ت۷** | ثبت وضعیت هنگام اتصال | دستورهای زیر | شاهد غایب `OBS-06` |

دستورهای ثبت:

```bash
adb logcat -c && adb logcat -s ArenaCore:V          # لاگ نیتیو Aether/VLESS
adb shell dumpsys connectivity | grep -iE 'VPN|tun0|Metered'
adb shell settings get global private_dns_mode
adb shell ip link show tun0                          # MTU و وضعیت
```

لاگ خود `Shroudly` از طریق بافر لاگ درون‌برنامه‌ای (`ShroudlyLogBuffer`) دیده می‌شود، نه با تگ `ArenaCore`.

برای هر تست ثبت کنید کدام مورد عوض شد: رزولوشن، زمان تا اولین فریم، یا فقط حس ذهنی «تار بودن». این‌ها حالت‌های خرابی متفاوتی هستند و فیکس متفاوتی می‌خواهند.

---

## ۱۱. این نقشه چه چیزی را **اثبات نمی‌کند**

- نشان نمی‌دهد که Arena کیفیت اینستاگرام را پایین می‌آورد.
- مشاهدات را بر اساس احتمال ایجاد مشکل گزارش‌شده رتبه‌بندی نمی‌کند.
- هیچ packet capture، اندازه‌گیری throughput یا ABR و هیچ مقایسه‌ی دستگاه‌به‌دستگاه ندارد.
- تنظیمات سمت خود اینستاگرام (Data Saver / media quality) را پوشش نمی‌دهد؛ این مورد باید پیش از هر تغییر کد روی دستگاه بررسی شود.

---

## ۱۲. ارجاعات کد

| حوزه | محل |
| :--- | :--- |
| `TUN` + `HEV` برای `Aether`/`Geph5` | `ArenaVpnService.ensureTunAndHevConfigured` |
| `TUN` + `HEV` برای `Shroudly` | `ArenaVpnService.ensureTunAndHevForLocalSocks` (`MTU = 8500`) |
| `TUN` + `HEV` برای `VLESS` | `ArenaVpnService.ensureTunAndHevForVless` (`MTU = 1380/1280`) |
| `Split Tunnel` و استثنای UID خودی | `ArenaVpnService.applySplitTunnelToBuilder` |
| `metered` / شبکه‌ی زیرین | `ArenaVpnService.syncUnderlyingPhysicalNetwork` |
| `MTU` اتر و `--arena-hd-stream` | `AetherCommandBuilder.computeEffectiveTunMtu`، `AetherCommandBuilder.build` |
| `--dns` اتر | `AetherCommandBuilder.build` (`settings.tunnelDns`) |
| YAML شاردلی (`mapdns`) | `ShroudlyEngineSession.buildHevYamlForShroudly` |
| Multi-Race DoH شاردلی | `ShroudlyDnsStack.MultiRaceDohForwarder` |
| رتبه‌بندی رکورد `A` | `ShroudlyDnsStack.ShroudlyCleanIpRanker` |
| DoH سفارشی شاردلی | `ShroudlyDnsStack.ShroudlyCustomDnsClient` |
| رله‌ی `UDP` و حذف `QUIC` در `VLESS` | `VlessWsEngineSession` (`dropQuicOnWs`، پورت‌های ۴۴۳/۸۰) |
| ارسال دامنه در `VLESS` | `VlessWsProtocol.VlessWire.encodeRequestHeader` (`ATYP_DOMAIN`) |
| حذف `QUIC` در `Geph5` | `GephRelaySession` (رله‌ی `UDP`، پورت ۴۴۳) |
| پیش‌فرض تنظیمات | `ArenaModels.GlobalSettings` |
| کنترل‌های UI | `GlobalNetworkScreen` → صفحه‌ی `TUN / Ports / DNS` |
