<div align="center">

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=6,11,20&height=200&section=header&text=Arena%20VPN&fontSize=58&fontColor=ffffff&animation=fadeIn&desc=%D9%88%D9%82%D8%AA%DB%8C%20%D8%A7%DB%8C%D9%86%D8%AA%D8%B1%D9%86%D8%AA%20%D9%85%DB%8C%E2%80%8C%D8%A8%D8%B1%D8%AF%D8%8C%20%D8%A2%D8%B1%D9%86%D8%A7%20%D9%85%DB%8C%E2%80%8C%D9%85%D8%A7%D9%86%D8%AF&descAlignY=75&descSize=16" alt="Arena VPN — وقتی اینترنت می‌برد، آرنا می‌ماند"/>

<p style="font-size: 18px; color: #64748B; margin-top: -10px">
  <strong>نه یک فیلترشکن دیگر. چهارتا.</strong> 🔵🟠🟢🟣<br/>
  Aether <span style="color:#0EA5E9">×</span> Shroudly <span style="color:#F97316">×</span> Geph5 <span style="color:#22C55E">×</span> VLESS-WS — در یک APK، بدون روت، بدون Xray
</p>

<p>
  <a href="https://github.com/surena-prog/arena-vpn2/releases/latest"><img src="https://img.shields.io/github/v/release/surena-prog/arena-vpn2?display_name=release&label=دانلود&style=for-the-badge&color=0EA5E9" alt="دانلود"/></a>
  <a href="https://github.com/surena-prog/arena-vpn2/releases/latest"><img src="https://img.shields.io/github/v/release/surena-prog/arena-vpn2?include_prereleases=false&label=آخرین%20نسخه&style=for-the-badge&color=22C55E" alt="Latest verified release"/></a>
  <a href="#-چرا-قابل-اعتماد-است"><img src="https://img.shields.io/badge/Open%20Source%20%2F%20متن%E2%80%8Cباز-Yes-22C55E?style=for-the-badge" alt="Open Source / متن‌باز"/></a>
  <a href="PRIVACY.md"><img src="https://img.shields.io/badge/No%20Server--Side%20Logs%20%2F%20بدون%20لاگ%20سروری-Yes-0F172A?style=for-the-badge" alt="No server-side logs / بدون لاگ سروری"/></a>
</p>

<p>
  <a href="user-guide/fa/README.md">🇮🇷 فارسی — ۱۵ دقیقه تا وصل</a> &nbsp;·&nbsp;
  <a href="https://github.com/surena-prog/arena-vpn2/releases/latest">⬇️ دانلود آخرین نسخه</a> &nbsp;·&nbsp;
  <a href="#english">🇬🇧 English</a> &nbsp;·&nbsp;
  <a href="https://t.me/arena_vpn">✈️ تلگرام</a>
</p>

> [!IMPORTANT]
> 🔒 **حریم خصوصی:** همهٔ داده فقط روی گوشی شما می‌ماند — هیچ کپی در جای دیگر ذخیره نمی‌شود. Arena فقط یک اپلیکیشن است، نه سرویس سروری.

<img src="https://img.shields.io/github/downloads/surena-prog/arena-vpn2/total?label=نصب‌ها&style=flat-square&color=6366f1" alt="نصب‌ها"/>
<img src="https://img.shields.io/github/stars/surena-prog/arena-vpn2?label=ستاره&style=flat-square" alt="ستاره"/>
<img src="https://img.shields.io/badge/Android-10→15-22C55E?style=flat-square" alt="Android"/>
<img src="https://img.shields.io/badge/App%20Size%20%2F%20اندازه%20برنامه-~35MB-0EA5E9?style=flat-square" alt="App size / اندازه برنامه"/>

</div>

---

### 😤 یک نصب، چهار راه فرار

فیلترشکن امروز `stall16k` می‌شود، فردا روی `10.10.34.*` جواب نمی‌دهد — **Arena برای همین ساخته شد:**

- 🔵 **Aether** بسته شد؟ → 🟠 **Shroudly** از دیوار DPI می‌پرد
- 🟠 آن هم بسته شد؟ → 🟢 **Geph** از تونل‌های مخفی عبور می‌کند
- 🌿 همه‌چیز آرام است؟ → 🟣 **VLESS** با IP تمیز پرواز می‌کند

تو فقط دکمه را می‌زنی — **حافظهٔ هر شبکه** خودش یادش می‌ماند روی MCI چه جواب داد، روی ایرانسل چه.

**[▶️ ببین چطور ۳۰ ثانیه‌ای وصل می‌شود](#-نصب-۳۰-ثانیه-ای)** &nbsp;|&nbsp; **[💡 از کجا الهام گرفتیم](user-guide/fa/16-inspirations.md)**

```mermaid
flowchart LR
    A["📱 تو<br/>دکمه را زدی"] --> B{"🧠 AutoPilot<br/>کدام موتور؟"}
    B -->|SNI بسته| C["🟠 Shroudly<br/>zapret/ByeDPI"]
    B -->|عادی| D["🔵 Aether<br/>MASQUE/WARP"]
    B -->|قطع سراسری| E["🟢 Geph5<br/>8 توپولوژی"]
    B -->|سرور شخصی| F["🟣 VLESS<br/>IP تمیز"]
    C & D & E & F --> G["🌐 اینترنت آزاد<br/>TUN 198.18.0.1"]
    style B fill:#0EA5E9,stroke:#0284C7,color:#fff
    style G fill:#22C55E,stroke:#16A34A,color:#fff
```

> *همه از یک تونل `198.18.0.1/24` می‌روند — بدون لوپ، بدون روت. نقشه کامل: [`user-guide/fa/10-global-network.md`](user-guide/fa/10-global-network.md)*

---

## ✨ چرا این یکی فرق دارد؟

| | چه می‌کند | چرا مهم است |
|:---:|---|---|
| 🧠 | **حافظهٔ هر شبکه تا ۳۰ روز** — کدام ترفند روی MCI جواب داد، روی ایرانسل چه | برگشت به خانه = وصل شدن آنی (`0-RTT`) بدون تست اضافه |
| 🔍 | **اسکنر IP تمیز** — صدها IP روی پورت‌های `443` تا `8443` موازی تست + فال‌بک Anycast هر ۶ ساعت | حدس لازم نیست — Arena اندازه می‌گیرد. اسکن فقط با اجازهٔ تو اجرا می‌شود |
| 🧪 | **BlockCheck** — یوتیوب، دیسکورد و کلادفلر جداگانه زنده تست می‌شوند | مثل دکتر که قبل تجویز آزمایش می‌گیرد: روی **اپراتور خودت در همین لحظه** چه جواب می‌دهد |
| 🛡️ | **بدون لاگ سروری** — سرور خروجی مرکزی نداریم؛ خروج دست خودت است (WARP/VLESS/Geph) | گزارش‌های تشخیصی روی دستگاه می‌مانند. جزئیات: [`docs/01-architecture-overview.md`](docs/01-architecture-overview.md) · [PRIVACY](PRIVACY.md) |

<div align="center">

| 🔵 Aether | 🟠 Shroudly | 🟢 Geph5 | 🟣 VLESS |
|:---:|:---:|:---:|:---:|
| روزمره + استریم — `MASQUE H3/H2` · WARP · Tor | وقتی TLS را زدند — `C11` · zapret2 · DoH 14 مسیره | وقتی همه چیز مرد — ۸ توپولوژی · MelPoW | سرورت + IP تمیز — Zero-Xray · Warm Pool |
| **Rust + BoringSSL** | **C11 16KB** | **Rust rustls** | **Kotlin Zero-Go** |

*جزئیات صادقانه هر موتور: [💡 فصل ۱۶ — از کجا آمدیم](user-guide/fa/16-inspirations.md)*

</div>

---

## ⬇️ نصب ۳۰ ثانیه‌ای — بدون ترس

<div align="center">

### [**📥 آخرین APK را از Releases بگیر**](https://github.com/surena-prog/arena-vpn2/releases/latest)

`Arena-arm64-v8a-release.apk` — حدود ۳۵ مگابایت؛ `Arena-universal-release.apk` برای گوشی قدیمی

</div>

> ℹ️ لینک بالا همیشه **جدیدترین نسخهٔ تأییدشده (Latest)** را می‌دهد. بیلدهای شبانه `Pre-release`/`Pinned` نام دارند و Latest نیستند — اگر می‌خواهی «آخرین واقعی» را برداری، همین لینک کافی است.

| قدم | | توضیح |
|:---:|:---:|---|
| **1** | `⬇️` | لینک بالا → ذخیره |
| **2** | `⚠️` | مرورگر می‌گه «نصب ناشناس» → **تایید** (فقط همین یک بار) |
| **3** | `🛡️` | سپر گوگل گیر داد؟ → [**راهنمای ۲۰ ثانیه‌ای**](user-guide/fa/01-install.md#-خطای-سپر-گوگل-را-کامل-بخوان-—-ترسناک-نیست) — ویروس نیست، چون از Play Store نیامده‌ای |
| **4** | `🔐` | Arena → **Allow VPN** → دکمه مداری را بزن → `198.18.0.1` زنده! |

<details>
<summary>📱 اسکرین‌شات‌ها — ببین قبل نصب</summary>

تصاویر واقعی Pixel 8: [docs/images/README.md](docs/images/README.md)

</details>

---

## 🆚 با بقیه چه فرقی دارد؟

|  | Arena | Outline | V2RayNG / Xray | 1.1.1.1 / WARP |
|---|:---:|:---:|:---:|:---:|
| **چند موتور** | ✅ ۴ تا | ❌ ۱ | ❌ ۱ | ❌ ۱ |
| **بدون روت DPI bypass** | ✅ C11 | ❌ | ❌ | ❌ |
| **حافظه هر شبکه** | ✅ ۳۰ روز | ❌ | ❌ | ❌ |
| **اسکنر IP تمیز** | ✅ ۶ پورت | دستی | دستی | ❌ |
| **حجم APK** | **~35MB** | ~40MB | **~70MB+** | ~50MB |
| **Open Source / متن‌باز** | ✅ AGPL | ✅ | ✅ | ❌ |

> ادعای خاصی نیست — Arena مجموعهٔ `zapret + Xray + Geph + WARP` را در یک APK بدون روت گرد آورده است. [مقایسه فنی کامل](user-guide/fa/16-inspirations.md#4-vless-ws---سبک-سریع-بدون-xray)

---

## 🗺️ ۶۰ ثانیه تا اولین تونل

1. **پروفایل:** `پروفایل‌ها → جدید` → `aether://` یا `vless://` را Paste کن (یا QR دوستت را اسکن)
2. **وصل:** `خانه → دکمه ⭕` → پاد شیشه‌ای: وضعیت + تایمر ⏱ + IP خروج (بزن کپی)
3. **چک:** `خانه → تست نشت` → `DNS ✓ IPv4 ✓ IPv6 ✓` → تبریک، تو آزادی

نتوانستی؟ `Global → BlockCheck → Copy` + `Console → Copy` را در [Issue](https://github.com/surena-prog/arena-vpn2/issues/new) بگذار — با تگ `FT-SH-*` در ۲۴ ساعت تست می‌کنیم.

**راهنمای کامل فارسی:** [📘 user-guide/fa/README.md](user-guide/fa/README.md) — ۱۷ فصل، هر فصل ۳-۸ دقیقه

---

## 🔬 چرا قابل اعتماد است؟

|  | توضیح |
|:---:|---|
| ۱۳/۱۳ | `verify-contracts.py` — هر مرز JNI/CLI/env قبل مرج چک می‌شود. شکست = CI قرمز |
| ✅ | صدها چک C11 تحت `ASan+UBSan+TSan+fanalyzer` — صفر خطا |
| ۱۳۰/۵۸ | Kotlin main/test — هر فایل `.kt` در inventory ثبت‌شده، یتیم نمی‌ماند |
| ۶ باینری | `libarena_jni + libshroudlycore + libgeph5 + libhev + lyrebird + psiphon` — SBOM پین، قابل بازتولید |
| ✍️ ساین | هر APK قبل از انتشار با `apksigner verify` روی **همان کلید ریلیز** چک می‌شود — ساین debug هرگز منتشر نمی‌شود |

> ادعا کافی نیست — **اثبات** مهم است. بیلد را خودت بساز: `./scripts/fetch-native.sh && ./gradlew assembleRelease` (بدون Rust، 90 ثانیه)

<details>
<summary>🏗️ معماری یک نگاه — dual-process، بدون لوپ</summary>

```mermaid
flowchart TB
    subgraph UI["📱 Main Process — 60/120fps"]
        Compose[Compose UI]
    end
    subgraph VPN[":vpn Process — همه .so اینجا"]
        SVC[ArenaVpnService<br/>TUN 198.18.0.1/24]
        Aether[libarena_jni.so]
        Shroudly[libshroudlycore_jni.so]
        Geph[libgeph5.so]
        VLESS[VLESS-WS Warm Pool]
        Hev[libhev + mapdns 198.19.0.0/16]
    end
    Compose -- JSON + broadcast --> SVC
    SVC --> Aether & Shroudly & Geph & VLESS & Hev --> Internet{{🌐}}
```

*Golden invariants: [docs/README.md](docs/README.md) — نقض کنی CI می‌زندت*

</details>

---

## English

**Arena — 4 censorship engines, one APK, no root, no Xray.**

| Engine | When to use | Stack |
|---|---|---|
| **Aether** | Daily, streaming | Rust + BoringSSL · MASQUE H3/H2, WARP, Tor |
| **Shroudly** | DPI eats TLS | C11 · zapret2 + ByeByeDPI, 14-DoH race |
| **Geph5** | Total blackout | Rust · 8 topologies, MelPoW |
| **VLESS-WS** | Your server + clean IP | Kotlin · Zero-Xray, on-demand scanner + 6h pool |

> **Proven on Iranian networks** — per-network memory, BlockCheck 5 packs, clean-IP scanner (runs only when you ask), 0-RTT warm pool. No centralized server-side logs; diagnostics stay on-device. / لاگ سروری جمع‌آوری نمی‌شود.

**Install in 30s:** [Releases → Latest](https://github.com/surena-prog/arena-vpn2/releases/latest) → `Arena-arm64-v8a-release.apk` → Allow VPN → Hit orbital button → `198.18.0.1` alive.

**Build:** `./scripts/fetch-native.sh && ./gradlew assembleRelease` — verify: `python3 scripts/verify-contracts.py --verbose`

Full docs: [docs/README.md](docs/README.md) · User Guide: [user-guide/en/README.md](user-guide/en/README.md) · Inspirations (honest): [16-inspirations.md](user-guide/en/16-inspirations.md)

---

<details>
<summary><strong>FAQ — سوالات تکراری (برای گوگل و تو)</strong></summary>

**آیا نیاز به روت دارد؟** نه — همه `mmap+vmsplice+splice` در userspace.

**اطلاعاتم کجا می‌رود؟** پروفایل‌ها و گزارش‌های تشخیصی روی دستگاه می‌مانند؛ خروج دست خود کاربر است (WARP/VLESS/Geph) و سرور مرکزی برای جمع‌آوری لاگ نداریم. / **Where does my data go?** Profiles and diagnostics stay on-device; there is no central server collecting logs. [حریم خصوصی / Privacy](PRIVACY.md).

**فرق با V2Ray چیست؟ / How is it different from V2Ray?** V2Ray یک موتور با Go است؛ Arena چهار موتور دارد. حجم APK به معماری و build بستگی دارد؛ برای اندازهٔ دقیق، فایل Release را بررسی کن. / Arena provides four engines; APK size depends on the ABI and build, so check the release asset for its exact size. [مقایسه](user-guide/fa/16-inspirations.md)

**کدام نسخه را نصب کنم؟ / Which build should I install?** فقط **Latest** را بگیر: لینک «دانلود آخرین نسخه» در بالای همین صفحه. نسخه‌های `Pinned`/`Pre-release` بیلد خودکار شبانه‌اند و برای کاربر عادی لازم نیستند. / Grab the **Latest** release only — the download link at the top of this page.

**چطور باگ گزارش دهم؟** `System & Style → Console → Copy` + `Global → BlockCheck → Copy` + نام اپراتور در Issues.

</details>

<div align="center">

### 🔍 فیلترشکن · فیلترشکن قوی · فیلترشکن بدون قطعی · وی پی ان ایران · VPN ایران · رفع فیلتر یوتیوب · رفع فیلتر تلگرام · VLESS · WARP · MASQUE · anti-censorship · Iran VPN

**AGPL-3.0-only** + MIT `core/shroudly/` · ببین [LICENSE](LICENSE)

*MVP ساخته شده با 💙 برای شبکه‌های سخت — [شروع کن →](user-guide/fa/README.md)*

</div>

<img width="100%" src="https://capsule-render.vercel.app/api?type=waving&color=gradient&customColorList=6,11,20&height=100&section=footer&text=&fontSize=0" alt="footer"/>

<!-- SEO: Arena VPN فیلترشکن اندروید بدون فیلتر بدون قطعی VLESS WARP MASQUE Geph zapret DPI bypass Iran -->
