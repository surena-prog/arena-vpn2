# 🖼️ user-guide/images — گالری تصویرهای راهنما

<div align="center">

![Arena — بنر](hero.svg)

**همهٔ تصویرهای این پوشه تولیدشده‌اند — نه اسکرین‌شاتِ خام.**

</div>

هر تصویر یک **SVG** است که از توکن‌های واقعیِ رابطِ کاربریِ Arena
(همان رنگ‌ها و رشته‌هایی که در `ui-preview/styles.css` و کد Compose نگه‌داری می‌شوند)
توسطِ [`scripts/gen-ui-figures.py`](../../scripts/gen-ui-figures.py) ساخته می‌شود.

**چرا SVG تولیدشده؟**

- درختِ گیت متنی می‌ماند — بدونِ فایلِ باینریِ مرموز؛
- تصویرها هیچ‌وقت «جا نمی‌افتند» — دروازهٔ [`scripts/check-figures.py`](../../scripts/check-figures.py)
  در هر اجرا، همه‌چیز را راستی‌آزمایی می‌کند: تولیدِ بدونِ انحراف، XML سالم، بدونِ تصویرِ یتیم، بدونِ لینکِ مرده؛
- با تغییرِ رابط، یک دستور کافی است:

```bash
python3 scripts/gen-ui-figures.py          # بازتولید
python3 scripts/gen-ui-figures.py --check  # راستی‌آزمایی (دروازهٔ CI)
```

---

## گالری

| تصویر | صفحه | فصل |
|:---:|:---|:---:|
| <img src="home.svg" width="150" alt="خانه"> | 🏠 **خانه** — اوربِ اتصال، چیپ‌های موتور، آمارِ زنده | [۰۳](../fa/03-home.md) |
| <img src="profiles.svg" width="150" alt="پروفایل‌ها"> | 👤 **پروفایل‌ها** — فهرست، چیپِ موتور، سلامت | [۰۴](../fa/04-profiles.md) |
| <img src="engines.svg" width="150" alt="موتورها"> | ⚙️ **موتورها** — چهار موتور در یک نگاه | [۰۵](../fa/05-engines.md) |
| <img src="aether.svg" width="150" alt="Aether"> | 🔵 **Aether** — مودهای MASQUE/WARP/Tor | [۰۶](../fa/06-aether.md) |
| <img src="shroudly.svg" width="150" alt="Shroudly"> | 🟠 **Shroudly** — پریست‌ها و AutoPilot | [۰۷](../fa/07-shroudly.md) |
| <img src="geph5.svg" width="150" alt="Geph5"> | 🟢 **Geph5** — انتخابِ توپولوژی | [۰۸](../fa/08-geph5.md) |
| <img src="vless-scanner.svg" width="150" alt="اسکنر VLESS"> | 🟣 **VLESS** — اسکنرِ IP تمیز | [۰۹](../fa/09-vless.md) |
| <img src="global.svg" width="150" alt="شبکه جهانی"> | 🌐 **شبکهٔ جهانی** — نقشهٔ سلامت و AUTO_SENSE | [۱۰](../fa/10-global-network.md) |
| <img src="privacy.svg" width="150" alt="حریم خصوصی"> | 🛡 **حریمِ خصوصی** — بدونِ لاگ، قفلِ DNS | [۱۱](../fa/11-privacy.md) |
| <img src="widgets.svg" width="150" alt="ویجت‌ها"> | 🧩 **ویجت‌ها** — ویجت و کاشیِ سریع | [۱۲](../fa/12-widgets-automation.md) |
| <img src="install-hero.svg" width="150" alt="نصب"> | 📥 **نصب** — دانلود و نصب در سه قدم | [۰۱](../fa/01-install.md) |
| <img src="first-connect.svg" width="150" alt="اولین اتصال"> | 🔑 **اولین اتصال** — مجوزِ VPN | [۰۲](../fa/02-first-connection.md) |
| <img src="play-protect-warning.svg" width="150" alt="سپر گوگل — هشدار"> | 🛡 **Play Protect** — هشدار | [۰۱](../fa/01-install.md) · [۱۳](../fa/13-troubleshooting.md) |
| <img src="play-protect-allow.svg" width="150" alt="سپر گوگل — نصب به‌هرحال"> | 🛡 **Play Protect** — نصب به‌هرحال | [۰۱](../fa/01-install.md) · [۱۳](../fa/13-troubleshooting.md) |

---

## قواعد

- **نام‌گذاری:** نامِ فایل‌ها را تغییر نده — فصل‌های راهنما با همین نام‌ها لینک می‌شوند.
- **بازتولید:** خروجیِ `gen-ui-figures.py` بایت‌به‌بایت پایدار است؛ بازتولیدِ بدونِ تغییر، دیف خالی می‌دهد.
- **اسکرین‌شاتِ واقعی؟** اگر روزی اسکرین‌شاتِ دستگاه خواستی، با نامِ `<screen>-app.png` اضافه کن
  و در فصل لینک کن — دروازهٔ `check-figures.py` هر تصویرِ ارجاع‌شده را خودکار می‌پذیرد
  (فقط نباید یتیم بماند یا لینکش مرده باشد).

<div align="center"><sub>ساخته‌شده با 💙 — تصویرها همیشه با کد هم‌نسخه‌اند.</sub></div>
