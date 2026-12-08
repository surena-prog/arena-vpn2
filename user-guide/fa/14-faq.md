# ۱۴ — پرسش‌های پرتکرار

---

## 🔐 امنیت و حریمِ خصوصی

<details>
<summary>🔐 root می‌خواهد؟</summary>

**نه.** فقط `VpnService` اندروید — بدونِ root ✅ — روی گوشیِ معمولی کار می‌کند.

</details>

<details>
<summary>📊 داده کجا می‌رود؟ خروجی دستِ کیست؟</summary>

خروجی متعلق به خود کاربر است (Aether / VLESS / Geph5) — Arena فقط یک کلاینت است و سروری ندارد. داده روی دستگاه با AES-GCM رمزگذاری می‌شود.

</details>

<details>
<summary>📝 لاگ می‌گیرید؟ `IP` ثبت می‌شود؟</summary>

**نه.** فقط کشِ ۳۰ روزه هر شبکه برای یادآوریِ ترفندِ برنده — نه تاریخچهٔ وب‌گردی. لاگِ تشخیصی فقط در RAM و موقت.

</details>

<details>
<summary>🛡️ سپرِ گوگل می‌گوید خطرناک است — ویروس است؟</summary>

**نه.** چون Arena خارجِ Play Store است، Play Protect هر APK ناشناس را هشدار می‌دهد — نه فقط Arena. روی **More details → Install anyway** بزن. توضیحِ کامل با تصویر در [نصب → سپرِ گوگل](./01-install.md#-خطای-سپر-گوگل-را-کامل-بخوان-—-ترسناک-نیست).

</details>

<details>
<summary>🔒 نصبِ به‌هرحال امن است؟</summary>

بله — اگر از همین ریپازیتوری (`github.com/surena-prog/arena-vpn2/releases`) دانلود کرده‌ای. بیلدها متن‌باز و قابلِ بازرسی‌اند؛ سپرِ گوگل بعدِ نصب دوباره روشن می‌ماند — فقط همین یک فایل استثنا شد.

</details>

<details>
<summary>📦 از کجا بفهمم فایل دست‌کاری نشده؟</summary>

در صفحهٔ هر Release هشِ SHA-256 نوشته شده — با هشِ فایلِ دانلودی مقایسه کن. آپدیترِ داخلِ برنامه هم همین هش را چک می‌کند — دست‌کاری نصب نمی‌شود.

</details>

---

## ⚡ سرعت و اتصال

<details>
<summary>🔗 چرا اول وصل نمی‌شود؟</summary>

`AutoPilot` چند مسیر را موازی می‌سنجد — ۱۰ ثانیه صبر کن. اگر نشد، موتور را به `Shroudly` ببر یا از [عیب‌یابی](./13-troubleshooting.md) ۵ چک را برو.

</details>

<details>
<summary>🐢 چرا کند است؟</summary>

۱) پینگِ 1-RTT بزن — بالای ۳۰۰ms؟ لوکیشن را DE/NL کن. ۲) `MTU` را `۱۲۰۰` بگذار روی `MCI`. ۳) توپولوژیِ `VLESS` را ساده کن.

</details>

<details>
<summary>🔋 باتری زیاد می‌خورد؟</summary>

Arena → Battery → Unrestricted بگذار، وگرنه اندروید تونل را می‌کُشد و دوباره وصل می‌شود — همین قطع و وصل باتری می‌خورد. حالتِ Proxy-Only کم‌مصرف‌تر است.

</details>

<details>
<summary>📶 وای‌فای آره، سیم‌کارت نه؟</summary>

کشِ جدا! هر شبکه حافظهٔ خودش را دارد — Wi-Fi Toggle کن یا Smart Scan بزن تا برای سیم‌کارت هم ترفندِ برنده پیدا کند.

</details>

<details>
<summary>🧠 `Hybrid Smart` چیست؟</summary>

۹۵٪ ترافیک مستقیم می‌رود، فقط سایت‌های تحریمی از خارج — سریع و باز ⚡ — برای استریم و بانک عالی است.

</details>

<details>
<summary>🆘 همه چیز بسته — چه کنم؟</summary>

`Geph5` — نجاتِ اضطراری با ۸ توپولوژی 🟢 — بگذار روی `Auto` و وصل شو. کندتر ولی رد می‌شود.

</details>

---

## 📦 پروفایل و تنظیمات

<details>
<summary>🔌 پروکسی برای اپِ دیگر می‌دهد؟</summary>

بله — `Proxy-Only 127.0.0.1:10808` — فقط اپ‌هایی که به پروکسی می‌دهی از تونل می‌گذرند؛ بقیه مستقیم. برای مرورگرِ خاص عالی است.

</details>

<details>
<summary>🟣 `VLESS` چیست؟ فرقِ `Xray`؟</summary>

VLESS-WS بدونِ `Xray` — فقط `vless://` را Paste کن؛ سبک‌تر 🪶 و بدونِ هستهٔ جدا.

</details>

<details>
<summary>🔍 `IP` تمیز چیست؟</summary>

`IP` Anycast که مسدود نشده و نزدیک است — اسکنر صدها `IP` را تست می‌کند و سریع‌ترین را می‌گذارد؛ لازم نیست دستی حدس بزنی.

</details>

<details>
<summary>📷 `QR` کار نمی‌کند؟</summary>

نورِ کافی + لنزِ تمیز + مجوزِ دوربین را چک کن. نشد، لینک را Paste کن — فرقی نمی‌کند.

</details>

<details>
<summary>🔄 اشتراک آپدیت نمی‌شود؟</summary>

اول تونل را وصل کن، بعد Subscriptions → Refresh بزن — داخلِ تونل امن‌تر است و امضای Ed25519 راحت‌تر می‌خورد.

</details>

<details>
<summary>🌐 Split Tunnel کدام را بگذارم؟</summary>

نمی‌دانی → ALL_APPS (پیش‌فرض). می‌خواهی فقط مرورگر برود → ONLY_SELECTED. بانکی‌ها را مستقیم می‌خواهی → EXCLUDE_SELECTED.

</details>

---

> [!TIP]
> 💬 **سوالِ دیگری داری؟** در GitHub Issues مطرح کن — همین راهنما با بازخورد کاربران بهتر می‌شود! 🙏<br>
پاسخ معمولاً زیر ۲۴ ساعت — با لاگ Console + نتیجهٔ BlockCheck پیام بگذار

---

[⬅️ عیب‌یابی](./13-troubleshooting.md) &nbsp;·&nbsp; [واژه‌نامه ➡️](./15-glossary.md) &nbsp;·&nbsp; فصل ۱۴ از ۱۷