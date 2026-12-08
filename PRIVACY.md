# حریم خصوصی — Privacy Policy

<p align="center"><strong>هیچ داده‌ای جمع‌آوری نمی‌شود. همین.</strong><br/>We collect nothing. That's it.</p>

> **آخرین آپدیت:** 2026-11-23 · v2.4.0 · [🇮🇷 فارسی](#فارسی) · [🇬🇧 English](#english)

---

## فارسی

### چه چیزی جمع‌آوری **نمی‌شود**
- ❌ اکانت، ایمیل، شماره
- ❌ تاریخچه مرور، DNS، محتوای ترافیک
- ❌ هیچ SDK تحلیلی (Firebase و ...) — حتی کرش بدون اینکه خودت "Copy" بزنی فرستاده نمی‌شود
- ❌ لاگ IP روی هیچ سرور Arena — **Arena هیچ سرور خروجی ندارد**. خروجی متعلق به خود کاربر است (WARP شخصی، VLESS شخصی، Geph شخصی)

### مالکیت — دادهٔ شما فقط متعلق به شماست
- پروفایل‌ها (`aether://`, `vless://`)، تنظیمات، کش هر شبکه — **فقط روی گوشی شما** در `AtomicFile` ذخیره می‌شود. هیچ کپی، بک‌آپ یا دسترسی دیگری وجود ندارد.
- اگر اپ پاک شود، همهٔ داده پاک می‌شود. اگر گوشی در اختیار دیگری قرار گیرد، داده با رمز `AES-GCM` محافظت شده است. **هیچ داده‌ای خارج از دستگاه نگهداری نمی‌شود.**
- کش هر شبکه فقط «کدام ترفند برنده شد» را ۳۰ روز نگه می‌دارد — نه کجا رفتید.

### چه فرستاده می‌شود
فقط داده‌ای که موتور انتخابی برای برقراری تونل نیاز دارد (مثلاً handshake MASQUE به مقصد انتخابی) ارسال می‌شود. هیچ تله‌متری اضافه‌ای وجود ندارد. لاگ `Console` فقط زمانی ساخته می‌شود که گزینه "Copy" انتخاب شود.

> اگر درخواست داده شود، پاسخ روشن است: «لاگی برای ارائه وجود ندارد — چون سروری وجود ندارد»

---

## English

Arena operates **no exit servers**. Each user's exit is their own Aether/VLESS/Geph5 endpoint. There is nothing to log, nothing to hand over.

- No account, email, phone
- No browsing/DNS/traffic logs
- No analytics SDK — logs only when you tap "Copy"
- On-device only: profiles, settings, per-network cache (30d)

Contact: [GitHub Issues](https://github.com/surena-prog/arena-vpn2/issues)

---

<p align="center"><em>این سیاست عمداً کوتاه است — حریم خصوصی نباید ۱۰ صفحه باشد.</em></p>
