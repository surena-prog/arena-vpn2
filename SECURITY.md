# گزارش امنیتی — Security

اگر آسیب‌پذیری یا فایل مشکوکی پیدا کردید، جزئیات قابل سوءاستفاده، پروفایل‌ها، کلیدها و لاگ‌های خام را در Issue عمومی منتشر نکنید.

1. در صفحهٔ مخزن، از **Security → Report a vulnerability** استفاده کنید، اگر این گزینه فعال است.
2. اگر مسیر خصوصی در دسترس نیست، یک Issue عمومی **بدون جزئیات حساس** باز کنید و برای هماهنگیِ مسیر خصوصی درخواست بدهید. Issue عمومی بعداً به‌طور خودکار خصوصی نمی‌شود.
3. نسخه، commit یا هش APK، شرایط بازتولید و نتیجهٔ مورد انتظار/مشاهده‌شده را پس از حذف اطلاعات حساس و از مسیر خصوصی ارائه کنید.

برای زمان پاسخ، اصلاح، اختصاص CVE یا ممیزی مستقل، تعهد زمانی یا تضمینی نداریم. وضعیت بررسی‌های خودکار را در اجرای مربوط در GitHub Actions ببینید؛ عبور از CI اثبات نبود آسیب‌پذیری نیست.

## تأیید انتشار

فایل را از [Releases](https://github.com/surena-prog/arena-vpn2/releases) تهیه کنید و راهنمای [بررسی SHA-256، امضای APK و محدودیت‌های اثر انگشت کلید](docs/verification-and-field-method-fa.md) را دنبال کنید. اگر Play Protect فایل را مضر تشخیص داد یا اصالت آن روشن نیست، نصب نکنید و محافظت را خاموش نکنید. هشِ منتشرشده کنار فایل، بدون تأیید مستقل گواهی، به‌تنهایی اصالت را اثبات نمی‌کند.

---

# Security reporting

Use GitHub **Security → Report a vulnerability** if enabled. Otherwise open an issue without sensitive details to request a private reporting channel; public issues do not become private automatically. Never post credentials, user profiles or raw logs publicly. No response, fix or CVE timeline is guaranteed. See [release verification](docs/verification-and-field-method-fa.md) for checksum and APK-signature checks and their limitations. Do not disable Play Protect or install a file flagged as harmful.
