# Arena VPN

یک کلاینت متن‌باز VPN و پروکسی برای اندروید، با چند موتور اتصال و ابزارهای تشخیصی. Arena تلاش می‌کند گزینه‌های مختلف اتصال را در یک برنامه در دسترس قرار دهد؛ موفقیت اتصال، سرعت و حفظ حریم خصوصی به شبکه، تنظیمات و ارائه‌دهندهٔ خروجی انتخابی وابسته است.

[دریافت نسخه‌ها](https://github.com/surena-prog/arena-vpn2/releases) · [راهنمای فارسی](user-guide/fa/README.md) · [English guide](user-guide/en/README.md) · [مستندات فنی](docs/README.md) · [گزارش مشکل](https://github.com/surena-prog/arena-vpn2/issues)

## امکانات

- **Aether** برای اتصال و انتقال از طریق گزینه‌های قابل پیکربندی، از جمله MASQUE و زنجیره‌ها.
- **Shroudly** برای راهبردهای عبور از اختلال و DPI؛ **Geph5** برای مسیرهای مبتنی بر Geph؛ و **VLESS over WebSocket** برای پروفایل‌های سازگار.
- حالت VPN مبتنی بر Android VpnService و تنظیمات پروکسی، پروفایل‌ها، ابزارهای تشخیص شبکه و رابط فارسی و انگلیسی.
- امکانات هر موتور و محدودیت‌های آن را در [راهنمای کاربران](user-guide/README.md) و [معماری](docs/01-architecture-overview.md) ببینید. همهٔ مسیرها در همهٔ شبکه‌ها قابل دسترس نیستند.

## نصب و شروع

1. از [صفحهٔ انتشارها](https://github.com/surena-prog/arena-vpn2/releases) نسخهٔ مناسب دستگاه را دریافت کنید و اعتبار و منبع فایل را بررسی کنید.
2. فایل APK را نصب کنید؛ در صورت نیاز مجوز نصب از منبع انتخابی را در اندروید بدهید.
3. برنامه را باز کنید، پروفایل و موتور مناسب را انتخاب یا تنظیم کنید و مجوز VPN اندروید را تأیید کنید.
4. اگر اتصال برقرار نشد، تنظیمات پروفایل و دسترسی شبکه را بررسی کنید؛ [راهنمای فارسی](user-guide/fa/README.md) مسیرهای بیشتر را توضیح می‌دهد.

حداقل نسخهٔ پشتیبانی‌شده Android 10 (API 29) است. Arena جایگزین ارزیابی امنیت ارائه‌دهندهٔ VPN، سرور یا شبکهٔ شما نیست.

## حریم خصوصی و امنیت

پروفایل‌ها، تنظیمات و اطلاعات تشخیصی می‌توانند روی دستگاه ذخیره شوند. اتصال به سرویس‌های انتخاب‌شده مستلزم تبادل داده با آن‌ها و شبکه‌های واسط است؛ سیاست و قابلیت مشاهدهٔ آن‌ها به خودشان بستگی دارد. گزارش‌های تشخیصی را پیش از اشتراک‌گذاری از نظر اطلاعات حساس بررسی کنید. برای جزئیات پروژه [PRIVACY.md](PRIVACY.md) و برای گزارش آسیب‌پذیری [SECURITY.md](SECURITY.md) را ببینید.

## توسعه و آزمایش

کد اندروید در `app/`، موتورهای بومی در `core/` و پل JNI در `rust/` قرار دارند. برای ساخت کامل به JDK 17، Android SDK و کتابخانه‌های بومی متناسب با ABI نیاز دارید. راهنمای دقیق در [ساخت و CI](docs/06-build-ci-and-release.md) آمده است.

```bash
# بررسی‌های محلی C، قراردادها و ساختار کد
bash scripts/preflight.sh

# تست JVM و lint؛ بدون کتابخانه‌های بومی، خروجی مناسب انتشار نیست
./gradlew testReleaseUnitTest lintVitalRelease -PallowMissingNativeLibs=true
```

[راهنمای آزمایش و عیب‌یابی](docs/validation/test-lab.md) تفکیک تست‌های محلی، شبیه‌ساز و دستگاه واقعی و محدودیت‌های هر کدام را توضیح می‌دهد. موفقیت CI به معنی تضمین عملکرد همهٔ شبکه‌ها یا نبود همهٔ خطاها نیست.

## مشارکت و مجوز

پیش از ارسال تغییرات، [CONTRIBUTING.md](CONTRIBUTING.md) را بخوانید. مجوز پروژه در [LICENSE](LICENSE) و اطلاعیه‌های وابستگی‌ها در `app/src/main/assets/licenses/NOTICES.txt` قرار دارند.

## English

Arena VPN is an open-source Android VPN and proxy client combining Aether, Shroudly, Geph5 and VLESS-WS. Connection availability and privacy depend on the selected network, configuration and exit provider. See the [English user guide](user-guide/en/README.md), [engineering documentation](docs/README.md), [test lab](docs/validation/test-lab.md), and [releases](https://github.com/surena-prog/arena-vpn2/releases).
