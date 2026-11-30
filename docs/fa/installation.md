# راهنمای نصب و اجرای توسعه

[English](../en/installation.md) | [فارسی](installation.md)

این راهنما روش نصب NexCFScanner و اجرای رابط وب و موتور محلی را از نسخه دریافت‌شده مخزن توضیح می‌دهد.

## پیش‌نیازها

- Node.js نسخه ۲۰ یا جدیدتر
- npm نسخه ۱۰ یا جدیدتر
- Git

بررسی نسخه‌های نصب‌شده:

```bash
node --version
npm --version
git --version
```

## ۱. دریافت مخزن

```bash
git clone https://github.com/NexorLab/NexCFScanner.git
cd NexCFScanner
```

## ۲. نصب وابستگی‌ها

```bash
npm ci
```

## ۳. Build بسته‌های وابسته موتور محلی

موتور محلی از `scanner-core` استفاده می‌کند و `scanner-core` به بسته‌های `shared` و `ip-ranges` وابسته است. ابتدا این بسته‌ها را Build کنید:

```bash
npm run build -w @nexcfscanner/shared
npm run build -w @nexcfscanner/ip-ranges
npm run build -w @nexcfscanner/scanner-core
```

سپس موتور محلی را Build کنید:

```bash
npm run build -w @nexcfscanner/local-engine
```

## ۴. اجرای موتور محلی

در ترمینال اول و از ریشه مخزن:

```bash
npm run dev -w @nexcfscanner/local-engine
```

موتور به‌صورت پیش‌فرض روی `http://127.0.0.1:3210` گوش می‌دهد. هنگام شروع، یک توکن احراز هویت تصادفی در ترمینال نمایش داده می‌شود. این توکن را در رابط وب وارد کنید.

**توکن را محرمانه نگه دارید.** با هر بار راه‌اندازی مجدد موتور، توکن جدیدی ساخته می‌شود.

### مبدأهای مجاز مرورگر

مبدأهای توسعه مجاز به‌صورت پیش‌فرض:

```text
http://localhost:5173
http://127.0.0.1:5173
```

برای تنظیم آن‌ها، پیش از اجرای موتور متغیر محیطی `NEXCF_ALLOWED_ORIGINS` را تعیین کنید.

PowerShell:

```powershell
$env:NEXCF_ALLOWED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
npm.cmd run dev -w @nexcfscanner/local-engine
```

Bash:

```bash
export NEXCF_ALLOWED_ORIGINS="http://localhost:5173,http://127.0.0.1:5173"
npm run dev -w @nexcfscanner/local-engine
```

فقط مبدأهای قابل اعتماد را مجاز کنید و موتور محلی را در معرض شبکه‌های غیرقابل اعتماد قرار ندهید.

## ۵. اجرای رابط وب

در ترمینال دوم و از ریشه مخزن:

```bash
npm run dev -w @nexcfscanner/web
```

نشانی نمایش‌داده‌شده توسط Vite را باز کنید. نشانی پیش‌فرض توسعه `http://localhost:5173` است.

در رابط کاربری:

۱. گزینه **Local Engine** را انتخاب کنید.
۲. توکن نمایش‌داده‌شده در ترمینال موتور محلی را وارد کنید.
۳. روی **Connect** کلیک کنید.
۴. حالت **Manual IPs** یا **CDN Provider** را انتخاب کنید.
۵. SNI، پورت‌ها، فیلترها، هم‌زمانی و Timeout را تنظیم کنید.
۶. اسکن را شروع کنید.

مرورگر اتصال TCP مستقیم به IP دلخواه برقرار نمی‌کند؛ آزمون‌های مستقیم TCP و TLS توسط موتور محلی انجام می‌شوند.

## ۶. Build رابط وب

```bash
npm run build -w @nexcfscanner/web
```

فایل‌های Production مربوط به Vite در مسیر `apps/web/dist/` قرار می‌گیرند.

## ۷. اجرای نسخه کامپایل‌شده موتور محلی

پس از Build وابستگی‌های مرحله سوم:

```bash
npm run build -w @nexcfscanner/local-engine
npm run start -w @nexcfscanner/local-engine
```

## ۸. بررسی TypeScript و اجرای تست‌ها

از ریشه مخزن:

```bash
npm run typecheck
npm test
```

فرمان‌های ریشه، اسکریپت متناظر را در Workspaceهایی اجرا می‌کنند که آن اسکریپت را تعریف کرده‌اند.

## نکته مخصوص Windows PowerShell

اگر PowerShell به‌دلیل Execution Policy اجرای اسکریپت `npm` را مسدود کرد، از `npm.cmd` استفاده کنید:

```powershell
npm.cmd ci
npm.cmd run build -w @nexcfscanner/shared
npm.cmd run dev -w @nexcfscanner/web
```

## عیب‌یابی

### رابط وب به موتور محلی متصل نمی‌شود

- مطمئن شوید Local Engine در حال اجرا است.
- بررسی کنید مرورگر از نشانی محلی مورد انتظار استفاده می‌کند.
- مبدأ مرورگر باید در `NEXCF_ALLOWED_ORIGINS` قرار داشته باشد.
- توکن فعلی نمایش‌داده‌شده توسط موتور در حال اجرا را وارد کنید؛ توکن پس از راه‌اندازی مجدد باقی نمی‌ماند.

### وابستگی یک Workspace پیدا نمی‌شود

بسته‌ها را به این ترتیب Build کنید: `shared`، سپس `ip-ranges`، بعد `scanner-core` و در پایان `local-engine`.

### یک Probe با Timeout یا خطا مواجه می‌شود

ناموفق‌بودن Probe لزوماً به معنای نامعتبر بودن IP نیست. ممکن است مقصد ترافیک را فیلتر کند، پورت در دسترس نباشد، مسیر شبکه دچار ازدحام باشد یا Timeout کوتاه باشد. وضعیت TCP و TLS را جداگانه تفسیر کنید.

## یادآوری امنیتی

فقط آدرس‌ها و سرویس‌هایی را اسکن کنید که مالک آن‌ها هستید یا مجوز آزمایششان را دارید. توکن Local Engine را محرمانه نگه دارید و موتور را در معرض شبکه عمومی قرار ندهید.
