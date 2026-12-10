# NexCFScanner

[![GitHub Stars](https://img.shields.io/github/stars/NexorLab/NexCFScanner?style=flat&logo=github)](https://github.com/NexorLab/NexCFScanner/stargazers)
[![CI](https://github.com/NexorLab/NexCFScanner/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/NexorLab/NexCFScanner/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Node.js](https://img.shields.io/badge/Node.js-%3E%3D20-339933?logo=node.js&logoColor=white)
![npm](https://img.shields.io/badge/npm-%3E%3D10-CB3837?logo=npm&logoColor=white)
![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?logo=typescript&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![Vite](https://img.shields.io/badge/Vite-7-646CFF?logo=vite&logoColor=white)

[English](README.md) | [فارسی](README.fa.md)

**اسکنر رایگان و متن‌باز IPهای CDN برای اندازه‌گیری زمان اتصال TCP و TLS Handshake**


<p dir="rtl" align="right">
  <span dir="ltr">NexCFScanner</span> رابط کاربری <span dir="ltr">React</span> را با یک موتور محلی مبتنی بر <span dir="ltr">Node.js</span> ترکیب می‌کند. مرورگر برای تنظیم اسکن و نمایش نتایج استفاده می‌شود و <span dir="ltr">Local Engine</span> آزمون‌های مستقیم <span dir="ltr">TCP</span> و <span dir="ltr">TLS</span> را از رایانه کاربر انجام می‌دهد.
</p>

  
<p dir="rtl" align="right">
  <strong>وضعیت پروژه:</strong>
  نسخه اولیه در حال توسعه (<span dir="ltr">0.2.0</span>).
  قابلیت‌ها و <span dir="ltr">API</span> ممکن است تغییر کنند.
</p>


## تصاویر برنامه

<p align="center">
  <img src="docs/assets/screenshots/nexcfscanner-overview-en.png" alt="نمای اصلی NexCFScanner" width="960">
</p>

<p align="center">
  <img src="docs/assets/screenshots/nexcfscanner-scan-results-en.png" alt="نتایج اسکن همراه پرچم کشورها" width="960">
</p>

## امکانات

- ورود دستی آدرس‌های IPv4 و IPv6.
- نمونه‌برداری خودکار از محدوده‌های CIDR ثبت‌شده IPv4 و IPv6 کلادفلر.
- رجیستری Provider با اطلاعات نقش شبکه و امکان اسکن خودکار.
- فیلترهای CIDR از نوع Include و Exclude و فیلتر Regex اختیاری برای IP.
- انتخاب چند پورت، پورت سفارشی، هم‌زمانی محدودشده و Timeout قابل تنظیم.
- اندازه‌گیری جداگانه زمان اتصال TCP و TLS Handshake.
- کنترل توقف موقت، ادامه و لغو اسکن همراه با دریافت تدریجی نتایج.
- خروجی CSV و TXT از نتایج در رابط وب.
- رابط کاربری فارسی و انگلیسی.

## مفهوم اندازه‌گیری‌ها

- زمان اتصال TCP معادل تأخیر ICMP Ping نیست.
- زمان TLS Handshake جدا از زمان اتصال TCP اندازه‌گیری می‌شود.
- موفقیت اتصال TCP به‌تنهایی موفقیت TLS Handshake را تضمین نمی‌کند.
- حالت فعلی مرورگر آزمون TCP مستقیم برای IP دلخواه انجام نمی‌دهد؛ برای اندازه‌گیری مستقیم از Local Engine استفاده کنید.
- آزمون ICMP در حال حاضر پیاده‌سازی نشده است.

## ارائه‌دهندگان

| ارائه‌دهنده | نقش شبکه در رجیستری | اسکن خودکار |
|---|---|---|
| Cloudflare | ورودی شبکه Edge پروکسی Anycast مشترک | فعال |
| Fastly | محدوده‌های مرجع و خروجی به سمت Origin | غیرفعال |

محدوده‌های ثبت‌شده IPv4 و IPv6 کلادفلر در مخزن پروژه نگهداری می‌شوند و در هر اسکن مستقیماً از Cloudflare دریافت نمی‌شوند. تاریخ ثبت‌شده برای آخرین بررسی آن‌ها `2026-11-30` است. پیش از به‌روزرسانی، منابع رسمی را بررسی کنید: [IPv4](https://www.cloudflare.com/ips-v4)، [IPv6](https://www.cloudflare.com/ips-v6) و [مستندات آدرس‌های IP کلادفلر](https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/).

فهرست عمومی IPهای Fastly به‌عنوان داده مرجع نگهداری می‌شود، اما این پروژه آن را فهرست تأییدشده مقصدهای ورودی Edge در نظر نمی‌گیرد؛ بنابراین نمونه‌برداری خودکار Edge برای Fastly غیرفعال است. منبع: [مستندات فهرست IP عمومی Fastly](https://www.fastly.com/documentation/reference/api/utils/public-ip-list/).

### ترتیب نمونه‌برداری Provider

۱. ارائه‌دهنده و خانواده IP انتخاب می‌شود.
۲. آدرس‌ها از Poolهای CIDR ثبت‌شده Provider نمونه‌برداری می‌شوند.
۳. فیلترهای Include، Exclude و Regex اختیاری روی آدرس‌های نمونه‌برداری‌شده اعمال می‌شوند.
۴. IPهای باقی‌مانده همراه پورت‌های انتخابی به وظایف Probe تبدیل می‌شوند.

بنابراین تعداد IPهای انتخاب‌شده نهایی ممکن است از تعداد نمونه‌برداری درخواستی کمتر باشد.

## معماری

```text
مرورگر (رابط React)
       | HTTP + Bearer token
       v
موتور محلی (127.0.0.1:3210)
       |
       +---- scanner-core ---- ip-ranges
       |          |
       |          +----------- shared
       |
       +---- آزمون مستقیم TCP/TLS
```

| مسیر | مسئولیت |
|---|---|
| `apps/web` | رابط کاربری React، TypeScript و Vite |
| `apps/local-engine` | API محلی، احراز هویت، چرخه عمر اسکن و آزمون مستقیم شبکه |
| `packages/scanner-core` | برنامه‌ریزی اسکن، فیلترها و تولید Targetها |
| `packages/ip-ranges` | تجزیه IP، تعریف Provider و نمونه‌برداری CIDR |
| `packages/shared` | نوع‌ها و قراردادهای مشترک |

برای جزئیات بیشتر، [سند طراحی فنی](docs/fa/technical-design.md) را ببینید.

## پیش‌نیازها

- Node.js نسخه ۲۰ یا جدیدتر
- npm نسخه ۱۰ یا جدیدتر
- Git

## نصب و اجرای توسعه

به [راهنمای نصب فارسی](docs/fa/installation.md) یا [راهنمای نصب انگلیسی](docs/en/installation.md) مراجعه کنید.

خلاصه مراحل از ریشه مخزن:

```bash
git clone https://github.com/NexorLab/NexCFScanner.git
cd NexCFScanner
npm ci
npm run build -w @nexcfscanner/shared
npm run build -w @nexcfscanner/ip-ranges
npm run build -w @nexcfscanner/scanner-core
npm run build -w @nexcfscanner/local-engine
```

موتور محلی را در یک ترمینال اجرا کنید:

```bash
npm run dev -w @nexcfscanner/local-engine
```

رابط وب را در ترمینال دیگری اجرا کنید:

```bash
npm run dev -w @nexcfscanner/web
```

نشانی Vite را که در ترمینال نمایش داده می‌شود (معمولاً `http://localhost:5173`) در مرورگر باز کنید. توکن احراز هویت نمایش‌داده‌شده توسط Local Engine را وارد کنید. **این توکن را محرمانه نگه دارید.** در Windows PowerShell، اگر اجرای اسکریپت `npm` به‌دلیل Execution Policy مسدود بود، از `npm.cmd` استفاده کنید.

## API موتور محلی

موتور به‌صورت پیش‌فرض روی `127.0.0.1:3210` گوش می‌دهد. تمام مسیرهای API، از جمله `/health`، به Bearer token نیاز دارند.

| روش | مسیر | کاربرد |
|---|---|---|
| `GET` | `/health` | وضعیت سلامت و نسخه موتور |
| `POST` | `/scans` | ایجاد اسکن دستی یا Provider |
| `GET` | `/scans/:id?after=:cursor` | دریافت وضعیت و نتایج تدریجی اسکن |
| `POST` | `/scans/:id/pause` | توقف موقت اسکن |
| `POST` | `/scans/:id/resume` | ادامه اسکن متوقف‌شده |
| `POST` | `/scans/:id/cancel` | لغو اسکن |

وضعیت اسکن‌ها در حافظه موقت نگهداری می‌شود و با راه‌اندازی مجدد موتور پاک خواهد شد.

## محدودیت‌های فعلی موتور محلی

| محدودیت | مقدار |
|---|---:|
| حجم درخواست | ۱ مگابایت |
| IPهای ورودی دستی | ۲۰٬۰۰۰ |
| تعداد پورت در هر اسکن | ۳۲ |
| محدوده CIDR برای هر فیلتر | ۲۵۶ |
| تعداد Target در هر اسکن | ۵۰٬۰۰۰ |
| حداکثر هم‌زمانی | ۱۰۰ |
| هم‌زمانی پیش‌فرض API | ۲۰ |
| تعداد اسکن فعال | ۲ |
| تعداد اسکن نگهداری‌شده | ۲۰ |
| Timeout پیش‌فرض API | ۷٬۰۰۰ میلی‌ثانیه |

مقادیر اولیه فرم رابط وب ممکن است با پیش‌فرض API متفاوت باشند. موتور محلی مقادیر دریافتی را مستقلاً اعتبارسنجی می‌کند.

## امنیت و استفاده مسئولانه

- موتور محلی به‌صورت پیش‌فرض فقط روی `127.0.0.1` گوش می‌دهد.
- در زمان شروع، یک توکن تصادفی ساخته می‌شود و درخواست‌های API با Bearer authentication محافظت می‌شوند.
- مقایسه توکن با `timingSafeEqual` در Node.js انجام می‌شود.
- Origin و اطلاعات Host درخواست بررسی می‌شوند.
- مبدأهای مجاز مرورگر با متغیر محیطی `NEXCF_ALLOWED_ORIGINS` قابل تنظیم هستند.
- توکن Local Engine را منتشر، ارسال یا وارد Git نکنید.
- فقط IPها و سرویس‌هایی را اسکن کنید که مالک آن‌ها هستید یا مجوز صریح آزمایش آن‌ها را دارید.
- آدرس‌های Edge شبکه CDN ممکن است Anycast مشترک باشند؛ از هم‌زمانی و Timeout منطقی استفاده کنید.

مبدأهای پیش‌فرض مجاز:

```text
http://localhost:5173
http://127.0.0.1:5173
```

## فرمان‌های توسعه

```bash
npm run typecheck
npm test
npm run build
npm run build -w @nexcfscanner/local-engine
```

فرمان `build` در ریشه فقط رابط وب را Build می‌کند. پیش از Build یا اجرای موتور محلی، وابستگی‌های آن را مطابق ترتیب راهنمای نصب Build کنید.

## مجوز

اسکنر رایگان NexCFScanner تحت مجوز [MIT](LICENSE) منتشر شده است.
