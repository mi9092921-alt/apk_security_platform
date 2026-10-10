# المنطق الكامل لتطبيق TebVerse v1.0.33 — وثيقة مرجعية شاملة

> **النطاق:** توثيق هندسي عكسي كامل (معمارية + باكند + مصادقة + منطق أعمال + حماية محتوى +
> حمايات ذاتية + أسرار) لتطبيق **TebVerse Learners v1.0.33** الذي يملكه صاحب هذا المشروع
> (`TebVerse_v33.apk`) — اختبار مصرّح به على ملكية خاصة.
> كل نتيجة مصنّفة: **[مثبت]** = مشاهدة حرفيًا في ملف/سطر، **[استنتاج]** = مرجَّح بدليل،
> **[فرضية]** = غير محسوم. المسارات المطلقة للأدلة في قسم «منهجية الأدلة والمصادر» بالنهاية.
>
> **تنبيه منهجي مهم:** شجرة الفك المستخدمة (`tebverse_decoded/`) هي حالة **معدّلة** من جولة
> الاختبار السابقة (تعطيل فحص Developer Mode + استبدال بصمتي التوقيع ببصمة debug + إضافة
> user anchors للـ NSC). كل ما يُذكر هنا عن "الثوابت" في `j3.smali` و`MainActivity.smali` يعكس
> الحالة المعدلة، والحالة الأصلية موثقة من تقرير الجلسة السابق حيثما اختلف الأمر.

---

## 1. بطاقة الهوية

| الخاصية | القيمة | الدليل |
|---|---|---|
| اسم التطبيق | **TebVerse Learners** | `res/values/strings.xml` → `app_name` [مثبت] |
| Package | `com.teb.learners` | AndroidManifest.xml:2 [مثبت] |
| versionName / versionCode | **1.0.33** / **33** | apktool.yml:15-16 [مثبت] |
| حجم الـ APK | 88,011,722 بايت (~84MB)، 1,426 عضوًا | secret_hunt_summary.md:3 [مثبت] |
| SHA-256 للحزمة الأصلية | `61293ef4943f33a0169164d4cf4ffea3d1b87f5894ed4d9a64659f7de78cd7a2` | secret_hunt + `sha256sum` على `my_app/TebVerse_v33.apk` [مثبت] |
| minSdk / targetSdk / compileSdk | **24** (Android 7.0) / **36** (Android 16) / 36 | apktool.yml:8-10، Manifest:2 [مثبت] |
| الإطار | **Flutter** (Dart AOT) — Dart VM **3.13.1 (stable)**، محرك flutter revision `5d531788...7363` | سلسلة `3.13.1 (stable)` داخل libapp.so + تقرير الجلسة §14.2 [مثبت] |
| Java-side package | **`com.bardi.learners`** (MyApplication، MainActivity، OfflineDownloadService) مقابل `com.teb.learners` في الـ manifest | Manifest:29-30، smali/com/bardi/learners/ [مثبت] |
| بقايا أسماء قديمة | `com.app.novedu.CANCEL_DOWNLOAD` (أكشن إلغاء التحميل) | OfflineDownloadService.smali:538 [مثبت] |
| أصالة الحزمة | البنية ثلاثية الأسماء (`com.app.novedu` → `com.bardi.learners` → `com.teb.learners`) تشير لتاريخ إعادة استخدام/تطوير متعدد | [استنتاج] من سلاسل الكود |
| معماريات | arm64-v8a + armeabi-v7a (libapp + libflutter في كلتيهما) | lib/ [مثبت] |
| مكتبات أصلية | libapp.so، libflutter.so (+libflutter.so.orig — النسخة المرقّعة للجولة)، libtoolChecker.so (RootBeer)، libface_detector_v2_jni.so (ML Kit)، libpdfium.cr.so + libpdfiumandroid.so (عارض PDF)، libimage_processing_util_jni.so، libdatastore_shared_counter.so، libsurface_util_jni.so | lib/arm64-v8a/ [مثبت] |
| قنوات التوزيع | متجر Huawei (`appgallery.huawei.com/C114979515`)، شاومي (`global.app.mi.com/...id=com.teb.learners`)، TestFlight iOS (`testflight.apple.com/join/vMwWSzm1`) | سلاسل libapp.so [مثبت] |
| قنوات التواصل | تيليجرام: `t.me/Teb_Verse_CRM_Bot` (CRM/دعم)، `t.me/emle_students_app` (تسويق/تحديث) | سلاسل libapp.so [مثبت] |

**طبيعة المنتج:** منصة تعليمية طبية للطلاب ("**Select the medical specialty you want to
master**" في سلاسل الواجهة، واسم مشروع Firebase `emle-platform-learning`) — كورسات بمواد
فيديو + PDF، بنوك أسئلة (Q-Banks)، كتب إلكترونية، وامتحانات، بنموذج اشتراك/تجديد لكل محتوى.
[مثبت — سلاسل libapp.so + strings.xml]

---

## 2. المعمارية العامة

```
┌────────────────────────────────────────────────────────────────────────────┐
│ TebVerse Learners (Flutter, Dart AOT 3.13.1)                               │
│                                                                            │
│  UI (GoRouter: ShellRoute + RoutePaths) — لغة الواجهة إنجليزية             │
│    │                                                                       │
│  State: Cubits (BLoC) — MaterialVideoCubit, PathsCubit,                    │
│         SessionScopedQuestionDetailsCubit, DownloadOrchestratorV2 …        │
│    │                                                                       │
│  Core/Infrastructure: api (Dio/HttpClient داخلي), notifications,           │
│    secure_storage_service, Hive (تحميلات + تفضيلات), sqflite               │
│    │                                                                       │
│  ┌────── قنوات Java (MainActivity) ───────────────────────────────┐        │
│  │ com.example.flutter/exoplayer      (مشغل مشفر + بوابة أمنية)  │        │
│  │ com.example.flutter/bluetooth_state (EventChannel سماعة/بلوتوث)│        │
│  │ com.example.flutter/download_progress (تقدم التحميل)           │        │
│  │ pdf_encryption_channel (تشفير/فك PDF)                          │        │
│  │ safe_device (wx2: isJailBroken/isRealDevice)                   │        │
│  │ download_channel (OfflineDownloadService — إشعارات التحميل)    │        │
│  └────────────────────────────────────────────────────────────────┘        │
│    │                                                                       │
│  Firebase (Java SDKs): FCM, Crashlytics, Firestore, Installations,         │
│  Sessions, ML Kit Face Detection                                           │
└────────────────────────────────────────────────────────────────────────────┘
             │ HTTPS (مكدس Dart — لا يتبع NSC)
             ▼
   tebverse.wefaq.site (Laravel + Vite خلف Cloudflare Bot Management)
```

- **الواجهة والأعمال كلها في Dart** (libapp.so)؛ الـ Java جسر فقط: مشغل مشفر، تشفير محتوى،
  بوابة أمنية، إشعارات تحميل، وكشف بيئة. [مثبت]
- **GoRouter** للتنقل (سلسلة `ShellRoute` + `GoRouter` + `RoutePaths.commentsPath` في
  libapp.so). [مثبت]
- بنية الحزمة الداخلية تظهر في مسار وحيد نجى من التقليم: `package:tebVerse/core/infrastructure/
  notifications/notification_service.dart` — نمط Clean Architecture (core/infrastructure). [مثبت]
- بلا PAIRIP وبدون shuffling خارجي؛ الـ smali مُبهم (أسماء `j3`, `wx2`, `lh`, `kz2`…) — أداة
  obfuscation مستوى كلاس. [مثبت]

---

## 3. الـ Manifest بالتفصيل

### 3.1 الأذونات ودورها [مثبت — AndroidManifest.xml:3-28]

| الإذن | الاستدلال على استخدامه |
|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE` | الاتصال بالباكد + فحص نوع الشبكة للتحميلات (WiFi-only) + safe_device |
| `CAMERA` + `uses-feature camera.any` | **كشف الوجه أثناء مشاهدة الفيديو** (ML Kit) — "We use the camera to detect your face while watching the video" [مثبت — سلسلة libapp.so] |
| `RECORD_AUDIO` | كشف تسجيل الصوت النشط (AudioManager recording callback) + ميزات صوتية |
| `USE_BIOMETRIC` + `USE_FINGERPRINT` | تحقق بصمة دوري أثناء الفيديو + دخول (local_auth) — "Please prepare for biometric verification" [مثبت] |
| `ACCESS_FINE_LOCATION` + `ACCESS_COARSE_LOCATION` | كشف Mock Location عبر `com.xamdesign.safe_device.MockLocation.MainActivity` (Manifest:52) [مثبت] |
| `POST_NOTIFICATIONS`, `VIBRATE`, `WAKE_LOCK` | FCM + إشعارات التحميل + flutter_local_notifications |
| `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_DATA_SYNC` | `OfflineDownloadService` (نوع dataSync) لتحميل المحتوى في الخلفية |
| `RECEIVE_BOOT_COMPLETED` | إعادة جدولة التحميلات/الإشعارات بعد الإقلاع |
| `WRITE_EXTERNAL_STORAGE` (maxSdk 28) + `READ_EXTERNAL_STORAGE` + `requestLegacyExternalStorage=true` | حفظ التحميلات والشهادات على الأجهزة القديمة |
| `com.google.android.c2dm.permission.RECEIVE` | استقبال FCM |
| `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` (signature) | حماية مستقبِلات Android 13+ القياسية |

### 3.2 المكونات المصدَّرة [مثبت — Manifest:30-141]

- `MainActivity` (exported=true, singleTop, LaunchTheme) — **لا deep links**: الـ intent-filter
  الوحيد هو MAIN/LAUNCHER (مع `VIEW`/`DEFAULT` بلا أي `data` scheme/host) — أي **لا يوجد
  App Links/Deep Links فعالة**. [مثبت]
- `FlutterFirebaseMessagingReceiver` (exported، محمي بإذن `c2dm.permission.SEND`) — استقبال FCM فقط.
- `ProfileInstallReceiver` (exported، محمي بإذن `DUMP`) — baseline profiles.
- كل ما عداه non-exported (الخدمات، Providers: mlkit، firebase، image_picker، printing، share…).

### 3.3 meta-data

| المفتاح | القيمة | الدلالة |
|---|---|---|
| `flutterEmbedding` = 2 | تسجيل محرك Flutter v2 | [مثبت] |
| `EnableImpeller` = false | تعطيل Impeller (Skia بدلًا منه) | [مثبت] |
| `io.flutter.embedded_views_preview` = true | platform views (مشغل الفيديو الأصلي `exoplayer_view`) | [مثبت] |
| `com.google.android.gms.version` | خدمات Google Play | [مثبت] |
| Firebase (res/values/strings.xml) | انظر §8 | [مثبت] |

### 3.4 Network Security Config [مثبت — res/xml/network_security_config.xml]

- `cleartextTrafficPermitted="false"` عالميًا (base + domain) — لا HTTP صريح إطلاقًا.
- `domain-config` خاص بـ **`tebverse.wefaq.site`** (includeSubdomains) — التطبيق صُمم حول هذا
  النطاق من المطور نفسه.
- **الحالة الأصلية** (من تقرير الجلسة §5): base-config وdomain-config كانا يثقان بـ **system فقط**.
- **الحالة الحالية في الشجرة**: أُضيف `certificates src="user"` في base وdomain بواسطة أداة
  الجولة (أداة 03) لتمكين الاعتراض على مكدس Java — وهذا **تعديل جولة الاختبار وليس من المطور**. [مثبت]
- `debug-overrides` موجود من المطور (لا أثر له في release).
- نقطة جوهرية: هذا الـ NSC **لا يحكم مكدس Dart** — محرك Flutter يستخدم مخزن النظام فقط
  (تحوّل من استنتاج إلى مثبت تجريبيًا في تقرير الجلسة §10-§11، وخُتم بإثبات ترقيع المحرك §14).

### 3.5 توقيع التطبيق الأصلي [مثبت — تقرير الجلسة §4]

- `IbQK4N9FzCIw6XuQ3SYzsY3YWTYYz4mWgDJcouA5SUI=` (بصمة الإصدار الرسمي)
- `zNW5lJI9SbxYuqX4mqa/Bqm7QXAWamNiPPxkVeDwTjo=` (بصمة ثانية — مفتاح قديم/إضافي)
- في الشجرة المفكوكة الحالية: كلاهما استُبدل ببصمة debug `Oxj/9TCFz/r454ii0l/WYgr737hGeROslA64LrH0gzM=`
  (جولة الاختبار). [مثبت — j3.smali:1687-1691]

---

## 4. خريطة الباكند الكاملة

### 4.1 الطوبولوجيا [مثبت]

| الطبقة | التفصيل |
|---|---|
| API الرئيسي | `https://tebverse.wefaq.site/api/` (سلسلة حرفية في libapp.so:5087 — تُبنى عليها المسارات ديناميكيًا) |
| الخادم | **Laravel** (رؤوس `x-ratelimit-limit: 600`، صفحات `build/assets/app-*.css` بنمط Laravel Vite) |
| الحاجز الأمامي | **Cloudflare** (Bot Management — حجب بصمات TLS المشبوهة 403 قبل وصول Laravel؛ beacon `static.cloudflareinsights.com/beacon.min.js` + `POST /cdn-cgi/rum` ظهر في لقطة Reqable) |
| Firebase | FCM + Crashlytics + Firestore + Installations + Sessions (مسجلة في Manifest:74-92). **ليس Firebase Auth** (REST signUp أعاد `CONFIGURATION_NOT_FOUND`) |
| Cloud Functions | **لا يوجد أي استخدام حقيقي** — سلاسل `example.cloudfunctions.net` هي boilerplate داخل protos الـ gRPC فقط. الباكند كلها Laravel. [مثبت — secret_hunt + سلاسل libapp.so] |

### 4.2 مسارات API المستخرجة من Dart AOT (≈95 مسارًا/fragment)

كل المسارات التالية **[مثبت — سلاسل libapp.so]** وتُقرأ نسبة إلى `https://tebverse.wefaq.site/api/`
ما لم يُذكر خلاف ذلك. المسارات ذات `/` النهائي تُبنى عليها معرّفات ديناميكية.

**المصادقة والتحقق (10):**

| المسار | الوظيفة (من سياق الواجهة) |
|---|---|
| `student/login` | دخول برقم الهاتف (+20) وكلمة سر — POST فقط (500 على GET) |
| `student/register` (+ fragments `register-step1..4`) | تسجيل متعدد الخطوات |
| `student/send-otp` | إرسال OTP |
| `student/validate-otp` | التحقق من OTP |
| `student/forget-password` / `-step2` / `-step3` | استعادة كلمة السر على 3 خطوات |
| `verify-mobile` / `verify-mobile/otp` (+ `verify-mobile-otp`) | توثيق رقم الموبايل (حقل `must_verify_mobile_at`) |

> قناة OTP مزدوجة: "We've sent a SMS with a verification code to …" **و** "We've sent a
> verification code to your telegram linked to …" — أي **OTP عبر تيليجرام بديلًا للـ SMS**.
> [مثبت — سلسلتا libapp.so]

**الملف الشخصي والحساب (5):** `student/account`، `student/profile`، `settings`،
`settings/delete-account` (حذف الحساب نهائيًا مع تحذيرات)، `settings/download` (تفضيلات شبكة التحميل).

**التسجيلات (Enrollments) والمحتوى — قلب التطبيق (35+):**

| المجموعة | المسارات |
|---|---|
| قوائم تسجيلاتي | `student/enrollments/`، `student/enrollments/courses`، `student/enrollments/ebooks`، `student/enrollments/qbanks`، `student/enrollments/qbanks/all` |
| كورسات ومواد | `student/enrollments/courses/`، `student/enrollments/courses/folders/`، `student/enrollments/courses/groups`، `student/enrollments/courses/materials/`، `student/enrollments/courses/materials/availability`، `student/enrollments/courses/trial` |
| تقدم المشاهدة | `student/enrollments/courses/progress/meta/`، `.../progress/quiz/`، `.../progress/video/` (استكمال من حيث توقف) |
| دورات الأنشطة | `student/tebverse/enrollments/course-activity-cycles/` + `/enrol` ("You are not enrolled in any cycle belong to this course") |
| Q-Banks | `student/enrollments/qbanks/reference-sessions` (+ `/`, `/groups/`, `/questions`, `/questions/`, `/trial`)، `student/enrollments/qbanks/reference-exams` (+ `/`, `/questions`, `/questions/`)، `student/enrollments/qbanks/statistics/`، `student/enrollments/qbanks/trial` |
| التجديدات | `student/enrollments/renewals`، `student/enrollments/renewal-requests` (+ `/`)، `student/enrollments/requests/courses|ebooks|qbanks` |
| أكواد الخصم | `student/enrollments/check-promo/` (حقول `promo_id`) |
| الحضور | `student/enrollments/attendance` ("Attendance data not found") |

**استكشاف واشتراك عام (12):** `student/explore/courses|ebooks|qbanks`،
`student/explore/search-history`، `student/home/progress`، `student/entries`،
`student/courses/`، `student/courses/folders/`، `student/courses/materials/`، `student/ebooks/`،
`student/qbanks/`، `/explore/qbank/`، `/qbank/`، `/leaderboard?page=` (لوحة صدارة بحقل
`leaderboard_pass_score`).

**تفاعلات (9):** `student/favourites` + `/check`، `student/likes`، `student/comments` + `/`،
`student/reviews` + `/` + `/data` + `/sections` (تقييمات بأقسام)، `share/question/` (مشاركة سؤال)،
`question/`، `session/`، حقول `qbank_question_id`، `qbankId`، `answer_id`، `attempt(s)`.

**فرق/دعم (4):** `student/teams/`، `team/` (وجلبها عبر `/team/:teamId`)،
`student/notifications` + `/`، `team/notifications/read-all` — مع واجهة رسائل فريق
("Add any additional information for the team"، "Message to Team (optional)") — نموذج طلب
يراجعه فريق بشري. [استنتاج: "teams" هنا فريق دعم/متابعة وليس مجموعات دراسة، من سياق
الرسائل والتجديدات]

**مالية (6):** `/payment`، `paymentUrl`/`payment_url` (خادم يرجع رابط بوابة دفع تفتح
داخل WebView)، `payment_method_id`، `price_type`، `original_price`، `paid_amount`
("Enter paid amount" / "Paid Amount (optional)" / "pay the fees in cash" / "wallet ,or card") —
نموذج هجين: بوابة دفع إلكترونية + تأكيد يدوي للمبالغ المدفوعة كاش/محفظة.

**تجديد/استرداد/شكاوى (7):** `/refunds`، `/refunds/submit`، `submit-refund` (طلب استرداد
بسبب "Reason of Refund Request" و"Refunded Activity")، `/complaints`، `/complaints/submit`،
`submit-complaint`، تقارير `student/reports` + `/` + `/titles`.

**تنشيط كروت الورقية (2):** `/activate-material`، `/activate-material/request` —
النص الحرفي يشرح النموذج:
> "1- Reach your instructor's secretary or their partnered bookstore, register your info…
> 2- Submit your registration info (Registration ID, Material ID) and send the activation request"
> [مثبت — سلاسل libapp.so]

**بنية مساعدة (5):** `/certificate`، `globals/certificates`، `globals/reference-syllabi`
(مناهج مرجعية)، `certificates[]`، `certificate_number` — الشهادات تربط الطالب ببنوك الأسئلة
("Add your certificate to your profile to continue with Q-bank enrollment").

**إشعارات الجهاز (1 حرفي):** `https://tebverse.wefaq.site/api/student/device-fcm-token` —
POST لتسجيل `fcm_token` (مع مقارنة `last_sent_fcm_token` لتقليل النداءات).

**خارج /api:** `learners/pages/privacy_policy` و `learners/pages/terms_and_conditions`
(صفحات Laravel تُعرض داخل التطبيق بـ InAppWebView)، مشغل يوتيوب
(`youtube-nocookie.com` + `youtube.com/iframe_api` + `i3.ytimg.com`).

> **رصد تشغيلي من الجلسة السابقة [مثبت]:** `/api/variables` (نداء الإقلاع) أعلنها الخادم
> **410 Gone** — بوابة إصدار ("App is out to date, please update your app!!" + رابط
> تيليجرام) رغم أن التطبيق ما زال يناديها عند كل إقلاع — انجراف عقد تطبيق-خادم.
> ~20 محاولة خارجية لفتح البوابة (هيدرات/أجسام إصدار + `x-device-type/version/token`)
> فشلت كلها — علامة الإصدار/الهوية مخفية جيدًا خلف هوية جهاز/توكن مسجل.

### 4.3 ترويسات الطلبات [مثبت — سلاسل libapp.so]

- `Authorization: Bearer <token>` (فارغ قبل الدخول — شوهد في الاعتراض §11.1 بالتقرير السابق).
- `x-device-type`, `x-device-version`, `x-device-token` — هوية الجهاز/الإصدار (تُستخدم
  على الأغلب في بوابة الإصدار/تسجيل الجهاز). [الاستخدام الدقيق: استنتاج]
- `fcm_token` جسم الطلب لتسجيل الإشعارات.

---

## 5. تدفق المصادقة الكامل

1. **الدخول رقم هاتف + كلمة سر** (ليس Firebase Auth — أثبت REST أن identitytoolkit غير مفعّل
   `CONFIGURATION_NOT_FOUND` [مثبت]) — `POST /api/student/login`، البادئة الدولية +20
   ظاهرة في واجهة الدخول ("Login to your Account" / +20 / Password / Login / Signup).
2. **التسجيل** 4 خطوات (`register-step1..4`) مع OTP عبر **SMS أو تيليجرام**.
3. **التوكن**: يُرسل كـ `Authorization: Bearer` في كل نداء (رؤيته فارغًا قبل الدخول في
   الاعتراض). **لا يوجد** `refresh-token`/`access-token` كنص في السلاسل — التوكن يُدار
   ككائن واحد. [استنتاج: نموذج توكن Laravel Sanctum/Passport بلا تجديد ظاهر في العميل]
4. **استمرارية الجلسة**: `flutter_secure_storage` (قناة `plugins.it_nomads.com/flutter_secure_storage`
   + `flutter_secure_storage_service`) للتوكن/المفاتيح الحساسة، و`shared_preferences` للتفضيلات،
   و`kUserInfo` في `APP_SHARED_PREF` من الجانب الأصلي (يقرأها MainActivity للتصحيح، ويمسحها
   مسار المشاركة oq1.smali:2022-2031). [مثبت للقنوات؛ موضع التوكن تحديدًا: استنتاج]
5. **حذف الحساب** ذات الخدمة عبر `settings/delete-account` مع تحذير مزدوج داخل الواجهة.

---

## 6. منطق العمل الأساسي (المجالات والشاشات)

من نصوص الواجهة الحرفية في libapp.so + المسارات: **≈25 شاشة/مجال رئيسي** [مثبت لوجود
المجال عبر نص+مسار؛ عدد الشاشات الدقيق أكبر لأن مجالًا واحدًا يضم شاشات فرعية]:

1. **Splash/بوابة الإقلاع**: `GET /api/variables` عند كل إقلاع (Bearer فارغ قبل الدخول) —
   بدون نجاحها تبقى الشاشة سوداء (رُصد في الجولة السابقة). حاليًا ميتة (410) — علامة على
   إهمال تنظيف كود العميل.
2. **Auth**: دخول، تسجيل 4 خطوات، OTP، استعادة كلمة السر (3 خطوات)، توثيق الموبايل.
3. **الرئيسية**: `student/home/progress` — تقدم تعلم مجمّع + تنبيهات استكمال.
4. **استكشاف**: 3 أنواع محتوى (كورسات/كتب/بنوك أسئلة) + سجل بحث + فلترة `filter[price]`.
5. **الكورس**: تفاصيل → مجلدات (folders) → مواد (materials) مع **قفل تسلسلي**
   ("You need to pass this material before you can open the materials marked as Locked")،
   مواد مطلوبة ("Complete the following required materials to unlock this content")،
   توفر المحتوى (availability)، **تجربة مجانية** لكل نوع (trial)، تفعيل كروت
   (`/activate-material`).
6. **مشغل الفيديو**: أونلاين عبر **YouTube IFrame** (youtube-nocookie) + أوفلاين عبر
   **ExoPlayer** (platform view `exoplayer_view`) للتحميلات المشفرة. استكمال تقدم
   (`progress/video`)، "Use ExoPlayer for Android videos"، "Supports offline & online playback".
7. **عيّنة PDF**: عارض libpdfium، مع تشفير/فك عبر القناة الأصلية (§7).
8. **Q-Banks**: جلسات مرجعية (reference-sessions) وامتحانات مرجعية (reference-exams) بأسئلة
   مرقمة، إحصاءات (`statistics/`)، أخطاء ("Review exam mistakes"، "Mistakes in Simulation
   Exams")، حفظ جلسة ("Welcome back! Do you want to resume your previous session…")،
   مؤقت ("You have already started this quiz… The remaining time is:")، مراجعة لاحقة
   ("Review quiz will be available in …")، علامات مرجعية، لوحة صدارة.
9. **الكتب الإلكترونية**: مكتبة + تجربة + تحميل.
10. **الشهادات**: إضافة شهادات الطالب لملفه (شرط للاشتراك في Q-Banks)، عرض/حفظ PDF
    (إذن تخزين)، `course-certificate`.
11. **التجديدات**: خيارات تمديد ("Select how long you would like to extend your enrollment")،
    سجل تجديدات، **طلبات تجديد يراجعها فريق** ("Your request will be sent to the team for
    review. Once approved, your enrollment will be renewed") + دفع.
12. **الدفع**: `paymentUrl` من الخادم + تسجيل مبلغ مدفوع يدوي (كاش/محفظة/بطاقة) + طرق دفع
    (`payment_method_id`) + أكواد خصم.
13. **الاسترداد والشكاوى**: طلبات استرداد بأسباب، شكاوى/تقارير دعم بحالات ("Your report has
    been resolved…" / "…was not approved" / "…under review").
14. **الإشعارات**: FCM + إشعارات محلية (`flutter_local_notifications`، قناة "important
    notifications") + قراءة الكل، وإجبارية التمكين ("We need notification access to continue
    using the app properly").
15. **التحميلات**: مدير تحميلات كامل — تفضيل شبكة (WiFi فقط/بيانات/أي اتصال + تنبيه)، إلغاء،
    حذف، إعادة ("What would you like to do with this download?")، بلا تحميلات/تنزيلات نشطة.
16. **الإعدادات/الحساب**: ملف شخصي + صورة ("Choose a photo to personalize your account")،
    مزامنة ("Sync to Account")، حذف حساب.
17. **قانوني**: privacy/terms داخل WebView + استضافة توقيع مرسومة ("Draw your signature").
18. **المشاركة والطباعة**: share_plus + printing provider (Provider `flutter.printing`).

**البنية السعرية/التجارية [استنتاج من مجموع الأدلة]:** الاشتراك لكل عنصر (كورس/بنك/كتاب)
بمدة محددة تنتهي ("Your enrollment has expired")، تجديد بطلب يُراجع، قنوات شراء ورقية
(كروت بنقاط بيع) + دفع إلكتروني، تجارب مجانية لكل نوع محتوى، أكواد خصم.

---

## 7. حماية المحتوى (DRM داخلي) — أقوى طبقة في التطبيق

كل البنود **[مثبت]** ما لم يُخالف:

### 7.1 تشفير المحتوى المنزّل (PDF + فيديو) — AES-CTR بمفاتيح مشتقة لكل مستخدم/مادة

- **مفتاح رئيسي على الجهاز**: ملف `content_master_key.bin` في `filesDir`، **مغلف (wrapped)**
  بمفتاح في **AndroidKeyStore** باسم `content_master_wrap_v1` — وإن فُقد مدخل الـ Keystore
  يُدار المفتاح تلقائيًا مع رسالة حرفية: "Keystore entry 'content_master_wrap_v1' is missing
  but the wrapped master key exists. Rotating the content master key; earlier downloads on
  this device are unreadable." (أي التحميلات القديمة **تُحرَم عمدًا**).
  الأدلة: `smali_classes3/xj0.smali` (l1I) [مثبت]
- **اشتقاق مفتاح لكل (مستخدم × مادة)**: سلسلة HKDF-style (`a6.IIllI` + استخراج) بمعلومات
  اشتقاق حرفية **"AES_CTR"** و **"AES_CTR" + userId + "_VIDEO_" + materialId** — نفس العائلة
  للـ PDF والفيديو. الأدلة: `smali_classes3/oz1.smali` (IlI/IlIl) [مثبت]
- **PDF**: قناة `pdf_encryption_channel` بطرق `encryptPdf` / `decryptPdf` /
  `decryptPdfToFile` (وسائط: `filePath`, `materialId`, `userId`) → تنفيذ في u92/z92 عبر
  `Cipher` (mode + مفتاح + IV في **ملف IV منفصل** — "IV file not found for")،
  والنتيجة تُكتب في مجلد **`decrypted_pdfs/decrypted_<name>.pdf`** ثم تُعرض بـ libpdfium.
  الأدلة: `smali/ea2.smali`، `smali/u92.smali`، `smali_classes3/ya0.smali:226-284` [مثبت]
- **فيديو**: كلاس Dart `[AndroidVideosEncryption]` (تشفر/تفك مع تنسيق **IV مفصول** داخل
  الملف — "Invalid format: missing IV separator") + `[EncryptedVideoPlayer]` للأوامر
  (playing/pausing/seeking/disposing) + "Preparing your downloaded video..." قبل التشغيل.
  الأدلة: سلاسل libapp.so [مثبت]
- **بصمة سلسلة ذهبية**: `video_link_encryption_key` — مفتاح/بذرة تشفير روابط الفيديو
  محفوظة في الخدمة (`flutter_secure_storage_service`) — أي **روابط الفيديو نفسها تصل مشفرة
  من الخادم ويُفكها العميل بمفتاح آمن التخزين**. [مثبت لوجود السلسلتين؛ التفاصيل الدقيقة
  للتخزين: استنتاج]

### 7.2 مراقبة بيئة المشاهدة أثناء الفيديو (anti-piracy حي)

| الحماية | الآلية | الدليل |
|---|---|---|
| **كشف الوجه** | ML Kit Face Detection يفحص الكاميرا أثناء المشاهدة؛ غياب الوجه يوقف الفيديو مؤقتًا — "no data is collected or stored from the camera" | Manifest (MlKit + camera) + سلاسل libapp.so [مثبت] |
| **تحقق بصمة دوري** | local_auth — "your fingerprint will be checked periodically during the video playback to confirm that the person watching the video is the device owner" | [مثبت] |
| **كشف تسجيل الشاشة/الصوت** | `AudioManager.registerAudioRecordingCallback` + `getActiveRecordingConfigurations` في MainActivity (`l1ll`/`lO0llO0`) يعيد `{"isRecording": bool}` إلى Dart؛ رسائل حرفية عن Zoom/Meet/Teams/recorders | MainActivity.smali:1728-1916 + سلاسل [مثبت] |
| **كشف التقاط صوت النظام** | "System audio capture has been detected…" | سلاسل libapp.so [مثبت] |
| **فحص السماعة** | `AudioDeviceCallback` (onAudioDevicesAdded/Removed) + **EventChannel `com.example.flutter/bluetooth_state`** — بعض الكورسات تشترط سماعة: "You need to connect your headphone in order to continue watching… prevents unintended sharing" + شرط بلوتوث مفعل "only for security verification purposes" | MainActivity.smali (I1II/OOO listeners + hg stream handler) + سلاسل [مثبت] |
| **كشف شاشات إضافية** | `DisplayManager.registerDisplayListener` في MainActivity (`l0lI`/`l1l`) — رصد عرض/بث على شاشة ثانية | MainActivity.smali:1669-1726 [مثبت للآلية؛ الغرض الدقيق: استنتاج] |
| **كاميرا مغلقة من تطبيق آخر** | "The camera could not be restarted, so we can no longer verify that you are watching. Playback has been stopped." | سلاسل libapp.so [مثبت] |

### 7.3 انتهاء صلاحية الأوفلاين

- **قاعدة 3 أيام**: "It has been over 3 days since you last updated the data online. Please
  connect to the internet to refresh the data and regain access to offline content." + عداد
  انتهاء ("Offline access expires in/tomorrow/until…") — المحتوى المنزّل يتعذر دون مزامنة
  دورية مع الخادم. [مثبت]

---

## 8. Firebase والإشعارات والتتبع

| الخدمة | الاستخدام | الدليل |
|---|---|---|
| **FCM** | إشعارات فورية + تسجيل توكن الجهاز على الباكد | Manifest (messaging registrars) + `device-fcm-token` [مثبت] |
| **Crashlytics** | تقارير أعطال + **قناة تجسس عكسي على المخترقين**: الأحداث الأمنية تُرفع كاستثناءات (`root_detected :`، `emulator_detected_message :`، `testing_emulator_detected_message : here 4`) مع بصمة الجهاز الكاملة | MainActivity.smali (recordException ×4+) [مثبت] |
| **Firestore** | مسجل في Manifest وقناة Dart `plugins.flutter.io/firebase_firestore` موجودة — **الغرض الفعلي غير ظاهر في السلاسل** | [مثبت لوجودها؛ استخدامها: فرضية — ترجيح: مزامنة تعليقات/حالة أو تكوين، فالمسارات الفعلية للتعليقات على Laravel] |
| **Installations/Sessions/DataTransport** | تتبع تثبيت وجلسات (ظهرت توكناته في اعتراض Java-stack §10.1 بالتقرير السابق) | [مثبت] |
| **ML Kit** | كشف الوجه للمشغّل | [مثبت] |
| **Auth** | **غير مستخدم** | `CONFIGURATION_NOT_FOUND` [مثبت — recon5] |

**إعدادات Firebase المدمجة [مثبت — res/values/strings.xml:145-196]:**

```
project_id           = emle-platform-learning
gcm_defaultSenderId  = 69083226236
google_app_id        = 1:69083226236:android:ed4fe746e0f68e5d0869f9
google_api_key       = AIzaSyAUtoS9kTw8USEhJDRqF75gKWoK7u1l46Q
google_storage_bucket= emle-platform-learning.firebasestorage.app
```

---

## 9. الحمايات الذاتية (Security Gates) — بالكود

كلها في dex وتُنفذ على الجهاز؛ الترتيب الزمني: `MyApplication` → `MainActivity.configureFlutterEngine`
(فحص محاكي) → `MainActivity.onResume` (جذر + خيارات مطور) → كوروتين مستمر (`nq1`) للبوابة
الأمنية الشاملة.

### 9.1 فحص Developer Mode — مساران [مثبت]

1. **`MainActivity.onResume`**: يقرأ `Settings.Secure.getInt("development_settings_enabled")`
   → عند التمكين يبني `kz2` = SecurityDialogInfo(title:"Developer Mode Detected",
   description:"To enhance your app experience and protect its content, Developer Options
   must be turned off.", buttonText:"Settings") عبر لامبدا `iq1` (حوار أصلي مع زر يفتح الإعدادات).
   - **في الشجرة الحالية مُعطّل**: `move-result v2` استُبدل بـ `const/4 v2, 0x0` (بقلم
     `patch_devmode.py`) — النتيجة دائمًا 0. الحالة الأصلية موثقة بالتقرير السابق §3.
2. **`wx2.smali`** (smali_classes3) — معالج قناة **`safe_device`** (إضافة com.xamdesign.safe_device):
   يقرأ `Settings.Global.getInt("development_settings_enabled")` ويعيد Boolean إلى Dart
   (نفس التعطيل: `const/4 p1, 0x0`). القناة تعرض أيضًا `getPlatformVersion`, `isJailBroken`,
   `isRealDevice` — أي **Dart يعيد استخدام نتيجة نفس الفحص**. [مثبت]

### 9.2 فحص التوقيع الذاتي — `j3.smali` [مثبت]

- `j3.Ill(Context, String)`: يستخرج شهادات التوقيع (SigningInfo لـ SDK≥28 وإلا legacy
  `signatures`) ويحسب **SHA-256** ويحوّل hex (`lIl([B)`) أو base64.
- `j3.lII(Context) → i3(secure:Z, reason:String)` — **البوابة الشاملة**، تسلسلها:
  1. `Debug.isDebuggerConnected()` أو `waitingForDebugger()` → **"Debugger detected"**
  2. `ApplicationInfo.flags & FLAG_DEBUGGABLE` → **"Debug build detected"**
  3. **فحص Frida بالمنافذ**: اتصال socket بـ `127.0.0.1:27042/27043` بمهلة 50ms — نجاح
     الاتصال = **"Hooking framework detected"** (j3.smali:1294-1415)
  4. **قراءة `/proc/self/maps`** والبحث (ignore case) عن **"frida"** أو **"gadget"** →
     "Hooking framework detected" (j3.smali:1417-1528)
  5. **Xposed**: `Class.forName("de.robv.android.xposed.XposedBridge"/"XposedHelpers")` +
     فحص stack trace الحالي عن "xposed" → **"Xposed framework detected"** (j3.smali:1532-1674)
  6. **التوقيع**: يوازن base64(SHA-256(t cert)) بقائمة سماح — الأصل: بصمتا الإصدار
     (§3.5)؛ الشجرة الحالية: بصمة debug مرتين (j3.smali:1687-1918). عدم التطابق →
     **"Invalid app signature - APK may have been modified"**
  7. نجاح الكل → `i3(secure=true, null)`.
- **من يستهلك البوابة**: كوروتين يطلقه `MainActivity.onResume` (`nq1.smali`): عند فشل أي
  بند يرسل عبر **MethodChannel `com.example.flutter/exoplayer`** الدالة
  **`showTermsConditionsBottomSheet`** بحزمة `{description, title:"Security Alert",
  buttonText:"Close", showCustomerSupport:true}` — أي **حوار الأمان يُرسم في Dart** (نفس
  القناة المشتركة مع المشغل). هذا يحوّل ملاحظة التقرير السابق (§4 "استنتاج") إلى **مثبت**.
  [مثبت — nq1.smali:380-499]

### 9.3 كشف الجذر [مثبت]

- `MainActivity.onResume`: `CommonUtils.isRooted()` (من Crashlytics internal) → حوار
  **"Root access detected! (1.0)"**؛ ثم `c41.lI1()` (Build.TAGS يحوي `test-keys` أو وجود
  `/system/app/Superuser.apk` أو `/system/xbin/su`) → **"Root access detected! (1.1)"**.
  كلاهما مع `Crashlytics.recordException("root_detected : <بصمة الجهاز الكاملة>")`.
- **RootBeer كامل**: `m40.smali` (نسخة obfuscated من com.scottyab.rootbeer): بحث عن ثنائيات
  `su` (which/mount)، `ro.debuggable=1`، `ro.secure=0`، `test-keys`، mount rw خطرة،
  **"magisk"**، تطبيقات إدارة الجذر ("ROOT management app detected!") + مكتبة أصلية
  **`libtoolChecker.so`** (`RootBeerNative.checkForRoot(Object[])` — فحص su على مستوى native).
  الأدلة: `smali_classes3/m40.smali`، `smali_classes3/com/scottyab/rootbeer/RootBeerNative.smali`.
- **ملاحظة تشغيلية**: RootBeer لا يظهر كحوار مستقل — نتيجته تدخل في سلسلة كشف الجذر أعلاه.
  [استنتاج من بنية الاستدعاء]

### 9.4 كشف المحاكي/الجهاز الوهمي — سلسلة متعددة الطبقات [مثبت]

في `configureFlutterEngine` (تُنفذ مرة عند الإقلاع) — كل رفض يظهر كإطار
`emulator_detected_message : <بصمة الجهاز> abi : <abi>` في Crashlytics ثم حوار
**"Unsupported Device <code>"** برسالة "For security reasons and to prevent unauthorized
access or content piracy, this app does not support usage on emulators or virtual devices.":

| الترتيب | الفحص | كود النسخة |
|---|---|---|
| 1 | `CommonUtils.isEmulator()` | `-1.0.0` |
| 2 | `lh.IIll()` — FINGERPRINT يحوي `google/sdk_gphone_` (محاكيات Google الرسمية، user/release-keys وuserdebug/dev-keys) | `-1.0.2` |
| 3 | `bm3.O0O(ctx)` — وجود `/dev/qemu_pipe`، `/dev/socket/qemud|genyd|baseband_genyd`، ملفات `vbox86/andy/ttVM/android_x86` (fstab/ueventd/init) | `-1.0.3` |
| 4 | `lh.IlIl()` — BRAND يحوي `generic` أو DEVICE `emulator`… | `-1.0.4` |
| 5 | `lh.O00(ver)` — فحص شامل FINGERPRINT/MODEL/PRODUCT/DEVICE/BOARD/HARDWARE مقابل `generic/unknown/google_sdk/emulator/sdk/sdk_x86/vbox86p/genymotion` | `-1.0.5` |

وعند استثناء أثناء الفحص تُختبر نفس السلسلة بأكواد **`-2.x` / `-3.x` / `-4.x`** (تشخيص
لأي طبقة فشلت). كود النسخة يظهر في عنوان الحوار ("Unsupported Device -1.0.5") — نظام
**تشخيص موجه لفريق الدعم** (showCustomerSupport). [مثبت — MainActivity.smali:913-1666]

- **طبقة Dart إضافية**: قناة `safe_device` (`wx2`) تعرض `isRealDevice` (فحص Build
  `generic/google_sdk/Emulator/Android SDK built for x86/Genymotion/sdk_/emulator` +
  `ro.kernel.qemu` + `goldfish/ranchu/vbox86p`) و`isJailBroken` — والنشاط
  `com.xamdesign.safe_device.MockLocation.MainActivity` للموقع الوهمي. [مثبت]

### 9.5 ما لا يوجد [مثبت بالغياب]

- **لا PAIRIP LicenseCheck** (على عكس Mento)، **لا certificate pinning صريح في Dart**
  (لا سلاسل pin/SPKI — الحماية الافتراضية لمخزن النظام فقط)، **لا FAP/App Check**
  (لا `X-Firebase-AppCheck` في الطلبات المرصودة).

---

## 10. التخزين المحلي (خريطة كاملة)

| المخزن | المفاتيح/الأسماء | الدليل |
|---|---|---|
| SharedPreferences (أصلي) | ملف **`APP_SHARED_PREF`** بمفتاح **`kUserInfo`** (userId للتصحيح الأصلي؛ يُمسح عند مسار oq1) | MainActivity.smali:556-571، oq1.smali:1982-2031 [مثبت] |
| shared_preferences (Flutter) | قناة `plugins.flutter.io/shared_preferences` + pigeon `shared_preferences_android` (setString/setInt/setBool/…) | سلاسل libapp.so [مثبت] |
| flutter_secure_storage | `flutter_secure_storage_service` + **`video_link_encryption_key`** | سلاسل libapp.so [مثبت] |
| **Hive** | صناديق `.hive/.hivec` + **`DownloadNetworkPreference`** / `download_network_preference` (تفضيل شبكة التحميلات) | سلاسل libapp.so [مثبت] |
| **sqflite** | `com.tekartik.sqflite` (قواعد محلية) | سلاسل libapp.so [مثبت] |
| ملفات خاصة | `content_master_key.bin` (مفتاح محتوى مغلف بـ Keystore)، مجلد `decrypted_pdfs/`، ملفات IV لكل PDF | xj0/ya0/oz1 smali [مثبت] |
| media3 cache | `CachedContentIndex` + `RESUME_TOKEN` (استكمال تحميل) | smali androidx/media3 [مثبت] |
| الخدمة الخلفية | `OfflineDownloadService` (dataSync، قناة `download_channel`، أكشن إلغاء `com.app.novedu.CANCEL_DOWNLOAD`، حقول `content_id`، إشعار "Downloading N files…") | OfflineDownloadService.smali [مثبت] |

---

## 11. الأسرار المدمجة وتصنيفها

| السر | الموضع | التصنيف |
|---|---|---|
| `google_api_key: AIzaSyAUtoS9kTw8USEhJDRqF75gKWoK7u1l46Q` | strings.xml | **public-by-design** (مفتاح Firebase للعميل) — لكنه مكن من توليد استدعاءات identitytoolkit، وأعاد `CONFIGURATION_NOT_FOUND` (لا مصادقة متاحة له) |
| `google_app_id` / `gcm_defaultSenderId` / `storage_bucket` / `project_id` | strings.xml | public-by-design |
| بصمتا توقيع الإصدار (§3.5) | j3.smali (أصل) | ثوابت تحقق عامة — لا سرًا بحد ذاتها |
| `video_link_encryption_key` | libapp.so (اسم فقط، لا قيمة) | **اسم حساس**: وجوده يؤكد نموذج مفاتيح لكل عميل — القيمة لا تسافر مدمجة |
| شهادة **ISRG Root X1** (Let's Encrypt) داخل `assets/flutter_assets/assets/ca/lets-encrypt-r3.pem` | أصول Flutter | **[استنتاج]**: تثقيد Let's Encrypt على أندرويد < 7.1.1 (minSdk 24 = 7.0 لا يعرف ISRG Root X1) — تثبيت سلسلة النطاق، وليس pinning |
| ما رصدته secret_hunt | 20 نتيجة: MEDIUM×1 (مفتاح Google) + INFO×19 — **صفر CRITICAL/HIGH** | secret_hunt_summary.md [مثبت] |

> خلاصة: **لا يوجد سر حقيقي قابل للاستغلال مباشرة في العميل** — النموذج الأمني يركّز على
> اشتقاق مفاتيح لكل جهاز/مستخدم (Keystore + HKDF) بدل الأسرار المدمجة.

---

## 12. ملاحظات أمنية وتوصيات (للمالك)

1. **`/api/variables` ميتة (410) والتطبيق يناديها عند كل إقلاع** — إما تنظيف كود العميل أو
   إعادة تفعيل المسار؛ حاليًا كل إصدار قيد الاستخدام يقف خلف بوابة إصدار تُفتح بوسائل غير
   معلنة (وهذا يحمي فعليًا، لكنه يجعل أي خلل في تمرير الهوية يكسر الإقلاع بالكامل — كما
   حدث على المحاكي).
2. **هشاشة الإقلاع أمام استجابات غير JSON** [مثبت — تقرير الجلسة §12.4]: رد 403 HTML من
   Cloudflare انهّر الواجهة (شاشة سوداء) بينما فشل TLS الكامل تُحمّل برسالة نظيفة — يلزم
   طبقة معالجة موحدة للاستجابات الشاذة. أي عميل خلف Cloudflare قد يأكل 403 عرضيًا.
3. **مكدس Dart لا يلتزم NSC** (ثابت تجريبيًا) — ميزة غير مخططة: اعتراض ترافيك الباكد يتطلب
   جذرًا أو ترقيع محرك (أداة 05 أصبحت قياسية) — لكن أي **جهاز مُسيطر عليه** سيُظهر كل شيء
   (كلمات السر شاهدها MITM بعد الترقيع في §14.3). إذا أردت رفع الكلفة: pinning صريح في
   Dart لمفاتيح الشهادة الحالية للنطاق.
4. **فحص التوقيع (j3) فعّال حرفيًا** — اكتشف النسخة المعدلة فورًا في الجولة، وهو خط الدفاع
   الذي يجبر أي تعديل على إعادة توقيع (وأي إعادة توقيع تكشف نفسها). أبقه، **وأضف فحصه
   للـ native** (حاليًا Java فقط، يُتلَف بإصلاح smali سطري).
5. **نموذج DRM الداخلي ممتاز التصميم نسبيًا** (Keystore + wrapped master key + HKDF
   لكل مستخدم/مادة + IV منفصلة + إجبار إعادة تشفير عند فقد الـ Keystore) — نقطة ضعفه
   البنيوية الوحيدة أن **فك التشفير يحدث داخل العميل**: من يمتلك جذرًا + Frida يعترض
   المحتوى بعد الفك (decrypted_pdfs قابل للنسخ). تخفيف ممكن: مسح ملفات الفك بعد العرض
   + تشفيرها في الذاكرة فقط إن سمح pdfium، ورصد `decrypted_` في قوائم الفحص الدوري.
6. **الاعتماد على YouTube للبث الأونلاين** يعني أن روابط الفيديو الأصلية على يوتيوب
   (youtube-nocookie iframe) — محتوى البث الأونلاين قابل للمشاهدة خارج التطبيق إذا حُددت
   معرفات الفيديو؛ التشفير يحمي الأوفلاين فقط. [استنتاج من بنية المشغل المزدوج]
7. **التتبع الأمني عبر Crashlytics** (root/emulator/debugger مع بصمة الجهاز) ممتاز
   للرصد — يوصى بمراجعة أحداث `root_detected`/`emulator_detected_message` دوريًا كمؤشر
   محاولات اختراق.
8. **متانة الخادم**: 500 عام على GET لمسارات POST يكشف وجودها بلا جهد (لا stack traces —
   debug mode مغلق ✓، rate limit 600 ✓)؛ يُفضّل 404/405 موحدة.

---

## 13. منهجية الأدلة

**التصنيف المستخدم في كل الجدول أعلاه:**

- **[مثبت]**: مشاهدة حرفيًا في ملف محدد (سطر/سلسلة/كود smali) أو نتيجة تجربة موثقة في
  تقرير الجلسة السابق بلقطة/سجل.
- **[استنتاج]**: مرجّح من أدلة متعددة دون مشاهدة مباشرة لكل حلقة.
- **[فرضية]**: تفسير ممكن لم يُحسم.

**أدوات الاستخراج المستخدمة في هذه الوثيقة:**

1. **strings dump جديد** (لم يكن موجودًا من قبل): `grep -aoE "[ -~]{8,}" libapp.so` →
   `work/tebverse/tebverse_libapp_strings.txt` (21,168 سطرًا، 443,840 بايت).
2. **استخراج عربي UTF-16LE** (نصوص Dart متعددة البايتات تخزن UTF-16): Python script →
   `work/tebverse/tebverse_arabic_strings.txt` (538) → مرشّح جمل `tebverse_arabic_ui.txt` (123).
   النتيجة: نصوص الواجهة إنجليزية؛ العربية في العميل = أسماء دول (قائمة اختيار الدولة ×3
   نُسخ لغوية: عربي/فارسي/عربي مصر) + سطرين تشخيصيين — أي **الواجهة ليست معرّبة**.
3. استخراج fragments مركبة من libapp.so بـ grep -aoE بنماذج `student/`, `globals/`,
   `x-device`, `payment`, `_key`… لكل مجال.
4. قراءة smali مباشرة: MainActivity، nq1، j3، wx2، kz2، m40، RootBeerNative، c41، lh،
   bm3، ea2، u92، ya0، xj0، oz1، a6، OfflineDownloadService، oq1.
5. قراءة AndroidManifest + res/xml/network_security_config + res/values/strings.xml +
   assets/flutter_assets + apktool.yml.
6. إعادة استخدام أدلة الجلسة السابقة: `docs/reports/03_tebverse_test_report.md` (جولات
   Reqable + المحاكي المجذر + recon الخارجي + ترقيع المحرك)، `secret_hunt_summary.md`،
   `attacker_recon*.py`، `tebverse_scan/report.json` (8 نتائج: NETWORK LOW×4،
   NATIVE_LOADING MEDIUM×2 — libtoolChecker وML Kit، ROOT INFO×2).

**فجوات معلومة (حدود التوثيق):**

- منطق Dart العميق (فروع الكود داخل libapp.so) لا يُستخرج كاملًا بلا أدوات Dart-aware
  (Blutter/reFlutter) — ما وُثّق هنا من Dart مبني على السلاسل الحرفية وسلوك التشغيل المرصود.
- الغرض الفعلي من Firestore في العميل غير محسوم (فرضية).
- بروتوكول اشتقاق المفتاح الدقيق (معاملات HKDF: salt/length) يقرأ من oz1/a6 لكن تسمياته
  الحرفية ("AES_CTR", "_VIDEO_") هي ما وثقناه.

---

## 14. المصادر (مسارات مطلقة)

**الشجرة المفكوكة (حالة معدلة من جولة الاختبار — انظر تنبيه المقدمة):**
- `D:\projects\apk_security_platform\work\_archive\2026-10-campaign\decoded_trees\tebverse_decoded\`
  - `AndroidManifest.xml`، `apktool.yml`، `res/values/strings.xml`، `res/xml/network_security_config.xml`
  - `smali/com/bardi/learners/MainActivity.smali`، `smali/com/bardi/learners/offline_download/OfflineDownloadService.smali`
  - `smali/j3.smali` (البوابة الأمنية)، `smali/nq1.smali` (استهلاك البوابة)، `smali/kz2.smali`
    (SecurityDialogInfo)، `smali/ea2.smali` + `smali/u92.smali` + `smali_classes3/ya0.smali` (PDF crypto)
  - `smali_classes3/wx2.smali` (safe_device)، `smali_classes3/m40.smali` +
    `smali_classes3/com/scottyab/rootbeer/RootBeerNative.smali` (RootBeer)،
    `smali_classes3/c41.smali`، `smali_classes3/lh.smali`، `smali_classes3/bm3.smali` (كشف بيئة)
  - `smali_classes3/xj0.smali` + `smali_classes3/oz1.smali` + `smali_classes3/a6.smali` (مفاتيح المحتوى)
  - `lib/arm64-v8a/libapp.so` (+ `libflutter.so`)، `lib/arm64-v8a/libtoolChecker.so`
- `D:\projects\apk_security_platform\my_app\TebVerse_v33.apk` (الأصل — SHA-256
  `61293ef4…d7a2`، 88,011,722 بايت)

**مخرجات هذا التحليل (جديدة):**
- `D:\projects\apk_security_platform\work\tebverse\tebverse_libapp_strings.txt`
- `D:\projects\apk_security_platform\work\tebverse\tebverse_arabic_strings.txt`
- `D:\projects\apk_security_platform\work\tebverse\tebverse_arabic_ui.txt`
- `D:\projects\apk_security_platform\work\tebverse\tebverse_dart_packages.txt`

**تقارير وأدلة الجلسات السابقة (أُعيد التحقق منها ولم تُنسخ أعمى):**
- `D:\projects\apk_security_platform\docs\reports\03_tebverse_test_report.md`
- `D:\projects\apk_security_platform\work\TebVerse_v33\secret_hunt\secret_hunt_summary.md`
- `D:\projects\apk_security_platform\work\tebverse\attacker_recon.py` … `attacker_recon5.py`
- `D:\projects\apk_security_platform\work\tebverse\patch_devmode.py`
- `D:\projects\apk_security_platform\work\tebverse\tebverse_session_addon.py`
- `D:\projects\apk_security_platform\work\tebverse\tebverse_scan\report.json`
