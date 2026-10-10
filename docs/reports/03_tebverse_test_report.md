# تقرير اختبار TebVerse v1.0.33 — اختبار مصرّح به لملك التطبيق

> **السياق**: اختبار على تطبيق المالك نفسه (`com.teb.learners` — TebVerse
> Learners v1.0.33، تطبيق Flutter) على هاتفه (Oppo CPH2269) بتاريخ 2026-10-01.
> الهدف: تقييم طبقات الحماية الذاتية للعميل وتجهيز اعتراض جلسة المالك نفسه.
> النسخ المعدلة **للتجارب المحلية فقط ولا توزَّع**.
>
> **منهجية الأدلة**: كل نتيجة مصنفة **مثبت** (مشاهَد) / **استنتاج** (مرجّح
> بمساره) / **فرضية** (غير مختبرة).

---

## 1. الفحص الثابت (منصة التحليل — cli.py)

```
run_id: R-2026-10-01-d1cd50 | status: PARTIAL (Ghidra غير متاح في الجلسة)
findings: 8 — severity: LOW×4, MEDIUM×2, INFO×2 | 16 مكتبة أصلية
```

| النتيجة | التصنيف | القراءة |
|---|---|---|
| `libapp.so` (v7a + arm64) | **مثبت** | **تطبيق Flutter** — أول هدف Flutter في الحملة |
| `libface_detector_v2_jni.so` (MEDIUM/INDICATOR ×2) | مثبت | ML Kit كشف وجوه — `dlopen/dlsym` سلوكها القياسي، بلا خطر ظاهر |
| `libpdfium.cr.so` (LOW/DISMISSED ×2) | مثبت | عارض PDF من Chromium — روابط Adobe namespace بريئة |
| **`libtoolChecker.so`** (INFO/INDICATOR ×2) | مثبت | **RootBeer** (com.scottyab.rootbeer) — مكتبة كشف جذر مدمجة (رموز فحص su) |
| NETWORK (LOW/DISMISSED ×4) | مثبت | روابط نصية في strings — ضجيج |

لا نتائج HIGH ولا أسرار مسربة في هذا الفحص.

## 2. فروق بنيوية عن Mento (تثبت مرونة خط الأدوات)

| البند | Mento v2.3.0 | TebVerse v1.0.33 |
|---|---|---|
| الإطار | React Native (Hermes) | **Flutter (Dart AOT)** |
| PAIRIP LicenseCheck | موجود — عُطل بسطر | **غير موجود إطلاقًا** (تحقق آلي بالسكربت) |
| حمايات ذاتية | — | **فحص توقيع + فحص Developer Mode + RootBeer** |
| NSC الشبكي | غير موجود (أُنشئ) | **موجود من المطور** (أُضيفت user anchors) |
| الباكند | Cloud Functions (europe-west3) | نطاق مباشر: `tebverse.wefaq.site` (من NSC المطور) |

## 3. الحاجز الأول: فحص Developer Mode (مثبت)

عند الإقلاع على هاتف بخيارات المطور مفعّلة:
- حوار **"Developer Mode Detected — Developer Options must be turned off"** يمنع التشغيل
- **موقعه**: ليس RootBeer وليس Dart — مساران في الـ dex:
  1. `smali/com/bardi/learners/MainActivity.smali` — يقرأ
     `Settings$Secure;->getInt("development_settings_enabled")` ويبني حوارًا
     أصليًا (كلاس `kz2`)
  2. `smali_classes3/wx2.smali` — **MethodChannel handler** يقرأ
     `Settings$Global` نفسها ويعيد Boolean إلى Dart

**التعطيل**: فرض نتيجة القراءة = 0 في كلا الموقعين (`const/4 reg, 0x0` بعد
كل `getInt`) — التطبيق يظن Developer Options مغلقة دائمًا. سكربت:
`work/tebverse/patch_devmode.py`.

## 4. الحاجز الثاني: فحص التوقيع الذاتي (مثبت)

بعد إيقاف خيارات المطور يدويًا، ظهر:
**"Security Alert — Invalid app signature - APK may have been modified"**

- **موقعه**: كلاس `smali/j3.smali` (مُبهم) — يقرأ توقيع التطبيق الحالي
  (PackageManager, "SHA-256") ويقارنه بقائمة بيضاء من ثابتين base64:
  - `IbQK4N9FzCIw6XuQ3SYzsY3YWTYYz4mWgDJcouA5SUI=` =
    SHA-256 hex `21b40ae0...e0394942` (توقيع الإصدار الرسمي)
  - `zNW5lJI9SbxYuqX4mqa/Bqm7QXAWamNiPPxkVeDwTjo=` =
    SHA-256 hex `ccd5b994...e0f04e3a` (مفتاح ثانٍ — قديم/إضافي)
- **البصمات لم تُخزَّن hex** — بحث شامل (20,139 ملفًا) عن النسخ hex/raw/b64
  وجد الثابت base64 فقط في `j3.smali` (نقطة واحدة)
- **ملاحظة**: نصوص الحوار "Security Alert" موجودة في `libapp.so` ×1 —
  واجهة الحوار تُعرض من Dart بعد أن يمرر Java نتيجة الفحص (الطريقة الدقيقة
  للتغذية الراجعة **استنتاج** — لا يغير الإصلاح)

**التعطيل**: استبدال الثابتين ببصمة توقيع debug التجريبي:
`Oxj/9TCFz/r454ii0l/WYgr737hGeROslA64LrH0gzM=` (SHA-256 hex
`3b18fff5...1f48333` — بصمة `~/.android/debug.keystore`)

## 5. تعديل NSC المطور (مثبت + ترقية أداة)

التطبيق يحمل `network_security_config.xml` أصليًا (ممارسة جيدة): system-only
للـ base-config + domain-config لنطاق `tebverse.wefaq.site` + debug-overrides
(لا تعمل في release).

**فجوة أداة اكتُشفت وأُصلحت**: السكربت 03 كان يعتبر وجود الملف اكتمالًا حتى لو
لم يثق بشهادات المستخدم. الترقية: الآن يفحص المحتوى ويضيف `user anchors` داخل
كل `trust-anchors` التي تثق بالنظام فقط (base + domain)، مع تنبيه يدوي إن وُجد
pin-set. طُبق فعليًا: user anchors أصبحت في base-config و domain-config.

## 6. التحقق النهائي (مثبت بلقطة)

v3 (`TebVerse_test_v3_signed.apk` = تعديلات التوقيع + Developer Mode + NSC)
ثُبتت على الهاتف وأُقلعت **مع خيارات المطور مفعّلة**:
- ✅ لا حوار Developer Mode
- ✅ لا حوار Invalid signature
- ✅ شاشة "Login to your Account" (+20/Password/Login/Signup) ظاهرة والتطبيق حي

ثلاث طبقات حماية ذاتية متجاوزة، وadb يبقى حيًا للتحكم.

## 7. تراكم أدوات الحملة (كله قابل لإعادة الاستخدام)

| الأداة/السكربت | الغرض |
|---|---|
| `tools/01..04` | فك / تعطيل PAIRIP / NSC-اعتراض / بناء وتوقيع (متسقة، متعددة التطبيقات) |
| `work/tebverse/patch_devmode.py` | تعطيل فحص Developer Mode (نمط عام لأي تطبيق يقرأ `development_settings_enabled`) |
| تعديل `j3.smali` اليدوي | استبدال قائمة التواقيع المقبولة — **مرشح لأتمتته** كسكربت 05 |

## 8. المعلق (التالي)

1. **جولة Reqable على TebVerse** (v3 مثبتة والجهاز جاهز): فحص نداءات
   `tebverse.wefaq.site` — هل تفرض App Check كدرس `requestSignUpOtp` في Mento؟
2. RootBeer أثناء العمل: هل يتفاعل مع Reqable/VPN؟ (**فرضية** — لم تُختبر)
3. تحليل Dart AOT عميقًا يحتاج أدوات Dart-aware (**حد معروف**)
4. توثيق نتائج الجلسة هنا بعد الالتقاط

## 9. التنظيف (عند الانتهاء)

- حذف `TebVerse_test_signed.apk` (v1) و `TebVerse_test_v2_signed.apk` من
  Downloads — **النسخة الفعالة v3** مثبتة على الهاتف عبر adb
- إيقاف Reqable وحذف شهادته بعد انتهاء الاعتراض
- إعادة تثبيت الأصل من مصدره بعد انتهاء الاختبار

---

## 10. جولة Reqable الأولى — النتيجة المقسمة (مثبت)

المالك فعّل Reqable وحاول تسجيل دخول. النتيجة **انقسمت بين طبقتين شبكيتين**:

### 10.1 ما فُك (مكدس Java — Firebase SDKs) — مثبت

`POST firebaselogging-pa.googleapis.com/v1/firelog/legacy/batchlog` → **200**،
جسم مفكوك كامل يكشف:

- بصمة الجهاز كاملة: CPH2269 / OPPO / Android 11 / locale ar / country EG
- `firebaseInstallationId: eiMMX2xeTgOPd-QLk3b1L0`
- **`firebaseAuthenticationToken`: JWT حي (ES256)** — حمولته مفكوكة:
  ```json
  {"appId":"1:69083226236:android:ed4fe746e0f68e5d0869f9",
   "exp":1791483735 (2026-10-08), "fid":"eiMMX2xeTgOPd-QLk3b1L0",
   "projectNumber":69083226236}
  ```
  (مشروع Firebase الخاص بـ TebVerse: **69083226236** — مقابل Mento 639985412419)
- نفس نمط Mento: توكنات التتبع تتدفق في مكدس Java، قصيرة/طويلة العمر

### 10.2 ما لم يُفك (مكدس Dart — باكند التطبيق) — مثبت

أربعة `CONNECT https://tebverse.wefaq.site` → **"Connection has been shut
down" — 0 B**: TLS إلى باكد التطبيق **انقطع عند المصافحة** ولم يمر أي بايت.
محاولة دخول حقيقية (+20 123 569 8470) أظهرت رسالة التطبيق:
*"Secure connection failed. Please check your device's date and time
settings"* — رسالة عامة لفشل TLS، والطلب **لم يصل الخادم إطلاقًا**
(كلمة السر لم تُكشف على السلك — TLS صمد).

### 10.3 تفسير الانقسام (استنتاج قوي — بديل واضح)

| الطبقة | المكدس | يلتزم networkSecurityConfig؟ | النتيجة |
|---|---|---|---|
| Firebase SDKs | Java (OkHttp/datatransport) | **نعم** — user anchors المضافة عملت | فُك وظهرت التوكنات |
| باكد `tebverse.wefaq.site` | **Dart (dart:io/BoringSSL في محرك Flutter)** | **لا** — محرك Flutter لا يقرأ NSC أندرويد | رفض شهادة Reqable، انقطاع المصافحة |

معرفة راسخة في مجتمع Flutter: `dart:io` لا يرث ثقة NSC ولا شهادات
المستخدم — يقرأ مخزن النظام فقط. البديل النظري (certificate pinning صريح
في Dart لـ tebverse.wefaq.site) أقل ترجيحًا لأن السلوك موحّد عبر كل
الاتصالات للنطاق وليس mismatch انتقائيًا. **الحسم التجريبي**: تشغيل
النسخة على المحاكي مع حقن CA في مخزن النظام (كإجراء Mento) — إن فُك
ترافيك Dart فهذا يؤكد أن المخزن النظامي هو المرجع.

### 10.4 الدلالة الأمنية (مثبت)

- ✅ **ترافيك الباكد الحقيقي محمي على هاتف بلا root حتى مع NSC معدل** —
  معماريا Flutter يعطي حماية إضافية فوق NSC لم يكن المالك يخطط لها
- ✅ بيانات دخول المالك (رقم/كلمة سر) **لم تُرسل** — فشل TLS محليًا قبل الإرسال
- ⚠️ توكنات التتبع (Java-stack) مكشوفة كما في Mento — قصيرة العمر، تتبعية
- 📌 لرؤية جلسة `tebverse.wefaq.site` كاملة: مسار المحاكي المجذر
  (إجراء موثق في docs/reports/02_mento_traffic_interception.md §1) — وv3 مبنية لتجاوز
  بوابتي Developer Mode والتوقيع هناك أيضًا

---

## 11. جولة المحاكي المجذر — اعتراض Dart نجح + اكتشاف أول endpoint (مثبت)

تكرار إجراء الاعتراض الموثق على المحاكي (بروكسي شفاف + CA في المخزنين +
chcon SELinux) + تثبيت v3. النتيجة الحاسمة:

### 11.1 اعتراض مكدس Dart — نجح (يحوّل استنتاج §10.3 إلى مثبت)

```
GET https://tebverse.wefaq.site/api/variables
  Authorization: Bearer            ← فارغ (قبل الدخول)
  User-Agent: Dart/3.13 (dart:io)  ← تأكيد مكدس Dart
<<< 403 (صفحة HTML من الخادم: "403 Forbidden — Access denied")
```
- **يؤكد**: محرك Dart يقرأ مخزن النظام — حقن CA فيه فك تشفير Dart بالكامل
- **أول endpoint مكتشف في باكد TebVerse**: `GET /api/variables` (نداء
  إقلاع لجلب متغيرات التطبيق)

### 11.2 سلوك الإقلاع على المحاكي (مثبت)

- التطبيق يرسل `/api/variables` بـ `Bearer` فارغ عند كل إقلاع → 403
- الشاشة تبقى سوداء — التطبيق لا يتجاوز شاشة البداية بدون نجاح هذا النداء
- لا يرسل `X-Firebase-AppCheck` في هذا النداء (سؤال App Check لا ينطبق هنا)
- لا سجلات خطأ Flutter ظاهرة في logcat (فشل صامت)

**التفسير (استنتاج قوي — غير مثبت)**: التطبيق يرفق عادة توكن Firebase كـ
Bearer؛ على المحاكي (بلا Play Services) فشل الجلب → Bearer فارغ → الخادم
يرفض → تعطّل الإقلاع.

### 11.3 ماذا يعني هذا

| الهدف | الحالة |
|---|---|
| إثبات إمكانية اعتراض Dart | ✅ **تحقق** (الهدف التقني الصعب للجولة) |
| التقاط جلسة دخول كاملة من المحاكي | ⛔ يتطلب بيئة بـ Play Services (صورة Play + Magisk — معقدة) أو مراجعة كود الباكند مباشرة |
| اكتشاف نقاط نهاية الباكد | جزئي: `/api/variables` فقط — الباقي خلف نجاح الإقلاع |

**مسارات الإقفال**: (أ) المالك يوفر كود باكد `tebverse.wefaq.site` —
المراجعة المباشرة تجيب عن App Check والإنفورس لكل نقطة فورًا؛
(ب) محاكي صورة Play مع Magisk لإتاحة الجذر + خدمات Google معًا (متقدم).

### 11.4 حالة البنية العاملة (للإيقاف عند الطلب)

- `mitmdump` يعمل (dump: `tebverse_session.dump`، سجل: `mitm_tebverse.log`)
- المحاكي يعمل بالبروكسي الشفاف + الشهادات المحقونة
- الهاتف: v3 مثبتة ويعمل بعد إيقاف خيارات المطور (بدون اعتراض)

---

## 13. هجوم خارجي كامل بمحاكاة المهاجم (مثبت — كل بند بطلبه الخام)

المالك طلب المنظور الهجومي: تنفيذ الهجوم الخارجي على `tebverse.wefaq.site`
بأدوات المهاجم الحقيقية (لا أبواب مفتوحة) — سكربتات `work/tebverse/attacker_recon*.py`.

### 13.1 كسر حجب Cloudflare (مثبت)

mitmproxy كان يُحجب بـ 403 (بصمة JA3/UA مشبوهة). بانتحال بصمات متصفحات
حقيقية عبر `curl_cffi` (chrome131/chrome124/safari184/firefox133):
**كلها مرت** — `server=cloudflare` + `cf-ray` والطلب يصل Laravel.
> درس دفاعي: بصمة TLS وحدها ليست حاجزًا كافيًا أمام مفاتيح انتحال جاهزة.

### 13.2 الحقيقة وراء 410 (مثبت — نص الاستجابة)

`GET /api/variables` → 410 ليس مسارًا ميتًا بل **بوابة إصدار**:
```json
{"status_code":410,"message":"App is out to date, please update your app!!",
 "errors":null,"url":"https://t.me/emle_students_app"}
```

### 13.3 خريطة الـ API المكتشفة خارجيًا (مثبت — حالات فعلية)

| النقطة | GET | POST | الدلالة |
|---|---|---|---|
| `/api/variables` | 410 (بوابة) | — | بوابة إصدار على نداء الإقلاع |
| `/api/student/login` | **500** | 410 بوابة | POST-only؛ 500 على طريقة خاطئة (متانة) |
| `/api/student/register` | **500** | 410 بوابة | نفس النمط |
| `/api/student/device-fcm-token` | **500** | **401 Unauthenticated** | **إنفورس مصادقة فعلي ✓** |
| `/api/student/otp`, `/api/student/password/otp`, `/api`, `/api/student` | 404 | 404 | غير موجودة (تخمينات خاطئة) |
| `/learners/pages/privacy_policy` | 200 | — | صفحات عامة |

- Laravel **debug mode مغلق**: جسم 500 عام بلا stack traces ✓
- بوابة الإصدار تعترض login/register **قبل** التحقق من الحقول

### 13.4 محاولات فتح بوابة الإصدار (مثبت — كلها فشلت)

~20 محاولة: هيدرات `app-version/App-Version/X-App-Version/Version/version-code`،
أجسام `version/app_version/versionCode/build`، هيدرات الجهاز
`x-device-type/x-device-version/x-device-token` (مستخرجة من libapp.so)،
وBearer وهمي — **البوابة لم تُفتح**. علامة الإصدار/الهوية مخفية جيدًا
(مرجحة: توكن Firebase/جهاز مسجل في قاعدة البيانات — لا يُنتج خارجيًا).

### 13.5 تسريب إعدادات Firebase من موارد الـ APK (مثبت — عادي بالموبايل)

من `res/values/strings.xml`:
```
google_api_key: AIzaSyAUtoS9kTw8USEhJDRqF75gKWoK7u1l46Q
google_app_id: 1:69083226236:android:ed4fe746e0f68e5d0869f9
storage_bucket: emle-platform-learning.firebasestorage.app
```
محاولة توليد جلسة عبر Firebase REST (signUp مجهول + دخول وهمي):
**CONFIGURATION_NOT_FOUND** — أي أن المصادقة **ليست Firebase Auth** بل
نظام Laravel الخاص (هاتف+كلمة سر)؛ Firebase لديهم للإشعارات/التتبع فقط.

### 13.6 الحكم الأمني الخارجي على باكد TebVerse

| الطبقة | التقييم من منظور مهاجم خارجي |
|---|---|
| Cloudflare (حجب بصمات) | ✅ رصد mitmproxy — لكن تُلتف بأدوات انتحال مجانية (درس) |
| بوابة الإصدار 410 | ✅ مخفية جيدًا — ~20 تخمينًا فشلت |
| إنفورس مصادقة (fcm-token) | ✅ 401 صحيح |
| debug mode | ✅ مغلق (500 عام) |
| rate limit | ✅ نشط (600) |
| إفشاء إعدادات Firebase | ⚪ طبيعي بالموبايل — لا وصاية بحد ذاتها |
| متانة (500 على GET) | ⚠️ يكشف وجود النقاط للمهاجم بلا جهد |

**الحد الصادق للرؤية الخارجية**: ما بعد بوابة الإصدار غير قابل للفحص
خارجيًا دون جلسة حقيقية — **سؤال إنفورس auth/App Check داخل login/register
يُجاب من كود Laravel أو سجلاته فقط** (المالك يملكهما).

---

## 12. مسح الباكد من الحاسوب + خطأ عقد التطبيق-الخادم (مثبت)

### 12.1 خريطة URL المستخرجة من libapp.so (ثابتة — AOT)

| URL | النوع |
|---|---|
| `https://tebverse.wefaq.site/api/` | قاعدة الباكد (تُبنى النداءات ديناميكيًا) |
| `.../api/student/device-fcm-token` | تسجيل توكن الإشعارات (حرفي) |
| `.../learners/pages/privacy_policy` + `terms_and_conditions` | صفحات عامة (200 ✓) |
| `t.me/Teb_Verse_CRM_Bot`, `t.me/emle_students_app` | قنوات دعم/تسويق |
| `appgallery.huawei.com/C114979515`, `global.app.mi.com`, `testflight.apple.com/join/vMwWSzm1` | قنوات التوزيع (هواوي/شاومي/iOS بيتا) |
| `youtube-nocookie.com`, `youtube.com/iframe_api` | مشغل فيديو الدروس |

مسارات مُركبة ديناميكيًا (من fragments): `login`, `otp`, `password/otp`,
`password_confirmation`, `register` — أي نمط `/api/student/login`... متوقع.

### 12.2 سلوك `/api/variables` من الحاسوب (مثبت — GET قراءة فقط)

| الحالة | النتيجة |
|---|---|
| بدون توكن / Bearer فارغ / Bearer عشوائي | **410 Gone** (ثابتة عبر الثلاثة) |
| ترويسات الاستجابة | **Laravel**: `x-ratelimit-limit: 600` (الحد المعدّل نشط!) + `Cache-Control: no-cache, private` |
| صفحة الخصوصية العامة | 200 ✓ |

**اكتشاف عقد**: الخادم يعلن `/api/variables` **410 Gone** (مسار مُلغى عمدًا)
بينما التطبيق ما زال يناديه عند كل إقلاع — **انجراف عقد التطبيق-الخادم**.

### 12.3 لغز 403-عبر-البروكسي مقابل 410-مباشر — **حُسم: الحارس هو Cloudflare** (استنتاج → مثبت)

| مصدر الطلب | النتيجة |
|---|---|
| المحاكي عبر البروكسي (UA: `Dart/3.13`) | **403 HTML** "Access denied" |
| curl من نفس الـ IP (UA: `curl`) | **410 Gone** (Laravel) |

نفس الـ IP الخارجي — نتيجتان مختلفتان. **اللقطة اللاحقة من Reqable حسمت
الهوية**: التطبيق حمّل `static.cloudflareinsights.com/beacon.min.js` وأرسل
`POST /cdn-cgi/rum` (204) — **بوصلة Cloudflare الرسمية**. إذن:

> **`tebverse.wefaq.site` خلف Cloudflare، والـ 403 هو حجب Cloudflare
> للعميل المشبوه** (بصمة TLS/JA3 عبر البروكسي) **قبل وصوله Laravel** —
> بينما 410 هو رد Laravel نفسه للعميل المقبول.

هذا يشرح أيضًا لماذا لا يظهر `Server` header في استجابات المنشأ. الطبقة
الإضافية غير المخططة ليست WAF عامًا بل **Cloudflare Bot Management**.

### 12.3.1 عناصر إضافية من لقطة Reqable الثانية (مثبت)

- `GET /build/assets/app-*.css` → نمط **Laravel Vite** — الخادم يخدم واجهة
  ويب (لوحة إدارة/صفحات)
- `showdown.min.js` (cdnjs) — الصفحات القانونية تُعرض من Markdown
- صفحات `privacy_policy` / `terms_and_conditions` تُفتح داخل التطبيق
  (WebView/متصفح) وتُفك بالكامل — **الـ NSC المعدل أثّر على مكدس Java
  (WebView) كما توقعنا** — أول نجاح اعتراض لنطاق الخادم على الهاتف
  (صفحات عامة فقط؛ الـ API ما زال على Dart المحصن)

### 12.4 خطأ متانة في التطبيق (مثبت)

التطبيق على المحاكي تلقى **403 بجسم HTML** فانتهر: شاشة سوداء دائمة بعد
محاولتين — لم يتحمل استجابة غير JSON (بينما يتحمل فشل الشبكة الكامل —
الهاتف وصل لشاشة الدخول رغم انقطاع TLS!). **توصية**: معالجة الاستجابات
غير JSON بمرحلة API موحدة بدل انهيار واجهة الإقلاع.

### 12.5 خلاصة الجولة

1. اعتراض Dart: **مثبت** — الباكد كله قابل للرؤية من بيئة مجذرة
2. `/api/variables`: مسار ميت يُنادى (410) — يُنظف من كود التطبيق
3. WAF على الخادم يميز بصمات العملاء — **حماية إضافية غير مخططة تعمل**
4. متانة التطبيق للاستجابات الشاذة: **يحتاج إصلاحًا** (بناء release حقيقي
   قد يواجه نفس الانهيار لو حدث 403 مؤقت من WAF)

---

## 14. كسر TLS في مكدس Dart على جهاز بلا root — ترقيع محرك Flutter (مثبت)

> الطلب: "اجعل Dart يثق بشهادات المستخدم أو طريقة أخرى". الحسم: Dart
> **لا يستطيع** أن يثق بشهادات المستخدم عبر أي إعداد (NSC/manifest لا يمسه
> إطلاقًا — §10.3) — لذا الحل الاحترافي هو تعديل المحرك نفسه.

### 14.1 الفجوة التي أُقفلت

| البيئة | مكدس Java (Firebase/WebView) | مكدس Dart (tebverse.wefaq.site) |
|---|---|---|
| هاتف بلا root + Reqable | ✅ فُك (NSC المعدل) | ⛔ انقطاع عند المصافحة (§10.2) |
| محاكي مجذر + CA في المخزن | ✅ | ✅ (§11.1) |

النسخة v4 تُغلق الخلية المتبقية: **الهاتف بلا root**.

### 14.2 المنهجية (كل خطوة بأدلتها)

1. **تحديد هوية المحرك** (مثبت): سلسلة 40-hex داخل `libflutter.so` تحققت
   من خوادم Google الرسمية → revision
   `5d531788691ec3404cac0cee66ead4007b177363`
2. **تنزيل بناء المحرك غير المقشّر** (مثبت): `symbols.zip` لنفس الـ revision
   من `flutter_infra_release` (android-arm64 + android-arm) — نفس البناء
   قبل التجريد، أي **بايتات الكود متطابقة**
3. **تحديد الدالة بالرمز** في النسخة الرمزية (مثبت): BoringSSL داخل المحرك —
   `bssl::ssl_crypto_x509_session_verify_cert_chain` (الدالة التي يمر بها
   كل اتصال HTTPS من `dart:io`/HttpClient لتقرير قبول سلسلة الشهادات):
   - arm64: عنوان `0x77d994` (حجم 484B) — arm32-thumb: `0x565b68` (360B)
4. **بصمة البايتات** (مثبت): أول 32B من الدالة وجدت **مرة واحدة بالضبط**
   في كل `libflutter.so` مقشّرة — **وعند نفس الإزاحات** (0x77d994/0x565b68)
   أي أن تخطيط الكود متطابق حرفيًا بين النسختين
5. **الترقيع** (مثبت): استبدال بداية الدالة بقيمة إرجاع true:
   - arm64: `MOV W0,#1; RET` (`20 00 80 52 C0 03 5F D6`)
   - arm32: `MOVS R0,#1; BX LR` (`01 20 70 47`)
   - الأصلي محفوظ `libflutter.so.orig`، الحجم لم يتغير
6. **البناء والتوقيع** (مثبت): `TebVerse_test_v4_signed.apk` = v3 (تجاوز
   Developer Mode + التوقيع + NSC) **+ ترقيع Flutter** — بنفس مفتاح debug
   (`d739d6bb...`) المدرج في قائمة سماح `j3.smali` (§4)
7. **تحقق مستقل** (مثبت): القوالب في مواضعها الصحيحة داخل الـ APK النهائي
   للمعماريتين

**الأداة**: `tools/05_patch_flutter_tls.py` (آلية، قابلة لإعادة الاستخدام لأي
تطبيق Flutter: تكتشف revision المحرك تلقائيًا وتنزّل النسخة الرمزية وتحدد
البصمة وتُرقّع). **سجلات الأدلة**: `work/flutter_engine/patch_evidence_{arm64,arm32}.json`.

### 14.3 الجولة الحاسمة على الهاتف — الفرضيتان تحوّلتا إلى مثبت (2026-10-01)

v4 ثُبتت على هاتف المالك (CPH2269) عبر adb (`Success`)، وReqable كان يعمل
أصلًا من الجولة السابقة — تأكيد الاعتراض نشط: `tun0` بـ
`POINTOPOINT,UP,LOWER_UP` + `dumpsys connectivity` يظهر شبكة `type: VPN`.

**التجربة المضبوطة** (المتغير الوحيد: الترقيع):

| | v3 — قبل الترقيع (§10.2) | v4 — بعد الترقيع |
|---|---|---|
| نفس الهاتف، نفس Reqable، نفس الشهادة | `CONNECT tebverse.wefaq.site` → "Connection has been shut down" — 0B، والتطبيق: "Secure connection failed..." | **رد Laravel وصل التطبيق كاملًا** |

**البروب الآمن المنفذ**: رقم غير مسجل `+20 101 234 5678` + كلمة سر وهمية
`ProbeTest123` → زر Login. النتيجة على الشاشة:

> "Incorrect mobile number or password, please try again or reset yor
> password."

- ✅ **رسالة من خادم Laravel نفسه** (خطأ بيانات اعتماد) — وليست رسالة فشل
  TLS. أي: مكدس Dart قَبِل شهادة Reqable واكتمل round-trip كامل عبر MITM
  على جهاز **بلا root** — الخلية المتبقية في جدول §14.1 أُقفلت
- ✅ **Cloudflare لم يحجب** بصمة Reqable الصاعدة (الرد JSON من Laravel —
  لو حُجب لظهر 403 HTML وانهارت الواجهة كما في §12.4)
- ✅ متانة التطبيق: عالج رد الخطأ هذا بسلاسة (رسالة نظيفة) — تأكيد إضافي
  أن الاستجابة JSON سليمة من الخادم

**الأدلة المرئية**: `work/tebverse/teb_v4_phone.png` (إقلاع v4 نظيف — لا حوار
Developer Mode ولا Invalid signature)، `work/tebverse/teb_v4_step2.png` (الحقول
قبل الضغط)، `work/tebverse/teb_v4_result.png` (رد الخادم مفكوكًا في واجهة التطبيق).

**الخطوة التالية للمالك**: افتح Reqable الآن — ستجد `POST /api/student/login`
مفكوكًا في سجل الجلسة (الهيدرات + جسم الطلب بالكامل). دخول حقيقي بعدها يفتح
خريطة الباكد الكاملة للفحص (App Check؟ إنفورس auth؟).

### 14.4 تقييم أمني للمالك (ما تعنيه هذه الجولة لتصميمك)

- ✅ **حماية Flutter الافتراضية حقيقية**: على هاتف بلا root، لا يوجد مسار
  "إعداد" لثقة شهادات المستخدم — المهاجم **مجبر على إعادة بناء الـ APK**،
  وهذا يدفعه إلى بوابة فحص التوقيع (`j3.smali` §4) التي عملت كما صُممت
  (اكتشفت النسخة المعدلة فورًا). أبقِ هذا الفحص.
- ✅ على الهاتف الحقيقي: كلمات سر الدخول لم تُرَ على السلك في أي جولة
  (§10.2) — الفشل كان محليًا قبل الإرسال. مع v4 ستُرى **في جهاز المالك
  نفسه**، وهو سيناريو "جهاز مُسيطر عليه" الذي حُدد سابقًا كحتمي.
- ⚠️ **مقايضة يجب توثيقها**: الترقيع يجعل Dart يقبل **أي شهادة** (وليس فقط
  شهادات المستخدم) — النسخة v4 أخطر من v3 لو تسربت. **لا تُوزَّع**؛ احذفها
  بعد الجولة.
- 📌 درس خط الأدوات: أي تطبيق Flutter في الحملة القادمة = أداة 05 خطوة
  قياسية بعد أداة 03، ولا حاجة لأي شيء يدوي.

### 14.5 التنظيف الإضافي لهذه الجولة

- حقول الدخول على الهاتف (رقم/كلمة سر وهمية من البروب) — تُمسح من التطبيق
- `work/flutter_engine/` (~330MB نسخ رمزية) — تحذف بعد الجولة؛ يُحتفظ فقط بـ
  `patch_evidence_*.json` و`*.orig` إن خُطط لإعادة بناء النسخة لاحقًا
- النسخ v1/v2/v3 في `builds/tebverse/` — v4 هو الفعال؛ البقية تُحذف عند التنظيف العام
