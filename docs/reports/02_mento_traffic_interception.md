# تقرير اعتراض الترافيك — جلسة Mento مكشوفة (اختبار مصرّح به)

> **السياق**: اختبار على تطبيق المالك نفسه (Mento v2.3.0) بتاريخ 2026-10-01.
> الهدف: معرفة ماذا يرى المهاجم الذي ينجح في كسر TLS لجلسته هو فقط —
> المسارات، التوكنات، البيانات. جميع الالتقاطات من محاكي يملكه المالك.
> التوكنات الظاهرة هنا **قصيرة العمر وانتهت صلاحيتها**، والمفاتيح من نوع
> public client keys (عامة بالتصميم).

---

## 1. بيئة الاعتراض التي بناها "المهاجم"

| المكوّن | التفاصيل |
|---|---|
| أداة الاعتراض | mitmproxy 12.2.3 (mitmdump) على منفذ 8080 |
| توجيه الترافيك | تشغيل المحاكي بـ `emulator -avd Pixel_6 -http-proxy http://127.0.0.1:8080` — اعتراض شفاف على مستوى المحاكي، لا يعتمد على إعدادات التطبيق |
| شهادة CA | mitmproxy CA مثبتة في مخزن النظام عبر bind-mount |
| النتيجة | **فك تشفير كامل** لكل HTTPS في جلسة التطبيق |

### العوائق التقنية التي واجهها المهاجم (ودروسها لنا)

1. **إعدادات البروكسي العامة لا يلتزم بها كل شيء** — `settings put global http_proxy` لم يكفي؛ الحل الشفاف على مستوى المحاكي أقوى. على الهاتف الحقيقي ColorOS يمنع حتى adb من كتابة هذا الإعداد (WRITE_SECURE_SETTINGS مرفوض) — نقطة قوة إضافية.
2. **Android 14+ نقل مخزن الشهادات** من `/system/etc/security/cacerts` إلى **`/apex/com.android.conscrypt/cacerts`** — التثبيت القديم لم يعد يعمل؛ لا بد من الـ bind-mount على مسار APEX الجديد.
3. **Mount namespaces**: الـ mount من shell لا تراه عمليات وُلدت قبله — يحتاج إعادة تشغيل إطار أندرويد (`stop; start`) أو أدوات أعمق (Frida/Magisk).
4. **سياق SELinux**: الملفات المنسوخة من /data تحمل سياقًا خاطئًا فيرفضها Conscrypt بصمت — العلاج `chcon u:object_r:system_file:s0`.
   **الخلاصة**: كسر TLS على جهاز حديث يحتاج root + خبرة + أدوات — أي أن حماية "عدم الثقة بشهادات المستخدم" تعمل فعلًا ضد المهاجم العادي.

## 2. ما رآه المهاجم في الجلسة المفكوكة (الأدلة الحية)

### أ) مفاتيح API مكشوفة في المسارات والهيدرات

```
POST https://firebaseremoteconfig.googleapis.com/v1/projects/639985412419/...
  x-goog-api-key: AIzaSyDzD47Za0jB0mlZQtXU1rtUaKPvbh6S5iI   ← مفتاح Firebase للتطبيق

POST https://www.googleapis.com/androidantiabuse/v1/x/create?...&key=AIzaSyBofcZsgLSS7BOnBjZPEkk4rYwzOIz-lTI

POST https://firebaselogging-pa.googleapis.com/v1/firelog/legacy/batchlog
  x-goog-api-key: AIzaSyCckkiHv8i2ZARwOs1LEzFKld15aOG8ozKo
```
**التقييم**: هذه مفاتيح public client (طبيعية أن تكون ظاهرة) — الأمان يعتمد على
App Check والقواعد وليس على إخفائها. لا تُعد ثغرة بحد ذاتها.

### ب) توكنات JWT حية ملتقطة أثناء الطيران

**توكن Firebase Installations** (في جسم طلب تسجيل FCM):
```
POST https://android.apis.google.com/c2dm/register3
Authorization: AidLogin 4575627840882438021:3248670218546679961
X-Goog-Firebase-Installations-Auth: eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9.
  {appId: 1:639985412419:android:5f052a6a..., exp: 1791409392, fid: dkGUORozSTOeh736S0Ts1j, projectNumber: 639985412419}
```

**توكن appInstanceIdToken** (في طلب Remote Config):
```
{"appInstanceId":"dkGUORozSTOeh736S0Ts1j", "appId":"1:639985412419:android:...",
 "appVersion":"2.3.0", "packageName":"com.ahmedmancy.MentoApp",
 "timeZone":"Africa/Cairo", "appInstanceIdToken":"eyJhbGciOiJFUzI1NiIs..."}
```
**التقييم**: توكنات هوية الجهاز/التطبيق — قصيرة العمر (exp ظاهر في الـ JWT)،
ولا تصلح بذاتها لانتحال مستخدم؛ قيمتها الاستطلاعية (ربط الجلسة بمشروعك الرقمي).

### ج) المسارات الكاملة المكشوفة (خريطة التخاطب)

| النطاق | الغرض |
|---|---|
| `firebaseremoteconfig.googleapis.com/.../fireperf:fetch` | إعدادات Firebase Performance |
| `firebaselogging-pa.googleapis.com/v1/firelog/legacy/batchlog` | تتبعات Firebase (protobuf) |
| `crashlyticsreports-pa.googleapis.com/v1/firelog/legacy/batchlog` | تقارير الأعطال |
| `app-measurement.com/config/app/1:639985412419:...` + `/a` | إعداد وإرسال Analytics |
| `android.apis.google.com/c2dm/register3` | تسجيل توكن الإشعارات (FCM) |
| `www.googleapis.com/androidantiabuse/v1/x/create` | فحص السلامة من Google |
| `android.clients.google.com/auth/devicekey` | مفاتيح الجهاز |

### د) مكافأة استقصائية: إشارات كشف المحاكي تُرسل حرفيًا

جسم طلب `androidantiabuse` (protobuf مفكوك) يحتوي بصمة الجهاز كاملة:
```
BOARD=goldfish_x86_64, HARDWARE=ranchu, PRODUCT=sdk_gphone1..., 
FINGERPRINT=...userdebug/dev-keys, SUPPORTED_ABIS=x86_64,arm64-v8a
```
**هذه بالضبط الإشارات التي تعتمدها Google في Play Integrity لكشف المحاكيات** —
أي أن جهازنا التجريبي سيفشل في حكم `MEETS_DEVICE_INTEGRITY`، مما يطابق تحليلنا السابق.

## 3. ما لم يُلتقط (وماذا يعني)

**الجرد النهائي الكامل: 262 تدفقًا** (ملف `mento_full_session.dump` بحجم 65MB).
الغالبية ضجيج نظام: 171 نداء تتبع لـ Firebase (`firebaselogging batchlog` —
حجم الاتصالات التتبعية من جلسة خاملة واحدة ملحوظ بحد ذاته)، وفحوصات اتصال،
وتنزيلات Gboard/نماذج النظام. لا نقاط حساسة إضافية ظهرت بعد التحليل الأول.

| لم يظهر | السبب | الدرس |
|---|---|---|
| `firebaseappcheck.googleapis.com` (تبادل توكن App Check) | التطبيق لم يجري أي نداء مقيّد بـ App Check من شاشة البداية | سيظهر عند أول استخدام فعلي — وعندها يُختبر رفض الخادم للنسخة المعدلة |
| `identitytoolkit` (تسجيل الدخول) | لا تسجيل دخول بدون رقم/OTP | يحتاج تعاونك (test number) |
| `mentoapp.cloud` و `u.expo.dev` | لا تُستدعى من شاشة البداية (updates فقط عند خطأ) | ستظهر عند التنقل الفعلي |
| توكنات مستخدم آخر | مستحيلة بنيويًا — الجلسة لجهازنا فقط | التأكيد التجريبي لما شرحناه: المهاجم يرى **جلسته هو فقط** |

## 4. الخلاصة النهائية لنموذج التهديد (مثبتة تجريبيًا الآن)

1. **المهاجم بلا root** (على الهاتف): يرى نطاقات فقط — وColorOS يمنع حتى ضبط البروكسي عبر adb. حماية تعمل.
2. **المهاجم بجهاز مُسيطر عليه (root/محاكي)**: يفك TLS ويرى كل شيء في جلسته — مسارات، مفاتيح عامة، توكنات قصيرة العمر، بيانات تتبع. **حتمي ولا منع منه.**
3. **ما يجعل هذا مكسبًا محدودًا للمهاجم** هو طبقات ما بعد الاعتراض: توكنات لمرة واحدة (App Check)، أحكام Play Integrity (كشف المحاكي/الـ root كما رأينا في أدلة الجهاز المُرسلة)، الدور من ID Token الموقّع، وقواعد الخادم.
4. **القاعدة التصميمية المؤكدة**: صمم الخادم على أساس أن كل عميل مكشوف بالكامل — فإذا كان الطلب المزور يُرفض من الخادم، فإن رؤية الجلسة لا تكسب المهاجم شيئًا.

## 5. الملفات والأدوات

| الملف | الوصف |
|---|---|
| `work/mento/mento_full_session.dump` | كل التدفقات الملتقطة (يُفتح بـ `mitmweb -r`) |
| `work/mento/mitm_full.log` | سجل الالتقاط النصي |
| `work/mento/capture_addon.py` | إضافة mitmproxy لاستخراج التوكنات والهيدرات |
| `work/mento/emulator_proxy_launch.log` | سجل إقلاع المحاكي بوضع الاعتراض |

## 6. خطوات التنظيف (قابلة للتنفيذ بأمر واحد عند الطلب)

- المحاكي: يعمل حاليًا بوضع الاعتراض — يُعاد تشغيله عاديًا بلا `-http-proxy`
- الهاتف: لا تغييرات دائمة عليه (لا root، والـ reverse tunnel يزول بفصل USB)
- `mitmdump` خلفية: يُوقف
- ملفات الالتقاط تحتوي توكنات منتهية الصلاحية — تُحذف متى شئت

---

## 7. الجولة الأخيرة: الهاتف الحقيقي بدون root — نجاح كامل عبر Reqable (2026-10-01)

ببناء `Mento_intercept_signed.apk` (LicenseCheck معطل + `networkSecurityConfig`
يثق بشهادات المستخدم) ثبّت المالك التطبيق على هاتفه الحقيقي (Oppo، بدون root)
واستخدم **Reqable** (اعتراض محلي عبر VPN على الجهاز + شهادة مستخدم) —
والنتيجة: **فك تشفير كامل لجلسة التطبيق على جهاز حقيقي بلا root وبلا حاسوب**.

### اللقطة الحية (7 تدفقات مفكوكة على الهاتف)

| # | الطلب | الحالة | المعنى |
|---|---|---|---|
| 17-18 | `POST crashlyticsreports-pa.../batchlog` | 200 | تقارير أعطال |
| 19 | `GET u.expo.dev/c55fa56b-...` | 400 | فحص تحديثات OTA |
| 20 | `POST firebaseappcheck.googleapis.com/v1/projects/mento0/apps/...` | **200 OK** | تبادل توكن App Check — **نجح** |
| 21 | `POST firebaselogging-pa.../batchlog` | 200 | تتبعات |
| 22 | `POST firebaseappcheck.googleapis.com/v1/projects/mento0/apps/...` | **403 Forbidden** | تبادل توكن App Check آخر — **مرفوض!** |
| 23 | `POST europe-west3-mento0.cloudfunctions.net/requestSignUpOtp` | **200** | طلب OTP للتسجيل — **قُبل من التطبيق المعدل!** |

### الاكتشافات من هذه الجولة

1. **الخادم الخلفي مكشوف الآن**: `europe-west3-mento0.cloudfunctions.net/requestSignUpOtp`
   — الباكند Firebase Cloud Functions بمنطقة europe-west3، ومساراته قابلة
   للاستدعاء المباشر بأي HTTP client (بشرط توكن).
2. **App Check يعمل جزئيًا ضد النسخة المعدلة**: تبادلان متتاليان — واحد 200
   وواحد **403 Forbidden**. أي أن Firebase يرفض بعض تبادلات التوكن للنسخة
   المعدلة (توقيع debug) — طبقة الدفاع تعمل، لكن ليس على كل المسارات.
3. **⚠️ نتيجة أمنية حقيقية لخادمك**: نقطة `requestSignUpOtp` ردت **200
   من تطبيق معدل مُعاد توقيعه** — أي أن إنشاء حساب/OTP يمكن بدئه من عميل
   غير موثوق. التوصيات:
   - فرض App Check إجباريًا داخل `requestSignUpOtp` (رفض النداء بلا توكن
     صالح، مع فحص قوة حكم Play Integrity)
   - rate limit لكل رقم هاتف + لكل IP على هذه النقطة تحديدًا
   - مراجعة أي Cloud Function آخر بمنطق مماثل
4. **ما يُنصح بفحصه في Reqable**: افتح الطلب #23 وراجع هل يحمل هيدر
   `X-Firebase-AppCheck` وقيمته — وفتح الطلبين #20/#22 ومقارنة أجسام
   الاستجابة سيكشف لماذا نجح أحدهما وفشل الآخر (attest مقابل exchange).

### التنظيف بعد هذه الجولة

- إيقاف VPN/اعتراض Reqable (يعترض كل التطبيقات وهو يعمل)
- إزالة شهادة mitmproxy/Reqable من إعدادات الثقة عند الانتهاء
- حذف النسخة المعدلة من الهاتف وإعادة تثبيت الأصل من Play
- **عدم توزيع الـ APK المعدل مطلقًا** — هو مفتاح فك جلسة أي من يثبته

---

## 8. الحسم النهائي: الطلبات الخام لـ App Check (دليل قاطع)

فحص الطلبات الخام من Reqable حسم سبب الـ 200/403:

| الطلب | نقطة النهاية | النتيجة | الدلالة |
|---|---|---|---|
| #20 | `:generatePlayIntegrityChallenge` (body `{}`) | 200 | توليد تحدٍّ فقط — لا يتحقق من شيء، نجاحه بلا معنى أمني |
| #22 | `:exchangePlayIntegrityToken` (حكم Play Integrity مشفر JWE) | **403** | **الرفض الفعلي**: Google فكت الحكم، رأت توقيعًا غير رسمي، ورفضت |

**سطر السموم — تطابق بصمة الشهادة:**
```
توقيع النسخة المعدلة:  d739d6bb75630b1b2315a9d35348f9b4b439c16b (debug keystore)
X-Android-Cert المرسل: D739D6BB75630B1B2315A9D35348F9B4B439C16B
```
أي أن App Check + Play Integrity **اكتشف النسخة المعدلة ورفضا توليد توكن لها** —
طبقة الدفاع تعمل بدقة كما صُممت، مثبتة بحي الأدلة على جهاز حقيقي.

### الاستنتاج الحاسم ضد الخادم

بما أن تبادل التوكن فشل (403) ثم `requestSignUpOtp` ردت 200 بعده مباشرة —
فالطلب نجح **بلا توكن App Check صالح** (لا يوجد توكن أصلًا). إذن:

> **⚠️ نقطة `requestSignUpOtp` لا تفرض App Check.** المهاجم لا يحتاج حتى
> نسخة معدلة — استدعاء HTTP مباشر للـ Function يكفي لإرسال OTP لأي رقم
> (استنزاف SMS، إزعاج، إساءة استخدام).

**الإصلاح المطلوب في الـ Cloud Function:**
```js
const appCheckToken = req.get("X-Firebase-AppCheck");
if (!appCheckToken) return res.status(401).json({ error: "APP_CHECK_MISSING" });
try { await admin.appCheck().verifyToken(appCheckToken); }
catch (e) { return res.status(401).json({ error: "APP_CHECK_INVALID" }); }
// + rate limit لكل رقم هاتف/IP، ثم توليد OTP
```
وتكرار الفحص في كل Function حساسة (للوظائف callable: تحقق من `context.app`).

### حصيلة الحملة الكاملة (نهائية)

> **منهجية الأدلة — قاعدة العمل في هذا المشروع**: كل ادعاء يُصنَّف إلزاميًا
> إلى **مثبت** (مشاهَد في سجل/التقاط) أو **استنتاج** (احتمال مرجّح يذكر دليله
> وما يحسمه) أو **فرضية** (غير مختبرة — لا تُقدم كحقيقة). الجدول أدناه يطبق
> ذلك على النتائج النهائية بعد مراجعة نقدية.

| النتيجة | التصنيف | الدليل / ما يحسمها |
|---|---|---|
| LicenseCheck يُعطل بسطر واحد | **مثبت** | تعديل smali + التطبيق اشتغل حيث قُتل الأصل |
| جلسة العميل مفكوكة كاملة بجهاز مُسيطر عليه | **مثبت** | التقاطات المحاكي (262 تدفقًا) + Reqable على الهاتف |
| هاتف بلا root يرى نطاقات فقط | **مثبت** | رفض ColorOS لبروكسي adb + رفض شهادات المستخدم |
| تبادل Play Integrity للنسخة المعدلة رُفض بـ 403 | **مثبت** | الطلب الخام (#22) من Reqable |
| **سبب** الـ 403 = عدم تطابق التوقيع | **استنتاج قوي** | مطابقة `X-Android-Cert` مع بصمة debug حقيقية، لكن **جسم استجابة الـ 403 لم يُقرأ** — يُحسم بفتحه في Reqable |
| `generatePlayIntegrityChallenge` مجرد تحدٍّ بلا تحقق | **استنتاج قوي** | اسم النقطة + جسم `{}` — قياسي في App Check |
| **"requestSignUpOtp لا تفرض App Check"** | **⚠️ فرضية لم تثبت — تصحيح لمراجعة سابقة** | نعوم فقط HTTP 200؛ **جسم الاستجابة لم يُقرأ** (قد يكون خطأً منطقيًا داخل 200)، وهيدرات الطلب لم تُفحص، والعناصر 1–16 من الجلسة لم تُعَرض (قد يكون حدث تبادل ناجح سابق). يُحسم بـ: قراءة جسم استجابة #23 + هيدراتها + مراجعة 1–16 + بروب آمن بجسم تالف |
| "سكربت خارجي يستدعي الـ Function مباشرة" | **فرضية غير مختبرة** | لا تُقدم كحقيقة — تُختبر بروب آمن أولًا |
| مصفوفة التخطي (CorePatch، مزارع توكنات، إخفاء root) | **معرفة عامة — غير مختبرة هنا** | مصادر مجتمعية منشورة؛ صفر أدلة محلية عليها |
| `useLimitedUseAppCheckTokens` يعني التوكن لمرة واحدة | **حقيقة جزئية** | رأيت الراية في تهيئة واحدة (Storage) — تعميمها على كل النداءات غير مؤكد |

**الإجراء المطلوب لإقفال البندين المفتوحين (كله في Reqable لدى المالك):**
1. فتح استجابة #22 (سبب الـ 403 الرسمي) واستجابة #20 (شكل التحدي)
2. فتح استجابة #23 + هيدراتها (هل حمل `X-Firebase-AppCheck`؟) + مراجعة العناصر 1–16
3. عند الرغبة: بروب آمن (جسم تالف، رقم غير صالح — لا SMS) لاختبار الإنفورس مباشرة

---

## 9. الحسم بالأدلة الخام: البندان المفتوحان أُقفلا (تحديث نهائي)

المالك وفّر الاستجابات الخام — والبنان المفتوحان في القسم 8 تحولا من "فرضية"
إلى **مثبت**:

### 9.1 سبب الـ 403 — أصبح حقيقة (كان استنتاجًا)

استجابة #22 الرسمية:
```json
{"error": {"code": 403, "message": "App attestation failed.", "status": "PERMISSION_DENIED"}}
```
**"App attestation failed."** — Google نفسها تعلن السبب: فشل إثبات التطبيق
(التوقيع غير مطابق لسجلات Play). الاستنتاج السابق أصبح مثبتًا بنص رسمي.

### 9.2 غياب إنفورس App Check — أصبح حقيقة (كان فرضية)

هيدر App Check الذي أرسله التطبيق المعدل مع `requestSignUpOtp`:
```
x-firebase-appcheck: eyJlcnJvciI6IlVOS05PV05fRVJST1IifQ==
```
فك التشفير (base64) يكشف أن التطبيق أرسل **كائن خطأ وليس توكنًا**:
```json
{"error":"UNKNOWN_ERROR"}
```
(سلوك SDK: عند فشل الحصول على توكن — لأن Google رفضت الإثبات — يُرسل
هيدر يحمل جسم الخطأ نفسه.)

**وخادمك قَبِل هذا الهيدر وأجاب**:
```json
{"result":{"success":true,"verificationToken":"eyJhbGciOiJIUzI1NiIs..."}}
```
حمولة الـ verificationToken (JWT HS256 مفكوك):
```json
{
  "phoneNumber": "+201234567890",
  "hashedOtp": "$2b$10$...",
  "academyId": "FIERmMvQIefKdV8mdPhS",
  "institutionType": "secondary_school",
  "iat": 1790834795, "exp": 1790835095   ← صلاحية 300 ثانية
}
```

**الاستنتاج القاطع**: أي `verifyAppCheckToken` حقيقي كان سيرفض `{"error":...}`
فورًا (ليس JWT). إذن `requestSignUpOtp` **لا تتحقق من App Check إطلاقًا** —
حتى وجود الهيدر لا يعني شيئًا إن لم يُفحص محتواه.

### 9.3 تقييم متوازن للتصميم الحالي

- ✅ جيد: OTP مُخزَّن بbcrypt (cost 10)، التوكن موقع وقصير (5 دقائق)،
  لا يُعاد إرسال الـ OTP نفسه في الاستجابة
- ❌ الثغرة: بلا إنفورس App Check — مهاجم خارجي (حتى بلا تطبيق معدل)
  يستدعي النقطة بـ curl ويضخ طلبات OTP لأي رقم (استنزاف SMS + إزعاج)
- ⚠️ ملاحظة ثانوية: الـ JWT يكشف `academyId` و`institutionType` للعميل —
  مقبول عمومًا لكن يُراجع هل يلزم إفشاؤه قبل التحقق

### 9.4 الإصلاح (كود جاهز)

```js
const appCheckToken = req.get("X-Firebase-AppCheck");
if (!appCheckToken) return res.status(401).json({ error: "APP_CHECK_MISSING" });
try {
  await admin.appCheck().verifyToken(appCheckToken);
  // ملاحظة: verifyToken يرفض {"error":...} تلقائيًا لأنه ليس JWT صالحًا
} catch (e) {
  return res.status(401).json({ error: "APP_CHECK_INVALID" });
}
// + rate limit لكل رقم هاتف/IP، ثم توليد OTP
```
وتكرار الفحص في كل Function حساسة؛ وللـ callable: تحقق `context.app !== undefined`.

### 9.5 اختبار ما بعد الإصلاح (إقفال الحلقة)

إعادة نفس النسخة المعدلة + Reqable بعد النشر: `requestSignUpOtp` يجب أن ترد
`401 APP_CHECK_INVALID` بدل 200 — دليل مقارنة قبل/بعد يُوثق في هذا الملف.

