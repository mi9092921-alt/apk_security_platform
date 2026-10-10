# MIDEO v1.0.18 — استخراج المنطق الكامل (Reverse Engineering Logic Report)

> **السياق**: توثيق عكسي شامل لتطبيق يملكه المستخدم نفسه — MIDEO v1.0.18
> (`com.medkingApp.mideo`)، اختبار مصرّح به لملك التطبيق. لا توزيع ولا استخدام خارج نطاق الملكية.
>
> **منهجية التصنيف** (مطابقة لقاعدة المشروع): كل نتيجة موسومة
> **[مثبت]** (مشاهَد حرفياً في ملف/سطر)، **[استنتاج]** (مرجّح بمسار/أدلة جزئية)،
> **[فرضية]** (غير محسومة). رقم السطر يشير إلى `mideo_libapp_strings.txt` (22,314 سطراً)
> أو مصدر آخر يُذكر صراحة.

---

## 1. بطاقة الهوية — [مثبت]

| البند | القيمة | المصدر |
|---|---|---|
| اسم الحزمة | `com.medkingApp.mideo` | AndroidManifest.xml سطر 2 |
| الإصدار | 1.0.18 (versionCode **119**) | apktool.yml (versionInfo) |
| الإطار | Flutter **3.44.0** / Dart **3.12.0** (محرك rev `4c525dac…`، snapshot build id `41be3daaabd524b8aa7423bc24584957`) | سطر 6 من السلاسل + تقرير الجلسة السابق (§6.3) |
| minSdk → targetSdk | 24 → 36 | apktool.yml |
| الحجم | 78,586,233 بايت (~78.5MB) | secret_hunt_summary.md |
| المعمارية | **arm64-v8a فقط**، 19 مكتبة أصلية | مجلد `lib/arm64-v8a/` |
| النواة | `libapp.so` (Dart AOT) + `libflutter.so` | مجلد lib |
| الوسائط | `libmpv`, `libav*`(6), `libsw*`, `libffmpegkit`, `libmediakitandroidhelper` = **media_kit + FFmpegKit** | مجلد lib |
| المراقبة | `libsentry-android`, `libsentry` = Sentry؛ Firebase (Crashlytics/Analytics/Firestore/FCM) عبر services الـ manifest | manifest سطر 200 + 73–98 |
| كشف الجذر | `libtoolChecker.so` = RootBeer (`com.scottyab.rootbeer` في classes7) + حزمة `safe_device` | smali_classes7 |
| الحماية التجارية | PAIRIP LicenseCheck في classes2 (بلا `libpairipcore.so` — Java صرف) | smali_classes2/com/pairip/ |

**لغة واجهة التطبيق**: الإنجليزية أساساً — [مثبت] (كل رسائل UI في السلاسل إنجليزية)، مع
ترجمة **حوارات التحديث فقط** إلى ~15 لغة (من حزمة `upgrader`: هولندية، ألمانية، دنماركية،
إيطالية، سويدية، أوزبكية، ليتوانية، فلبينية، هايتية، نرويجية، إندونيسية، إسبانية، مجرية…) —
أسطر 904، 1810، 2973، 4399، 6650، 6772، 7365، 9355، 10427، 11803، 13662، 16701، 18893، 19399، 19438.

**الغرض**: منصة تعليمية **طبية للجامعات** — الشعار المفتوح:
"Make your connection with medicine !" (سطر 10133) و
"All your medical courses in one place. Learn, grow, and shape your future with us." (سطر 12238).

---

## 2. الـ Manifest بالتفصيل — [مثبت، AndroidManifest.xml]

### 2.1 الأذونات ودورها

| الإذن | الدور المستنتج من البنية |
|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE` | الشبكة الأساسية + فحص الاتصال (Dart يفحص عبر `1.1.1.1` — سطر 8317 بجوار `/api/add/email/to/phone`) |
| `CAMERA` | التقاط صورة الملف الشخصي (image_picker + **UCropActivity** للاقتصاص — سطر 52) |
| `READ_EXTERNAL_STORAGE` + `WRITE_EXTERNAL_STORAGE` (maxSdk 28) + `requestLegacyExternalStorage` على MainActivity | تنزيل PDF/الفيديو إلى `/storage/emulated/0/Download` (قيمة `ANDROID_DOWNLOADS_PATH` في `.env`) |
| `POST_NOTIFICATIONS`, `VIBRATE` | إشعارات FCM + إشعارات التنزيل (background_downloader NotificationReceiver) |
| `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_DATA_SYNC`, `WAKE_LOCK`, `RECEIVE_BOOT_COMPLETED` | تنزيلات خلفية مستمرة (flutter_downloader/background_downloader) تعيد الجدولة بعد الإقلاع |
| `ACCESS_FINE_LOCATION` + `ACCESS_COARSE_LOCATION` | **ليست لميزة خرائط** — حزمة `safe_device` تضم `LocationAssistantListener` لكشف **Mock Location** (frauding الجهاز) [استنتاج قوي] |
| `com.google.android.c2dm.permission.RECEIVE` + FCM | الإشعارات (FlutterFirebaseMessagingService/Receiver) |
| `AD_ID`, `ACCESS_ADSERVICES_AD_ID/ATTRIBUTION`, `BIND_GET_INSTALL_REFERRER_SERVICE` | AdMob/إعلانات + قياس التثبيت |
| `com.android.vending.CHECK_LICENSE` (آخر سطر) | PAIRIP LicenseCheck |
| `DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` (signature) | حماية مستقبلات داخلية (نمط androidx) |

### 2.2 المكونات والمكونات المصدَّرة

- **المصدَّر فقط**: `MainActivity` (LAUNCHER، singleTop، `taskAffinity=""`)،
  `FlutterFirebaseMessagingReceiver` و `FirebaseInstanceIdReceiver` (محميان بإذن `c2dm.permission.SEND`)،
  `SystemJobService` و `DiagnosticsReceiver` و `ProfileInstallReceiver` (محمية بإذن `DUMP`)،
  `LicenseActivity` (PAIRIP — exported=false فعلياً).
- لا **deep links** في الـ Manifest [مثبت] — لكن Dart يضمّن حزمة **app_links**
  (`com.llfbandit.app_links/events` — سطر 10442) معالجة روابط واردة وقت التشغيل [فرضية الاستخدام].
- **queries** الخارجية: PROCESS_TEXT، VIEW https، CustomTabsService، GET_CONTENT، VIEW —
  لفتح الروابط (شروط الاستخدام/الدفع) ومشاركة نص.
- **meta-data**: `flutterEmbedding=2`، `io.flutter.embedded_views_preview=true`،
  قناة إشعارات FCM الافتراضية `high_importance_channel`، إصدار GMS،
  `photopicker_activity` (GMS).
- **Provider مصدر ملفات**: flutter_inappwebview + background_downloader + image_picker + share_plus.
- **SentryPerformanceProvider** (initOrder 200) — تهيئة Sentry قبل كل شيء.

### 2.3 Network Security Config و cleartext

- الـ Manifest الأصلي يضبط **`android:usesCleartextTraffic="true"`** — [مثبت]
  (أداته secret_hunt وجدت `usesCleartextTraffic` في AndroidManifest.xml **للـ APK الأصلي**؛
  الموسومة MEDIUM `NET-001`).
- سمة `networkSecurityConfig="@xml/network_security_config"` الموجودة في الشجرة المفكوكة
  **مضافة في نسخة الاختبار** — ملف NSC الحالي يبدأ بتعليق "Test build only" ويوثّق
  شهادات النظام + المستخدم [مثبت: رأس الملف]. لا يمكن تأكيد شكل NSC الأصلي من هذه الشجرة
  (original/AndroidManifest.xml ثنائي) [فرضية: الأصل بدون NSC، فيسري usesCleartextTraffic].

### 2.4 خدمات Firebase المسجلة (سطور 73–98)

Firestore، Analytics، **Crashlytics**، **Messaging**، Core، Sessions، Installations،
Datatransport — أي أن التطبيق يُرسل أعطالاً وتحليلات إلى Firebase **إضافةً إلى Sentry**.

---

## 3. خريطة الباكند الكاملة — [مثبت من `.env` + سلاسل Dart]

### 3.1 البنية

- **BASE_URL = `https://newmideo.com`** — [مثبت: `.env` سطر 1؛ يؤكده سطرا 2612 و 15674 في السلاسل].
- كل الـ REST يمر عبر **Dio** [مثبت: `DioException` سطر 3466، `InterceptorState` سطر 4479،
  `--dio-boundary` سطر 19506] مع **interceptors** (يُرجّح إضافة `Authorization: Bearer …`
  مركزياً) [استنتاج].
- الترويسات الموجودة في السلاسل: `Authorization` (17325)، `authorization` (18063)،
  `Bearer ` (5793)، `Accept` (14283)، `Content-Type*` (1752)، `accept-language` (1407)،
  `Accept-Language` (2126) — [مثبت الوجود؛ ربطها بمسار محدد = استنتاج].
- معرّفات الجهاز تُرسل مع المصادقة: `device_id` (1152)، `device_type` (988)،
  `country_code` (16821 قرب category_id بمنطقة حقول API) — [مثبت الوجود كأسماء حقول].

### 3.2 جدول المسارات الكامل (46 مساراً في `.env` + 3 من سلاسل Dart = 49)

> "توكن؟" = هل المسار يُرجّح أنه يحتاج `Authorization` — استنتاج من كونه مسار مستخدم.

| # | المسار | ثابت `.env` | الوظيفة في التطبيق | المعاملات الملاحَظة/المتوقعة | توكن؟ |
|---|---|---|---|---|---|
| 1 | `/api/login` | LOGIN_PATH | تسجيل الدخول (هاتف + كلمة مرور) | `phone`, `password`, `country_code`, `device_id`, `device_type` [استنتاج من الحقول الموجودة] | لا |
| 2 | `/api/register` | REGISTER_PATH | إنشاء حساب | نفس ما سبق + `first_name/last_name` [فرضية] | لا |
| 3 | `/api/send/code` | SEND_CODE_PATH | إرسال OTP (تسجيل/استعادة) | `phone` | لا |
| 4 | `/api/check/code` | CHECK_CODE_PATH | التحقق من OTP | `phone`, `code` — رسالة "Expired" قربه (سطر 3527) | لا |
| 5 | `/api/forgot/password` | FORGET_PASSWORD_PATH | طلب استعادة كلمة المرور | "Enter your Phone to reset password" (8927) | لا |
| 6 | `/api/me` | CHECK_ME_PATH | بيانات المستخدم الحالي (تحقق جلسة) | — | نعم |
| 7 | `/api/countries/codes` | COUNTRIES_PATH | قائمة دول/أكواد الهاتف لمنتقي الرقم — "Search country or code..." (12502)، "No countries found" (5140) | — | لا |
| 8 | `/api/logout` | LOGOUT_PATH | خروج ("logout Error" — 12949) | — | نعم |
| 9 | `/api/update/my/profile` | UPDATE_MY_PROFILE_PATH | تعديل الملف الشخصي (صورة عبر image_picker+ucrop) | حقول الملف الشخصي | نعم |
| 10 | `/api/change/password` | CHANGE_PASSWORD_PATH | تغيير كلمة المرور | `old password` (8777), `new_password` (2468), "Confirm new password" (1476) | نعم |
| 11 | `/api/add/email/to/phone` | *(Dart فقط — 8317)* | ربط بريد بالحساب الهاتفي | "Add Your Email" (سطر 1408) — شرط لاستعادة كلمة المرور: "Add email to your account before resetting password" (2251) | نعم |
| 12 | `/api/home` | HOME_PATH | شاشة الرئيسية (مجمّعات: كورسات/أقسام) | — | نعم* |
| 13 | `/api/universities` | ALL_UNIVERSITY_PATH | الخطوة 1 من الهرم — "No universities available now." (8624) | — | نعم* |
| 14 | `/api/faculty` | ALL_FACULTIES_PATH | الخطوة 2 (كليات الجامعة) | `university_id` | نعم* |
| 15 | `/api/years` | YEAR_PATH | الخطوة 3 — شاشة "In which year ?" (11020) | `faculty_id` | نعم* |
| 16 | `/api/subjects` | SUBJECTS_PATH | الخطوة 4 (مواد السنة) | `year_id` | نعم* |
| 17 | `/api/doctors` | DOCTORS_OF_SUBJECTS_PATH | الخطوة 5 (دكاترة المادة) — AllDoctorsScreen | `subject_id` | نعم* |
| 18 | `/api/courses` | COURSES_PATH | الخطوة 6 (كورسات الدكتور) — DoctorCoursesScreen | `doctor_id` | نعم* |
| 19 | `/api/get/course` | COURSE_DETAILS_PATH | تفاصيل كورس (محاضرات/اختبارات/سعر/اشتراك) | `course_id` | نعم |
| 20 | `/api/get/lecture` | LECTURE_DETAILS_PATH | تفاصيل محاضرة (فيديو/PDF/حالة) | `lecture_id` (7548) | نعم |
| 21 | `/api/my/courses` | MY_COURSES_PATH | كورساتي — "You need to login to view your courses." (4127)، "No Courses Subscribed yet." (14665) | — | نعم |
| 22 | `/api/search` | SEARCH_COURSES_PATH | بحث الكورسات — searchCoursesScreen، حقل `search` (4288) [استنتاج] | `search` | نعم* |
| 23 | `/api/general/courses` | ALL_GENERAL_COURSES_PATH | كورسات عامة (خارج الهرم) | ترقيم صفحات: `first_page_url/next_page_url/prev_page_url/last_page_url` (حقول موجودة) | نعم* |
| 24 | `/api/general/courses/categories` | ALL_GENERAL_COURSES_CATEGORIES_PATH | أقسام الكورسات العامة — "All Categories" (16690 قرب)، "No General Categories Found" (14621) | `category_id` (16821) | نعم* |
| 25 | `/api/course/quizzes` | COURSE_QUIZZES_PATH | قائمة اختبارات الكورس — "No Exams yet" (5659) | `course_id` | نعم |
| 26 | `/api/get/quiz` | GET_QUIZ_PATH | أسئلة اختبار (MCQ أو PDF) | `quiz_id` (20001)، `quizId` (19473) | نعم |
| 27 | `/api/add/quiz/answers` | ADD_QUIZ_ANSWERS_PATH | تسليم الإجابات — "Your Answer Sent Successfully" (5631) | `quiz_id`, `question_id`, `option_id`, إجابات MCQ | نعم |
| 28 | `/api/get/model/answer` | GET_MODEL_ANSWERS_PATH | الإجابة النموذجية — "Model answer ?" (13276)، "See the correct answers" (20663) | `quiz_id` | نعم |
| 29 | `/api/store/status/lecture` | STORE_STATUS_LECTURE_PATH | تحديث حالة المحاضرة (LectureStatus enum — 19992) | `lecture_id`, status | نعم |
| 30 | `/api/store/view/lecture` | STORE_VIEW_LECTURE_PATH | تسجيل **مشاهدة** المحاضرة (تتبع مشتقّات القرصنة) | `lecture_id` | نعم |
| 31 | `/api/free/exam` | FREE_EXAMS_PATH | الامتحانات المجانية | — | نعم* |
| 32 | `/api/free/exam/universities` | FREE_UNIVERSITY_PATH | هرم الامتحانات المجانية 1 | — | نعم* |
| 33 | `/api/free/exam/faculty` | FREE_FACULTIES_PATH | هرم الامتحانات المجانية 2 | `university_id` | نعم* |
| 34 | `/api/free/exam/subjects` | FREE_SUBJECTS_PATH | هرم الامتحانات المجانية 3 | `faculty_id` | نعم* |
| 35 | `/api/task/my/categories` | GET_DAYS_PATH | فئات مهام المستخدم (تُسمّى "days" في الثوابت) | — | نعم |
| 36 | `/api/task/create/category` | ADD_DAY_PATH | إنشاء فئة مهام | اسم الفئة [استنتاج] | نعم |
| 37 | `/api/task/edit/category` | EDIT_DAY_PATH | تعديل فئة | `category_id` | نعم |
| 38 | `/api/task/delete/category` | DELETE_DAY_PATH | حذف فئة | `category_id` | نعم |
| 39 | `/api/get/tasks` | GET_TASKS_PATH | مهام فئة | `category_id` | نعم |
| 40 | `/api/edit/task` | EDIT_TASK_PATH | تعديل مهمة | حقول المهمة | نعم |
| 41 | `/api/update/task/status` | UPDATE_TASK_PATH | تبديل إنجاز المهمة | task id/status | نعم |
| 42 | `/api/delete/task` | DELETE_TASK_PATH | حذف مهمة | task id | نعم |
| 43 | `/api/notifications` | NOTIFICATION_PATH | قائمة الإشعارات — "No Notifications" (19238)، `unread` (15104)، `notification_id` | — | نعم |
| 44 | `/api/contact` | CONTACT_US_PATH | تواصل معنا (ContactUsScreen) | رسالة/بريد [استنتاج] | نعم* |
| 45 | `/api/terms/and/conditions` | TERMS_AND_CONDITIONS_PATH | الشروط (نص/HTML) | — | لا |
| 46 | `/api/privacy/policy` | PRIVACY_POLICY_PATH | سياسة الخصوصية | — | لا |
| 47 | `/api/course/statistics` | STATICS_PATH | إحصائيات الكورس — "In Progress" (13240)، "completed" (7804) | `course_id` | نعم |
| 48 | `/api/video/info` | **(Dart فقط — 6448)** | **جلب مصدر الفيديو** لكل محاضرة (أهم مسار تشغيل) | `lecture_id` [استنتاج] | نعم |
| 49 | `/api/public/data` | **(Dart فقط — 9423)** | بيانات عامة أولية — بجوار الرسالة "Failed to retrieve initial data from " (2903) | — | لا |

\* "نعم*" = مسار محتوى يُرجّح التوكن لأنه خلف حواجز دخول في الواجهة؛ بعضه قد يعمل بلا توكن [فرضية].

> **تصحيح للتقرير السابق** (04_mideo_test_report.md §3): التقرير وثّق
> `store/view/lecture`, `store/status/lecture`, `get/model/answer`, `course/quizzes`,
> `update/my/profile`, `change/password` كمسارات "غير موجودة في `.env`" — هي كلها
> **موجودة في `.env`** [مثبت — ملف .env أسطر STORE_*/GET_MODEL_ANSWERS/COURSE_QUIZZES/PROFILE].
> المسارات الحقيقية غير الموجودة في `.env` ثلاثة فقط: `/api/video/info`،
> `/api/add/email/to/phone`، `/api/public/data`.

### 3.3 دومينات خارجية إضافية — [مثبت]

| النطاق/الخدمة | الدليل | الدور |
|---|---|---|
| **Bunny CDN** (`iframe.mediadelivery.net`) | سطرا 7552 (`…/play/579825/1114534b-0e48-4aae-bcd9-40d368563787s` — رابط تشغيل كامل مضمّن!) و 13540 (`…/embed/579825/`) | استضافة فيديو — **Library ID ثابت = 579825** معروف داخل العميل |
| **YouTube** | `https://www.youtube.com/embed/` (4190)، قالب HTML لـ IFrame API كامل بـ `playerVars` (11529–11532، 3904)، `youtube_player_flutter` (14710)، **youtube_explode_dart** (1189، 13040، 14342 — UA آيفن مزيف `com.google.ios.youtube/21.06.7`) | مشغّل يوتيوب مدمج (بلا تحكم/بلا ملء شاشة/بلا ترشيحات) + استخراج streams للتنزيل/الجودة |
| **Firebase** | project `mideo-883b3`، API key `AIzaSyAgmWSTGPJ3xXKTqGin0ARqIZ3qJs2BuEA`، app id `1:46681848176:android:bc7bacca2f921fd76437b5`، storage `mideo-883b3.firebasestorage.app` | FCM + Firestore + Analytics + Crashlytics — **[مثبت من res/values/strings.xml]** |
| **Firestore** | "Error getting version config from Firestore (Attempt " (15737)، `CollectionReference<Map<String, dynamic>>(` (6434)، تأكيد حي `CONNECT firestore.googleapis.com` في جلسة Reqable (تقرير سابق §14.1) | إعداد التحديثات عن بُعد + ما يُرجّح أنه أجزاء بيانات حية [فرضية للأخيرة] |
| **Sentry** | `SentryPerformanceProvider` (manifest 200) + libsentry | تقارير أعطال |
| **AdMob** | AD_ID + AdServices في manifest | إعلانات |
| `1.1.1.1` | سطر 8318 | فحص اتصال إنترنت (ping Cloudflare) |
| `apple.com/lookup` | سطر في القنوات | فحص تحديث iOS من حزمة upgrader (على أندرويد غير مستخدم) |

---

## 4. تدفق المصادقة الكامل — [مثبت كسلسلة شاشات وحقول]

### 4.1 الشاشات

`loginScreen` (11034) → `signUpScreen` (4027) → `verifyScreen` (OTP) →
`forgetScreen` → `addEmailScreen` → `changePasswordScreen`. شاشة Splash تستقبل
بيانات المستخدم: "DEBUG: User data received in Splash: " (4329).

### 4.2 النموذج

1. **الدخول بالهاتف + كلمة مرور** — [مثبت]: حقل "Phone Number" (2989)، "Phone Required" (2661)،
   "Password" (694)، "Enter Password" (3508)، منتقي دولي "Search country or code..." (12502)
   مع "No countries found" (5140) — مصدر القائمة `/api/countries/codes` من `.env`.
2. **OTP**: `send/code` → `check/code` [مثبت المسارات]؛ حقول الواجهة "Paste Code" (1388)،
   `oneTimeCode` (2125 — تعبئة تلقائية من SMS)، رسالة "Expired" (3527 قرب CHECK_CODE_PATH) [مثبت الوجود].
3. **التوكن**: الاستجابة تحمل `accessToken` (20632) + `accessTokenExpiryTime` (5160) +
   `refreshToken` (14399)، ويُبنى `userToken` (2285) — يُخزَّن بمفتاح
   `expiration-userToken` (13848) عبر نمط بادئة `expiration-` (7792). سجل تنقيح:
   **"Token saved: "** (18092) — يطبع التطبيق رسالة حفظ التوكن [مثبت؛ لا يُظهر هل تُطبع قيمته — فرضية التسريب].
4. **بيانات المستخدم**: تُخزَّن `userData` بمفتاح `expiration-userData` (18131) —
   نمط انتهاء صلاحية محلي موحّد يجبر إعادة الجلب [استنتاج].
5. **الاستعادة**: `forgot/password` برقم الهاتف ثم OTP ثم `new_password` —
   بشرط وجود بريد مربوط: "Add email to your account before resetting password" (2251).
6. **الخروج**: `/api/logout` + إزالة المخزن ("logout Error" — 12949).
7. **حواجز الواجهة**: "Login First" (701)، "You need to login to view your courses." (4127)،
   "Go to Login" (7539) — [مثبت].

> **ملاحظة Refresh**: وجود `refreshToken` و `accessTokenExpiryTime` [مثبت الوجود] —
> آلية تجديد المسار الفعلية غير قابلة للحسم من السلاسل وحدها [فرضية: تجديد تلقائي في Dio interceptor].

---

## 5. منطق العمل الأساسي (منصة تعليمية)

### 5.1 النموذج الهرمي — [مثبت من .env + الشاشات]

```
universities → faculty → years ("In which year ?") → subjects → doctors → courses
                                                              ↘ general/courses (مسار موازٍ بفئات)
course → lectures (video/pdf) + quizzes + statistics
```

شاشات الهرم: `AllFacultyScreen`, `ChooseYearScreen`, `AllSubjectsScreen`,
`AllDoctorsScreen`, `DoctorCoursesScreen` — [مثبت أسماء].

### 5.2 قائمة الشاشات (33 شاشة) — [مثبت أسماء من السلاسل]

`AllDoctorsScreen`, `AllFacultyScreen`, `AllSubjectsScreen`, `ChooseYearScreen`,
`ContactUsScreen`, `CourseActionScreen`, `CourseExamScreen`, `DoctorCoursesScreen`,
`DownloadsScreen`, `FullscreenVideoScreen`, `LectureScreen`, `LocalVideoPlayerScreen`,
`NotificationScreen`, `PdfListScreen`, `PdfQuestionAnswerScreen`, `PdfViewerScreen`,
`PrintScreen`, `ProfileScreen`, `QuizScreen`, `SubscriptionCourseScreen`,
`UnSubscriptionCourseScreen`, `addEmailScreen`, `changePasswordScreen`, `editScreen`,
`errorScreen`, `forceUpdateScreen`, `forgetScreen`, `loginScreen`, `searchCoursesScreen`,
`signUpScreen`, `verifyScreen` + مسارات `all_general_courses_screen`,
`all_general_courses_categories_screen`, `examGradeView`.

حالة إدارة التطبيق: **BLoC** (`BlocProvider.of()…` سطر 4556) + **GetIt** للحقن
("…is already registered inside GetIt." — 11714) — [مثبت].

### 5.3 دورة الاشتراك/الدفع — [مثبت الوجود؛ آلية التنفيذ فرضية جزئياً]

- حقول ورسائل: `payment_url` (4555)، `inAppPurchasePayment` (2094)، "Pay Now" (2330)،
  "Contact to Payment" (12325)، `subscription_expired` (16165)، " and price is \…" (14714/17822 —
  نص يعرض السعر)، `SubscriptionCourseScreen`/`UnSubscriptionCourseScreen` (20497/11779).
- القراءة المنطقية: الكورس يحمل حالة اشتراك وسعراً ورابط/طريقة دفع —
  "Pay Now" يفتح `payment_url` (webview/custom tab) أو توجيه للتواصل
  ("Contact to Payment")، و`inAppPurchasePayment` راية لنمط دفع داخل التطبيق [استنتاج].
- لا دليل على Stripe/PayPal/محفظة في السلاسل — الدفع خارج التطبيق على الأغلب
  (صفحة ويب/تواصل) [استنتاج من الغياب].
- رسالة "…is unplayable because it requires purchase." (7643/12892) هي **من youtube_explode**
  (خطأ يوتيوب وليست رسالة اشتراك التطبيق) — [مثبت السياق].

### 5.4 خط الفيديو (أهم جزء) — [مثبت إلى حد التفاصيل المذكورة]

**ثلاثة مصادر تشغيل:**
1. **YouTube مضمّن**: قالب HTML يُحمَّل في webview (`div#player` + IFrame API — سطر 11529)
   بـ `playerVars` مقفلة: `'controls': 0, 'playsinline': 1, 'enablejsapi': 1, 'fs': 0, 'rel': 0,
   'showinfo': 0, 'iv_load_policy': 3, 'modestbranding': 1, 'cc_load_policy': …` (سطر 3904) —
   إخفاء أدوات يوتيوب لمنع فتح الفيديو خارج التطبيق [استنتاج].
2. **Bunny CDN مضمّن**: `iframe.mediadelivery.net/embed/579825/` (13540) + رابط play كامل
   في السلاسل (7552) — [مثبت].
3. **مشغّل محلي (media_kit/libmpv)** مع **اختيار مستخدم للمشغّل**:
   "Please select your preferred video player:" (1378)، `VideoPlayerType.` enum (1402)،
   "Choose Video Player" (2154)، "Media Player" (3160)، `LocalVideoPlayerScreen`.

**جلب المصدر**: `/api/video/info` (6448) → تحليل بعدة مخططات:
"Successfully fetched video: " (19409)، "Successfully fetched video (new schema): " (16683)،
"Successfully mapped video entity: " (3433)، "VideoData" class (14291) —
أي أن استجابة الفيديو لها **إصداران من المخطط** والعميل يدعمهما [استنتاج].
جودات: "Available quality options: " (6346)، "Stream resolution: " (8622)،
`videoQuality`/`videoFps`/`videoCodec` (9172/9493/11843)، فلتر FPS ≤ 30
("All streams exceed 30 FPS…" — 8823) [مثبت — هذا سلوك youtube_explode].

**التنزيل المحلي المشفّر** (خط مكافحة القرصنة):
```
"Starting download..." (4865) → "Preparing folders...:" (2056)
→ [تنزيل stream فيديو + صوت عبر youtube_explode عند الحاجة: "Downloading audio" (9411)]
→ [دمج/معالجة FFmpegKit: "-y -i " (3064)، "-movflags +faststart -threads 0 -bufsize 32M " (11308)،
   قياس مدة ffprobe (19766)]
→ "Encrypting video for security..." (15991) / "Encrypting video..." (13079)
→ "Download complete and secured" (6872)   ← في مجلد temp_downloads (3039/11133)
```
- التشفير **AES-CBC-PKCS7** — `AES_CBC_PKCS7Padding` (12615) + `AESMode.` (1320) [مثبت].
- بيانات الملف المشفّر: `ENCRYPTED_SIZE` (8217/14149/15512)؛ فك التشفير للتشغيل ينتج
  ملفات بادئتها `decrypted_` (13956)؛ فشل: "Encrypted file does not exist: " (20759).
- الرسائل الحارسة: "Preparing secure video..." (18356)،
  "Please update your app to the latest version to watch this video." (20659 — حاجز إصدار على المشاهدة).
- media_kit يرفض المحاكيات: **"media_kit: Emulator detected."** (780) [مثبت].

**PDF:**
- قائمة PDF لكل كورس (`PdfListScreen` → `PdfViewerScreen` عبر syncfusion_flutter_pdfviewer).
- التنزيل بإذن خادم: راية **`allow_download_pdf`** (6598) لكل كورس [مثبت].
- **علامة مائية باسم المستخدم**: القالب **"{displayName} download {filename}"** (7090) →
  ينتج ملف **`_watermarked.pdf`** (9389)؛ فشل: "Failed to add watermark: " (19392)،
  "Failed to download and watermark PDF: " (997) [مثبت] — التوقيع بـ Syncfusion PDF [استنتاج].
- `PdfQuestionAnswerScreen` + `pdfQuestions` (13552): اختبارات "ورقية" تُحل كـ PDF مع إجابة نموذجية.

**مكافحة الاستنساخ أثناء المشاهدة**: FLAG_SECURE + كشف تسجيل/ميرور + `store/view/lecture`
(تتبع المشاهدات) + قفل لقطة شاشة مؤكد عملياً في الجلسة السابقة (screencap يرجع 0 بايت).

**التحكم بالتشغيل**: سرعات ("Changing playback speed to: " 19483)، مسارات صوتية
("Audio track not available for this quality." 10771)، شاشة كاملة (`FullscreenVideoScreen`)،
wakelock_plus، "This video is taking too long to load." (19026)، "Playback error occurred. Tap Retry." (13094).

### 5.5 الاختبارات والامتحانات — [مثبت]

- نوعان: **MCQ** (`mcqQuestions` 9584 + `mcqAnswers` 1424 + `option_id`) و**PDF**
  (`pdfQuestions` 13552 + `PdfQuestionAnswerScreen`).
- حقول النتائج: `quiz_questions_count` (17664)، `answers_count` (15266)،
  `student_true_answers_count` (6497)، `student_false_answers_count` (13766)،
  `model_answer` (17869) — أي أن الخادم يحفظ عدد صحيح/خطأ الطالب ويُقدَّم المقارنة بالنموذجي.
- قواعد الزمن: "Exam Time: " (13254)، "You can't start this exam before its start time." (9537)،
  "Exam not started yet" (17580) — إدارة حالة `QuizScreenStatus` (12875).
- حالات النتيجة: "You have not solved this exam yet" (9850)، "Not Answered that exam" (17960)،
  `examGradeView` (8882)، "View Grade"/"Exam Grade" (3971/17323)، "See the correct answers" (20663)،
  "View Quiz Answers" (7749).
- "Please answer all questions" (14019) — تحقق محلي قبل التسليم.
- شاشة الامتحانات: `CourseExamScreen`، "Take Quiz" (4527)، "Take the main course exams" (10581)،
  "Course Exams" (14705)، "No Exams yet" (5659).
- **امتحانات مجانية** بمسار هرمي كامل مستقل (`free/exam/*` في `.env`) — بوابة تسويقية [استنتاج].

### 5.6 المهام (Tasks) — [مثبت]

منظم شخصي: فئات (تُسمّى "days" داخلياً — ADD_DAY_PATH=create/category) + مهام بداخلها،
CRUD كامل عبر 7 مسارات (`/api/task/**` + `/api/get|edit|delete|update/task`)،
حالة إنجاز عبر `update/task/status`.

### 5.7 الإشعارات (FCM) — [مثبت]

- `FlutterFirebaseMessagingService` + قناة `high_importance_channel` (manifest 50)؛
  شاشة `NotificationScreen` مع قائمة (`notification_id`, `unread`).
- الاشتراك بمواضيع: `Messaging#subscribeToTopic` (14508) [مثبت الوجود].
- دمج الرسائل مع بيانات التطبيق لإشعارات موسّعة (`flutter_local_notifications` — 1577).

### 5.8 نظام التحديث عن بُعد — [مثبت؛ مصدر الإعدادات مثبت]

- حزمة **upgrader** (1481 `upgrader.dialog.title`، 11752 `upgrader_alert_dialog`) +
  شاشة `forceUpdateScreen` (7052) وثابت `force_update` (18838) و`min_version` (3555).
- **المصدر: Firestore** — "Error getting version config from Firestore (Attempt " (15737)
  مع إعادة محاولات، وكاش محلي: "Falling back to cache for version config..." (13231)،
  "Error getting version config from cache: " (3662) [مثبت].
- اسم المجموعة المحتمل: **`app_config`** (16067 — ظهور وحيد) [فرضية].
- سلوك إجباري: "Please update your app to the latest version to watch this video." (20659)
  — حاجز إصدار حتى على المشاهدة [مثبت].

### 5.9 الإحصائيات والمتنوعات — [مثبت]

`/api/course/statistics` (STATICS_PATH) لحالات التقدم ("In Progress"/"completed")،
ContactUsScreen → `/api/contact`، صفحات الشروط/الخصوصية من الـ API،
مشاركة عبر share_plus، فتح روابط عبر url_launcher/custom tabs.

---

## 6. التخزين المحلي — [مثبت]

| الآلية | الدليل | الاستخدام |
|---|---|---|
| **flutter_secure_storage** | قناة `plugins.it_nomads.com/flutter_secure_storage` (10664) + `encryptedSharedPreferences` (12623) | التوكن وبيانات المستخدم الحساسة [استنتاج] |
| **shared_preferences** | `plugins.flutter.io/shared_preferences` (18807) | مفاتيح بسيطة |
| **Hive** | `HiveError` (4578)، ملفات `.hivec` (12905)، "Recovering corrupted box." (16971) | كائنات مركبة (مثلاً إعدادات المشغّل/كاش) [استنتاج] |
| **sqflite** | `com.tekartik.sqflite` (5791) + خدمة خلفية في manifest | قواعد التنزيلات (flutter_downloader) [استنتاج] |
| **flutter_dotenv** | `__environments__filter__` (10448) + ملف `.env` في الأصول | تحميل خريطة الـ API وقت الإقلاع |
| ملفات | `temp_downloads` (3039/11133)، `ANDROID_DOWNLOADS_PATH=/storage/emulated/0/Download` (في .env) | الفيديو المشفّر + الـ PDF المائي |

**المفاتيح الموثّقة**: `userToken` + `expiration-userToken`، `userData` + `expiration-userData`،
`isShowOnBoarding` + `expiration-isShowOnBoarding` (10308)، `accessToken`،
`accessTokenExpiryTime`، `refreshToken`، `base_url` (قيمة من .env) — [مثبت الوجود].

---

## 7. منظومة الحماية الذاتية (7 كلاسات Kotlin مخصصة + PAIRIP + RootBeer + safe_device)

### 7.1 البنية — [مثبت من MainActivity.smali]

`MainActivity` (FlutterActivity) يسجّل 4 قنوات في `<init>` وربط المعالجات في
`configureFlutterEngine` (أسطر 82–97: `EMULATORCHECKERCHANNEL`, `DEV_EVENT_CHANNEL`,
`ADVANCED_CHANNEL`, `SCREEN_EVENT_CHANNEL`) + `usb_checker` (سطر 633).

| الكلاس (smali_classes5/com/medkingApp/mideo/) | القناة | النوع | الأساليب المعلّقة |
|---|---|---|---|
| `EmulatorChecker` (1533 سطر) | `com.mideo.devicecheck/emulator` | MethodChannel | `hasBasicSensors`, `getBatteryLevel`, `isRealDevice`, `getDeviceId`, `isCpuOrRamSuspicious`, `isFridaOrXposedPresent`, `isNetworkSuspicious` |
| `AdvancedSecurityChecker` (468) | `com.mideo.devicecheck/advanced_security` | MethodChannel | `isRootedDeep`, `isRuntimeHooked`, `isDebuggerActive` |
| `DeveloperModeWatcher` (279) | `com.mideo.devicecheck/dev_watcher` | **EventChannel** | دفع لحظي true/false عند تغيّر إعدادات المطور |
| `ScreenSecurityWatcher` (675) | `com.mideo.devicecheck/screen_security_events` | **EventChannel** | أحداث `AUDIO_RECORDING_DETECTED`, `MIRRORING_DETECTED`, مراقب لقطات |
| `ScreenProtectionPlugin` (897) | `screen_protection` | MethodChannel | `setSecureFlag`, `clearSecureFlag`, `checkScreenMirroring`, `checkScreenRecording` |
| `UsbSecurityChecker` (210) | `usb_checker` | MethodChannel | `getChargingSource` → `NONE`/`CHARGING`/`DATA_TRANSFER` |

### 7.2 تفاصيل الفحوص — [مثبت من ثوابت كل كلاس]

**EmulatorChecker — بصمات ضخمة:**
- بصمات نظام: `goldfish`, `ranchu`, `qemu`, `genymotion`, `sdk_google`, `google_sdk`,
  `android sdk built for x86`, `vbox86`, `virtualbox`, `vmware`, `bluestacks`, `nox`, `memu`,
  `ldplayer`, `droid4x`, `remix`, `xamarin`, `andy` (com.andyroid.launcher), `ttvm`, `ro.kernel.qemu`,
  `/dev/qemu_pipe`, `/dev/socket/qemud`, `/init.goldfish.rc`, `/init.ranchu.rc`, `/init.emu.rc`,
  `/sys/qemu_trace`, `/system/bin/qemu-props`, `/system/lib/libc_malloc_debug_qemu.so`, `/mnt/shared`.
- **محاكيات ألعاب/محاكاة سطح مكتب** (نادرة في تطبيقات إنتاج): `pcsx2`, `yuzu`, `dolphin`,
  `ppsspp`, `epsxe`, `citra`, `ryujinx`, `aethersx2`, `mame`, `mess`, `scummvm`, `dosbox`,
  `retroarch`, `stella`, `hatari`, `simh`, `fs-uae`, `winuae`, `logisim`, `ns-3`, `gns3`,
  `packettracer`, `hercules`, `cisco`, `rosetta`, `wine`, `x86`, `amd`, `intel` (من `/proc/cpuinfo`).
- فحوص بيئية: حساسات أساسية، بطارية (`android.intent.action.BATTERY_CHANGED` + scale)،
  `/proc/meminfo`، وجود متجر Play (`com.android.vending`)، `isNetworkSuspicious` =
  اسم مشغل الشبكة "android"/"unknown" = جهاز بلا SIM [مثبت من الثوابت؛ التفسير استنتاج].

**AdvancedSecurityChecker:**
- جذر: 12 مسار su/busybox + `/system/xbin/which` + فحص `mount` لإخراج `rw,`.
- هوك وقت تشغيل: `frida`, `gadget`, `objection`, `substrate`, `xposed` + ملفات
  (`/system/lib/libfrida-gadget.so`, `libsubstrate.so`, `libxposed_art.so`) + تنفيذ `ps`.
- مصحح: `isDebuggerActive` (Developer Options / `ApplicationInfo.FLAG_DEBUGGABLE` — التفاصيل الدقيقة smali) [استنتاج].

**DeveloperModeWatcher** — مراقب حي (ContentObserver) على ثلاثة مفاتيح:
`development_settings_enabled`, `adb_enabled`, `wireless_debugging_enabled` — [مثبت].
(عُطّل في نسخة الاختبار عبر `patch_mideo_devwatcher.py` بفرض صفر على كل قراءة.)

**ScreenSecurityWatcher + ScreenProtectionPlugin:**
- تسجيل شاشة: عبر **AudioManager mode/usage** (`AUDIO_RECORDING_DETECTED` — "Possible Screen
  Recording detected via Audio Mode.") + فحص **MediaProjection** [مثبت الثوابت].
- الميرور: DisplayManager (`MIRRORING_DETECTED`، "Initial mirroring detected.") + كلمات مفتاحية
  في أسماء الشاشات/الأجهزة: `samsung smart view`, `miracast`, `chromecast`, `airplay`,
  `wireless display`, `media projection`, `cast`, `capture`, `binding` [مثبت].
- لقطات الشاشة: مراقب يقرأ أسماء ملفات جديدة (`_display_name`, `_data`) [مثبت].
- FLAG_SECURE: `setSecureFlag`/`clearSecureFlag` مع رسائل خطأ (`SECURE_FLAG_ERROR`, `NO_ACTIVITY`) [مثبت].
- USB: قراءة `android.hardware.usb.action.USB_STATE` + `function` names
  (`mtp`, `ptp`, `rndis`, `accessory`, `audio_source`, `midi`) → تصنيف DATA_TRANSFER [مثبت].

**الطبقات الإضافية:**
- **RootBeer** كامل (classes7) مع `RootBeerNative` → `libtoolChecker.so`، وقوائم حزم الجذر:
  `com.topjohnwu.magisk`, `eu.chainfire.supersu`, `com.noshufou.android.su`, `com.kingroot.kinguser`,
  `com.zhiqupk.root.global`, `com.alephzain.framaroot`… [مثبت من Const.smali].
- **safe_device** (com.xamdesign.safe_device): `Rooted`, `Emulator`, `DevelopmentMode`,
  `MockLocation`, `ExternalStorage` + `LocationAssistantListener` (كشف مواقع وهمية — يفسر إذن الموقع) [مثبت].
- **PAIRIP LicenseCheck** (classes2): `LicenseClient.checkLicense` يُستدعى من
  `com.pairip.application.Application`، مع `LicenseActivity` كشاشة حجب —
  **بلا `libpairipcore.so`** (Java صرف) — عُطّل في نسخة الاختبار بحذف نداء واحد [مثبت — تقرير سابق §5].
- **media_kit يضيف طبقته**: "media_kit: Emulator detected." (780) [مثبت].

**القرار النهائي في Dart** — [مثبت]:
سلسلتا الحجب: `rooted or debug or hooked` (3606) و
**"This app cannot run on this device due to security reasons."** (10634) —
الجانب Dart يجمع إشارات القنوات الست ويحجب. **آلية الجمع الدقيقة (أي إشارة حاسمة،
هل هناك تسامح/أوزان) غير قابلة للحسم من AOT** [استنتاج غير محسم].

### 7.3 TLS — [مثبت من الجلسة السابقة]

لا دليل على certificate pinning في سلاسل Dart/الحزم — وترقيع
`ssl_crypto_x509_session_verify_cert_chain` في libflutter.so (نسخة الاختبار) جعل كامل
مكدس Dart يقبل أي شهادة، وتأكد عملياً في Reqable (`/api/video/info` و`/api/get/lecture` مفكوكتان).

---

## 8. الأسرار المدمجة — تصنيف

### 8.1 ملف `.env` كامل في الأصول — [مثبت]

`assets/flutter_assets/.env` يحوي BASE_URL و46 مسار API ومسارات تنزيل النظام.
**التصنيف: public-by-design (قيمها مسارات لا مفاتيح) لكنه "هدايا استطلاع"** — يعطي
خريطة الـ API كاملة قبل أي تحليل. التوصية: توليد وقت البناء من CI أو على الأقل obfuscate.

### 8.2 إعدادات Firebase في resources — [مثبت]

`AIzaSyAgmWSTGPJ3xXKTqGin0ARqIZ3qJs2BuEA` (google_api_key)، project `mideo-883b3`،
app id، sender id 46681848176 — **public-by-design** (معرّفات عميل Firebase). الخطر ليس
سرّيتها بل **عدم تقييد المفتاح** (API restrictions/App Check) [استنتاج].

### 8.3 Bunny CDN — [مثبت]

`iframe.mediadelivery.net/embed/579825/` + رابط play كامل لفيديو واحد مضمّن حرفياً
(7552). الـ **Library ID 579825** مكشوف [مثبت]. إن كانت الـ embed tokens معطلة في Bunny
فهذا يسمح بجلب/تضمين أي فيديو من المكتبة إن عُرف معرّفه [فرضية — تختبر من لوحة Bunny].

### 8.4 الثوابت السداسية عالية العشوائية — **تصحيح مهم للتقرير السابق**

فحص 154 ثابتاً hex بطول ≥40 حرفاً في السلاسل [مثبت العد]:
- **الأغلبية الساحقة معاملات منحنيات إهليلجية معروفة من مكتبة pointycastle**، ليست مفاتيح:
  - `ffffffff00000001000000000000000000000000ffffffffffffffffffffffff` = أول P-256 (سطر 3491)
  - `ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551` = ترتيب P-256 (20260)
  - `036b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296` = نقطة G لـ P-256 مضغوطة (714)
  - `d7c134aa264366862a18302575d1d787b09f075797da89f57ec8c0ff` (الذي اعتبره التقرير السابق
    مرشحاً "بجوار /api/public/data") = **Gx لمنحنى brainpoolP224r1 القياسي** (2902) — و"الجوار"
    صدفة تجمّع سلاسل المكتبات.
  - `7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9` = b لـ brainpoolP256r1 (12568).
- ثابتا التقرير السابق `043b4c382ce37aa1…` (5860) و `a7f561e038eb1ed5…` (8066): طولهما 84
  حرفاً (فردي) — لا يطابقان منحنى معروفاً ببنية نظيفة؛ **الترجيح أنهما أيضاً ثوابت مكتبة**
  (نقاط/معاملات منحنيات أقل شيوعاً) وليسا مفاتيح تشفير [فرضية منخفضة الخطورة].
- مفتاح AES للمقاطع المشفرة محلياً **غير ظاهر كنص** في السلاسل [مثبت الغياب] — إما مشتق
  وقت التشغيل أو مضمّن كبايتات (لا نص) — حسمه يحتاج debug/اعتراض [فرضية].
- **الخلاصة**: secret_hunt وجد 0 CRITICAL و0 HIGH [مثبت]؛ نتائجه الـ 9 MEDIUM إيجابيات كاذبة
  غالباً (tika-mimetypes، سلاسل mpv، ومفتاح google_api_key = إعداد Firebase العلني).

---

## 9. ملاحظات أمنية وتوصيات موجزة

| # | الملاحظة | التصنيف | التوصية |
|---|---|---|---|
| 1 | `.env` كامل في الأصول = خريطة API مجانية للمهاجم | مثبت | توليد وقت البناء من CI أو obfuscate |
| 2 | `usesCleartextTraffic=true` في الأصل | مثبت | إزالته واعتماد HTTPS صرف |
| 3 | PAIRIP يُعطّل بحذف نداء واحد (كما Mento) | مثبت | لا يُعتد به — القرار الحقيقي يجب أن يكون في الخادم (Play Integrity عن بُعد) |
| 4 | كل الحمايات الذاتية Java قابلة للتعديل المباشر، والقرار النهائي في Dart قابل للنقض | مثبت | نقل الإنفورس للخادم (تعطيل الحساب عند إشارات مساس من الخادم) |
| 5 | مفتاح AES محلي للفيديو (إن وُجد خارج السلاسل) + AES-CBC ثابت = حماية طفولية | استنتاج | مفتاح لكل مستخدم/ملف يُسلَّم بعد إثبات الشراء، أو إلغاء التنزيل المحلي |
| 6 | علامة PDF المائية تتم في العميل — تُزال بمحرر PDF | مثبت الآلية | وسم خادمي قبل التوزيع أو بث PDF محمي |
| 7 | Firestore يُستخدم (تأكيد حي) وربما بلا App Check | مثبت الاستخدام / فرضية App Check | مراجعة قواعد Firestore + فرض App Check على `send/code`/`check/code` (استنزاف SMS) |
| 8 | مفتاح Firebase غير مقيّد (إن لم يُقيَّد في الكونسول) | استنتاج | تقييد بالحزمة/بصمة SHA-1 + App Check |
| 9 | Bunny Library ID مكشوف + رابط play مضمّن | مثبت | تفعيل token authentication/expiration في Bunny |
| 10 | `Token saved: ` يطبع رسالة حفظ توكن (احتمال تسريب قيمة في logcat) | مثبت الرسالة / فرضية القيمة | إزالة سجلات التوكن من الإنتاج |
| 11 | `store/view/lecture` يمنح تتبعاً جيداً لكنه يثق بالعميل | مثبت | ربطه بروابط فيديو قصيرة العمر موقعة من الخادم |
| 12 | Dart يتجاهل بروكسي النظام (أثبت في الجلسة) — الاعتراض ممكن فقط عبر VPN شفاف | مثبت | ليس ضعفاً بذاته؛ نقطة وعي لفريق QA |

---

## 10. منهجية الأدلة

1. **الشجرة المفكوكة** (`work/_archive/2026-10-campaign/decoded_trees/mideo_decoded/`، 7 dex):
   قراءة `AndroidManifest.xml` و`apktool.yml` و`res/xml/network_security_config.xml`،
   و`res/values/strings.xml` (إعدادات Firebase)، وسرد `lib/` و`assets/flutter_assets/packages/`،
   وقراءة smali لكلاسات `com.medkingApp.mideo` (استخراج كل `const-string`) وكلاسات
   `pairip` و`rootbeer` و`safe_device`. ملاحظة: الشجرة المؤرشفة هي **نسخة جلسة الاختبار**
   (NSC مستبدل + `libflutter.so.orig`) — فُصل الأثر عن الأصل عبر مقارنة secret_hunt للـ APK الأصلي.
2. **سلاسل Dart** (`work/mideo/mideo_libapp_strings.txt`، 22,314 سطراً من libapp.so):
   grep منهجي (دومينات/توكن/شاشات/حقول API/تشفير/تحديث/دفع/حماية) مع قراءة سياق ±10–15
   سطراً لأن سلاسل مكتبة Dart تتجمع جغرافياً — ملاحظة: **الجوار الزمني للسلاسل ليس دليلاً على الربط المنطقي**
   (درس ثابت `d7c134aa…` الذي بدا "بجوار" `/api/public/data` وهو ثابت منحنى brainpool).
3. **تقارير جلسة سابقة**: `04_mideo_test_report.md` (الجلسة الحية، الترقيع، Firestore، FLAG_SECURE)
   و`secret_hunt_summary.md` + `secret_hunt_report.json` (مسح 1029 عضواً، 38 نتيجة، 0 HIGH/CRITICAL).
4. **كل نتيجة موسومة**: [مثبت] = مشاهَد حرفياً مع مصدره (سطر/ملف)؛ [استنتاج] = ترجيح بمسار
   متماسك من أدلة مثبتة؛ [فرضية] = يحتاج اعتراض حي/تصحيح من المطوّر لقطع الشك.

### المصادر

| المصدر | المسار |
|---|---|
| شجرة الفك الكاملة | `D:\projects\apk_security_platform\work\_archive\2026-10-campaign\decoded_trees\mideo_decoded\` |
| ملف البيئة المكشوف | `…\mideo_decoded\assets\flutter_assets\.env` |
| سلاسل Dart | `D:\projects\apk_security_platform\work\mideo\mideo_libapp_strings.txt` |
| تقرير الاختبار السابق | `D:\projects\apk_security_platform\docs\reports\04_mideo_test_report.md` |
| تقرير الأسرار | `D:\projects\apk_security_platform\work\MIDEO_v18\secret_hunt\secret_hunt_summary.md` (+ JSON) |
| رقاقات الجلسة السابقة | `work/mideo/patch_mideo_devwatcher.py`, `patch_mideo_flutter_tls.py` |
| الأصل (مرجع فقط) | `D:\projects\apk_security_platform\my_app\MIDEO_v18.apk` |

> **أرقام الجرد النهائية**: 46 مسار API موثقاً في `.env` + 3 في سلاسل Dart فقط = **49 مساراً**،
> **33 شاشة** (+3 مسارات توجيه)، **6 قنوات حماية** مخصصة + PAIRIP + RootBeer + safe_device،
> **3 أنظمة مراقبة أعطال/تحليلات** (Sentry، Crashlytics، Analytics/GA)، **19 مكتبة أصلية**،
> **154 ثابت hex** (كلها باتّباع معاملات ECC مكتبية)، **0 أسرار CRITICAL/HIGH**.
