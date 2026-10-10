# المنطق الكامل لتطبيق Mento v2.3.0 — وثيقة مرجعية شاملة

> **النطاق:** توثيق هندسي عكسي كامل (معمارية + باكند + مصادقة + منطق أعمال + حمايات + أسرار)
> لتطبيق **Mento v2.3.0** الذي يملكه صاحب هذا المشروع (`Mento_v23.apk`) — اختبار مصرّح به على ملكية خاصة.
> كل نتيجة مصنّفة: **[مثبت]** = مشاهدة حرفيًا في ملف/سطر، **[استنتاج]** = مرجَّح بدليل، **[فرضية]** = غير محسوم.
> المسارات المطلقة لكل الأدلة في قسم «منهجية الأدلة والمصادر» في نهاية الملف.

---

## 1. بطاقة الهوية

| الخاصية | القيمة | الدليل |
|---|---|---|
| اسم التطبيق | **Mento** | `res/values/strings.xml` → `app_name` [مثبت] |
| Package | `com.ahmedmancy.MentoApp` | AndroidManifest.xml:2 [مثبت] |
| versionName / versionCode | **2.3.0** / **71** | apktool.yml:14-16 [مثبت] |
| الحزمة الأصلية | `assets/index.android.bundle` — Hermes bytecode **إصدار 96**، 5.2MB | INDEX.md + secret_hunt [مثبت] |
| حجم الـ APK | 65,526,365 بايت (~62.5MB)، 1,430 عضوًا، 68.7MB غير مضغوط | secret_hunt_summary.md:3 [مثبت] |
| minSdk / targetSdk / compileSdk | **24** (Android 7.0) / **36** (Android 16) / 36 | apktool.yml:8-10، Manifest:2 [مثبت] |
| الإطار | React Native (New Architecture) + **Expo SDK 55** | app.config `"sdkVersion":"55.0.0"` [مثبت] |
| Runtime | Hermes VM (arm64-v8a فقط) + NitroModules + MMKV | lib/ + apktool.yml [مثبت] |
| EAS projectId | `c55fa56b-1b9d-46bf-bfa2-3616f98355e2` | app.config `extra.eas` [مثبت] |
| مالك حساب Expo | `ahmedmancy` | app.config `"owner"` [مثبت] |
| iOS (نفس المشروع) | bundle `com.ahmedmancy.MentoApp`، Apple Team `VYCHC3TPMB`، App Attest production | app.config `ios` [مثبت] |
| أشهر ملفات الوصف | apktool 2.11.1 | apktool.yml:1 [مثبت] |

**البنية الثنائية:** 4 ملفات dex (`classes.dex` … `classes4.dex`) — dex الأساسي يحمل `MainActivity`/`MainApplication`، وdex2 يحمل غلاف PAIRIP، والبقية مكتبات Firebase/OkHttp. مكتبات أصلية 33 ملف `.so` في `arm64-v8a` فقط (hermes، reanimated، pdfium، mmkv، crashlytics، expo-updates…). [مثبت — lib/]

---

## 2. المعمارية العامة

```
┌──────────────────────────────────────────────────────────────────┐
│ Mento (RN/Expo SDK 55, Hermes)                                   │
│                                                                  │
│  UI (Screens) ── React Navigation (native-stack + bottom-tabs)   │
│       │                                                          │
│  Redux Toolkit (11 slices) + redux-persist                       │
│  user │ theme │ language │ ui │ config │ content │ admin │       │
│  tutor │ tutorMobile │ live │ ai                                 │
│       │                                                          │
│  طبقة الخدمات: FirestoreService │ AuthService │ FunctionsService │
│  StorageService │ DeviceService │ CourseCacheHelper │            │
│  tutorMobileService                                              │
└──────┬───────────────────────────────┬───────────────────────────┘
       │ (RNFirebase v6 JS SDK)        │ (expo-updates)
       ▼                               ▼
Firebase project «mento0»          u.expo.dev (OTA channel: production)
Auth(OID OTP) Firestore Storage
Functions(europe-west3) FCM Analytics Crashlytics Performance RemoteConfig AppCheck(PlayIntegrity)
```

- **الدولة (State):** 11 reducer في الجذر — `user, theme, language, ui, config, content, admin, tutor, tutorMobile, live, ai` مع redux-persist (`key: 'root'`, throttle 1000ms). [مثبت — decompiled_app.js:411813-411826]
- **الثيم:** لون العلامة `#4D44B5` (بنفسجي) — خلفية الأيقونة والـ splash في app.config [مثبت].
- **اللغات:** عربي (افتراضي — 1,479 مفتاحًا) + إنجليزي (1,480) + فرنسي. الواجهة RTL-supported (`android:supportsRtl="true"`) [مثبت — Manifest:86، قواميس i18n عند سطر 634655-634666].
- **التنقل:** ليس expo-router في الكود الفعلي — **React Navigation مباشرة**: `createNativeStackNavigator` (14 استخدامًا) + `createBottomTabNavigator` (6). app.config يذكر `expo-router` في plugins لكن الكود المفكوك لا يحتوي أي إشارة إليه. [مثبت — grep صفر لـ "expo-router" في decompiled_app.js]

---

## 3. الـ Manifest بالتفصيل

**الدليل:** `work/_archive/2026-10-campaign/decoded_trees/mento_decoded/AndroidManifest.xml`

### 3.1 الأذونات ودور كل واحد

| الإذن | الدور في التطبيق | التصنيف |
|---|---|---|
| `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE` | الاتصال بـ Firebase/Bunny/Expo (NetInfo للفحص) | أساسي |
| `CAMERA` | التقاط صورة الملف الشخصي وبانر الكورس (expo-image-picker) | وظيفي |
| `READ/WRITE_EXTERNAL_STORAGE` | تنزيل ملفات PDF والفيديو للمشاهدة دون اتصال | وظيفي |
| `DOWNLOAD_WITHOUT_NOTIFICATION` | تنزيلات صامتة لمحتوى الكورس | وظيفي |
| `POST_NOTIFICATIONS` + `c2dm.RECEIVE` | إشعارات FCM (واجبات الاختبارات، الإعلانات) | وظيفي |
| `SCHEDULE_EXACT_ALARM`, `RECEIVE_BOOT_COMPLETED`, `WAKE_LOCK` | مؤقّت بومودورو + جدولة المهام الخلفية (expo-background-task) | وظيفي |
| `VIBRATE` | تنبيهات المؤقّت/الإشعارات | وظيفي |
| `DETECT_SCREEN_CAPTURE` (minSdk 34) | **كشف لقطات الشاشة** أثناء مشاهدة الدروس/البث | حماية محتوى [مثبت — Manifest:59] |
| `USE_BIOMETRIC`, `USE_FINGERPRINT` | دخول بيومتري عبر androidx.biometric | وظيفي |
| `SYSTEM_ALERT_WINDOW` | من مكتبة expo (نافذة عائمة محتملة) — يطلبها RNudge/expo-video pip fallback | تقني [استنتاج] |
| `AD_ID`, `ACCESS_ADSERVICES_*` | Firebase Analytics ( جمع AdId مفعّل — انظر §3.4) | تتبع |
| `BIND_GET_INSTALL_REFERRER_SERVICE`, `READ_GSERVICES` | Install Referrer (من أين ثُبِّت التطبيق) — expo-application `getInstallReferrerAsync` | تحليلي [مثبت — استدعاؤه في JS] |
| شارات العدّادات (badge): Samsung/HTC/Sony/Oppo/Huawei/… | عدّاد الإشعارات على لانشرات الشركات | تجميلي |
| `com.android.vending.CHECK_LICENSE` (خارج application) | ترخيص Play — يخدم PAIRIP LicenseCheck | حماية |
| `RECORD_AUDIO` | **مطلوب في app.config ثم محجوب عبر blockedPermissions** — لم يظهر في المانيفست النهائي = الحجب نجح | محجوب فعليًا [مثبت — غيابه من Manifest] |

### 3.2 المكوّنات المصدَّرة (exported)

| المكوّن | ملاحظات |
|---|---|
| `com.ahmedmancy.MentoApp.MainActivity` | `exported=true`, `launchMode=singleTask`, portrait فقط, splash theme, يستقبل `DOWNLOAD_COMPLETE` كـ intent-filter إضافي [مثبت — Manifest:93-106] |
| `com.pairip.licensecheck.LicenseActivity` | exported=false — شاشة تحويل للمتجر عند فشل الترخيص [مثبت — Manifest:341] |
| `GenericIdpActivity` / `RecaptchaActivity` (Firebase Auth) | exported=true — schemes `genericidp://firebase.auth` و`recaptcha://firebase.auth` [مثبت — Manifest:292-307] |
| `ReactNativeFirebaseMessagingReceiver` + `FirebaseInstanceIdReceiver` | exported=true لكن محميّان بإذن `c2dm.permission.SEND` (توقيع Google) [مثبت] |
| `DiagnosticsReceiver` + `ProfileInstallReceiver` | exported=true محميان بإذن `DUMP` (النظام فقط) [مثبت] |
| `ClipboardFileProvider` | **exported=true** — موفّر ملفات الحافظة من expo-modules (سلوك افتراضي للمكتبة، يمنح قراءة ملفات مؤقتة عبر grantUriPermissions) — يستحق مراجعة (§19) [مثبت — Manifest:182-184] |
| `SystemJobService` (WorkManager) | exported=true بإذن `BIND_JOB_SERVICE` (قياسي) [مثبت] |
| كل الـ providers الأخرى | exported=false (blob, webview, sharing, filesystem, imagepicker, firebase init…) [مثبت] |

**لا يوجد أي ContentProvider أو Service حساس مكشوف بلا حماية إضافية** باستثناء ClipboardFileProvider أعلاه.

### 3.3 الـ Deep Links

| Scheme | المسار | الغرض |
|---|---|---|
| `myapp://` | أي host | scheme مخصص من app.config (`"scheme":"myapp"`) — روابط داخلية/إشعارات [مثبت — Manifest:103] |
| `exp+mentoapp://` | أي host | فتح التطبيق من Expo Go/تحديثات Expo [مثبت — Manifest:104] |
| `genericidp://firebase.auth/` + `recaptcha://firebase.auth/` | `/` | دوال Firebase Auth (في حال تفعيل مزوّدين خارجيين أو reCAPTCHA) [مثبت — Manifest:297,305] |

**لا يوجد App Links (https) مُتحقق منه** — كل الـ deep links مخصصة، وهذا أقل أمنًا (أي تطبيق يستطيع استدعاء `myapp://`) [استنتاج من غياب `autoVerify`].

### 3.4 الـ meta-data المهمة

| المفتاح | القيمة | الدلالة |
|---|---|---|
| `expo.modules.updates.ENABLED` | true | OTA مفعّل |
| `EXPO_UPDATES_CHECK_ON_LAUNCH` | `ERROR_RECOVERY_ONLY` | يفحص التحديث فقط بعد خطأ إقلاع (كما في app.config `checkAutomatically`) |
| `EXPO_UPDATE_URL` | `https://u.expo.dev/c55fa56b-1b9d-46bf-bfa2-3616f98355e2` | سيرفر OTA |
| `UPDATES_CONFIGURATION_REQUEST_HEADERS_KEY` | `{"expo-channel-name":"production"}` | قناة الإنتاج |
| `firebase_analytics_collection_enabled` | true | جمع Analytics مفعّل (مع adid/ssaid/ad_storage/ad_personalization — كلها true) |
| `firebase_crashlytics_collection_enabled` | **false** | Crashlytics معطّل افتراضيًا في المانيفست [استنتاج: قد يُفعَّل برمجيًا أو يبقى معطّلًا] |
| `firebase_performance_collection_enabled` | true | Performance Monitoring مفعّل |
| `firebase_messaging_auto_init_enabled` | true | FCM auto-init |
| `app_data_collection_default_enabled` | true | جمع البيانات الافتراضي مفعّل |
| `ComponentDiscoveryService` | يشمل registrars لـ **Firestore, Functions, Auth, Storage, Messaging, AppCheck (debug + playintegrity), RemoteConfig, Analytics, Installations, Crashlytics(+NDK), Perf, Sessions, ABT** | خريطة خدمات Firebase المستخدمة [مثبت — Manifest:141-171] |

### 3.5 Network Security Config

⚠️ **تنبيه منهجي:** شجرة apktool المستخدمة هنا (`mento_decoded/`) هي من **نسخة الاختبار المعدّلة** (LicenseCheck معطل + NSC يثق بشهادات المستخدم — التعليق داخل الملف يقول ذلك صراحةً). الملف الموجود عندنا:

```xml
<base-config cleartextTrafficPermitted="false">
    <trust-anchors> system + user </trust-anchors>
</base-config>
```

- **[مثبت]** النسخة المعدّلة تسمح بشهادات المستخدم (للاختبار فقط).
- **[استنتاج قوي]** النسخة الأصلية من Play **لا تثق بشهادات المستخدم** (سلوك default للاستهداف 24+ بدون NSC، أو NSC افتراضي)، وثبت في تقرير الاعتراض أن ColorOS/أندرويد منع الاعتراض على الأصل — الدليل التجريبي في report 02 §7.
- `cleartextTrafficPermitted="false"` في النسخة المعدلة، والنسخة الأصلية لا تحتوي أي `usesCleartextTraffic="true"` في المانيفست → **لا ترافيك نص صريح** [مثبت للغياب].

### 3.6 الـ queries (intent discovery)

التطبيق يعلن استعلامات عن: متصفحات https، **دفع Chrome (`org.chromium.intent.action.PAY`/`IS_READY_TO_PAY`)** — من WebView/مكتبة دفع، مشاركة SEND، اختيار مستندات OPEN_DOCUMENT/GET_CONTENT، تصوير صورة/فيديو، CustomTabs — كلها قياسية لـ image-picker + sharing + pdf + web-browser [مثبت — Manifest:13-55].

---

## 4. خريطة الباكند الكاملة

### 4.1 Firebase — المشروع `mento0` (رقم المشروع `639985412419`)

| الخدمة | نقاط النهاية | الاستخدام |
|---|---|---|
| **Auth** | `identitytoolkit.googleapis.com`, `securetoken.google.com` (من secret hunt), `identitytoolkit.googleapis.com/v2/passwordPolicy` (في JS) | مصادقة برقم الموبايل + كلمة مرور (عبر OTP مخصص — انظر §6). لا Firebase Phone Auth الأصلي — OTP عبر Cloud Functions خاصة [مثبت] |
| **Firestore** | مجموعة `courses/users/chapters/...` (§5) | قاعدة البيانات الرئيسية — قراءة/استماع مباشر من العميل (getDocs×68، onSnapshot×30، runTransaction×22 في JS) [مثبت] |
| **Storage** | Firebase Storage (registrar في Manifest + `uploadImageAsync` في StorageService) | صور الكورسات/الملفات/إيصالات الدفع [مثبت] |
| **Cloud Functions** | `https://europe-west3-mento0.cloudfunctions.net/<name>` — المنطقة **europe-west3** | ~55 دالة callable (§4.2) [مثبت — التقاط حي في report 02 + أسماء في JS] |
| **FCM** | `android.apis.google.com/c2dm/register3`, `MESSAGING_EVENT` services | إشعارات (واجبات، إعلانات، دعوات مباشر) [مثبت] |
| **Analytics** | `app-measurement.com` + Google Analytics (كل أعلام الجمع = true) | تتبع الاستخدام + auto screen reporting |
| **Crashlytics** | `crashlyticsreports-pa.googleapis.com` | أعطال (معطّل بالمجمع الأصلي — القسم 3.4، لكن المكونات محمّلة) |
| **Performance** | `firebaseremoteconfig.../fireperf:fetch` + firelog | قياس أداء (startScreenTrace موجود في JS) [مثبت] |
| **Remote Config** | `firebaseremoteconfig.googleapis.com` | إعدادات (ضمّنها SDK) |
| **App Check** | `firebaseappcheck.googleapis.com/v1/projects/mento0/apps/...` — مزوّد **Play Integrity** | تبادل توكنات الإثبات — مثبت حيًا (200 ثم 403 للنسخة المعدلة، report 02 §7-8) |

### 4.2 وظائف Cloud Functions المستدعاة (callable) — مرتبة بالدور

استُخرجت الأسماء من منطقة FunctionsService/tutorMobile في JS (أسطر ~532200-542400) — [مثبت وجود الاسم والاستدعاء]. المنطقة الثابتة: `europe-west3-mento0.cloudfunctions.net` [مثبت — report 02:144].

**المصادقة/الحسابات:**
| الدالة | الوظيفة |
|---|---|
| `requestOtp` | طلب رمز تحقق (دخول) |
| `requestSignUpOtp` | طلب OTP للتسجيل (تقبل `phoneNumber` + `academyId` + `institutionType`؛ تُعيد `verificationToken` JWT HS256 صالح 300ث يحمل `hashedOtp` بـ bcrypt cost 10) [مثبت — report 02 §9.2] |
| `verifyOtpAndSignIn` | التحقق من OTP وتسجيل الدخول |
| `verifyResetOtp` + `performPasswordReset` | إعادة تعيين كلمة المرور عبر OTP |
| `requestAccountDeletion` | طلب حذف الحساب |
| `toggleUserAccountStatus` | تعطيل/تفعيل مستخدم (أدمن) |

**الكورسات والتحكم:**
| الدالة | الوظيفة |
|---|---|
| `createAcademy` | إنشاء أكاديمية جديدة (Super Admin) [مثبت — "[FunctionsService] Error calling createAcademy"] |
| `deleteCourse`, `duplicateCourse`, `duplicateChapter` | إدارة الكورسات |
| `triggerCourseAnalytics` | إعادة حساب تحليلات كورس |

**التحاق/الشراء/المحفظة:**
| الدالة | الوظيفة |
|---|---|
| `manageStudentEnrollment` / `manageStudentEnrollmentByAdmin` | إدارة التحقق (إضافة/إلغاء) |
| `bulkEnrollStudents` / `bulkEnrollStudentInCourses` | التحقق الجماعي |
| `purchaseCourseWithWallet` | شراء كورس من رصيد المحفظة |
| `applyPromoCode` / `bulkGeneratePromoCodes` | أكواد الخصم |
| `requestTopUp` / `requestMobilePaymentApproval` | طلب شحن رصيد (رفع إيصال دفع موبايل) |
| `requestPayout` / `confirmPayout` / `recordCashSettlement` / `manageRequestStatus` / `manageRequestStatusByTutor` | سلسلة دفعات المدرّسين (سحب + تسوية نقدية + إدارة الطلبات) |
| `calculateTutorBalance` | حساب رصيد المدرّس |

**البث المباشر (LiveKit):**
| الدالة | الوظيفة |
|---|---|
| `createLiveGroup` / `updateLiveGroup` / `deleteLiveGroup` | إدارة غرف البث |
| `startLiveClass` / `endLiveClass` | بدء/إنهاء الحصة |
| `generateLiveKitToken` | توكن انضمام LiveKit |
| `generateLiveInviteCode` / `redeemLiveInviteCode` | أكواد دعوة للحصة |
| `getLiveParticipantProfiles` | ملفات المشاركين |

**الاختبارات (Quiz v2):**
| الدالة | الوظيفة |
|---|---|
| `startQuizAttemptV2` / `submitQuizAttemptV2` / `finalizeFileQuizSubmissionV2` | دورة حياة محاولة اختبار (تشمل اختبارات ملفات) |
| `finalizeManualGrade` | التصحيح اليدوي من المدرّس |
| `getQuizFileDownloadV2` | تنزيل ملف اختبار |
| `getStudentQuizDashboardV2` / `getStudentQuizGateV2` / `getStudentQuizResultV2` / `getStudentInlineQuizAssignmentV2` / `getStudentCourseProgressionV2` | لوحة الاختبارات + **بوابة التقدم** (قفل الفصل التالي حتى النجاح) |
| `registerQuizPushTokenV2` | تسجيل توكن إشعارات الاختبارات |
| `getStudentNotificationsV2` / `markStudentNotificationReadV2` | الإشعارات داخل التطبيق |

**التحليلات:**
| الدالة | الوظيفة |
|---|---|
| `getAdminDashboardSummary` / `getAdminFinancialOverview` / `getAdminCoursePerformanceAnalytics` / `getAdminTutorPerformanceAnalytics` | لوحة أدمن الأكاديمية |
| `getSuperAdminDashboardSummary` / `getSuperAdminFinancialOverview` / `getSuperAdminCoursePerformanceAnalytics` / `getSuperAdminTutorPerformanceAnalytics` | لوحة المالك العام |
| `getStudentAnalytics` / `getStudentEnrollmentStats` | تحليلات الطلاب |
| `getTutorFinancialDashboard` | لوحة مالية للمدرّس [مثبت — رسالة خطأ FunctionsService] |

**Mento AI:**
| الدالة | الوظيفة |
|---|---|
| `beginMentoAiRequest` / `cancelMentoAiRequest` | بدء/إلغاء محادثة الذكاء الاصطناعي (وكلاء من نقاط) |
| `purchaseMentoAiPoints` | شراء نقاط AI |

### 4.3 نقاط اتصال أخرى

| النطاق | الغرض | الدليل |
|---|---|---|
| `https://www.mentoapp.cloud/` | **موقع الإدارة** (لوحة تحكم ويب خارج التطبيق) — التطبيق يفتحه كرابط خارجي فقط | 5 ظهورات في JS: رسالة `management_mobile_link_error_message`: "تعذر فتح موقع الإدارة. يرجى زيارة mentoapp.cloud في متصفحك" [مثبت] |
| `https://u.expo.dev/c55fa56b-…` | تحديثات OTA (قناة production) | app.config + Manifest:91 [مثبت] |
| `https://classic-assets.eascdn.net/` | تنزيل حزم تحديث Expo | JS [مثبت] |
| `https://exp.host/--/api/v2/push/updateDeviceToken` | تسجيل إشعارات Expo push | JS [مثبت] |
| `https://clients3.google.com/generate_204` | فحص الاتصال | JS [مثبت] |
| Bunny Stream — نمط `vz-xxxxx.b-cdn.net` | الفيديو: حقول الإدخال للمدرّس تقبل روابط Bunny (`placeholder: "e.g., https://vz-xxxxx.b-cdn.net"`)، والمشغّل يشغّل **HLS** من `videoUrl` | decompiled_app.js:724058 + مشغّل hlsUrl عند 770750+ [مثبت]. ملاحظة: لا يوجد أي `vz-` حقيقي مضمّن في الحزمة — المكتبات تُدخل لكل كورس (يفترض في `courseSecrets` — استنتاج) |

**لا يوجد باكند REST خاص آخر** — كل منطق الأعمال إما Firestore مباشر أو Cloud Functions. جرد secret hunt (106 مضيفًا) أكّد أن كل شيء آخر نصوص مكتبات. [مثبت]

---

## 5. نموذج البيانات (Firestore)

استُخرج من منطقة FirestoreService في JS (أسطر 458527-476800) — كل الاسم أدناه مشاهَد حرفيًا كـ string literal مع استدعاء collection/where [مثبت]:

| المجموعة (collection) | الحقول الملاحظة | ملاحظات |
|---|---|---|
| `academies` | `academyName`, `isActive`, إعدادات | جذر النظام متعدد المستأجرين — كل استعلام يتطلب `academyId` (رسائل "Academy ID is required…") [مثبت] |
| `users` | `role`, `status`, `phoneNumber`, `enrolledCourseIds`, `videoUrl`(تقدم), `class/state`, `paymentInfo`, `activeDevice` | تحديثات بالاسم/الدور/الحالة/الفصل؛ تسجيل جهاز بالمعرّف [مثبت] |
| `courses` | `academyId`, `tutorId`, `isVisible`, `isFree`, `videoLessonCount`, `pdfCount`, `imageUrl`, `similarCourseIds`, `createdAt/updatedAt`, أسعار | حيث `where('academyId','==',…)` [مثبت — 461277+] |
| `courses/{id}/chapters` (أو chapters) | `order`, عنوان, حذف ناعم | ترتيب الفصول بـ batch [مثبت] |
| `contentItems` | `type: lesson|pdf|video|quiz|file`, `order`, `videoUrl` (HLS), حالة معالجة | حذف ناعم + `retryVideoProcessing` [مثبت] |
| `quizzes` | داخل الفصل: `saveQuizDetails` (لا تُضاف كمحتوى عادي — "Quizzes should be added via saveQuizDetails") | [مثبت] |
| `questions` | نص السؤال، نوع | تُحفظ بـ `saveQuestion` [مثبت] |
| `attempts` | محاولات الطلاب: `completedAt`, `status` | جلسات مصححة يدويًا/آليًا [مثبت] |
| `courseSecrets` (subcollection للكورس) | أسرار الكورس (مصادر الفيديو) | **حماية وصول**: "Access denied to secrets for course X. Not in academy Y" — تُنشأ في batch مع الكورس `createCourseWithSecrets` [مثبت] |
| `tutorAccounts` | دفاتر المدرّسين المالية | استماع حي `getTutorAccountListener` [مثبت] |
| `financialTransactions` | حركات مالية لكل مستخدم | logging بمعرّف أدمن [مثبت] |
| `pendingPayments` / `pendingTopUps` | طلبات دفع/شحن قيد المراجعة | موافقة الأدمن [مثبت] |
| `walletTransactions` | محفظة الطالب | runTransaction "wallet balance transaction" [مثبت] |
| `tutorExpenses` | مصروفات المدرّس | [مثبت] |
| `promoCodes` | `academyId` إجباري، batch update/delete | [مثبت] |
| `pricingTemplates` | قوالب تسعير (اسم/سعر/مدة/نوع انتهاء) | [مثبت] |
| `advertisingBanners` | `targetUrl`, `imageUrl`, `placement`, بانرات حزم (bundles) بسعر شهري | ترتيب batch + أنواع [مثبت] |
| `profitabilityReports` | تقارير ربحية (مسار `profitabilityReports/byTutor/`) | [مثبت] |
| إعدادات الأكاديمية (`getAppConfig`) | `DEFAULT_MENTO_AI_CONFIG` (نماذج ونقاط AI) + Real-time config listener | مهلة تحميل أولي "Initial app config load timed out" [مثبت] |

**قيم الحالات الملاحظة:** `status`: `active | suspended | revoked | pending`؛ أنماط `enrollment`: revocation = `revoked` [مثبت].

---

## 6. تدفق المصادقة الكامل

**النموذج: رقم موبايل + كلمة مرور + OTP مخصص (وليس Firebase Phone Auth)** [مثبت من أسماء الدوال و i18n].

1. **التسجيل (SignUp):** المستخدم يُدخل رقم موبايل + كلمة مرور (تحقق طول) + **كود أكاديمية** (`signup_label_academy_code`) + نوع المؤسسة (`secondary_school` أو `university`) + قبول الشروط → استدعاء `requestSignUpOtp` → OTP → `verifyOtpAndSignIn`. رسالة "المدرسة الثانوية غير متاحة حاليًا" موجودة (`signup_err_secondary_school_unavailable`) — أي نوع المؤسسة مُتحكم به عن بُعد [مثبت].
2. **الدخول (SignIn):** رقم + كلمة مرور + "تذكرني" (`signin_remember_me`). أخطاء مقابَلة: بيانات خاطئة، مستخدم معطّل (`user_disabled`)، too-many-requests [مثبت — مفاتيح signin_err_*].
3. **OTP:** شاشة برمز + مؤقّت إعادة إرسال (`otp_timer`, `otp_resend_action`) — الأخطاء: منتهي/خاطئ، غير مسجّل، موجود مسبقًا [مثبت].
4. **استعادة كلمة المرور:** برقم الموبايل → OTP (`otp_subtitle_reset`) → `verifyResetOtp` → `performPasswordReset` [مثبت].
5. **الجلسة:** Firebase Auth (identitytoolkit/securetoken) مع `onAuthStateChanged` ×14 و`refreshUserToken` في AuthService، و`onIdTokenChanged` [مثبت]. بعد الدخول: **ربط الجهاز** — `DeviceService` يقرأ/ينشئ `persistent_android_device_identifier` في **expo-secure-store** ويسجّله في مستخدم Firestore ("registering user device" / "FAILED to remove active device") — **جلسة واحدة نشطة لكل جهاز** [مثبت — decompiled_app.js:536520-536600].
6. **الخروج:** `signOutUser` + مسح الكاش (`CourseCacheHelper` clear all) + `user/handleSignOut` [مثبت].
7. **التوثيق الداخلي:** `signInWithCustomTokenService` (توكن مخصص بعد OTP) — يطابق JWT الخاص بـ OTP من الخادم [مثبت — اسم الدالة في AuthService].

**الخلاصة الأمنية لتدفق الدخول:** OTP مُخزَّن bcrypt على الخادم، التوكن موقع وقصير (5 دقائق)، لكن `requestSignUpOtp` **لا تفرض App Check** (مثبت في report 02 §9 — تجربة حية) — انظر §19.

---

## 7. نموذج الأدوار

[مثبت — literals ورسائل الخدمات]

| الدور | الصلاحيات الظاهرة في الكود |
|---|---|
| `student` (طالب) | تصفّح، شراء، مشاهدة، اختبارات، محفظة، بومودورو، ملف شخصي |
| `tutor` (مدرّس) | كورساته فقط (`getCoursesForTutor`, `tutorId` في كل استعلام)، رفع محتوى، تسعير، أكواد خصم خاصة به، مصروفات، سحب أرباح، **"View as Student"** (معاينة كاملة بواجهة الطالب مع منع الشراء والدخول للبث كطالب — `tutor_view_as_student`) |
| `admin` (أدمن أكاديمية) | لوحة `getAdmin*`، إدارة مستخدمي الأكاديمية، إلغاء تسجيل، موافقة دفعات، بانرات، تسعير |
| `super_admin` (المالك) | لوحة `getSuperAdmin*`، كل الأكاديميات (`getAllUserAttempts`, all-academy queries، "Super Admin access: Course not found…") |
| `parent` (ولي أمر) | موجود كقيمة role في الكود (2 ظهورات) — **دور محدود/مجهض**: لا شاشات ظاهرة له [استنتاج: قيد التطوير] |

**آلية الحماية:** الدور يُقرأ من مستخدم Firestore ويُدار عبر `fetchUserRole`/`updateUserRole`؛ التحقق النهائي من قواعد الخادم/ID Token [استنتاج]. معاينة الطالب للطبيب معزولة بصرامة: "Joining a live room is disabled in preview so the tutor account never enters as a student" + "Purchases and enrollment are disabled while previewing" [مثبت — i18n سطر 634655].

---

## 8. رحلة الطالب (المنطق الأساسي)

**التبويبات الخمسة** [مثبت — مفاتيح `tab_*`]: `الرئيسية (Home)` | `مباشر (Live)` | `اختباراتي (My Quizzes)` | `بومودورو (Pomodoro)` | `الملف الشخصي (Profile)`.

### 8.1 Onboarding والرئيسية
- شريحة إدخال: "أطلق العنان لإمكانياتك" (onboarding) [مثبت].
- الرئيسية تطلب **اختيار الصف/المرحلة** (`home_select_class_prompt`, Stage/Grade/Subject — "Stage, Grade, and a subject ID array are required" في FirestoreService) ثم تعرض كورسات مطابقة + بانرات إعلانية + "دوراتي" + تبويبات فرعية: `class | downloads | home | language | notifications` [مثبت — مفاتيح home_tab_*].
- بطاقة الكورس: تفاصيل (وصف، مرحلة، صف، مادة، لغة — `course_language_label`)، معاينة مجانية (`isFree`)، أسعار بالفصل أو الكورس كامل (`tutor_add_course_section_pricing_chapter/full`).

### 8.2 رحلة الشراء (مثبتة من i18n + Redux + Functions)
1. الطالب يدخل شاشة الشراء (`purchase_pro_*`): يختار نطاقًا (فصل/كورس/حزمة bundle).
2. **أكواد خصم:** `purchase_pro_btn_apply_promo` → `applyPromoCode` (نجاح/غير صالح/خطأ) [مثبت].
3. **الدفع — تحويل يدوي + إيصال:** `purchase_pro_alert_receipt_required` → رفع صورة الإيصال → `purchase_pro_alert_payment_submitted`: **"تم إرسال الدفعة! سنقوم بمراجعتها قريبًا."** → حالة `pendingPayments` حتى موافقة الأدمن [مثبت]. لا يوجد Google Play Billing ولا Stripe في الكود الفعلي (queries PAY خاصة بـ WebView فقط) [استنتاج من الغياب الكامل في JS + secret hunt].
4. **بديل: المحفظة** — شحن الرصيد (`charge_balance_*`: "بعد الدفع إلى رقمنا، يرجى رفع الإيصال. سيتم تحديث رصيدك عند التحقق." — الدفع لرقم موبايل Vodafone Cash) → `requestTopUp`/`requestMobilePaymentApproval` → موافقة → `purchaseCourseWithWallet` (شراء فوري بـ transaction على `walletTransactions`) [مثبت].
5. بعد القبول: `enrolledCourseIds` تتحدث، الكورس يظهر في "دوراتي" ويمكن التنزيل.

### 8.3 المشاهدة
- فصول (`ChapterScreen`) → عناصر محتوى (`lesson` نص، `pdf` عارض PDF — `PdfViewerScreen` مع تقدم قراءة `book progress`، `video` مشغّل HLS، `quiz`).
- **مشغّل الفيديو مخصص**: `hlsUrl`، جودات متعددة (`video_player_quality_auto`, `video_settings_quality/speed`)، إعادة محاولة عند فشل التشغيل ("[VideoPlayer] Playback error (retries exhausted)")، إيماءات ملء الشاشة، تتبع تقدم (`user/updateVideoProgress`، `initialPosition` للاستكمال) [مثبت — decompiled_app.js:770750-772800].
- **التنزيل دون اتصال**: تبويب downloads + `expo-file-system` + `react-native-blob-util` (plugins) و`DownloadsScreen` [مثبت].
- **كاش محلي**: `CourseCacheHelper` يخزّن الكورسات/الفصول/المحتوى في AsyncStorage بمفاتيح `@mentoapp_*` مع `sync_time` لكل نوع (§15).

### 8.4 الاختبارات (Quiz v2) — نظام كامل
[مثبت — مفاتيح quiz_*/quiz_v2_* + دوال *QuizV2*]
- **أنماط:** تلقائي (`quiz_v2_auto_mode`) ويدوي التصحيح (`finalizeManualGrade`, `quiz_results_pending_title` "بانتظار التصحيح")؛ أسئلة صح/خطأ (`quiz_true/false`, `true_false`)، ملء فراغ (`quiz_placeholder_fill_blank`)، **رفع ملف كإجابة** (`quiz_action_choose_file`, `finalizeFileQuizSubmissionV2`, `quiz_review_file_submission`).
- **جدولة:** نافذة فتح/إغلاق (`quiz_v2_closes`, `quiz_v2_after_close`, `quiz_v2_expired`)، تنزيل نموذج اختبار ملف (`quiz_v2_download_exam`).
- **بوابة تقدم:** `quiz_progression_gate_pill` — الفصل التالي يُقفل حتى النجاح، مع عدد محاولات (`quiz_intro_one_attempt`, `quiz_progression_limited_attempts/exhausted/unlimited`) وحظر مؤقت (`quiz_locked_out_message`) وحالة `excused`.
- **لوحة "اختباراتي":** إحصاءات (`taken/passed/average`)، مراجعة إجابات (`quiz_review_correct_answer/your_answer/not_answered`)، نتائج معلّقة للمراجعة اليدوية (`my_quizzes_pending_review`).
- **دون اتصال:** تحذير أوفلاين (`quiz_offline_warning`)؛ معاينة المدرّس لا تُرسل شيئًا ("Your answers stay on this device and are never submitted") [مثبت].

### 8.5 بومودورو
مؤقّت دراسة كامل (99 مفتاح i18n) بحالة محفوظة تحت المفتاح `@mento/pomodoro-timer/v1` + `SCHEDULE_EXACT_ALARM` للتنبيهات الدقيقة [مثبت].

### 8.6 الإشعارات والرسائل
- إشعارات داخل التطبيق (`getStudentNotificationsV2`, `markStudentNotificationReadV2`) + FCM (§14).
- رسائل/دردشة: `profile_menu_messages` + `comments_*` (تعليقات على المحتوى بردود + `comments_teacher_label`) + دردشة البث (§9) [مثبت].

---

## 9. البث المباشر (Live)

[مثبت — دوال LiveKit + مفاتيح live_* + whiteboard_*]

- **البنية:** غرف مباشرة (`liveGroups`) تُدار من `createLiveGroup/updateLiveGroup/deleteLiveGroup`؛ المدرّس `startLiveClass/endLiveClass`؛ الطالب `live/joinSession` (thunk في Redux) بـ `generateLiveKitToken` → **البنية التحتية LiveKit WebRTC** (livekit مذكور 6 مرات في JS) [مثبت].
- **الدخول:** `live_access_required` (للمسجّلين)، `live_join_button` "انضم إلى البث"، شاشة `LiveSession`.
- **دعوات:** كود دعوة للحصة (`generateLiveInviteCode`/`redeemLiveInviteCode`) بحد استخدام (`invite_max_uses`, `invite_custom_uses`) ومشاركة (`invite_share_message`) [مثبت].
- **حالات الاتصال:** `live_reconnecting/weak/connection_lost/reconnect_code/not_connected` — التطبيق يتعامل مع انقطاعات.
- **سلوك المدرّس:** `live_end_for_all` (إنهاء للجميع) مقابل `live_just_leave`، بث شاشة/كاميرا (`live/startBroadcast`/`stopBroadcast` في Redux) [مثبت].
- **السبورة (Whiteboard):** نظام متكامل — 108 مفتاح i18n: تصدير PDF، إضافة صورة/PDF/يوتيوب، مؤشر ليزر، أنماط خلفية (شبكة/خطوط)، عرض A4، **متابعة المدرّس** (`whiteboard_follow_teacher`)، منح صلاحية رسم للطالب (`whiteboard_give_access`) [مثبت].
- **الدردشة:** `live_chat_title` "محادثة الحصة" + قائمة المشاركين (`participants_*`, `getLiveParticipantProfiles`) [مثبت].
- **تسجيلات:** `live_recordings_title/empty` — سجل حصص سابقة (مستقبلية/أساسية) [مثبت].

---

## 10. رحلة المدرّس (tutorMobile)

[مثبت — دوال tutorMobileService + مفاتيح tutor_*]

- **دخول مزدوج:** نفس الحساب يظهر "View as Student" للمعاينة — التطبيق يفصل واجهة المدرّس (`TutorMobileTabs`: `TutorHomeTab | TutorLiveTab | TutorProfileTab`) عن واجهة الطالب [مثبت].
- **الرئيسية:** `getTutorMobileOverview` (نظرة عامة) + كورسات مسندة (`getTutorAssignedCourses`) + مجموعات مباشر مسندة (`getTutorAssignedLiveGroups`) — **المدرّس مرتبط بأكاديمية ولا ينشئ محتوى حرًا** (assigned) [مثبت].
- **إنشاء كورس:** نموذج كامل (اسم، وصف، بانر، مصغّرة، مرحلة، صف، مادة، لغة، إعلان فيديو `video_ad`) + قسمي تسعير (فصل/كورس كامل) مع قوالب تسعير [مثبت].
- **رفع المحتوى:** فصول → عناصر (درس/PDF/فيديو) بترتيب batch؛ `tutor_bulk_status_uploading` للرفع الجماعي؛ فيديو يمرّ بمعالجة (`retryVideoProcessing` — تشغيل/فشل المعالجة يظهر للطالب `live_processing`) [مثبت].
- **الاختبارات:** إنشاء/تعديل (`saveQuizDetails`, `saveQuestion`)، تصحيح يدوي (`finalizeManualGrade`)، معاينة اختبار بلا إرسال (`getTutorQuizPreview`) [مثبت].
- **المال:** رصيد قابل للسحب (`tutor_balance_withdrawable`)، دفتر حساب (`fetchLedgerEntries`)، مصروفات (إضافة/حذف)، طلب سحب (`submitPayoutRequest`/`requestPayout`)، طلبات دفع طلابه (`pendingPayments for tutor`)، طريقة الدفع: **Vodafone Cash أو حساب بنكي** (تحقق رقم مصري `+201012345678`) [مثبت].
- **طلبات التحقق:** إدارة تسجيل الطلاب (`manageStudentEnrollmentByTutor`, `manageRequestStatusByTutor`) — الطلاب يطلبون الانضمام ويوافق المدرّس [مثبت].

---

## 11. لوحة الأدمن / Super Admin

[مثبت — Redux admin/* + دوال getAdmin*/getSuperAdmin* + مفاتيح admin_*]

- **أدمن الأكاديمية:** ملخص لوحة، نظرة مالية (`getAdminFinancialOverview` — أرباح، `profitabilityReports`)، أداء الكورسات، أداء المدرّسين، حسابات المدرّسين، إدارة مستخدمين (حالة/دور/فصل — `toggleUserAccountStatus`, `updateUserRole`)، موافقة الدفعات المعلّقة والشحن، إلغاء تسجيل طالب (`revoke enrollment`)، بانرات إعلانية (إضافة/تعديل/ترتيب batch — منها بانرات **حزم كورسات بأسعار شهرية**)، قوالب تسعير، أكواد خصم (توليد batch)، إعدادات الأكاديمية (`AdminAppConfigScreen`) [مثبت].
- **Super Admin (المالك):** كل الأكاديميات (`getAllUserAttempts`, "fetching all platform courses/users")، كل الحسابات المالية (`pending payouts for Super Admin`, `recordCashSettlement`)، إنشاء أكاديميات (`createAcademy`)، تحليلات مستوى المنصة [مثبت].
- **شاشات:** `AdminAppConfigScreen`, `WalletScreen`, `SettingsScreen`, `LegalScreen`, `NotificationsScreen` [مثبت — أسماء مسجلة].

---

## 12. Mento AI (مساعد الذكاء الاصطناعي)

[مثبت — كتلة DEFAULT_MENTO_AI_CONFIG عند decompiled_app.js:519900-520080]

- **النماذج (Gemini):** `gemini-3.6-flash` (سريع)، `gemini-3.1-pro-preview` (متقدم)، `gemini-3.1-flash-image` (توليد صور) [مثبت].
- **نظام نقاط:** `pricePerPointEgp` (سعر النقطة بالجنيه المصري)، مضاعفات استهلاك (`flashMultiplier`, `proMultiplier`, `imageMultiplier`)، حدود شراء (`min/maxPurchasePoints`)، حدود إخراج (`maxOutputTokensFlash/Pro`)، `calculateMentoAiPoints` [مثبت].
- **الإجراءات:** `ai/sendMessage`, `ai/generateImage`, `ai/buyPoints` (Redux)؛ `purchaseMentoAiPoints` (Function)؛ `beginMentoAiRequest/cancelMentoAiRequest` [مثبت].
- **التكوين ديناميكي:** الإعدادات الافتراضية تُدمج من إعدادات الأكاديمية في Firestore (`mergeMentoAiConfig` + `getAppConfig`) — المالك يتحكم بالنماذج والأسعار عن بُعد دون تحديث التطبيق [مثبت].
- **المسار الشبكي:** لا مفتاح Gemini في الحزمة (grep = 0 لـ `generativelanguage`) — النداء عبر `beginMentoAiRequest` (Cloud Function وسيطة) [استنتاج قوي من غياب المفتاح + وجود الوسيط].

---

## 13. المدفوعات — الخلاصة

| القناة | الآلية | الحالة |
|---|---|---|
| تحويل يدوي + إيصال | رفع إيصال → مراجعة أدمن → تسجيل | **القناة الأساسية للشراء والشحن** [مثبت] |
| محفظة داخلية | شحن برصيد + شراء بـ transactions ذرّية | [مثبت] |
| Vodafone Cash | دفع لرقم موبايل (مصر) | [مثبت] |
| بنك | للمدفوعات الكبيرة (تسويات مدرّسين) | [مثبت] |
| Google Play Billing / Stripe | — | **غير موجود** في المنطق (لا أسماء مكتبات ولا استدعاءات) [مثبت بالغياب] |
| نقاط AI | شراء نقاط بمبالغ EGP من الرصيد | [مثبت] |

العملة الافتراضية: الجنيه المصري (`pricePerPointEgp`, أمثلة أرقام مصرية) [مثبت].

---

## 14. الإشعارات

- **FCM** كامل: `ReactNativeFirebaseMessagingService/HeadlessService/Receiver` + `expo.notifications` (ExpoFirebaseMessagingService، NotificationsService مع BOOT_COMPLETED لإعادة الجدولة، NotificationForwarderActivity) [مثبت — Manifest:122-136,199-214].
- **expo-notifications** مع `enableBackgroundRemoteNotifications: true` + لون إشعار أبيض + `exp.host/--/api/v2/push` [مثبت].
- **توكنات مخصصة للاختبارات:** `registerQuizPushTokenV2` — تسجيل توكن لكل مستخدم لتنبيهات الواجبات [مثبت].
- **إعادة التوجيه للـ topics:** لا استخدام topics — التوكن لكل جهاز/مستخدم [استنتاج من غياب subscribeToTopic بارتفاع؛ الـ SDK يملك subscribeToTopic لكن لا استدعاء تطبيقي له].
- **قناة افتراضية:** `default_notification_channel_id` = "" (فارغة — ينبغي تحديدها، ملاحظة صغيرة) [مثبت].
- **أنواع محتوى الإشعارات المستنتجة من السياق:** واجبات/اختبارات جديدة (`registerQuizPushTokenV2`)، إعلانات، إشعارات إدارية، بدء بث مباشر [استنتاج].

---

## 15. التخزين المحلي (المفاتيح الحرفية)

[مثبت — كل المفاتيح مشاهدة كـ string literals]

### AsyncStorage (عبر redux-persist + CourseCacheHelper)
| المفتاح | المحتوى |
|---|---|
| `persist:root` | حالة Redux المستمرة (redux-persist، `key:'root'`, throttle 1000) |
| `@mentoapp_admin_courses_<id>` + `…_sync_time_` | كورسات الأدمن المخزنة + وقت آخر مزامنة |
| `@mentoapp_tutor_courses_<id>` + `…_sync_time_` | كورسات المدرّس |
| `@mentoapp_chapters_<courseId>` + `…_sync_time_` | فصول الكورس |
| `@mentoapp_content_<chapterId>` + `…_sync_time_` | عناصر المحتوى |
| `banners_cache`, `student_courses_cache`, `chapters_cache_` | كاش عرض |
| `@mento/pomodoro-timer/v1` | حالة مؤقّت بومودورو |

### SecureStore (مشفّر على مستوى النظام)
| المفتاح | المحتوى |
|---|---|
| `persistent_android_device_identifier` | UUID الجهاز — يُنشأ إذا غاب، ويُمسح عند فشل قراءة Keystore (النسخ الاحتياطي بين الأجهزة) ثم يُعاد توليده [مثبت — DeviceService عند 536520] |

### ملفات
تنزيلات الكورسات (PDF/فيديو) عبر expo-file-system / react-native-blob-util؛ عارض PDF يعتمد pdfium (`libpdfium.so`) [مثبت].

---

## 16. التحديثات الهوائية (OTA)

- **expo-updates** مفعّل: URL `u.expo.dev/c55fa56b-1b9d-46bf-bfa2-3616f98355e2`، قناة `production`، فحص **فقط عند استرجاع من خطأ** (`ERROR_RECOVERY_ONLY`)، انتظار إقلاع 0ms — أي أن تحديث JS لا يوقف الإقلاع [مثبت — Manifest:87-92 + app.config].
- `runtimeVersion: {"policy":"appVersion"}` — كل إصدار متجر له runtime مستقل [مثبت].
- الأصول من `classic-assets.eascdn.net` [مثبت].
- وجود `expo-root.pem` في assets للتوقيع الرقمي للتحديثات [مثبت — assets/].

---

## 17. الحمايات (ما يمنع العبث)

| الطبقة | الموقع | كيف تعمل | التقييم |
|---|---|---|---|
| **PAIRIP LicenseCheck** | `smali_classes2/com/pairip/` (35 ملفًا) — `com.pairip.application.Application` يستبدل كلاس Application ويستدعي `LicenseClient.checkLicense` في `attachBaseContext` | يتصل بخدمة ترخيص Google (RSA key مضمّن للتحقق)، فحص "installer" + فحوص متكررة مجدولة؛ عند فشل على جهاز حقيقي → يفتح Play ثم **يقتل العملية**؛ `LicenseContentProvider` يهيئه مبكرًا | مثبّط فعال ضد التوزيع الجانبي للـ APK الأصلي؛ **يُعطَّل بحذف سطر واحد** (مثبت عمليًا — report 01). لا يوجد `libpairipcore.so` في هذه النسخة (لا آلة افتراضية) [مثبت — report 01:49-50] |
| **Firebase App Check** (Play Integrity) | إعداد `@react-native-firebase/app-check` + registrars playintegrity | عند أول نداء مقيّد: `generatePlayIntegrityChallenge` ثم `exchangePlayIntegrityToken` — Google تحكم على بصمة التوقيع؛ النسخة المعدلة (توقيع debug) رُفضت بـ **403 "App attestation failed"** [مثبت — report 02 §8] |
| `useLimitedUseAppCheckTokens` | راية في JS (تهيئة Storage) | توكن لمرة واحدة في النداءات الحساسة [مثبت جزئيًا] |
| ProGuard/R8 | `enableProguardInReleaseBuilds: true`, `enableMinifyInReleaseBuilds: true` | تضييق الكود [مثبت — app.config] |
| DETECT_SCREEN_CAPTURE | Manifest:59 | كشف لقطات شاشة (Android 14+) | [مثبت] |
| جهاز نشط واحد | Firestore + DeviceService | ربط الحساب بمعرّف جهاز | [مثبت] |
| `courseSecrets` محمية | قواعد وصول "Not in academy X" | إخفاء أسرار الفيديو عن غير المنتمين | [مثبت] |

---

## 18. الأسرار المدمجة (تصنيف)

| السر | القيمة/الموقع | التصنيف |
|---|---|---|
| `google_api_key` = `AIzaSyDzD47Za0jB0mlZQtXU1rtUaKPvbh6S5iI` | `res/values/strings.xml` | **public-by-design** — مفتاح عميل Firebase؛ الحماية بالتقييد (App restrictions) + App Check. يجب التأكد أنه **مقيّد** في Google Cloud Console (بصمة SHA-256 + APIs) [مثبت الوجود / التقييد غير محسوم] |
| `google_app_id` = `1:639985412419:android:5f05…` + `gcm_defaultSenderId` = `639985412419` + `project_id` = `mento0` | strings.xml | معرفات عامة بالتصميم [مثبت] |
| `default_web_client_id` = `639985412419-oit10fcrhqkjepeq4ki1nt9peu7u22ns…` | strings.xml | عميل OAuth عام [مثبت] |
| مفاتيح Google مساعدة في الترافيك (`AIzaSyBofc…` antiabuse, `AIzaSyCckki…` firelog) | ظهرت في اعتراض الجلسة | مفاتيح SDK عامة — ليست من التطبيق [مثبت — report 02 §2] |
| مفتاح RSA للترخيص (PAIRIP) | LicenseClient.smali | مفتاح عام للتحقق — ليس سرًا [مثبت] |
| Bunny library IDs | — | **غير موجودة في الحزمة** (نمط `vz-xxxxx` placeholder فقط) — تُدار لكل كورس [مثبت بالغياب] |
| مفاتيح Gemini/AI | — | غير موجودة — الوصول عبر Cloud Function [استنتاج قوي] |
| أسرار courseSecrets | Firestore | محمية بقواعد الأكاديمية — خارج الحزمة [مثبت الوجود المنطقي] |

**حصيلة secret_hunt:** 0 CRITICAL، 0 HIGH، 1 MEDIUM (مفتاح Google API في resources.arsc — نفس التصنيف أعلاه)، 32 INFO [مثبت — secret_hunt_summary.md].

---

## 19. ملاحظات أمنية وتوصيات (مختصرة)

1. **⚠️ `requestSignUpOtp` بلا إنفورس App Check** (مثبت تجريبيًا — ردّت 200 لهيدر App Check تالف `{"error":"UNKNOWN_ERROR"}`): مهاجم خارجي يضخّ OTP لأي رقم (استنزاف SMS). **الإصلاح:** `verifyAppCheckToken` إجباري + rate limit لكل رقم/IP (كود جاهز في report 02 §9.4). راجع بقية الـ Functions بنفس المنطق.
2. **⚠️ `ClipboardFileProvider` exported=true** (Manifest:182): سلوك افتراضي من expo — مراجعة أنه لا يكشف أكثر من ملفات مؤقتة.
3. **Deep links بلا autoVerify** (`myapp://`): أي تطبيق يستدعيها — تأكد أن معالجاتها داخل JS لا تنفّذ إجراءات حساسة بمعاملات الرابط.
4. **جمع Analytics واسع** (adid/ssaid/ad_personalization كلها true): راجع سياسة الخصوصية وسوق النشر (أهمية عند النشر في أسواق صارمة).
5. **جلسة القتل في Crashlytics معطلة** (`firebase_crashlytics_collection_enabled=false`): قرر هل هي مؤقتة — فقدان تقارير أعطال مفيد جدًا لتطبيق تعليمي.
6. **قيّد مفتاح Google API** (بصمة SHA-256 + API restrictions) — أهم إجراء منفرد على الأسرار.
7. **قنوات دفع يدوية** = احتيال إيصالات محتمل: تحقق أن مراجعة الإيصالات تربط الطلب بمعرّف دفع فريد وتراجع التكرارات.
8. **PAIRIP مثبّط لا حماية** — لا تعتمد عليه؛ طبقة App Check + Integrity + قواعد Firestore من ID Token هي الفاصلة (تأكيد تجريبي: الـ 403).
9. **دور `parent` مجهض في العميل** — أكمل قواعده قبل إطلاق أي إعلان عنه.

---

## 20. منهجية الأدلة والمصادر

### طريقة العمل
تحليل ثابت (apktool + فك Hermes) مدعوم بتقارير ديناميكية سابقة (اعتراض ترافيك حي). استخراج strings/identifiers من `decompiled_app.js` (33MB، 853,705 سطرًا) عبر grep نقطي، قراءة مناطق الكود المفكوكة للخدمات (FirestoreService 458527-476800، StorageService 511451+، FunctionsService 532204+، AuthService 535987+، DeviceService 536520+، tutorMobileService 541784+، CourseCacheHelper 544940+)، المانيفست كاملًا، smali للحمايات، i18n (EN 634655 / AR 634666: 1480+1479 مفتاحًا)، و app.config.

### تصنيف الأدلة
- **مثبت:** كل ما نسب لمسار ملف:سطر أو ملاحظ حرفيًا (أسماء collections، الدوال، المفاتيح، الأذونات، الشاشات، slices، مفاتيح التخزين).
- **استنتاج:** موسوم بـ [استنتاج] — مثل عدم وجود Play Billing (غياب شامل في 33MB كود + جرد 106 مضيفًا)، NSC الأصلية (من السلوك المقيس)، مسار الـ AI عبر Function.
- **فرضية:** موسومة بـ [فرضية/غير محسوم] — قيود مفتاح Google API في Cloud Console، حالة Crashlytics الفعلية وقت التشغيل.

### المصادر (مسارات مطلقة)
| المصدر | الاستخدام |
|---|---|
| `D:\projects\apk_security_platform\work\_archive\2026-10-campaign\decoded_trees\mento_decoded\AndroidManifest.xml` | الأذونات/المكونات/meta-data (نسخة شجرة الاختبار المعدلة — علِم بالفرق في §3.5) |
| `D:\projects\apk_security_platform\work\_archive\2026-10-campaign\decoded_trees\mento_decoded\apktool.yml` | الهوية و SDK |
| `D:\projects\apk_security_platform\work\_archive\2026-10-campaign\decoded_trees\mento_decoded\smali_classes2\com\pairip\` | الحمايات (35 ملفًا) |
| `D:\projects\apk_security_platform\work\_archive\2026-10-campaign\decoded_trees\mento_decoded\res\values\strings.xml` + `res\xml\network_security_config.xml` | الأسرار والـ NSC |
| `D:\projects\apk_security_platform\work\mento\mento_logic\decompiled_app.js` | كل منطق JS (أسطر مذكورة في المتن) |
| `D:\projects\apk_security_platform\work\mento\mento_logic\app.config` + `INDEX.md` | إعدادات Expo + خلاصة الفك |
| `D:\projects\apk_security_platform\docs\reports\01_mento_licensecheck_disable.md` | إثبات سلوك PAIRIP (ديناميكي) |
| `D:\projects\apk_security_platform\docs\reports\02_mento_traffic_interception.md` | إثبات الباكند الحي: europe-west3، requestSignUpOtp، App Check 403، الـ JWT |
| `D:\projects\apk_security_platform\work\Mento_v23\secret_hunt\secret_hunt_summary.md` (+ report.json) | جرد الأسرار ونقاط الاتصال |
| `D:\projects\apk_security_platform\my_app\Mento_v23.apk` | الأصل المرجعي (غير معدّل) |
| `D:\projects\apk_security_platform\docs\reports\06_secret_hunt_campaign.md` | منهجية الصيد وحدودها |

---

*أُعدّت هذه الوثيقة آليًا من فحص ثابت + تقارير ديناميكية سابقة، بتاريخ 2026-10-02، لصاحب التطبيق ولفهمه هو فقط.*
