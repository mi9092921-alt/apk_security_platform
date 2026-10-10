# تقرير اختبار MIDEO v1.0.18 — اختبار مصرّح به لملك التطبيق

> **السياق**: اختبار على تطبيق المالك نفسه (`com.medkingApp.mideo` — MIDEO
> v1.0.18، versionCode 119، تطبيق **Flutter**) على هاتفه الحقيقي
> (Oppo CPH2269، Android 11) بتاريخ 2026-10-01.
> الهدف: تعطيل LicenseCheck ثم تجهيز اعتراض كامل للجلسة ثم فهم منطق التطبيق.
> النسخة المعدلة **للاختبار المحلي فقط ولا توزَّع أبدًا**.
>
> **منهجية الأدلة** (قاعدة المشروع): كل نتيجة **مثبت** (مشاهَد في سجل/التقاط)
> أو **استنتاج** (مرجّح بمساره) أو **فرضية** (غير مختبرة — لا تُقدم كحقيقة).

---

## 1. الملخص التنفيذي

| السؤال | الإجابة |
|---|---|
| ما نوع التطبيق؟ | منصة تعليمية (جامعات/كورسات/اختبارات) بخلفية `https://newmideo.com` — **Flutter 3.44.0 / Dart 3.12.0** |
| LicenseCheck موجود؟ | نعم — PAIRIP محقون في classes2.dex (مثل Mento) |
| عُطّل؟ | نعم — حذف نداء `checkLicense` (سطر واحد) والنسخة المعدلة **حية على الهاتف الحقيقي** |
| هل يحتاج تعديلات إضافية؟ | نعم — **3 طبقات ذاتية** مبنية يدويًا: فحص محاكي/جذر/Frida + مراقب Developer Mode + حماية شاشة/USB |
| هل مكدس Dart جاهز للاعتراض؟ | نعم — رُقّع `ssl_crypto_x509_session_verify_cert_chain` في libflutter.so (باكتشاف مهم عن بناءات Google) |
| أهم ملاحظة أمنية | **`.env` كامل مخزن في أصول التطبيق** يكشف خريطة الـ API كلها + ثوابت hex عالية العشوائية (مرشحة مفاتيح) |

## 2. البنية الثابتة (مثبت)

```
package: com.medkingApp.mideo | v1.0.18 (119) | minSdk 24 → targetSdk 36
7 ملفات dex | arm64-v8a فقط (19 مكتبة أصلية) | 78.5MB
libapp.so (13.7MB) + libflutter.so = Flutter (Dart AOT)
libmpv + libav* + libffmpegkit = media_kit لتشغيل الفيديو + معالجة/تشفير محلي
libsentry-android = Sentry لتقارير الأعطال (خلفية ثانية تُراقب في الترافيك)
libtoolChecker.so = RootBeer (كشف جذر) — نفسه TebVerse
```

إذنات مثيرة: `CHECK_LICENSE` (PAIRIP) + `CAMERA` + `ACCESS_FINE_LOCATION` + `AD_ID` (إعلانات) + FCM.

## 3. اكتشاف الحملة: `.env` مكشوف في `assets/flutter_assets/.env` (مثبت)

ملف البيئة **كاملًا** داخل أصول التطبيق — يكشف خريطة التخاطب قبل أي اختبار:

| المجموعة | المسارات |
|---|---|
| المصادقة | `/api/login`, `/api/register`, `/api/forgot/password`, `/api/send/code`, `/api/check/code`, `/api/me`, `/api/logout` |
| المحتوى | `/api/universities` → `/api/faculty` → `/api/years` → `/api/subjects` → `/api/doctors` → `/api/courses` |
| الكورسات | `/api/get/course`, `/api/get/lecture`, `/api/my/courses`, `/api/search`, `/api/general/courses(/categories)` |
| الاختبارات | `/api/get/quiz`, `/api/add/quiz/answers`, `/api/course/quizzes`, `/api/get/model/answer`, `/api/free/exam/**` |
| المهام | `/api/task/my/categories`, `/api/task/create\|edit\|delete/category`, `/api/get\|update\|delete/task` |
| أخرى | `/api/home`, `/api/notifications`, `/api/contact`, `/api/terms/and/conditions`, `/api/privacy/policy`, `/api/course/statistics` |

**مسارات غير موجودة في `.env` ظهرت من سلاسل Dart** (مثبت): `/api/video/info`,
`/api/store/view/lecture`, `/api/store/status/lecture`, `/api/add/email/to/phone`,
`/api/public/data`.

**تقييم**: قيم `.env` مسارات عامة لا مفاتيح — لكن نشرها يمنح المهاجم
recon كامل مجانًا. التوصية: توليدها وقت البناء من متغيرات CI بدل تضمينها نصًا،
أو على الأقل تجميعها (minify/obfuscate) إن كانت التصميم كذلك.

## 4. منظومة الحماية الذاتية — أكبر ما يميز MIDEO (مثبت من smali + سلاسل Dart)

MIDEO لا يكتفي بـ PAIRIP — يحمل **7 كلاسات Kotlin مخصصة** تتخاطب مع Dart عبر
MethodChannels:

| الكلاس | القناة | ما يفحصه |
|---|---|---|
| `EmulatorChecker` | `com.mideo.devicecheck/emulator` | بصمات محاكيات ضخمة (goldfish/ranchu/bluestacks/nox/memu/ldplayer/genymotion… **حتى محاكيات ألعاب**: pcsx2, yuzu, dolphin, PPSSPP)، `/proc/cpuinfo` (intel/amd/qemu)، ذاكرة، حساسات، بطارية، وجود Play Store، **VPN؟ لا** — `isNetworkSuspicious` يفحص اسم مشغل الشبكة فقط ("android"/"unknown" = جهاز بلا SIM) |
| `AdvancedSecurityChecker` | `com.mideo.devicecheck/advanced_security` | `isRootedDeep` (مسارات su + which/mount)، `isRuntimeHooked` (frida/xposed/substrate/objection — ملفات + `ps`)، `isDebuggerActive` |
| `DeveloperModeWatcher` | `com.mideo.devicecheck/dev_watcher` | **EventChannel** — ContentObserver يراقب `development_settings_enabled` + `adb_enabled` + `wireless_debugging_enabled` ويدفع true/false لحظيًا |
| `ScreenSecurityWatcher` | `com.mideo.devicecheck/screen_security_events` | كشف تسجيل الشاشة عبر Audio Mode (`AUDIO_RECORDING_DETECTED`) والـ mirroring عبر DisplayManager (`MIRRORING_DETECTED`) + مراقب لقطات يقرأ أسماء الملفات |
| `ScreenProtectionPlugin` | (نفس القناة) | FLAG_SECURE (منع لقطة الشاشة)، فحص Cast (samsung smart view/miracast/chromecast/airplay)، فحص media projection |
| `UsbSecurityChecker` | `usb_checker` | `getChargingSource`: NONE / CHARGING / **DATA_TRANSFER** (mtp/ptp/rndis…) — كشف توصيل USB للنقل |

**قرار Dart**: سلاسل `rooted or debug or hooked` و
**"This app cannot run on this device due to security reasons."**
(مثبتان في libapp.so) — أي أن الجانب Dart يجمع الإشارات ويحجب التشغيل.
آلية الجمع الدقيقة (حد/أو/أوزان) **استنتاج غير محسم** — Dart AOT.

## 5. تعطيل LicenseCheck (مثبت — نفس إجراء Mento)

1. فك: `apktool d my_app/MIDEO_v18.apk -o work/mideo/mideo_decoded`
2. حذف `invoke-static {...}, Lcom/pairip/licensecheck/LicenseClient;->checkLicense(...)V`
   من `smali_classes2/com/pairip/application/Application.smali`
   (`tools/02_disable_licensecheck.py --dir work/mideo/mideo_decoded`)
3. لا يوجد `libpairipcore.so` — الفحص Java صرف (كما Mento)

## 6. تعديلات إضافية لازمة (كلها مثبتة)

### 6.1 تعطيل DeveloperModeWatcher — `work/mideo/patch_mideo_devwatcher.py`

لأن الجهاز الحقيقي سيكون عليه خيارات المطور + ADB مفعلة (ضرورة التثبيت)،
فرضنا النتائج الثلاث صفرًا: `move-result` بعد كل قراءة `Settings$Global.getInt`
أصبحت `const/4 vX, 0x0` → الدفع لـ Dart دائمًا `false`.
(نفس نمط `work/tebverse/patch_devmode.py` في TebVerse، لكن القناة هنا EventChannel
لا MethodChannel.)

### 6.2 NSC للاعتراض — `tools/03_setup_traffic_interception.py`

`network_security_config.xml` جديد (system+user anchors) + السمة في الـ manifest —
يغطي كل مكدسات Java (Firebase/Sentry/Glide/…).

### 6.3 ترقيع Flutter TLS — اكتشاف مهم عن بناءات Google

**المشكلة**: أداة 05 (نمط TebVerse) فشلت هنا — صفر تطابق حرفي أو قناعي مع
`symbols.zip` لنفس الـ revision.

**التحقيق** (مثبت):
- revision المحرك المستخرج `4c525dac5ebe5971c5708ef73558ed8edcf4a362` **صحيح**
  (Dart 3.12.0 stable بتاريخ 2026-05-08 = **Flutter 3.44.0**، و`engine.version`
  للإصدار يطابق حرفيًا)
- لكن لكل revision Google تُصدر **بناءين مختلفين**: `symbols.zip` (165MB)
  و `artifacts.zip → flutter.jar → libflutter.so` (163MB، **غير مقشّر هو الآخر**
  — فيه symtab كامل!) — والملف داخل الـ APK (11.6MB) هو **النسخة المقشّرة من
  بناء artifacts** وليس symbols. أداة 05 كانت تستخدم symbols — مع TebVerse
  صدف التطابق، ومع MIDEO انكشف الفرق.
- 36 "مرشح revision" داخل libflutter.so معظمها جداول بيانات صدفة،
  والاثنان الحقيقيان hash أدوات البناء (LLD 23.0.0 و NDK r19 clang) —
  **كشف revision من داخل libflutter.so غير موثوق** في هذا البناء.

**الحل المنفذ** (`work/mideo/patch_mideo_flutter_tls.py`): استخراج الدالة من نسخة
artifacts بالرمز، مطابقة قناعية تتجاهل التعليمات المعتمدة على الموقع
(B/BL/CBZ/TBNZ/ADRP/ADR/LDR-literal)، تطابق **فريد** عند `0x753dc8`،
ثم كتابة `MOV W0,#1; RET`:

```
قبل: ff c3 01 d1  fd 7b 01 a9  cd 65 0c 94  ...
بعد: 20 00 80 52  c0 03 5f d6  cd 65 0c 94  ...   (MOV W0,#1 ; RET)
الأصل: lib/arm64-v8a/libflutter.so.orig | أدلة: work/flutter_engine/patch_evidence_mideo_arm64.json
```

**أثر على الأداة 05**: يستحق تحديثًا ليجرب artifacts.zip (أو كليهما) ويقارن
بالتطابق القناعي — ملاحظة مسجلة في §12.

## 7. البناء والتثبيت والتحقق (مثبت)

```
python tools/04_rebuild_and_sign.py --dir work/mideo/mideo_decoded -o builds/mideo/MIDEO_test_signed.apk
→ SHA-1 للتوقيع: d739d6bb75630b1b2315a9d35348f9b4b439c16b (debug keystore — نفس بصمة نسخة Mento)
adb uninstall com.medkingApp.mideo   (الأصل — توقيع مختلف)
adb install builds/mideo/MIDEO_test_signed.apk → Success
```

**التحقق على الهاتف الحقيقي**:
- الإقلاع: `Start proc 7188:com.medkingApp.mideo` → **pid 7188 مستقر** بعد دقائق
- `mResumedActivity: com.medkingApp.mideo/.MainActivity` — التطبيق في المقدمة
- **صفر أسطر** `LicenseClient/pairip` في logcat — الفحص لم يبدأ أصلًا
- لا FATAL ولا حوار حجب أمني ظاهر في السجلات
- لقطة الشاشة عبر adb رجعت 0 بايت (قيود ColorOS — نفس ما حدث في جلسة Mento) —
  التحقق البصري النهائي عبر الشاشة نفسها

## 8. منطق التطبيق — الشرح المطلوب

### 8.1 الهوية والغرض

MIDEO منصة تعليمية (الموقع `newmideo.com`) للجامعات: الطالب يختار
**جامعة → كلية → سنة → مادة → دكتور** ثم يشترك في **كورسات** تحوي
**محاضرات** (فيديو + PDF) و**اختبارات** (quizzes/exams) مع إجابات نموذجية،
ومنظم **مهام** شخصي، ونظام **إشعارات** FCM.

### 8.2 دورة المصادقة (استنتاج قوي من المسارات + السلاسل)

1. تسجيل/دخول برقم الهاتف: `register`/`login` → `send/code` ثم `check/code` (OTP)
2. جهاز يحمل `userToken` (Bearer) مع `accessTokenExpiryTime` — أي توكن منتهي الصلاحية
3. `add/email/to/phone` لربط بريد بالحساب؛ `update/my/profile`, `change/password`
4. حواجز واجهة: "Login First" / "You need to login to view your courses."

### 8.3 خط الفيديو (أهم جزء — منطق مكافحة القرصنة)

- العرض عبر **media_kit (libmpv/ffmpeg)** — وله كشف محاكي خاص
  (`media_kit: Emulator detected.` في سلاسل Dart)
- مصدر الفيديو يُجلب بـ `/api/video/info` لكل محاضرة (`lectureId`)
- السلاسل تكشف خط **تنزيل محلي مشفر**: "Starting download..." →
  **"Encrypting video for security..."** → "Download complete and secured"
  في مجلد `temp_downloads` — عبر **libffmpegkit** (معالجة محلية)
- استخدام مكتبة AES في Dart (`AESMode`) — تشفير الملف المحلي
- PDF: تنزيل عبر flutter_downloader مع **علامة مائية باسم المستخدم الحقيقي**
  ("{displayName} download {filename}"، "Failed to download and watermark PDF")
  وبإذن من الخادم (`allow_download_pdf` — راية لكل كورس)
- حجب الاستنساخ: FLAG_SECURE + كشف تسجيل/ميرور + `store/view/lecture`
  (تتبع مشاهدات المحاضرة للخادم)

**قراءة أمنية**: تشفير الفيديو المحلي بمفتاح داخل التطبيق = عائق ضد النسخ
الطفولي وليس ضد مهاجم يفك التطبيق — المفتاح قابل للاستخراج من libapp.so
(انظر 8.5). الحماية الحقيقية للتوزيع هي حجب الـ URL نفسه من الخادم
(توكن قصير العمر لكل مشغّل) — تُختبر في جلسة الاعتراض.

### 8.4 المكونات الإضافية

- **Sentry** (libsentry) — تقارير أعطال لخادم ثالث إضافي يُراقب في الاعتراض
- **إعلانات**: `AD_ID` + `AdvertisingIdClient` (AdMob)
- **دفع/اشتراكات**: سلاسل `inAppPurchasePayment`, `payment_url`, `Pay Now`,
  `applePayAPIEnabled`, `subscription` — نموذج "اشترك لتفتح الكورس"
- **no_screenshot / flutter_downloader / permission_handler / webview** بِنيات مساعدة

### 8.5 ثوابت عالية العشوائية داخل libapp.so (مثبت وجودها — الوظيفة فرضية)

```
043b4c382ce37aa192a4019e763036f4f5dd4d7ebb938cf935318fdced6bc28286531733c3f03c4fee  (84 hex)
a7f561e038eb1ed560b3d147db782013064c19f27ed27c6780aaf77fb8a547ceb5b4fef422340353  (84 hex)
e8b4011604095303ca3b8099982be09fcb9ae616  (40 hex)
d7c134aa264366862a18302575d1d787b09f075797da89f57ec8c0fc  (56 hex — بجوار /api/public/data)
```
مرشحة مفاتيح AES/أسرار — تُحسم وظيفتها من مطوّر التطبيق أو بسجل الاعتراض.
**إذا كانت مفاتيح تشفير الفيديو فعلاً فهي مكشوفة لأي مهاجم يفك التطبيق** —
تصميم "مفتاح في العميل" لا يصلح سرًا؛ إن أردت حماية تنزيلات حقيقية: مفتاح
لكل مستخدم/لكل ملف يُسلّم من الخادم بعد إثبات الشراء، أو ألغِ التنزيل المحلي كليًا.

## 9. جاهزية اعتراض الترافيك على الجهاز الحقيقي

النسخة المثبتة **جاهزة بالكامل** لاعتراض بلا root:

| مكدس | الحالة |
|---|---|
| كل HTTP عبر مكدس Java (Firebase, FCM, Sentry, تحميل صور…) | يثق شهادات المستخدم (NSC) |
| كل HTTP عبر **Dart** (`newmideo.com/api/**`) | مكدس BoringSSL مرقّع — يقبل أي شهادة |
| media عبر **libmpv مباشرة** (لو بث HLS بنفسه) | **فرضية — قد يفشل**: mpv/ffmpeg يحمل مكدس TLS خاصًا لا يمر بالنظام ولا بترقيعنا. يُحسم في جلسة الاعتراض: إن ظهرت نداءات فيديو مفكوكة فالموضوع منتهٍ، وإلا نضيف `--network-timeout/--tls-verify` لخيارات mpv أو نعتمد أن الفيديو يمر عبر Dart فعلًا |

**خطوات الجلسة (نفس إجراء Mento §7)**:
1. ثبّت شهادة Reqable كشهادة مستخدم على الهاتف
2. فعّل VPN Reqable وافتح التطبيق — سجّل/ادخل بحساب اختباري
3. ركّز على: `newmideo.com/api/**` (توكنات، `video/info`، إجابات الاختبارات)
   + `sentry.io` + `firebaseappcheck` (هل يوجد أصلًا؟ لا دليل عليه في السلاسل — **فرضية** أن هذا الباكند بلا App Check)
4. اختبر: هل يعمل التطبيق من نسخة debug-timbre أمام الخادم؟ (درس Mento)

## 10. النتائج والتوصيات للمالك

| # | النتيجة | التصنيف | الإجراء |
|---|---|---|---|
| 1 | `.env` كامل في الأصول | مثبت | توليد وقت البناء من CI أو obfuscate |
| 2 | ثوابت hex مرشحة مفاتيح داخل libapp.so | مثبت الوجود / فرضية الوظيفة | تأكد من المطوّر؛ إن كانت مفاتيح فيديو فبدّلها لنموذج مفتاح لكل مستخدم من الخادم |
| 3 | PAIRIP يُعطل بسطر (كما Mento) | مثبت | لا تعتمد عليه؛ طبقة الحكم الحقيقية هي الخادم |
| 4 | الحمايات الذاتية الجانبية كلها Java قابلة للتعديل المباشر | مثبت | ارقِّها: انقل القرار النهائي إلى الخادم (توقيع التطبيق يُتحقق عن بُعد عبر Play Integrity) |
| 5 | لا أثر لـ App Check في سلاسل Dart (عكس Mento) | فرضية | اختبر في الاعتراض ثم فرض إنفورس على `send/code`/`check/code` تحديدًا (استنزاف SMS) |
| 5ب | **MIDEO يستخدم Firestore** (اكتُشف من الاعتراض الحي — §14) | مثبت | راجع قواعد Firestore الأمنية: قراءة/كتابة بلا App Check أو بمصادقة ضعيفة = فتحة مباشرة؛ النسخة المعدلة تعمل والاعتراض حي — اختبر قراءة مجموعة بلا توكن |
| 6 | EmulatorChecker يشمل محاكيات الألعاب — قوي لكن Java | مثبت | نفس البند 4 |
| 7 | `store/view/lecture` يكشف تتبع مشاهدات — جيد | مثبت | أكمل: ربط كل تشغيل فيديو بتوكن قصير العمر لكل جلسة |

## 11. الملفات

| الملف | الوصف |
|---|---|
| `builds/mideo/MIDEO_test_signed.apk` | **النسخة المعدلة الفعالة** — محلية فقط، تُحذف بعد الانتهاء |
| `work/mideo/mideo_decoded/` | شجرة smali المفكوكة (بكل التعديلات + `.orig` للأصل) |
| `work/mideo/patch_mideo_devwatcher.py` | تعطيل مراقب Developer Mode (3 قراءات → 0) |
| `work/mideo/patch_mideo_flutter_tls.py` | ترقيع TLS بمطابقة قناعية عبر نسخة artifacts |
| `work/flutter_engine/artifact_libflutter_4c52.so` | النسخة الرمزية الصحيحة (من artifacts.zip) |
| `work/flutter_engine/patch_evidence_mideo_arm64.json` | سجل أدلة الترقيع (الإزاحة، القناع، البصمات) |
| `work/mideo/mideo_libapp_strings.txt` | كل سلاسل libapp.so (22,315) للاستكشاف |
| `work/mideo/_tmp_extract_strings.py` | مستخرج سلاسل smali (مؤقت) |

## 12. المعلّق (محدّث بعد الجلسة الحية)

1. ✅ **جولة Reqable** — تمت (§14): فك TLS مؤكد للمالك على `video/info` و`get/lecture`
2. **توثيق حمولات الجلسة**: فتح تدفقات `video/info` و`get/lecture` في Reqable
   واستخراج شكل الاستجابة (روابط الفيديو — هل هي موقعة/قصيرة العمر؟) ثم
   ملاحظة سلوك libmpv عند تشغيل محاضرة فعلًا: هل تظهر اتصالات الوسائط في
   Reqable مفكوكة أم فاشلة TLS (يعني mpv يشترّك بنفسه — §الفرضية السابقة)
3. **تحديث أداة 05**: استخدام artifacts.zip بدل symbols.zip + تطابق قناعي —
   (المنهجية الجاهزة في `work/mideo/patch_mideo_flutter_tls.py`)
4. حسم وظيفة ثوابت hex (مع المطوّر أو من حمولات الاعتراض الآن المتاحة)
5. إعادة تثبيت MIDEO الأصلي من مصدره بعد انتهاء الاختبار (النسخة المعدلة
   حاليًا على الهاتف)

## 14. الجلسة الحية — فك TLS لجلست Dart مثبت عمليًا (2026-10-02)

> التحقق النهائي الذي يقفل سؤال الاعتراض: **النسخة المرقّعة اعترِضت بنجاح
> على الهاتف الحقيقي** — المالك أكّد رؤية `https://newmideo.com/api/video/info`
> و`https://newmideo.com/api/get/lecture` **مفكوكتيَن** في Reqable —
> أي أن ترقيع BoringSSL يعمل بدقة، ومكدس Dart (بما فيه نداءات الفيديو
> والمحاضرات) مكشوف بالكامل.

### 14.1 ما أثبتته الجلسة (بالأدلة)

| النتيجة | التصنيف | الدليل |
|---|---|---|
| **Dart يتجاهل بروكسي النظام تمامًا** | **مثبت** | ضبطنا بروكسي Wi-Fi يدويًا (127.0.0.1:8080 + adb reverse إلى mitmdump) — سجل mitmproxy نما لـ 1166 سطرًا بترافيك كل تطبيقات الجهاز (224 فشل TLS طبيعي) **وصفر تدفق من MIDEO**. Dart `HttpClient` لا يقرأ إعدادات البروكسي أصلًا |
| **الاعتراض الشفاف عبر VPN هو الطريق الوحيد بلا root** | مثبت | Reqable VPN (tun0 بقناع 0.0.0.0/0) يلتقط Dart الذي لا يتعاون — فك `video/info` و`get/lecture` تم عبره فقط |
| **نطاق Reqable الافتراضي مقيد بتطبيق واحد** | مثبت | VPN كان يعمل وTraffic(0) — السبب: فلتر **Application (1) = TebVerse** من جلسة سابقة. إضافة `com.medkingApp.mideo` للفلتر ← التدفقات ظهرت فورًا (**درس للـ playbook: حدّث فلتر Application مع كل هدف جديد**) |
| **MIDEO يستخدم Firestore** | **مثبت** | `CONNECT firestore.googleapis.com` ظهر من MIDEO نفسه بعد الفلترة — **اكتشاف جديد**: يوجد عنصر Firebase realtime بجانب REST API، راجع قواعد Firestore وApp Check عليها (§10) |
| **FLAG_SECURE يعمل فعليًا** | **مثبت** | `adb screencap` يرجع **0 بايت** حين يكون MIDEO في المقدمة فقط (يعمل طبيعيًا على أي شاشة أخرى) — حماية لقطات الشاشة حية |
| أول محاولة أعطت "Connection has been shut down" | مثبت + السبب | لم تكن رفض TLS من التطبيق — بروكسي Wi-Fi القديم كان يلوث المسار داخل الـ VPN؛ إزالته من الواجهة («الخادم الوكيل → لا شيء») حلّ المشكلة |

### 14.2 وصفة الاعتراض النهائية لـ MIDEO (قابلة لإعادة الاستخدام)

1. النسخة المرقّعة مثبتة (`builds/mideo/MIDEO_test_signed.apk` — Dart يقبل أي شهادة + NSC للمكدسات الأخرى)
2. شهادة Reqable مثبتة كشهادة مستخدم (من جلسة Mento — ما زالت موجودة)
3. Reqable → قائمة ⋮ → **Application** → أضف `com.medkingApp.mideo` (احذف الهدف القديم أو أبقِه)
4. اضغط زر التسجيل (VPN يشتغل) ثم افتح MIDEO
5. **بلا أي ضبط بروكسي على الشبكة** — الـ VPN شفاف ويلتقط Dart وJava معًا
6. لقطات الشاشة من adb لن تعمل على شاشة MIDEO (FLAG_SECURE) — استخدم قائمة Reqable نفسها للتوثيق

### 14.3 لقطات الجلسة (أدلة بصرية في `work/mideo/`)

`mideo_live_1..11.png` (ضبط البروكسي عبر الواجهة + إثبات الشاشة السوداء)،
`req14..19.png` (قائمة Application، ظهور تدفق MIDEO الأول `firestore`،
رسالة التشويش قبل إزالة البروكسي).

## 15. التنظيف (عند الانتهاء)

- ✅ **منفذ**: mitmdump أُوقف على الحاسوب، `adb reverse` أُزيل، بروكسي Wi-Fi
  أعيد إلى «لا شيء»
- ⏳ **على المالك عند الانتهاء من الاستكشاف**: إيقاف تسجيل Reqable، حذف
  `MIDEO_test_signed.apk` من القرص وتثبيت الأصل من مصدره على الهاتف،
  وحذف ملفات الالتقاط (تحتوي توكنات جلسة المالك)
