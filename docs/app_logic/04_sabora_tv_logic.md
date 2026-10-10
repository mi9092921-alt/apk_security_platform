# Sabora TV v63 — المنطق الكامل للتطبيق (هندسة عكسية موثقة)

> **السياق**: توثيق شامل لمنطق `Sabora TV` (package: `com.plebits.saboratv`) — أصعب
> تطبيق في حملة الاختبار (5 حزم حماية + pinning + مخزن CA خاص). الاختبار مصرّح به
> لملك التطبيق. أُنجز هذا التوثيق من التحليل الساكن للنسخة الأصلية.
>
> **قاعدة الأدلة**: كل نتيجة مصنفة:
> - **مثبت** = مشاهدة حرفية في ملف/سطر (المصدر مذكور).
> - **استنتاج** = مرجّح بمسار كود واضح.
> - **فرضية** = احتمال غير مختبر.
>
> **اختصارات المصادر** (تفصيلها في §12):
> - `MAN` = `work/_archive/2026-10-campaign/decoded_trees/sabora_decoded/AndroidManifest.xml`
> - `STR` = `work/sabora_tv/sabora_libapp_strings.txt` (سلاسل `libapp.so` — Dart AOT، 22,853 سطر)
> - `SMALI` = شجرة `sabora_decoded/smali*` (الشجرة المؤرشفة تحتوي الترقيعات؛ المنطق الأصلي موثق أيضًا داخل سكربتات الترقيع `patch_sabora*.py`)
> - `NSC` = `sabora_decoded/res/xml/network_security_config.xml.orig`
> - `ASSETS` = `sabora_decoded/assets/flutter_assets/`
> - `SH` = `work/Sabora_TV_v63/secret_hunt/secret_hunt_summary.md`

---

## 1. بطاقة الهوية (مثبت)

| البند | القيمة | الدليل |
|---|---|---|
| Package | `com.plebits.saboratv` | MAN سطر 2 |
| الإصدار | **versionName 6.3.0** (≈ "v63") / **versionCode 75** | `apktool.yml` (sdkInfo/versionInfo) |
| minSdk / targetSdk / compileSdk | **24 / 36 (Android 16) / 36** | `apktool.yml` + MAN سطر 2 |
| البنية | **arm64-v8a فقط** | `lib/arm64-v8a/` (لا مجلدات أخرى) |
| الحجم | 62,634,833 بايت (62.6MB)، SHA-256 `68fef1deb9a0b716…` | SH §رأس |
| الإطار | **Flutter (Dart AOT)** — `libapp.so` 11,535,248 بايت + `libflutter.so` 11,580,816 بايت | `lib/arm64-v8a/` |
| محرك Flutter | rev `a10d8ac38de835021c8d2f920dbf50a920ccc030` | تقرير `05_sabora_tv_test_report.md` §5 (بصمة مهداة الترقيع) |
| المطوّر | **Plebits** — `facebook.com/plebits`، "Made with 💙 by Plebits" | STR 5167، ASSETS `translate/en.json` |
| تسريب معلومات بناء | `file:///D:/DEV/Github/sabora_tv/.dart_tool/flutter_build/dart_plugin_registrant.dart` (مسار آلة التطوير داخل السلاسل) | STR 11301 |
| لغات الواجهة | **عربي + إنجليزي** (`assets/translate/ar.json` + `en.json` — 294 مفتاحًا لكل منهما)؛ نصوص libapp نفسها إنجليزية بالكامل (صفر سلاسل عربية حقيقية في AOT) | ASSETS `translate/` + فحص بايتات UTF-8 العربية في libapp.so |

### 1.1 مكتبات native (كلها موجودة، مثبت)

| المكتبة | الحجم | الدور |
|---|---|---|
| `libapp.so` | 11.5MB | منطق Dart بالكامل (AOT) |
| `libflutter.so` (+`.orig` الأصلي محفوظ) | 11.6MB | محرك Flutter — يضم BoringSSL (TLS مستقل عن النظام) |
| `libts.so` | **7.3MB** | Talsec freeRASP native — مضمّن **libcurl** كاملًا لمسح منافذ Frida |
| `libapp_fortress_native.so` | 14KB | Fortress JNI — 6 دوال كشف (proxy/vpn/root/emulator/hook/debugger) |
| `libsentry.so` + `libsentry-android.so` | 0.78MB | Sentry NDK/Java (أعطال + جلسات Replay) |
| `libjniPdfium.so`, `libmodpdfium.so` (4.8MB), `libmodft2.so`, `libmodpng.so` | ~5.6MB | **عارض PDF أصلي** (pdfium) للمرفقات/المحتوى التعليمي |
| `libdartjni.so`, `libc++_shared.so`, `libdatastore_shared_counter.so` | — | بنية JetBrains/dartjni + androidx |

---

## 2. الـ Manifest بالتفصيل (مثبت — MAN)

### 2.1 الأذونات (48 سطر uses-permission) ودورها

| المجموعة | الأذونات | الدور |
|---|---|---|
| شبكة | `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE` | الاتصال بالباكند وفحص الشبكة |
| تشغيل فيديو | `WAKE_LOCK`, `FOREGROUND_SERVICE`, **`FOREGROUND_SERVICE_MEDIA_PLAYBACK`** | تشغيل مستمر — `BetterPlayerForegroundService` (mediaPlayback) MAN 293 |
| تخزين | `READ/WRITE_EXTERNAL_STORAGE` (write حتى SDK 28), `requestLegacyExternalStorage=true` | الفيديوهات المحلية المشفرة |
| شاشة/تسجيل | **`DETECT_SCREEN_CAPTURE`**, **`DETECT_SCREEN_RECORDING`** | كشف التقاط/تسجيل الشاشة (API 34+) — جزء منظومة حماية المحتوى |
| إشعارات | `POST_NOTIFICATIONS`, `C2D_MESSAGE` (signature), `c2dm.permission.RECEIVE`, VIBRATE + 14 إذن شارات (badges) لصنّاع الواجهات | FCM + OneSignal |
| كاميرا/صوت | `CAMERA`, `RECORD_AUDIO`, `MODIFY_AUDIO_SETTINGS` | تغيير الصورة الشخصية + التسجيل الصوتي؟ (cam/image_picker) |
| موقع | `ACCESS_COARSE/FINE_LOCATION` + خدمتان foreground من نوع location (geolocator + location) | خدمات الموقع (من plugins — غير أساسية للمنطق) |
| إعلانات | `AD_ID`, `ACCESS_ADSERVICES_*` ×3 | AdMob |
| ترخيص PAIRIP | **`com.android.vending.CHECK_LICENSE`** | فحص الرخصة من Play |
| بيومتري | `USE_BIOMETRIC`, `USE_FINGERPRINT`, `READ_GSERVICES` | حزمة local_auth (موجودة في plugins) |
| أخرى | `BLUETOOTH`, `USB_PERMISSION` + `uses-feature usb.host`, `ACCESS_MOCK_LOCATION` (كشف mock location), `READ_PRIVILEGED_PHONE_STATE` | كشف أدوات/بيئة |

### 2.2 سمات `<application>` (مثبت)

`android:name="com.pairip.application.Application"` (PAIRIP هو نقطة الدخول) · `networkSecurityConfig=@xml/network_security_config` · `usesCleartextTraffic=false` · `allowBackup=false` · `fullBackupContent=false` · `allowAudioPlaybackCapture=false` (منع التقاط صوت التطبيق!) · `debuggable=false` · `extractNativeLibs=false`.

### 2.3 المفاتيح المدمجة في Manifest (مثبت)

| المفتاح | القيمة | التصنيف |
|---|---|---|
| `decryption_api_key` | `/6ADFidAgnlZEtNUNhuXr2dwZC2e7wHYJNG8HsSa2ss=` (base64 = 32 بايت = **AES-256**) — تُستخدم من PAIRIP LicenseCheck لفك ردود الترخيص | سر مدمج بالعميل — قابل للاستخراج بالتعريف (انظر §9) |
| `verification_key` | `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEFvF4Vc4X3NsLw4aEcRfsdKmjKRcKHhxaSF9dAKZnmA8CkOa3/pcYBrt+swjSr620jZ66qO/UtFW1cvjgrcEc6A==` — **مفتاح EC P-256 عام** (SPKI) للتحقق من تواقيع ردود الترخيص | **public-by-design** (مفتاح عام) |
| `com.google.android.gms.ads.APPLICATION_ID` | `ca-app-pub-1785276278412771~9616283958` | public-by-design |

### 2.4 قائمة `<queries>` — 142 إدخالًا (~136 فريدًا، بعضها مكرر) (مثبت)

التطبيق يفحص وجود هذه الحزم (Package Visibility — targetSdk 30+ يفرض الإعلان). التصنيف الوظيفي:

| الفئة | أمثلة (من MAN 17–157) |
|---|---|
| التقاط HTTP/بروكسي | `com.guoshi.httpcanary(.premium)`, `com.reqable.android`, `tech.httptoolkit.android.v1`, `com.minhui.networkcapture`, `app.greyshirts.sslcapture`, `com.drony`, `org.proxydroid`, `com.evozi.injector`, `com.scheler.superproxy`, `mobI.acpm.sslunpinning/proxyon/inspeckage` |
| VPN | `de.blinkt.openvpn`, `net.openvpn.openvpn`, `free.vpn.unblock.proxy.turbovpn`, `hotspotshield.android.vpn`, `org.torproject.android`, `com.frostnerd.smokescreen`, `com.surfshark.free.proxy.trust.dns`, `com.cloudflare.onedotonedotonedotone` |
| الجذر/الإخفاء | `com.topjohnwu.magisk`, `eu.chainfire.supersu`, `me.weishu.kernelsu`, `com.devadvance.rootcloak(2)`, `com.sudocode.sudohide`, `com.tsng.hidemyapplist`, `cat.dcat.roothide`, `sdw.hide.root` |
| Xposed/LSPosed | `de.robv.android.xposed.installer`, `org.lsposed.manager`, `org.meowcat.edxposed.manager`, `io.github.lsposed.disableflagsecure`, `tw.fatminmin.xposed.minminhide`, `com.flarejune.xposedblacklist`, `com.sll.luahook` |
| تعطيل FLAG_SECURE | `com.lanyus.blocksecureflag`, `com.varuns2002.disable_flag_secure`, `fi.veetipaananen.android.disableflagsecure(2)`, `io.github.lsposed.disableflagsecure` |
| مرايا الشاشة/الصب | ~25 حزمة (`com.apowersoft.mirror`, `com.soomapps.screenmirroring`, `tv.screen.cast.mirror`, `com.ionitech.airscreen`, `info.dvkr.screenstream`, `com.mobzapp.screenstream`, …) — كشف إعادة بث المحتوى لشاشة أخرى |
| شهادات SSL أدوات | `cz.trilobite.android.app.certmon`, `com.evbadroid.ceromon`, `newtoolsworks.william.revssl`, `de.feuerbergsoftware.ssl_checker`, `net.jolivier.cert.Importer`, `ssl.vpn.bypasser` |
| محاكيات | `com.bignox.appcenter`, `com.vphone.launcher/googlesign/helper` (Vphone), `com.microvirt.launcher2/memuime/…` (MEmu), `com.pspace.vandroid` |
| أدوات هندسة/فحص | `bin.mt.plus` (MT Manager), `ru.leymoy.java2smali`, `com.gmail.heagoo.apkeditor.parser`, `com.applisto.appcloner`, `io.virtualapp.vxposed`, `com.willme.topactivity`, `com.unitglo.currentactivity`, `com.android1500.androidfaker`, `vegabobo.dsusideloader`, `com.emanuelef.remote_capture` (PCAPdroid) |
| استعلامات intent | `VIEW` عام + `VIEW https BROWSABLE` + `CustomTabsService` + `INSERT (calendar)` + `VIEW/SENDTO sms` + `DIAL tel:` + `MAIN/LAUNCHER` + مزودات HMA + `mmrl.dev` + huawei |

> **الدلالة**: هذه القائمة مستنسخة في Dart أيضًا (انظر §7.9) — فحص مزدوج (Java عبر PackageManager + Dart عبر `g123k/device_apps`).

### 2.5 المكونات المصدَّرة (exported) (مثبت)

- **`MainActivity`** (exported=true): LAUNCHER + deep links **autoVerify** على `https://saboratv.com` و`https://app.saboratv.com` (flutter_deeplinking_enabled=false — الروابط تُعالج يدويًا عبر channel وليس Navigator) + فلتر `NOTIFICATION_CLICK`.
- OneSignal: `FCMBroadcastReceiver` (priority 999), `NotificationDismissReceiver`, `BootUpReceiver`, `UpgradeReceiver`, `NotificationOpenedActivity(+HMS)`.
- FCM: `FirebaseInstanceIdReceiver` (c2dm RECEIVE), `FirebaseMessagingService`.
- androidx: `SystemJobService` (BIND_JOB_SERVICE), `DiagnosticsReceiver`/`ProfileInstallReceiver` (DUMP).
- غير مصدرة: كل البقية (AdMob/WebView/Geolocator/PiracyChecker `LicenseActivity`/PAIRIP `LicenseActivity`).

---

## 3. خريطة الباكند الكاملة (مثبت — من سلاسل libapp.so)

### 3.1 المضيفون

| المضيف | الدور | الدليل |
|---|---|---|
| `https://v630g.saboratv.com` | **الباكند الأساسي — كل مسارات `/api/*`** | STR 11174 |
| `https://app.saboratv.com/api/version?data=` | بوابة الإصدار (فحص تحديث/صيانة) | STR 19693 |
| `cdn.saboratv.com` + `cdn2.saboratv.com` | محتوى (فيديو/صور) | STR 5629, 10596 |
| `vz-8ee2837d-c66.b-cdn.net` | **Bunny CDN** (فيديو) | NSC 4 + STR 3039 |
| `playintegrity.googleapis.com` | Play Integrity | SH جدول endpoints |
| `o4504005164662784.ingest.sentry.io` | Sentry أعطال | STR 8190 |
| `player.vimeo.com`, `api.vimeo.com`, `www.youtube.com/youtubei/v1/player` | مشغلات فيديو خارجية | STR 14371, 8131, 8534 |

### 3.2 كل مسارات API (41 مسارًا — المجموع الكامل المُستخرج)

> الأسلوب: كل استدعاء يمر أحد نمطين: `?auth_token=` (التوكن **في الـ URL**) أو
> `?data=` (حمولة مغلّفة في معامل واحد — استنتاج: JSON مُرمّز). المصدر: STR (أرقام الأسطر).

**المصادقة والحساب**

| المسار | الوظيفة | سطر STR |
|---|---|---|
| `/api/login?phone=yes&email=` | تسجيل الدخول (هاتف/إيميل) — يليه `&password=` (STR 2803) و`&verifyDeviceId=` (STR 6887) و`&verification_code=` (STR 4147) | 2042 |
| `/api/refresh_token` | تجديد التوكن (مع `refresh_token` STR 20494 و`Bearer ` STR 6043) | 17640 |
| `/api/userdata?auth_token=` | جلب بيانات المستخدم | 20235 |
| `/api/user_logged?data=` | بلاغ "المستخدم سجّل دخول" + فحص صلاحية الجلسة (بعد الفحص الأمني — FAKE_STAMP_ON_LOGGED_USER STR 18627) | 12501 |
| `/api/update_userdata` | تحديث الملف الشخصي | 2046 |
| `/api/update_password` | تغيير كلمة المرور (`new_password`/`newPassword`/`confirm_password`) | 17956 |
| `/api/upload_user_image` | صورة الحساب | 18293 |
| `/api/updateParentPhone?data=` | تحديث/توثيق رقم ولي الأمر | 1281 |
| `/api/request_delete` | طلب حذف الحساب وكل البيانات | 8333 |

**المحتوى التعليمي**

| المسار | الوظيفة | سطر STR |
|---|---|---|
| `/api/home_page/` | الصفحة الرئيسية (أقسام + أحدث الكورسات) | 14878 |
| `/api/fetch_courses_mobile?auth_token=` | قائمة الكورسات | 21087 |
| `/api/course_details_by_id?auth_token=` / `?course_id=` | تفاصيل كورس (نسختان) | 17373 / 20722 |
| `/api/sections?auth_token=` | أقسام الكورس (فصول/دروس) | 3405 |
| `/api/category_children/` | فروع التصنيفات | 1311 |
| `/api/category_wise_course?category_id=` | كورسات تصنيف | 21333 |
| `/api/fetch_academic_levels` | المراحل الدراسية | 17155 |
| `/api/filter_course?selected_category=…&selected_price=…&selected_level=…&selected_language=…&selected_rating=…` | فلترة (5 معايير) | 890, 5969 |
| `/api/courses_by_search_string?search_string=` | بحث | 7894 |
| `/api/enroll_to_free_course/` | التسجيل في كورس مجاني | 5268 |
| `/api/enroll_to_paid_course?course_id=` | التسجيل في كورس مدفوع | 4393 |
| `/api/subscribeToTeacherByCode?data=` | الاشتراك في معلم بكوده | 13153 |

**المشاهدة والفيديو**

| المسار | الوظيفة | سطر STR |
|---|---|---|
| `/api/watch_video?data=` | جلب رابط/صلاحية مشاهدة درس | 16432 |
| `/api/check_video_requirements?data=` | فحص متطلبات المشاهدة قبل التشغيل | 20674 |
| `/api/start_watching?course_id=` | بدء جلسة مشاهدة | 16678 |
| `/api/save_course_progress?auth_token=` | حفظ نقطة الاستئناف | 16744 |
| `/api/send_watch_logs?course_id=` | **إرسال سجلات مشاهدة** (تتبع كامل للسلوك) | 9035 |
| `/api/getVideoAvailableResolutions` | الدقات المتاحة | 15158 |
| `/api/get_vimeo_hls` | ملف HLS من Vimeo | 9844 |

**الاختبارات والتفاعل**

| المسار | الوظيفة | سطر STR |
|---|---|---|
| `/api/fetchQuiz?data=$` | جلب اختبار | 5028 |
| `/api/submitQuiz?data=` | تسليم الإجابات (محاولة واحدة — "You have already taken this test, and you can only take it once") | 20384 |
| `/api/saveQuizProgress?data=` | حفظ تقدم الاختبار | 1980 |
| `/api/send_course_discussion_message/` + `/api/course_discussion/` | منتدى النقاش أسفل الدرس | 2222 / 13207 |
| `/api/toggle_wishlist_items?auth_token=` + `/api/my_wishlist?auth_token=` | المفضلة | 7412 / 14418 |

**المدفوعات والأمان**

| المسار | الوظيفة | سطر STR |
|---|---|---|
| `/api/createPayment?data=` | إنشاء عملية دفع (يُفتح `/payment_webview` ثم `&coupon_code=` STR 19481) | 15996 |
| **`/api/securityCheck(`** | **نقطة بلاغ الحالة الأمنية للسيرفر** (السلسلة حرفيًا بهذا الشكل بما فيها `(` — لعلها تُدمج مع بناء استعلام لاحق) | 4159 |
| **`/api/app_security_settings`** | **إعدادات أمنية عن بُعد** (عتبات الحجب قابلة للتبديل من الخادم) | 2256 |

> إجمالي: **41 مسار API** في libapp.so + نقاط خارجية (Play Integrity, Sentry, Vimeo/YouTube APIs).

### 3.3 خصائص بروتوكول الاتصال

- **التوكن في الـ URL**: `?auth_token=` في 6 مسارات (مثبت) — يظهر في سجلات الخوادم/البروكسي/CDN.
- **`Bearer`/`Authorization`** موجودة أيضًا (STR 6043, 12727, 18036) — مزج: بعض النداءات هيدرات وبعضها URL (استنتاج: أنماط كتابة مختلفة بين المطوّرين).
- **`?data=`** = تغليف الحمولة في معامل واحد (مثبت وجود النمط، تركيبه الداخلي استنتاج — JSON).
- `&verifyDeviceId=` في login (STR 6887) → **ربط الحساب بالجهاز** من طرف السيرفر؛ الرسائل: "There is another account registered on this phone. You cannot register more than one account." و"You are trying to open your account from a new device. Please contact support." (ASSETS `translate/`).
- `SaboraTV_ID_` (STR 15409) — بادئة مُعرّف جهاز/إشعارات (استنتاج).
- User-Agent/هيدرات تُضبط من Dart (`user-agent`, `Accept-Language`, `User-Agent` STR 11183, 1408, 15460).

---

## 4. تدفق المصادقة الكامل (مثبت/استنتاج)

```
[سجّل الدخول] /signup → إنشاء حساب (اسم/مرحلة دراسية/إيميل/هاتف مصري 10 أرقام/كلمة مرور/رقم ولي أمر)
        │  "Invalid Egyptian phone number" / "Phone number must consist of 10 digits" (translate)
        ▼
[تفعيل]  /verify_email (كود للإيميل) ←→ /verify_phone (كود للهاتف)
        │  /login/verify_email_address/ · /login/verify_phone_number/
        │  /login/resend_verification_code/ · /login/resend_phone_verification_code/ (STR 10922, 8558)
        ▼
[دخول]  /api/login?phone=yes&email=…&password=…&verifyDeviceId=…
        │  حالات السيرفر (من ترجمات الأخطاء): "Incorrect email or password" ·
        │  "Your account has been disabled" · "scheduled for deletion" ·
        │  "another account registered on this phone" · "new device — contact support" ·
        │  "email_phone_used" · "account not activated"
        ▼
[فحص أمني] "Checking your phone status" → EngineSecurityCheckModel → /api/securityCheck
        │  + /api/app_security_settings (قراءة عتبات) + Play Integrity (nonce)
        │  فشل ⇒ شاشة "You have been blocked!" + "Operation Code:" + "send to support"
        ▼
[جلسة]  /api/userdata?auth_token= · /api/user_logged?data=
        │  التوكن + refresh_token يُخزنان آمنًا (flutter_secure_storage — §6)
        │  /api/refresh_token للتجديد
        ▼
[استخدام] مشاهدة/اختبارات/نقاش/مفضلة — وكل درس عبر watch_video → start_watching → send_watch_logs
```

- **استعادة كلمة المرور**: `/login/forgot_password/frontend` (STR 16507) + `/edit-password` + "Please receive the new password on your email" + `password_reset_step1..3` (translate) → السيرفر يرسل كلمة مرور جديدة بالإيميل (لا OTP هنا — مثبت من النصوص).
- **تسجيل الخروج**: "Sign out" + `logout` (STR 8693, 1830) + شاشة خروج `assets/svg/walking_outside.svg` (STR 19211).
- **حذف الحساب**: `/api/request_delete` — "Request to delete account and all data" + رسالة إلغاء الطلب عبر الدعم.

---

## 5. ما هو Sabora TV؟ — نموذج العمل (مثبت)

**منصة تعليمية مصرية (كورسات/مراحل دراسية) بالاشتراك عبر معلمين، للأجهزة المحمولة، مع حماية محتوى صارمة.**

من ملف الترجمات `assets/translate/ar.json` (294 مفتاحًا — read كاملًا):

| العنصر | الدليل (نص حرفي من الترجمات) |
|---|---|
| طالب/ولي أمر | "The guardians phone number is invalid. It must not be the same as the students number…" + `guardian_verification`: "For the safety of our students, It is necessary to verify the guardian's phone number to allow the guardian to track the student's progress. We will contact the guardian, and if the phone number is incorrect, **the account will be permanently deleted**!" |
| معلمون بكود | "Enter the teacher code" · "You can get the teacher's code by contacting him!" · "There is no teacher with this code." · "You are already subscribed to this teacher." |
| مراحل/تصنيفات | "Classification by stage:" · `fetch_academic_levels` · `branches` · `categories_count` |
| كورسات | "What you will learn" · "Requirements" · "Course content" · "Number of lessons" · "Course presenter" · `chapter`/`section`/`Lessons`/`Discussion`/`Attachment` |
| اختبارات | "Free Quiz is loading" · "This quiz has not started yet, please wait until the start time." · "You have already taken this test, and you can only take it once." · "Time is up, answers are being sent" · "Correct answers are highlighted in green." |
| مدفوعات مصر | "You can enroll into this course by using all Egyptian payment methods" · "Available methods" · `coupon` كامل ("Invalid coupon", "The coupon is expired", "The coupon value is lower than the course price") · شاشات lottie نجاح/فشل |
| حفظ محلي مشفر | "Video decryption key is missing, please re-download the video." · "You have to stay in the app during offline video playback" · "Video downloaded successfully" |
| باركود | "My barcode" · "The barcode has been saved on your phone!" — هوية الطالب (حضور/تحقق — استنتاج) |
| منع تعدد الحسابات | "There is another account registered on this phone. You cannot register more than one account." |
| صيانة/تحديث | "App is being updated" · "The app is being maintained. Please try again later." |
| هوية بصرية | `assets/images/logo.png`, `sabora_cover.jpg`, `splash.jpg`, `ban.gif`, لوتي `blocked.json`, `payment*.json` |

### 5.1 الشاشات/المسارات (24 مسارًا مسمى — مثبت من STR)

`/splashScreen`, `/signup`, `/verify_email`, `/verify_phone`, `/courses`, `/sub_categories`, `/course-details`, `/my-courses`, `/my-course-details`, `/result`, `/payment_webview`, `/success_payment_screen`, `/fail_payment_screen`, `/edit-profile`, `/edit-password`, `/updateParentPhoneScreen`, `/webview`, `/webview-iframe`, `/player`, `/forgot`, `/config` + مسارات login الفرعية (`/login/register`, `/login/forgot_password/frontend`, `/login/verify_email_address/`, `/login/verify_phone_number/`, `/login/resend_*`) + تبويبات سفلية: **browse / Favorites / My courses / Settings** (translate).

### 5.2 تشغيل الفيديو (مثبت)

- **Better Player Plus** (`uz.shs.better_player_plus` — MAN 293 + `better_player_channel` STR 8493/8954) — HLS/MP4 داخلي، اختيار دقة ("Select Video Resolution" STR 7112)، سرعة تشغيل ("Playback Speed")، `wakelock_plus`، foreground service.
- **Vimeo**: `player.vimeo.com/video/` + `api.vimeo.com/videos/` + `/api/get_vimeo_hls` + علم `FAKE_STAMP_ON_VIMEO_HLS`.
- **YouTube**: مكتبة `YoutubeExplode` (نداء `youtubei/v1/player?key=AIzaSyB-63vPrdThhKuerbB2N_l7Kwwcxj6yUAc` STR 8534 — **مفتاح YouTube العام المعروف** public-by-design) + iframe API.
- **مشغل iframe مُستضاف على الباكند**: مسار ويب `/home/win_iframe_player?data=` (STR 6467) يفتح داخل `webview-iframe`/`inappwebview` — الصفحة نفسها على السيرفر (صعب العبث بها محليًا).
- **فيدو محلي مشفر** (انظر §5.3).
- حماية المشاهدة: `wakelock`، "You have to stay in the app during offline video playback" (منع الخلفية)، منع التقاط الشاشة (§7.11).

### 5.3 الفيديو المحلي المشفر (مثبت)

- تنزيل عبر `flutter_downloader` (`vn.hunghd/downloader` STR 1042, 1393).
- الملفات: `/video.mp4` (أصلي مؤقت) → `/video.dat` (مخزن مشفر) في `/storage/emulated/0/storage/secure/` (STR 4575, 1920, 17915).
- تشفير عبر قناة **`file_encrypter`**: `FileEncrypterApi.encrypt` (STR 1897) و`.decrypt` (STR 17196) + حقل `ENCRYPTED_SIZE` (STR 8498, 14739).
- مفتاح الفك يُجلب مع الدرس — رسالة "Video decryption key is missing, please re-download the video." → **مفتاح التشفير يأتي من الباكند لكل فيديو** (استنتاج قوي: بدون توكن/جلسة صالحة لا يوجد فك).

### 5.4 الإشعارات

- **FCM** (`FirebaseMessagingService` MAN 395) + **OneSignal** (receivers/services MAN 302–331) + **HMS** (`HmsMessageServiceOneSignal` MAN 308).
- معرّف OneSignal مُرجّح: `cf2f44b9-5ee3-406d-b474-553307878d3d` (UUID وحيد في STR 19607 — نمط App ID؛ فرضية مؤكدة الشكل).
- أحداث OneSignal في Dart: `OneSignal#pushSubscriptionId/Token/OptedIn`, `#onPushSubscriptionChange` (STR 13439–20621).

### 5.5 المدفوعات

1. زر "Pay Online" → `/api/createPayment?data=` → فتح **`/payment_webview`** (in-app browser) على بوابة الدفع المصرية → رجوع لـ `/success_payment_screen` أو `/fail_payment_screen` (+ لوتي).
2. بديل: **كوبونات** → `/api/enroll_to_paid_course?course_id=` مع `&coupon_code=` (STR 19481).
3. لا يوجد Google Play Billing فعلي: الاستعلام الوحيد `com.android.vending.billing.InAppBillingService.BINN` (STR 5155) داخل قائمة `<queries>` (فحص أدوات، ليس شراء). **الدفع خارج Play** — كل المدفوعات عبر بوابة الويب (مثبت من غياب أي استدعاء billing).

---

## 6. التخزين المحلي (مثبت)

| المخزن | القناة/الدليل | ما يُخزن |
|---|---|---|
| **flutter_secure_storage** | `plugins.it_nomads.com/flutter_secure_storage` (STR 11095) + `flutter_secure_storage_service` (STR 20957) + `encryptedSharedPreferences` (STR 13154) | `userToken`, `authToken`, `userData`, `refresh_token` (STR 2394, 7462, 20709, 20494) — مفاتيح الجلسة |
| shared_preferences | `plugins.flutter.io/shared_preferences` + pigeon `SharedPreferencesApi.getAll` (STR 19582, 5091) | إعدادات (`preference`, dark mode, لغة) |
| ملفات خارجية | `/storage/emulated/0/storage/secure/` (STR 17915) | الفيديوهات `.dat` المشفرة + `/video.dat`/`/video.mp4` |
| WebView | `LOCAL_STORAGE`, `SESSION_STORAGE`, `domStorageEnabled` (STR 8744, 16704) | حالة مشغل iframe |
| من AdMob/OneSignal/FCM | مخازن SDK القياسية | توكن إشعارات |

---

## 7. منظومة الحماية (الأهم — كل حزمة: كيف تعمل وأين تُستدعى)

> **بنية عامة** (مثبت): Dart يجمع النتائج في `EngineSecurityCheckModel` → يبعتها
> إلى `/api/securityCheck` → يستقبل `/api/app_security_settings` (عتبات عن بُعد)
> → عند الفشل: شاشة حجب + كود عملية يُرسل للدعم.

### 7.1 PAIRIP LicenseCheck (Google Play Integrity-layer قديم للترخيص)

- نقطة الدخول: `com.pairip.application.Application.attachBaseContext` → `LicenseClient.checkLicense(Context)` (SMALI `com/pairip/application/Application.smali` — سطر النداء هو ما حُذف في الترقيع `patch_sabora.py` §1).
- مكوّنات: `LicenseClient` (وكيل إلى Play Licensing)، `LicenseActivity` (شاشة رفض)، `LicenseContentProvider`، `LicenseResponseHelper` — الرد يُفك بمفتاح `decryption_api_key` (AES-256) ويُتحقق من توقيعه بـ `verification_key` (EC P-256) (MAN 272–273 + بنية pairip القياسية).
- الإذن: `com.android.vending.CHECK_LICENSE` (MAN 243).

### 7.2 AppFortress (حزمة مخصصة + JNI native)

- **القناة**: MethodChannel `com.app.fortress/security` (SMALI `AppFortressPlugin`).
- **واجهتها الكاملة** (سلاسل SMALI — مثبت): `configure` (مع `nonce` + `cloudProjectNumber` — "Nonce is required", "Cloud Project Number not configured") · `getDeviceSecurityInfo` · `runFullSecurityCheck` · `getSignature` · `verifySignature(expectedSignatures)` · `isFromTrustedSource` · `getAndroidId` · `isAdbEnabled` · `isDeveloperOptionsEnabled` · `enableScreenProtection`/`disableScreenProtection` · `requestAttestation` (**Play Integrity**) · `getPlatformVersion`.
- **الكواشف (Java)** في `o/g…l` — كل واحدة تستقبل `nativeCheck` (دالة native كحجة — `rn/a`): debugger (g), dev-options/adb (h), emulator (i — منها قارئ `getprop` بـ Runtime.exec), proxy (j), root (k — تفحص remount `"/system "` + `" rw,"`), vpn (l).
- **JNI (`libapp_fortress_native.so`, 14KB — سلاسل كاملة مستخرجة)**:
  - صدّارات: `nativeIsRooted`, `nativeIsEmulator`, `nativeIsDebuggerAttached`, `nativeIsHooked`, `nativeIsProxyEnabled`, `nativeIsVpnActive` + `JNI_OnLoad` + `ptrace`.
  - **Root**: مسارات su (`/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/su/bin/su`, `/system/app/Superuser.apk`, `/system/bin/.ext/.su`, `/data/adb/magisk`, `/magisk/.core/bin/su`, `/sbin/.magisk`, `/dev/.magisk.unblock`…).
  - **Emulator**: `getprop ro.kernel.qemu`, `/dev/qemu_pipe`, `/dev/goldfish_pipe`, `/sys/qemu_trace`, `/fstab.memu/nox`, `/data/bluestacks.prop`, `/mnt/windows/BstSharedFolder`, `/system/bin/microvirt-prop`, genymotion sockets، `x86 CPU detected in /proc/cpuinfo` + scoring.
  - **Debugger**: `TracerPid` من `/proc/self/status`.
  - **Hook**: `dl_iterate_phdr` + `/proc/self/maps` بحث عن `frida`/`xposed`/`substrate`/`inject`.
  - **Proxy**: خصائص النظام `http.proxyHost/Port`, `net.proxy.host/port`, `wifi.http_proxy.host`, `net.gprs.http-proxy`, `socksProxyHost` + `127.0.0.1`.
  - **VPN**: تعداد `/sys/class/net` + `operstate` + `/proc/net/route` + واجهات `ipsec` — "VPN interface detected and UP".
  - **Frida**: **"Frida server port 27042 is open"** (socket connect) — مثبت في المكتبة الأصلية.
- **المتاجر الموثوقة** (`isFromTrustedSource`): `com.android.vending`, `com.amazon.venezia`, `com.huawei.appmarket`, `com.sec.android.app.samsungapps`, `com.xiaomi.mipicks`, `com.oppo.market` (سلاسل SMALI — مثبت).

### 7.3 Talsec freeRASP + libts.so

- **الجسر**: pigeon `talsec.app/freerasp/methods` / `/events` / `/execution_state` (STR 8057, 15831, 8295) + أحداث `talsec-failure`, `talsec_suspicious_apps_`, `onMalwareDetected` (STR 11540, 13436, 20640). بريد الترخيص: `talsec@saboratv.com` (STR 5355).
- **تشغيل المحرك**: `e7/g.a(Context, g7/k)` — يبني سلاسله **بتفكيك XOR وقت التشغيل** (مصفوفات بايت + `g7/m.a([B[B)` بتعتيم opaque-predicates)؛ المفكوك المؤكد: `"context"`, `"TALSEC_INFO"` (سجل) — بقية السلاسل (أسماء broadcast/whitelist) لم تُفك بأتمتة (فرضية: أفعال أحداث Talsec). ثم يسجّل BroadcastReceiver (IntentFilter).
- **pigeon impl `e7/d`**: `start`, `config`, `addToWhitelist`, `blockScreenCapture`, `isScreenCaptureBlocked`, `storeExternalId`/`removeExternalId`/`getAppIcon` (فحص تطبيقات مشبوهة بأيقوناتها) (SMALI — مثبت).
- **libts.so (7.3MB)** — سلاسل مثبتة:
  - **`scan_for_frida_server_all_ports`** (رمز C++ مضمّن) — يفحص **كل المنافذ** محليًا (مكتبة **libcurl كاملة** مضمّنة: SOCKS5/PORT/HTTP… — يعني محاولات اتصال فعلية).
  - **`/memfd:frida-agent`** + `/memfd:jit-cache` + `/memfd:jit-zygote-cache` — كشف Frida من خريطة الذاكرة حتى لو hidden.
  - `/proc/self/maps`, `/proc/self/mem`, `/proc/self/task`, `/proc/self/smaps`, `Solist: injected at:`, `Virtual maps: injected at:` — فحص حقن/مكتبات.
  - `/data/local/tmp`, `/data/data/%s` — مسارات خوادم Frida.

### 7.4 flutter_protector (+ كاشف المحاكيات + فاحص تطبيقات الالتقاط)

- **`oi/k.smali` (3892 سطرًا)** — قناة `flutter_protector` (STR 1362): `isProxySet`, `isVpnConnected`, `isDeveloperOptionsEnabled`, root `e()`, vpn-interface `f()`, أمان الشاشة `h(Z)` (set/clear flags) + معلومات جهاز كاملة (BOARD/BRAND/FINGERPRINT…) + فتح شاشات الإعدادات (`android.settings.VPN_SETTINGS`, `SECURITY_SETTINGS`, `APPLICATION_DEVELOPMENT_SETTINGS`…) — أي أن التطبيق يوجه المستخدم لإغلاق المصادر.
- **`jp/b.smali` (10,813 سطرًا)**: (أ) `h(Context, oi/a)` — **فحص تطبيقات الالتقاط** (الوحيد المستدعي هو `oi/i` = checkForSniffingApps — مثبت من الترقيع 2)؛ (ب) **مكتبة كشف محاكيات بالنقاط** — سلاسل: `IsEmulator`, `EmulatorScore`, `Sensors ≤ 3`, `UserApps ≤ 1`, `BaseBand`, `CGroup`, `No Camera Flash`, `Xiaomi` (مثبت).
- **إعدادات صوت/شاشة** (`android.settings.SOUND_SETTINGS`, `DISPLAY_SETTINGS`…) — نفس أسلوب التوجيه.

### 7.5 signature_checker (crazecoder) — محرك PiracyChecker

- القناة: `crazecoder/signature_checker_android` (STR 20839) + wrapper SMALI `k8/g` — دوال: `verifySignature`, `verifyInstallerId`, `verifyStores`, `verifyUnauthorizedApps`, `verifyDebug`, `verifyEmulator`, `getApkSignature`, `apkSignatures`, `installerIds`, `signature` (مثبت).
- الكولباكات `k8/a…f` تعالج النتائج (`doNotAllow` → يساوي FALSE عند السماح… — آلية callback) — في النسخة المعدلة حُوّل كل `doNotAllow` ليتسلم TRUE (patch2 §3).
- **ما التوقيع المتوقع؟** قيمة `signature`/`apkSignatures` تُمرر من Dart — **لم يُعثر على هاش SHA-256 حرفي للتوقيع في السلاسل** (استنتاج: يُبنى وقت التشغيل من `getSignature`/بصمة Fortess `expectedSignatures` — أو يُقارن عبر Fortess). بديل الدليل: hash SHA-1-like الموجودة في STR (§8.4) قد تكون لوحة hash شهادات TLS لا توقيع APK (فرضية).
- يرتبط بـ `com.github.javiersantos.piracychecker.activities.LicenseActivity` (MAN 384) + رسالة "This program was not downloaded from the official store. Please delete it and reinstall it correctly." (STR 6086 + translate).

### 7.6 store_checker

- `dq/a.smali`: قناة `store_checker` (STR 19189) — `getSource` عبر `PackageManager.getInstallerPackageName` ويقارن `com.android.vending` (مثبت — SMALI + patch2 §4).

### 7.7 ThreatCenter (flutter_security_toolkit)

- pigeon `ThreatCenterApi.areHooksDetected` / `areRootPrivilegesDetected` / `isSimulatorDetected` (STR 1712, 8850, 21923) — impl SMALI `l8/a` (ب pigeon `f.h`) ينادي `i7/b` (core toolkit).
- Dart ينتج سجلات كشف مفصلة: "Frida framework detected(: …)", "Frida file: ", "Frida port: ", "Frida library: ", "Frida process: ", "Frida detection failed: ", "No Frida instrumentation detected" (STR 616–8375) — فحوص: ملفات/منافذ/مكتبات/عمليات.
- "Application running on emulator or simulator" (STR 1010) + "Emulator Detection" (STR 14333).

### 7.8 محرك Dart الداخلي "win*" — 18 وحدة (مثبت — أسماء حرفية من STR)

| الوحدة | الوظيفة المستنتجة |
|---|---|
| `winSslPinning`, `winSslCertHashChecking`, `winAllowedSslCertHashes`, `winBadSslBypass` | pinning/تحقق شهادات على مستوى Dart (فوق NSC وcerts) |
| `winRogueCaDetection`, `winDangerousRootCaList` | كشف CA مشبوهة مثبتة على الجهاز (شهادات اعتراض) |
| `winMitmDetection`, `winVpnDetection`, `winPreventVpnUsage` | كشف MITM/VPN ومنعه |
| `winCaptureProtection`, `winScreenRecorderDetection`, `winMultiMonitorDetection`, `winVirtualCameraDetection` | منع/كشف الالتقاط والتسجيل والشاشات الإضافية والكاميرات الافتراضية |
| `winDebugDetection`, `winFileIntegrityDetection`, `winVmDetection`, `winDwmCompositionCheck`, `winAudioEffects` | كشف debugging، سلامة ملفات، VM، تركيب DWM (أسماء ويندوزية — لعل الحزمة متعددة المنصات)، تأثيرات صوت |

> الاسم "win" بادئة داخلية لموديول حماية Dart مخصص (فرضية: ورثت من نسخة ويندوز/مطوّر). كلها سلاسل مفردة في libapp.so — آلية ربطها الداخلية غير قابلة للاستخراج من AOT (استنتاج: event/method tags داخل محرك الأمن الموحد الذي يغذي `EngineSecurityCheckModel`).

### 7.9 فحص التطبيقات المثبتة من Dart (مثبت)

- بلوجين `g123k/device_apps` (STR 1521 — SMALI `hj/d.smali`): `getInstalledApps`, `isAppInstalled`, `openApp`, `openAppSettings`, `getApp`, `uninstallApp`.
- قائمة الأدوات المشبوهة **مخزنة في Dart نفسه** (غائبة عن smali): `bin.mt.plus`, `com.guoshi.httpcanary(.premium)`, `com.reqable.android`, `mobi.acpm.*`, `tech.httptoolkit.android.v1`, `com.speedsoftware.rootexplorer` (STR 3063), `com.flarejune.xposedblacklist`, `org.lsposed.manager`, `com.sll.luahook`, `club.fishine.webviewdebughook`… — تُقارن مع قائمة تطبيقاتك (ترقيع 3: `getInstalledApps`→`[]`, `isAppInstalled`→false).

### 7.10 Play Integrity والتحقق من الأصالة

- **Fortress `requestAttestation`**: Standard API — `nonce` (7–13 octet — STR 9228 من مكتبة integrity) + `cloudProjectNumber` (حقل static `J` في AppFortressPlugin — يُضبط عبر `configure` من Dart؛ القيمة المُرجّحة = رقم مشروع Firebase **754795614042** لأنه نفس مشروع التطبيق — فرضية).
- مكتبة `gr.nikolasspyr.integritycheck` (STR 7474): `requestPlayIntegrityApiManual`, حكم `appIntegrity`/`deviceIntegrity` (STR 11248, 14946).
- طبقات تاريخية إضافية: `safetynet_attestation` (STR 6280), `forceSafetyNetChecking` (STR 10889), `io.github.vvb2060.keyattestation` (STR 9642) — Key Attestation.
- النتيجة تُحسب لدى Google (`playintegrity.googleapis.com` — SH)؛ النسخة المُعاد توقيعها تحصل على حكم غير مطابق.

### 7.11 حماية الشاشة — رباعية فعليًا (مثبت)

1. `MainActivity.onCreate`: يبحث في الشجرة عن Flutter `SurfaceView` → **`setSecure(true)`** + `Window.setFlags(0x2000, 0x2000)` (SMALI MainActivity — القيمة الأصلية محفوظة في الشجرة المؤرشفة) + `configureFlutterEngine` فيه `addFlags(0x2000)` (عُدّل لـ 0 في الترقيع).
2. Fortress `enableScreenProtection`/`setScreenProtection(Z)`.
3. flutter_protector `oi/k.h(Z)` (window flags) + رسالة "Invalid argument for screenshot security" (SMALI oi/k).
4. Talsec `blockScreenCapture` (pigeon e7/d) + أذونات `DETECT_SCREEN_CAPTURE`/`DETECT_SCREEN_RECORDING` + strings Dart: `screenshot_callback_plus`, `screenRecordBlock`, `onScreenshotRecorded`, `screenRecord started/stopped at` (STR 2715–17832).
5. السبب التجاري: "You have to stay in the app during offline video playback" — حماية محتوى الكورسات المدفوعة.

### 7.12 TLS: ثلاث طبقات ثقة (مثبت)

| الطبقة | الملف | المحتوى |
|---|---|---|
| NSC (Android) | `res/xml/network_security_config.xml.orig` | base-config: **system CAs فقط**؛ **pin-set 8 مفاتيح SHA-256** لـ `cdn.saboratv.com` (`mEflZT5enoR1FuXLgYYGqnVEoZvmf9c2bVBpiOjYQ0c=`, `kIdp6NNEd8wsugYyyIYFsi1ylMCED3hZbSR8ZFsa/A4=`, `C5+lpZ7tcVwmwQIMcRtPbsQtWLABXhQzejna0wHFr8M=`, `fk6IOKit1ild5647BH06ujSIq5XbCgqlbYl6ANhhi88=`, `diGVwiVYbubAI3RW4hB9xU8e/CH2GnkuvVFZE8zmgzI=`, `sCkq5UWXjg+7mKu9lMhhYF5bGLsy7VI/UNW3tccdR7w=`, `s/tdAOmUzd8syaTuqfgGvFcn6DzA5Cmb+Vby1ST+U3Y=`, `nWN7PSep5XDQdge5zK24CnCRXHr3KvzhKEGxsdqCX9E=`)؛ **pin-set مفتاحين** لـ `vz-8ee2837d-c66.b-cdn.net` (`Douxi77vs4G+Ib/BogbTFymEYq0QSFXwSgVCaZcI09Q=`, `a9khLOZJxlnJyrxstg/P+seiDCm+Yf3OsrXyFocBaI0=`) |
| أصول Dart | `assets/cert/` — 11 شهادة PEM | `GTS_Root_R1/R4` (Google), `ISRG_Root_X1/X2` (Let's Encrypt), `Sectigo R46/DV_R36`, `WE1`, `Root_YE/YR`, `YE2/YR2` — مجموعة موثوقة مخصصة (فرضية: تُحمّل في `SecurityContext` لمكتبات Dart HTTP) |
| `assets/certs.ts` | 148 شهادة (231KB) — يبدأ بـ "GlobalSign Root CA", "Entrust.net Premium 2048…" | **مخزن CA خاص بـ Dart** (`SecurityContext.setTrustedCertificates`) — يستبدل الثقة كليًا لمكوّن `dart:io` الآمن |

### 7.13 نموذج البلاغ الأمني — `EngineSecurityCheckModel` (مثبت من toString في STR 14421–14441)

```
EngineSecurityCheckModel(isSecure: <bool + الحقول التالية>, responseExtras: <…>, clientName: <…>)
```

أسماء الحقول (JSON keys) التي تغذي النموذج — **كلها مشاهدة حرفيًا في STR**:

| البادئة | المصدر | الحقول المُشاهدة |
|---|---|---|
| `fProtectorIs*` | Fortress | `fProtectorIsProxyActive` (15135), `fProtectorIsVPNActive` (15015), `fProtectorIsVPNInterfaceActive` (6341), `fProtectorIsRooted` (8485), `fProtectorIsEmulator` (17582), `fProtectorIsDeveloperOpts` (6040) |
| `fProtect*` | Fortress (واجهة مبسطة) | `fProtectProxy` (5780), `fProtectVPN` (3774), `fProtectVPNInterface` (17288) |
| `aFis*` | كاشف ثانٍ | `aFisProxy` (7901), `aFisVpn` (20643), `aFisRooted` (7775), `aFisEmulator` (7460), `aFisHooked` (5136), `aFisDebugger` (4072) |
| `securityPlusIs*` | كاشف ثالث | `securityPlusIsRooted` (7561), `securityPlusIsEmulator` (3254), `securityPlusIsDeveloper` (21492) |
| `FSecurityToolkitIs*` | ThreatCenter | `FSecurityToolkitIsRooted` (1858), `FSecurityToolkitIsHooking` (6673), `FSecurityToolkitIsEmulator` (15879) |
| أخرى | flutter_protector | `isProxySet`, `isVpnConnected`, `isDeveloperOptionsEnabled`, `isRooted`, `isEmulator`, `isHookingDetected`… |

> قراءة: حزم متعددة تقيس **نفس الخصائص** بمحركات مختلفة (تكرار مقصود ليصعب تعطيل واحد ويكفي)، والنتيجة تُجمَّع في نموذج واحد يُرسل لـ `/api/securityCheck`. `clientName` = مُعرّف العميل المرسل مع البلاغ. `responseExtras` = حاقن لبيانات إضافية من الرد.

### 7.14 واجهة الطرد (ماذا يرى المستخدم) (مثبت — translate + STR)

- "Checking your phone status" (فحص أثناء الإقلاع/الدخول) ثم "Restart the program to confirm your status."
- شاشة الحجب: `assets/lottie/blocked.json` + "You have been blocked!" + **"Security Issue Detected"** + لائحة إجراءات مطلوبة (كلها سلاسل مثبتة): "- Disable VPN/Proxy" · "- Disable hooking tools" · "- Disable Frida" · "- Not opening from emulator" · "- Disable root and its programs" · "- Disable developer mode" · "- Disable USB debugging" · "- Disable app debugging mode" · "- Disable Wireless debugging." · "- Disable debugging tools (if any)" · "- Disconnect the USB cable." · "- Disconnect non-primary screens." · "- Disable Bluetooth" · "- Turn off network test mode." · "- Uninstall harmful apps" · "- Delete the program and re-download it."
- **كود العملية**: "Operation Code:" + "Please send this code to technical support" — يولَّد عند الحجب ليتواصل المستخدم مع الدعم (آلية إلغاء حجب يدوية من السيرفر/الدعم).
- "For security reasons, you can only use the software after consulting technical support." + "For technical support, click on the image!"

---

## 8. الأسرار المدمجة (مثبت — MAN/STR/SH)

### 8.1 جدول الأسرار

| السر | القيمة/الشكل | الموقع | التصنيف |
|---|---|---|---|
| `decryption_api_key` | `/6ADFidAgnlZEtNUNhuXr2dwZC2e7wHYJNG8HsSa2ss=` (AES-256) | MAN 272 | سر عميل بالتعريف — مستخرج دائمًا؛ خطورته: فك بيانات PAIRIP المخزنة محليًا (منخفضة) |
| `verification_key` | EC P-256 SPKI `MFkw…cEc6A==` | MAN 273 | **public-by-design** |
| Sentry DSN | `https://3ecc86286a5b4d2f898a61cbb9ffbc58@o4504005164662784.ingest.sentry.io/4505559016538112` | STR 8190 | **public-by-design** (DSN عميل؛ خطر spam فقط) |
| AdMob App ID | `ca-app-pub-1785276278412771~9616283958` | MAN 274 | public-by-design |
| Firebase App ID | `1:754795614042:android:c682b8144a8dd52bc1ad63` (مشروع 754795614042) | SMALI `FirebaseOptions.smali` | public-by-design. **لا يوجد `AIza` API key في smali** (فحص شامل) — فقط مفتاح YouTube العام داخل YoutubeExplode (`AIzaSyB-63vPrdThhKuerbB2N_l7Kwwcxj6yUAc` STR 8534) |
| OneSignal App ID | `cf2f44b9-5ee3-406d-b474-553307878d3d` | STR 19607 | مُرجّح (نمط UUID وحيد) — public-by-design |
| NSC pins | 8 + 2 SHA-256 | NSC | public-by-design |
| مفتاح YouTube | `AIzaSyB-63vPrdThhKuerbB2N_l7Kwwcxj6yUAc` | STR 8534 | **مفتاح YouTube العام للويب** (مستخدم عالميًا في YoutubeExplode) — public-by-design |
| متغير SECRET-003-google-api-key (SH) | نص 104 حرفًا فيه `http…alse` — يطابق مفتاح YouTube+`prettyPrint=false` | libapp.so | إيجابية كاذبة عمليًا |
| مسار تطوير | `D:/DEV/Github/sabora_tv/` | STR 11301 | تسريب metadata غير حساس وظيفيًا |

### 8.2 قيم سداسية غامضة (فرضية)

- `046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296…` (STR 14420) وسوابقها = **ثوابت منحنيات إهليلجية** (P-384/SM2/Minghua — تُطابق قيم منشورة) من مكتبة تشفير Dart (pointy_castle) — ليست أسرارًا.
- مجموع 40-hex (SHA-1-like) قد تتضمن لوحة `winAllowedSslCertHashes` (هاشات شهادات مسموحة) — **غير قابلة للفصل عن ثوابت المنحنيات** بثقة (فرضية).

### 8.3 عائلة `FAKE_STAMP_ON_*` (مثبت وجودها — الدور فرضية)

`FAKE_STAMP_ON_VERSION` (19177), `_ON_LOGGED_USER` (18627), `_ON_VIDEO_REQUEST` (19617), `_ON_VIMEO_HLS` (2234), `_ON_CREATE_PAYMENT` (16580) — علامات مرتبطة بكل تدفق حساس (إصدار/دخول/فيديو/دفع). فرضيتان مرجّحتان: (أ) **ختم ضد العبث** يُرسل مع الطلب ويتحقق منه السيرفر، أو (ب) watermark داخلي لرصد التسريبات. لا دليل قاطع من الساكن.

---

## 9. ملاحظات أمنية (تقييم + توصيات مختصرة)

1. **`auth_token` في الـ URL** (مثبت — 6 مسارات): تسرب التوكن لسجلات الخوادم/البروكسي/CDN → نقلها لهيدر `Authorization` (موجود أصلاً جزئيًا).
2. **القرار الأمني محلي في 5 حزم** (مثبت — كلها قابلة للتعطيل بترقيع سطر كما فعلت الحملة): الحل الصحيح موجود عند المطور بالفعل (`securityCheck` + `app_security_settings`) — يجب أن يبقى **السيرفر هو حاجز القرار الوحيد** ويُعامل الكشف المحلي كمؤشر فقط.
3. **ربط الجهاز وحساب واحد لكل هاتف** (مثبت من الرسائل + `verifyDeviceId`) — طبقة جيدة ضد مشاركة الحسابات؛ احذر من قفل عملاء شرعيين (تغيير هاتف = تواصل دعم).
4. **كلمة مرور جديدة بالإيميل** (بدون رابط/OTP) في استعادة الدخول — نمط ضعيف؛ يفضّل رابط إعادة تعيين مؤقت.
5. **فيديو محلي مشفر بمفتاح من السيرفر** — تصميم جيد؛ يُنصح بربط مفتاح الفك بـ Play Integrity (حكم صحيح) وليس بالتوكن فقط.
6. **فحص ولي الأمر** ("سيُحذف الحساب نهائيًا إذا كان الرقم خطأ") — صارم؛ يُنصح بتدفق تأكيد قبل الحذف التلقائي.
7. **Play Integrity** بأفضل صوره (Standard + nonce + cloudProjectNumber) — تأكد أن الـ backend يرفض حكمًا غير مطابق في `login` و`securityCheck` معًا.
8. **تسريب مسار بناء** `D:/DEV/Github/sabora_tv/` — تجميلي؛ يمكن إزالته بإخفاء `--dart-define`/تحديث Flutter.
9. **logcat غني بالكلمات الدالة** ("Frida framework detected", "TALSEC_INFO", "Could not secure the MainActivity!") — يساعد المهاجم على تحديد أي فحص بقي حيًا؛ يفضّل تقليل الـ logging في release.
10. **Sentry Replay** (`SentryReplayOptions`, captureScreenshot handlers) يجمع شاشات المستخدم — تأكد من إخفاء حقول حساسة (توكن/هواتف) في جلسات الـ Replay.

---

## 10. الأرقام الختامية

| المقياس | العدد |
|---|---|
| مسارات `/api/*` في libapp.so | **40 + بوابة الإصدار = 41** |
| مضيفو خدمة (باكند/CDN/خارجيون) | 9 أساسيون (+~50 خارجيًا في SH) |
| شاشات/مسارات Flutter مسماة | **24** (+5 مسارات login فرعية) |
| مفاتيح ترجمة (ar/en) | 294 × 2 |
| أذونات Manifest | 48 |
| حزم `<queries>` | 142 إدخالًا (~136 فريدًا) |
| حزم حماية متوازية | **5 أساسية + PAIRIP + محرك win*** (18 وحدة) |
| دوال JNI native في Fortress | 6 (+ nativeCheck) |
| مسارات su/محاكي/frida في libapp_fortress_native | ~60 مؤشرًا |
| شهادات CA مدمجة | **148** (certs.ts) + **11** (assets/cert) |
| مفاتيح pinning في NSC | **10** (8 لـ cdn.saboratv.com + 2 لـ Bunny) |
| مكونات الملفات المسماه في الترجمة (features) | ~120 ميزة نصية |

---

## 11. خلاصة في ثلاثة أسطر

1. **Sabora TV = منصة كورسات مصرية** (طالب/ولي أمر/معلم-بكود/اختبارات/نقاش/مدفوعات بوابة مصرية+كوبونات/فيديو BetterPlayer+Vimeo+YouTube+iframe مستضاف+تنزيل محلي مشفر بمفتاح من السيرفر) على Flutter مع باكند `v630g.saboratv.com` وتوكن يمر في URL.
2. **الحماية أعمق تطبيق في الحملة**: PAIRIP + Fortress(JNI) + Talsec(libts.so بمسح منافذ Frida وكشف memfd) + flutter_protector + signature_checker + store_checker + ThreatCenter + محرك Dart "win*" (18 وحدة) + فحص تطبيقات مثبتة من Dart + NSC pinning + مخزن CA خاص 148 شهادة + حماية شاشة رباعية + Play Integrity (nonce+cloudProjectNumber) — وكلها تغذي `EngineSecurityCheckModel` → `/api/securityCheck`، والعتبات تُدار عن بُعد من `/api/app_security_settings` مع كود عملية للدعم عند الحجب.
3. **الخلاصة الأمنية**: الكشف محلي متعدد الطبقات لكن القرار قابل للترقيع محليًا؛ النقاط الأضعف المثبتة: توكن في URL، استعادة كلمة مرور بالإيميل المباشر، واعتماد جزء من القرار على العميل — والنقاط الأقوى: ربط الجهاز، مفتاح فيديو لكل جلسة، وإدارة عن بُعد للعتبات.

---

## 12. منهجية الأدلة وقائمة المصادر

### 12.1 المنهج
- تحليل ساكن فقط (لا تشغيل): قراءة Manifest/NSC/smali/سلاسل libapp.so (483KB مستخرجة إلى STR) + سلاسل native بـ Python (`re` على بايتات printable) + فك XOR لمصفوفات Talsec بـ Python + قراءة ملفات الترجمة JSON.
- لاحظ أن grep للأنماط بدءًا بـ `/` في Git Bash يتعرض لـ MSYS path-mangling — استُخدمت أنماط بديلة (`"api/"`, `grep -aF`).
- الشجرة المؤرشفة `sabora_decoded` تحتوي **ترقيعات** الجلسة السابقة (مثبت: دوال `return 0` في Fortress `o/i`)؛ لذلك وُثّق المنطق الأصلي من: (أ) كل ما لم يمسه الترقيع، (ب) سكربتات `patch_sabora*.py` التي تعرض التوقيعات الأصلية المطابَقة، (ج) سلاسل libapp.so و lib*.so الأصلية غير المماسة.

### 12.2 المصادر (كلها على القرص)

| الاختصار | المسار |
|---|---|
| MAN / NSC / SMALI / ASSETS / lib | `/d/projects/apk_security_platform/work/_archive/2026-10-campaign/decoded_trees/sabora_decoded/` (AndroidManifest.xml · res/xml/network_security_config.xml.orig · smali, smali_classes2 · assets/flutter_assets · lib/arm64-v8a) |
| STR | `/d/projects/apk_security_platform/work/sabora_tv/sabora_libapp_strings.txt` (أرقام الأسطر الواردة أعلاه منه) |
| patch | `/d/projects/apk_security_platform/work/sabora_tv/patch_sabora.py` · `patch_sabora2.py` · `patch_sabora3.py` |
| SH | `/d/projects/apk_security_platform/work/Sabora_TV_v63/secret_hunt/secret_hunt_summary.md` (+ `.json` — القيم غير المقنّعة فيه فقط) |
| تقرير سابق | `/d/projects/apk_security_platform/docs/reports/05_sabora_tv_test_report.md` (استُخدم للسياق ونتائج الجهاز الحي؛ كل بند أعيد التحقق منه هنا من المصدر قبل توثيقه) |
| الأصل (مرجع، لم يُعدل) | `/d/projects/apk_security_platform/my_app/Sabora_TV_v63.apk` |

### 12.3 حدود التحليل (ما لم يثبت)
- تركيب حمولة `?data=` الداخلية وقيمة `clientName` الفعلية (Dart AOT — لا decompile متاح).
- الهاش المتوقع لتوقيع APK في signature_checker (يُبنى وقت التشغيل على الأرجح).
- بقية سلاسل XOR في `e7/g` وآلية ربط وحدات `win*` الداخلية.
- أي سلوك وقت تشغيل (تم تحديث التقرير السابق بجلسة جهاز حي؛ هذا الملف ساكن بالكامل).
