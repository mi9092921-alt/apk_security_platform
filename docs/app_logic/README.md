# فهرس منطق التطبيقات الأربعة — وثائق الهندسة العكسية الكاملة

> أربعة ملفات مرجعية، واحد لكل تطبيق مملوك، تُوثّق **المنطق الكامل** المستخرج
> هندسيًا عكسيًا: الهوية، المعمارية، خريطة الباكند، تدفق المصادقة، منطق الأعمال،
> التخزين، المدفوعات، الإشعارات، الحمايات الذاتية، والأسرار المدمجة.
>
> **منهجية الإثبات** (موحّدة في الملفات كلها): كل نتيجة مصنّفة
> **[مثبت]** (مشاهَدة حرفيًا في ملف/سطر) أو **[استنتاج]** (مرجَّح بدليل) أو
> **[فرضية]** (غير محسوم) — مع مسار الدليل لكل نتيجة مهمة.
> هذه وثائق ملكية خاصة — **لا تُرفع لأي مستودع عام** (تحتوي خرائط API وأسماء مجموعات Firestore).

| الملف | التطبيق | الإطار | الحجم |
|---|---|---|---|
| [01_mento_logic.md](01_mento_logic.md) | Mento v2.3.0 | React Native + Expo 55 + Hermes | 526 سطرًا |
| [02_tebverse_logic.md](02_tebverse_logic.md) | TebVerse v1.0.33 | Flutter (Dart AOT) | 606 سطرًا |
| [03_mideo_logic.md](03_mideo_logic.md) | MIDEO v1.0.18 | Flutter (Dart AOT) | 546 سطرًا |
| [04_sabora_tv_logic.md](04_sabora_tv_logic.md) | Sabora TV v63 | Flutter (Dart AOT) | 524 سطرًا |

---

## المقارنة الشاملة بين التطبيقات الأربعة

| البند | Mento | TebVerse | MIDEO | Sabora TV |
|---|---|---|---|---|
| الحزمة | `com.ahmedmancy.MentoApp` | `com.teb.learners` | `com.medkingApp.mideo` | `com.plebits.saboratv` |
| الإطار | RN/Expo (Hermes bytecode) | Flutter | Flutter | Flutter |
| مجال المنتج | منصة تعليمية (طالب/مدرّس) — بث مباشر واختبارات | منصة تعليمية **طبية** — كورسات/Q-Banks/كتب | منصة تعليمية جامعية — كورسات/امتحانات/مهام | منصة كورسات مصرية — طالب/معلم/ولي أمر |
| الباكند | **Firebase بالكامل** (مشروع `mento0`) + ~55 Cloud Function (europe-west3) — بلا REST خاص | **Laravel** على `tebverse.wefaq.site` خلف Cloudflare — ~95 مسار API + Firebase ثانوي (FCM/Crashlytics/Firestore) | **REST خاص** `newmideo.com` — 49 مسار API + Firebase ثانوي | **REST خاص** `v630g.saboratv.com` — 41 مسار API + Firebase/OneSignal |
| المصادقة | هاتف + كلمة مرور + OTP عبر Cloud Functions (bcrypt خادمي) + ربط جهاز واحد | خطوات متعددة + OTP عبر **SMS وتيليجرام** | هاتف + كلمة مرور + OTP (`send/code`→`check/code`) | هاتف + `verifyDeviceId` (ربط جهاز↔حساب) + refresh_token |
| الفيديو | Bunny Stream CDN + expo-video + LiveKit للبث | **DRM داخلي**: مفتاح رئيسي في AndroidKeyStore + HKDF لكل (مستخدم×مادة) + AES-CTR + كشف وجه/تسجيل شاشة أثناء المشاهدة | ثلاثي: YouTube مضمّن + Bunny embed (`library 579825`) + media_kit، تنزيل بتشفير **AES-CBC-PKCS7** | Bunny CDN + تنزيل مشفّر `video.dat` (**المفتاح من السيرفر** مع كل درس) |
| المدفوعات | تحويل يدوي + إيصال + محفظة + Vodafone Cash — بلا Play Billing | اشتراكات لكل محتوى + تجديد يُراجع بشريًا + **تنشيط كروت ورقية** + استردادات | (انظر الملف — مسارات الدفع والكوبونات) | بوابة دفع مصرية + كوبونات — بلا Google Billing فعلي |
| الحمايات الذاتية | PAIRIP LicenseCheck + App Check (Play Integrity) | فحص Developer Mode + **بوابة أمنية شاملة** (Debugger/Frida/Xposed/توقيع SHA-256) + RootBeer + كشف محاكي 5 طبقات + Crashlytics كرادار أمني | 3 طبقات يدوية (محاكي/جذر/Frida + Developer Mode + شاشة/USB) + RootBeer + safe_device (Mock Location) + PAIRIP | **الأقوى: 5 حزم** — Fortress JNI مخصص + Talsec freeRASP (`libts.so`) + flutter_protector + PiracyChecker + ThreatCenter، مع محرك Dart داخلي **`win*` بـ 18 وحدة** و`<queries>` لـ 142 حزمة أداة اختراق |
| TLS/Pinning | قياسي (NSC) | NSC من المطور + user anchors (أُضيفت أثناء الاختبار) | قياسي | **ثلاث طبقات**: NSC (10 pins) + مخزن CA خاص `certs.ts` (148 شهادة) + `assets/cert/` (11 PEM) + pin-set للـ CDN |
| التحكم عن بُعد | App Check + Firestore config (Mento AI بالنقاط) | قواعد خادمية Laravel | تحديث إجباري من Firestore (`min_version`/`force_update`) | **`/api/securityCheck` (بلاغ) + `/api/app_security_settings` (عتبات عن بُعد) + Play Integrity** + `operation_code` لفك الحجب يدويًا |
| أسرار CRITICAL/HIGH | 0 | 0 | 0 | 0 (deception_api_key AES-256 هي الوحيدة الحساسة عمليًا) |

## القواسم المشتركة (نمط التصميم الموحد)

1. **الكل تعليمي** بنموذج هرمي (محتوى → كورس → محاضرة → اختبار) وباكند مصري/خليجي.
2. **الكل يربط المحتوى بالجهاز/الاشتراك** ويقاوم إعادة التوزيع — بدرجات متفاوتة:
   Mento (App Check) → MIDEO (تشفير تنزيل) → Sabora (مفتاح لكل درس + طرد عن بعد) → TebVerse (Keystore DRM + مراقبة مشاهدة حية) — الأصعب هو TebVerse عمليًا، والأشمل رقابيًا هو Sabora.
3. **الكل بلا أسرار حرجة مسربة** — المفاتيح المدمجة public-by-design، والحماية الحقيقية معتمدة على الخادم.
4. **الكل يرسل بيانات جهاز** للخادم (FCM token، device id، إشارات أمنية) — لأغراض ربط/مراقبة.

## كيف تقرأ ملف تطبيق

كل ملف يتبع الترتيب نفسه تقريبًا: بطاقة الهوية → الـ Manifest والأذونات → معمارية
الإطار → خريطة الباكند (جدول كل endpoint بوظيفته) → تدفق المصادقة → منطق الأعمال
والشاشات → الفيديو والتشفير → التخزين المحلي → المدفوعات → الإشعارات → الحمايات
الذاتية بالكود → الأسرار المدمجة → ملاحظات أمنية → منهجية الأدلة والمصادر.
