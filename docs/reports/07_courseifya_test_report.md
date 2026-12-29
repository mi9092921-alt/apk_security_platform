# تقرير اختبار courseifya v1.0.4 — اختبار مصرّح به لملك التطبيق

> **السياق**: اختبار على تطبيق المالك نفسه (`com.gemy.elaraby.courseifya.app` —
> courseifya v1.0.4، versionCode 10، تطبيق Flutter) بتاريخ 2026-10-11.
> الهدف: فحص ثابت شامل + تجهيز نسخة اعتراض (تعطيل PAIRIP، NSC، ترقيع
> Flutter TLS). النسخة المعدلة **للاختبار المحلي فقط ولا توزَّع أبدًا**.
>
> **منهجية الأدلة** (قاعدة المشروع): كل نتيجة **مثبت** (مشاهَد في سجل/التقاط/كود)
> أو **استنتاج** (مرجّح بمساره — يذكر ما يحسمه) أو **فرضية** (غير مختبرة — لا
> تُقدَّم كحقيقة).

---

## 1. الملخص التنفيذي

| السؤال | الإجابة |
|---|---|
| ما نوع التطبيق وما إطاره؟ | Flutter (Dart AOT، embedding v2، arm64-v8a فقط) — منصة تعليمية |
| PAIRIP LicenseCheck موجود؟ | **نعم — عُطل بحذف سطر** (أداة 02) |
| كم طبقة حماية ذاتية؟ | طبقة واحدة فعلية (PAIRIP) + قناة `preventScreenshot` تستحق الفحص — **لا Talsec/freeRASP/Fortress/RootBeer** |
| هل مكدس Dart جاهز للاعتراض؟ | **نعم** — NSC مُنشأ (03) + ترقيع المحرك عند 0x753f80 (05) |
| أهم ملاحظة أمنية | مفتاح Google API (`AIza…`) في موقعين مستقلين — يحتاج تقييدًا؛ والـ backend على `educationsphere.vercel.app/api/` |

## 2. البنية الثابتة (مثبت)

```
package: com.gemy.elaraby.courseifya.app | v1.0.4 (code 10) | minSdk 24 → targetSdk 36
5 ملفات dex | arm64-v8a فقط | 52,127,151 بايت | sha256: eb08e07f322861c2…b1ba7bdfa
libapp.so (14.3MB) | libflutter.so (11.6MB) | libdartjni.so | libdatastore_shared_counter.so
```

إذنات (15): كلها عادية (INTERNET، POST_NOTIFICATIONS، ACCESS_NETWORK_STATE،
WAKE_LOCK، VIBRATE، FOREGROUND_SERVICE، C2DM/RECEIVE، AD_ID + AD_SERVICES trio،
READ_GSERVICES، BIND_GET_INSTALL_REFERRER) + إذن ديناميكي خاص +
**`com.android.vending.CHECK_LICENSE`** (بصمة PAIRIP — مثبت).

Providers قبل `onCreate`: FirebaseInit + MessagingInit + MobileAdsInit +
ImagePicker/FileProvider + androidx-startup.

19 قناة MethodChannel — أبرزها: `.../preventScreenshot` (**مثير — فرض
`FLAG_SECURE` المحتمل من Dart**)، `android_id`، `open_app_file`،
local_notifications، permissions، package_info، connectivity، device_info،
sqflite، filepicker، syncfusion pdfviewer، google_mobile_ads (×3)،
firebase (analytics/crashlytics/messaging ×2)، restoration.

## 3. فحص ثابت بالمنصة

```
python cli.py scan my_app/courseifya_v1.0.4.apk --work-dir work/courseifya_v1.0.4/quick_scan
run_id: R-2026-10-10-a93d8b | status: PARTIAL (Ghidra غير متاح) | findings: 4
```

| النتيجة | التصنيف | القراءة |
|---|---|---|
| `F-0003 SECRETS MEDIUM` — `AIzaSyCBnM1CU22V9D6TCcqrU59nBOhWwMWW4r4` في `libapp.so` | **مثبت** (يتقاطع مع secret_hunt في `resources.arsc`) | **الوحيد القابل للتصعيد** |
| `F-0002 NETWORK LOW DISMISSED` — روابط adobe/purl | مثبت | ضجيج XMP — الرفض صحيح |
| `F-0001/F-0004 JNI INFO DISMISSED` | مثبت | JNI عادية — الرفض صحيح |

صيد الأسرار (أداة 08): 432/529 عضوًا — MEDIUM ×5 (3 ضجيج Tika + المفتاح ×2)،
INFO ×12 (ميتاداتا Firebase)، **بلا ملفات حساسة**، 119 endpoint — الجوهري:
**`https://educationsphere.vercel.app`** (×3، وسم `api-hint`) مع `…/api/`
و`…/privacy_and_terms.html`.
```
python tools/00_run_campaign.py my_app/courseifya_v1.0.4.apk --dry-run   # Flutter: نعم · PAIRIP: موجود
python tools/04_rebuild_and_sign.py --dir work/courseifya_v1.0.4/courseifya_v1.0.4_decoded -o builds/courseifya/courseifya_test_signed.apk
```

- **النسخة الفعالة**: `builds/courseifya/courseifya_test_signed.apk`
  (59,781,072 بايت + `.idsig`) — zipalign سليم (exit 0)، توقيع debug:
  SHA-1 `d739d6bb75630b1b2315a9d35348f9b4b439c16b`، SHA-256 `3b18fff5…1f48333`.
- **التحقق البنيوي**: 531 مدخل، `libflutter.so` المرقعة داخل الـ APK تحمل
  الـ stub عند `0x753f80` (`20 00 80 52 c0 03 5f d6` — مثبت).
- التثبيت على جهاز: **معلق** — `adb` غائب (يحتاج platform-tools + جهاز/محاكي).

## 7. منطق التطبيق — الشرح

### 7.1 الهوية والغرض

منصة تعليمية عربية (شعارات courseifya، خطوط Roboto، أصول e-magazine/gallery/
live/wishlist/explore) — فيديو + PDF (syncfusion) + ملفات + إشعارات FCM +
إعلانات AdMob (`ca-app-pub-9768024421342512~1200449918`).

### 7.2 المصادقة والتوكنات

Firebase Auth (تشمل RecaptchaActivity) + App Check + Messaging — **الإنفورس
الفعلي لنقاط الخادم غير مثبت بعد** (يحتاج جلسة اعتراض — قارن درس Mento).

### 7.3 خريطة الباكد (من السلاسل)

| المسار | الغرض | ملاحظة |
|---|---|---|
| `https://educationsphere.vercel.app/api/` | API الرئيسي | الشرطة المزدوجة أحيانًا (`/api//`) — طبّع المسارات |
| `…/privacy_and_terms.html` | سياسة الخصوصية | — |
| `firebaseappcheck` / `firebasestorage` / `googleapis` | منظومة Firebase | راجع قواعد Storage/Firestore (درس MIDEO) |
| `app-measurement` / `admob-gmats` / `doubleclick` | قياس وإعلانات | معلوماتي |

## 8. جلسة الاعتراض

| المكدس | الحالة | الدليل |
|---|---|---|
| Java (SDKs) | جاهز — NSC يثق بشهادات المستخدم | `res/xml/network_security_config.xml` |
| Dart (باكد التطبيق) | جاهز — المحرك يقبل أي شهادة | stub عند 0x753f80 مثبت |

التنفيذ معلق على `adb` + جهاز (بلا root يكفي — Reqable/VPN كما في TebVerse v4).

## 9. النتائج والتوصيات للمالك

| # | النتيجة | التصنيف | الإجراء |
|---|---|---|---|
| 1 | مفتاح Google API في موقعين | مثبت (الوجود) | قيّده في Google Cloud ثم دوّره إن كان بلا قيود |
| 2 | PAIRIP عُطل بسطر — لا تعتمد على العميل | مثبت | القرار النهائي في الخادم (App Check/Integrity + إنفورس) |
| 3 | قناة `preventScreenshot` غير مؤكدة | فرضية | أكّد حيًا قبل لقطات التوثيق |
| 4 | تنزيل symbols هش (انقطاعان) | مثبت | أضف retry/stئناف Range للأداة 05 |
| 5 | `adb` غائب؛ Ghidra بلا قيمة Dart-AOT | مثبت | ثبّت platform-tools؛ وتجاوز Ghidra لأهداف Flutter |

## 10. الملفات

| الملف | الوصف |
|---|---|
| `builds/courseifya/courseifya_test_signed.apk` (+`.idsig`) | **النسخة الفعالة** — محلية فقط، تُحذف بعد الانتهاء |
| `work/courseifya_v1.0.4/courseifya_v1.0.4_decoded/` | شجرة smali المرقعة (تُؤرشف بعد الحملة) |
| `work/courseifya/static_recon/` | الفحص الثابت الأولي |
| `work/courseifya_v1.0.4/{secret_hunt,quick_scan,full_scan}/` | تقارير المراحل (JSON محلي فقط) |
| `work/flutter_engine/patch_evidence_arm64.json` | دليل الترقيع (rev + offset + pattern) |
| `work/flutter_engine/symbols_0cd6…_arm64.zip` (41.7MB) | كاش symbols |

## 11. المعلق

1. تثبيت platform-tools + جهاز → `adb install -r` → إقلاع نظيف → جلسة Reqable ضد `/api/`.
2. توثيق حمولات الدخول/المحتوى + فحص إنفورس App Check (درس Mento).
3. مراجعة قواعد Firestore/Storage + تقييد مفتاح `AIza…`.
4. حسم دور `preventScreenshot`.

## 12. التنظيف (عند الانتهاء)

- إيقاف Reqable وإزالة شهادته
- حذف النسخة المعدلة من الهاتف + إعادة تثبيت الأصل
- أرشفة/حذف `work/courseifya_v1.0.4/courseifya_v1.0.4_decoded/` — **النسخة تقبل أي شهادة TLS ولا تُوزَّع**


## 4. الحمايات الذاتية وما حدث لكل واحدة

| # | الحماية | موقعها | المصير |
|---|---|---|---|
| 1 | PAIRIP LicenseCheck (648 موضعًا) | `smali_classes2/com/pairip/…` — `attachBaseContext()` تنادي `checkLicense()`؛ القتل `LicenseActivity.exitApp():416` + `LicenseClient$1.run():38` | ✂️ أداة 02 (حذف سطر) |
| 2 | `preventScreenshot` (قناة Dart) | `com.gemy.elaraby.courseifya.app/preventScreenshot` | **فرضية** — تحتاج تأكيدًا حيًا |
| 3 | فحوص توقيع GMS العادية | `GoogleSignatureVerifier` | لم تُرقَّع — جزء من Play Services |

## 5. تعديلات الشبكة (NSC + ترقيع المحرك)

- أداة 03: **لا NSC أصلي — أُنشئ** (system+user trust) + السمة على `<application>`.
- أداة 05: revision **`0cd610717bde95fd88343c64f81c11ba4e5c0010`** — بصمة 32B
  عند **`0x753f80`** رُقعت بـ `MOV W0,#1 ; RET` — الأصل محفوظ `.orig`.
  درس: تنزيل symbols (41.7MB) انقطع مرتين ثم نجح باستئناف curl —
  **يُنصح بإضافة retry للأداة**.

## 6. البناء والتثبيت والتحقق (مثبت)
