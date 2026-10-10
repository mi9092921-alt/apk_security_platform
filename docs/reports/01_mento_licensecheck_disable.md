# تقرير اختبار تعطيل LicenseCheck — تطبيق Mento

> **سياق الاختبار**: هذا التقرير يوثّق اختبار اختراق مصرّحًا به على تطبيق المالك نفسه
> (`Mento_v23.apk` — `com.ahmedmancy.MentoApp` v2.3.0) لغرض تقييم متانة حماية
> PAIRIP LicenseCheck وفهم موقعه في نموذج التهديد. جميع الخطوات نُفذت على أجهزة
> المالك (هاتف Oppo CPH2269 + محاكي Pixel_6) بتاريخ 2026-10-01.
> النسخة المعدلة الناتجة **للاختبار المحلي فقط ولا يجوز توزيعها**.

---

## 1. الملخص التنفيذي

| السؤال | الإجابة |
|---|---|
| هل يحتوي التطبيق على فحص ترخيص من Google؟ | نعم — `com.pairip.licensecheck` (PAIRIP) محقون تلقائيًا من Play |
| هل يعمل الفحص؟ | نعم — قتل التطبيق عند التثبيت الجانبي على هاتف حقيقي |
| هل يستطيع مهاجم تعطيله؟ | **نعم — بحذف سطر واحد من smali** (أثبت عمليًا) |
| كم يستغرق الهجوم كاملاً؟ | ~15 دقيقة بضعة أوامر معروفة |
| هل هذا يعني أن التطبيق مخترق؟ | لا — الحماية الحقيقية (App Check + Play Integrity + قواعد الخادم) لم تُختبر بالكامل بعد، وهي الطبقة الفاصلة |

## 2. الاكتشاف: ما هو LicenseCheck في التطبيق؟

فحص الـ dex (classes2.dex) كشف حزمة **PAIRIP** — مكتبة Google المضادة
لإعادة التعبئة، تُحقن آليًا في الـ APK عند النشر على Play:

```
Lcom/pairip/licensecheck/LicenseClient
Lcom/pairip/licensecheck/LicenseClient$LicenseCheckState
Lcom/pairip/licensecheck/LicenseCheckException
Lcom/pairip/licensecheck/LicenseActivity
Lcom/pairip/licensecheck/LicenseContentProvider
com.pairip.application.Application          ← استبدال كلاس Application
initializeLicenseCheck / scheduleRepeatedLicenseCheck / reportSuccessfulLicenseCheck
populateInputDataForLicenseCheckV2
```

نقطة التفعيل — `smali_classes2/com/pairip/application/Application.smali`
(الغلاف الذي يرث `MainApplication` الحقيقي للتطبيق):

```smali
.method protected attachBaseContext(Landroid/content/Context;)V
    .locals 0
    invoke-static {p1}, Lcom/pairip/licensecheck/LicenseClient;->checkLicense(Landroid/content/Context;)V
    invoke-super {p0, p1}, Lcom/pairip/application/Application;->attachBaseContext(Landroid/content/Context;)V
    return-void
.end method
```

ملاحظة بنائية مهمة: هذا الإصدار **لا يملك** `libpairipcore.so` (حماية pairip
الأعمق بآلة افتراضية) — الفحص هنا صرف Java/smali قابل للتعديل المباشر.

## 3. إثبات عمل الحماية (الخط الدفاعي يشتغل)

### 3.1 المحاكي (Pixel_6 — Google APIs بدون Play Store)

```
E LicenseClient: Error while checking license:
  com.pairip.licensecheck.LicenseCheckException:
  Licensing service could not process request.
```
خدمة الترخيص غير موجودة → استثناء مُلتقط → التطبيق **واصل العمل**.
(سلوك غير قاتل على أجهزة بلا Play — نقطة ضعف نسبية للمحاكيات.)

### 3.2 الهاتف الحقيقي (Oppo CPH2269 — تثبيت عبر ADB)

```
I LicenseClient: Local install check failed due to wrong installer.
D LicenseClient: Connected to the licensing service.
I ActivityTaskManager: START ... com.pairip.licensecheck.LicenseActivity
I ActivityManager: Process com.ahmedmancy.MentoApp (pid 19878) has died: vis+99 TOP
```
اكتُشف التثبيت الجانبي → فتح Play Store للتوجيه → **قتل التطبيق خلال أقل من
ثانية**. الحماية تعمل ضد إعادة التوزيع الجانبي للـ APK الأصلي.

## 4. الهجوم: تعطيل LicenseCheck (خطوة بخطوة)

### الخطوة 1 — فك الـ APK
```bash
java -jar work/apktool.jar d -f -o work/mento/mento_decoded my_app/Mento_v23.apk
```

### الخطوة 2 — حذف سطر الاستدعاء
في `smali_classes2/com/pairip/application/Application.smali` حُذف السطر:
```smali
invoke-static {p1}, Lcom/pairip/licensecheck/LicenseClient;->checkLicense(Landroid/content/Context;)V
```
لتصبح الدالة:
```smali
.method protected attachBaseContext(Landroid/content/Context;)V
    .locals 0
    invoke-super {p0, p1}, Lcom/pairip/application/Application;->attachBaseContext(Landroid/content/Context;)V
    return-void
.end method
```

### الخطوة 3 — إعادة البناء
```bash
java -jar work/apktool.jar b work/mento/mento_decoded -o builds/mento/Mento_patched_unsigned.apk
```

### الخطوة 4 — المحاذاة والتوقيع بمفتاح المهاجم
```bash
zipalign -f -p 4 Mento_patched_unsigned.apk Mento_patched_aligned.apk
apksigner sign --ks debug.keystore --out Mento_patched_signed.apk Mento_patched_aligned.apk
# SHA-256 للتوقيع الجديد: 3b18fff53085cffaf8e788a2d25fd6620afbdfb8467913ac940eb82eb1f48333
```

### الخطوة 5 — التثبيت على الهاتف الحقيقي
```
pm uninstall com.ahmedmancy.MentoApp   (إزالة الأصل — توقيع مختلف)
adb install Mento_patched_signed.apk   → Success
```

## 5. النتيجة

- **النسخة المعدلة حية وعاملة بالكامل على الهاتف الحقيقي** (pid مستقر)
- لا يوجد أي أثر لـ LicenseClient في logcat — الفحص لم يبدأ أصلًا
- التطبيق وصل لشاشة تسجيل الدخول برقم الموبايل (التي قُتل الأصل قبلها)
- App Check فعّل نفسه: `RNFBAppCheck: configureProvider playIntegrity/null`

## 6. التحليل: موقع كل طبقة في الدفاع

| الطبقة | تقاوم ماذا؟ | قوة فعلية |
|---|---|---|
| PAIRIP LicenseCheck | إعادة توزيع الـ APK الأصلي الجانبي | **مثبط فقط** — سطر واحد يعطّله؛ لا تعتمد عليه كأمان |
| توقيع Play (App Signing) | من يستطيع «توقيع» نسخة رسمية | قوي — مفتاحك لا يملكه أحد |
| App Check + Play Integrity | النسخ المعدلة **مُعاد التوقيع** | **الطبقة الفاصلة الحقيقية** — الحكم يُحسب على خوادم Google عن بصمة التوقيع الفعلية؛ النسخة المعدلة (توقيع debug) ينبغي أن تُرفض توكناتها |
| قواعد الخادم / الأدوار من ID Token | أي عميل مهما كان «مطابقًا» | المرجع النهائي — لا بديل عنه |

السلسلة المنطقية التي أثبتها الاختبار: تعطيل LicenseCheck ممكن ⟸ لكن النسخة
المعدلة تحمل توقيعًا مختلفًا ⟸ لذا Play Integrity (التحقق عن بعد) هو من يجب أن
يمنعها من الوصول للبيانات ⟸ والقواعد من الـ ID Token هي المرجع الأخير.

## 7. ما تبقى من الاختبار (معلّق)

إثبات رفض App Check للنسخة المعدلة يتطلب تسجيل دخول حقيقي (OTP — رسائل SMS
فعلية بتكلفة). المواصفات المتوقعة عند تنفيذه:
- فشل توليد توكن Play Integrity للنسخة ذات التوقيع الغريب
- رفض Firestore/Storage/Functions للطلبات بلا توكن App Check
- نجاح Firebase Auth نفسه (لا يخضع لـ App Check — وهذا طبيعي)

اختبار مكمل مقترح: استخدام **test phone number** من Firebase Console
(لا يرسل SMS) ثم محاولة قراءة بيانات ومراقبة الرفض في السجلات.

## 8. التوصيات النهائية

1. **لا تعدّ PAIRIP حماية جوهرية** — اعتبرها مثبطًا يزيد كلفة المهاجم دقائق
2. **فعّل فرض App Check على كل نقطة حساسة في الخادم** (mentoapp.cloud وليس Firebase فقط)
3. **افحص قوة حكم Play Integrity** (`MEETS_DEVICE_INTEGRITY` للعمليات الحساسة)
   واربط الحكم بالطلب (`requestHash`) وبالحساب ونافذة صلاحية قصيرة — يقطع مزارع التوكنات
4. **الأدوار من الـ ID Token الموقّع فقط** — لا تقبل role/seller من جسم الطلب أبدًا
5. **راقب المقاييس**: ارتفاع فشل App Check، أحكام integrity فاشلة متكررة من نفس الحساب
6. **حدّث PAIRIP تلقائيًا**: إعادة رفع أي إصدار لـ Play تعيد حقن آخر نسخة — أبقِ النشر عبر Play دائمًا

## 9. المخرجات والملفات

| الملف | الوصف |
|---|---|
| `builds/mento/Mento_patched_signed.apk` | النسخة المعدلة — **تجارب محلية فقط، تُحذف بعد الانتهاء** |
| `work/mento/mento_decoded/` | شجرة smali المفكوكة (تحوي التعديل) |
| `work/apktool.jar` | apktool 2.11.1 |
| `~/.android/debug.keystore` | مفتاح التوقيع المستخدم في التجربة |
| النسخة المثبتة على الهاتف | النسخة المعدلة — **يُنصح بحذفها وإعادة تثبيت الأصل من Play بعد الاختبار** |
