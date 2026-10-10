# Playbook: تعطيل PAIRIP LicenseCheck — أداة 02

> للاستخدام على تطبيقات المالك فقط. الموثق في reports/01 (Mento) وتكرر في
> MIDEO وSabora TV بنفس النتيجة بالضبط.

---

## ما هو

حزمة **PAIRIP** (`com.pairip.*`) — مكتبة Google المضادة لإعادة التعبئة، تُحقن
آليًا في الـ APK عند النشر على Play. في الحالات الثلاث المفحوصة كان الفحص
Java صرفًا **بلا** `libpairipcore.so` (الطبقة الأعمق بآلة افتراضية) — قابل
للتعديل المباشر.

نقطة التفعيل: `smali_classes2/com/pairip/application/Application.smali`
(الغلاف الذي يرث Application الحقيقي):

```smali
.method protected attachBaseContext(Landroid/content/Context;)V
    .locals 0
    invoke-static {p1}, Lcom/pairip/licensecheck/LicenseClient;->checkLicense(Landroid/content/Context;)V
    invoke-super {p0, p1}, Lcom/pairip/application/Application;->attachBaseContext(Landroid/content/Context;)V
    return-void
.end method
```

## السلوك المثبت قبل التعطيل

| البيئة | السلوك |
|---|---|
| محاكي بلا Play Store | `LicenseCheckException` مُلتقطة → التطبيق **يكمل** (غير قاتل — نقطة ضعف نسبية للمحاكيات) |
| هاتف حقيقي، تثبيت جانبي | "wrong installer" → فتح Play Store → **قتل العملية خلال أقل من ثانية** |

يعني: الحماية تعمل ضد إعادة التوزيع الجانبي للـ APK الأصلي — وهذا دورها الوحيد.

## التعطيل

حذف سطر `checkLicense` فقط. الأداة تفعله آليًا وتكون idempotent:

```bash
python tools/02_disable_licensecheck.py --dir work/TARGET/TARGET_decoded
```

نتيجة موثقة (مثبت في 3 تطبيقات): **صفر أسطر** `LicenseClient/pairip` في logcat،
والتطبيق يعمل حيث كان الأصل يُقتل. كلفة الهجوم كاملًا: ~15 دقيقة بأوامر معروفة.

## ماذا يعني هذا أمنيًا (خلاصة المالك)

- PAIRIP **مثبط يزيد كلفة المهاجم دقائق** — لا يُعدّ حماية جوهرية ولا طبقة قرار.
- النسخة المعدلة تحمل توقيعًا مختلفًا → **Play Integrity + App Check هما الطبقة
  الفاصلة**: مثبت أن Google نفسها رفضت تبادل توكن النسخة المعدلة
  (403 `"App attestation failed."` — Mento report 02 §9.1).
- ⚠️ أي نقطة في الخادم تقبل نداءات بلا توكن App Check صالح = **إنفورس مفقود**
  (النموذج: `requestSignUpOtp`) — افحص كل نقطة حساسة.
- إعادة رفع أي إصدار إلى Play تعيد حقن آخر نسخة من PAIRIP — أبقِ النشر عبر Play.
