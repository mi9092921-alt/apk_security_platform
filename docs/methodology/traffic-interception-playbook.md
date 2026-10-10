# Playbook: اعتراض ترافيك تطبيق أندرويد (بما فيه Flutter)

> موثق من جولات الحملة الفعلية: Mento (reports/01، 02)، TebVerse (report/03
> §10–14)، MIDEO (report/04 §9، §14). للاستخدام على تطبيقات المالك فقط.

---

## 0. القاعدة الحاسمة أولًا: التطبيق فيه مكدسان شبكيان

| المكدس | أمثلة | يقرأ NSC أندرويد؟ | يقرأ بروكسي Wi-Fi؟ | الحل |
|---|---|---|---|---|
| **Java/OkHttp** (SDKs: Firebase, Sentry, WebView, Glide…) | تبادلات App Check، FCM، تحميل صور | نعم | نعم | أداة 03 (NSC + user anchors) |
| **Dart/BoringSSL** (كل نداءات flutter/dart:io — وغالبًا باكد التطبيق) | login، API الرئيسي | **لا إطلاقًا** | **لا إطلاقًا** | ترقيع المحرك ([flutter-tls-patch.md](flutter-tls-patch.md)) + التقاط VPN شفاف |

**مثبت**: MIDEO ضُبط بروكسي Wi-Fi يدوي + `adb reverse` → mitmproxy رأى 1166 سطرًا
من كل تطبيقات الجهاز و**صفر تدفقات من MIDEO**. وTebVerse: NSC معدل بالكامل ومع
ذلك `CONNECT tebverse.wefaq.site` → "Connection has been shut down" (0B).

النتيجة العملية: **الاعتراض الشفاف عبر VPN هو الطريق الوحيد بلا root**، والبروكسي
اليدوي لا يعمل مع Dart أصلًا.

---

## المسار أ — هاتف حقيقي بلا root (Reqable) — الإجراء القياسي

1. **ابنِ النسخة المعدلة** (tools/README_TOOLS.md): فك → تعطيل PAIRIP إن وجد →
   NSC (أداة 03) → ترقيع Flutter TLS (أداة 05 — Flutter فقط) → تعطيل الحواجز
   الذاتية الخاصة بالتطبيق → بناء وتوقيع (أداة 04).
2. **Reqable** من Play → منح صلاحية VPN → تثبيت شهادته كـ **شهادة مستخدم**
   (الإعدادات → التشفير والبيانات الاعتمادية → تثبيت شهادة).
3. `adb uninstall <package>` للأصل (توقيع مختلف) ثم `adb install -r work/<app>/<app>_test_signed.apk`.
4. Reqable → قائمة ⋮ → **Application** → أضف حزمة الهدف.
   ⚠️ **درس موثق**: الفلتر الافتراضي يحتفظ بهدف جولة سابقة — TebVerse حجب
   MIDEO ساعة كاملة (Traffic(0) والـ VPN يعمل).
5. اضغط زر التسجيل وافتح التطبيق — **بلا أي بروكسي Wi-Fi يدوي**.
   ⚠️ بروكسي قديم متبقٍ في إعدادات الواجهة يلوث المسار داخل الـ VPN ويظهر
   "Connection has been shut down" (MIDEO §14.1).
6. راقب في الجلسة: نطاق الباكد، تبادلات `firebaseappcheck.googleapis.com`،
   نداءات securityCheck، توقيع الشهادات في الترافيك.
7. **اللقطات**: `adb screencap` يرجع 0 بايت على شاشات FLAG_SECURE — صوّر من
   واجهة Reqable نفسها للتوثيق.

## المسار ب — محاكي مجذر + mitmproxy (إجراء Mento الموثق)

1. `emulator -avd Pixel_6 -http-proxy http://127.0.0.1:8080` — اعتراض شفاف على
   مستوى المحاكي (لا يعتمد على إعدادات التطبيق).
2. **CA في مخزن النظام**: على Android 14+ المخزن انتقل إلى
   `/apex/com.android.conscrypt/cacerts` — المسار القديم لم يعد يعمل؛ يلزم bind-mount.
3. `chcon u:object_r:system_file:s0` للملفات المنسوخة — وإلا يرفضها Conscrypt بصمت.
4. **Mount namespaces**: العمليات المولدة قبل الـ mount لا تراه — أعد تشغيل
   الإطار (`stop; start`) أو استخدم Magisk/Frida.
5. إضافات mitmproxy جاهزة: `work/mento/capture_addon.py` (استخراج توكنات/هيدرات)،
   `work/tebverse/tebverse_session_addon.py` (رأس تمييز الجلسة أمام WAF Cloudflare).
6. النتيجة المرجعية: Mento — فك كامل لـ 262 تدفقًا.

## أخطاء شائعة وحلولها

| العرض | السبب | الحل |
|---|---|---|
| "Connection has been shut down" — 0B | شهادة غير موثوقة (Dart) أو بروكسي ملوث داخل VPN | ترقيع Flutter + إزالة بروكسي Wi-Fi |
| ترافيك كل التطبيقات إلا الهدف | فلتر Application قديم في Reqable | حدّث الفلتر مع كل هدف |
| Dart يظهر وكأنه لا يعترض | dart:io لا يقرأ إعدادات النظام | VPN شفاف إجباري (المسار أ) |
| screencap يرجع 0 بايت | FLAG_SECURE (أحيانًا يُفرض من Dart متأخرًا) | صوّر من واجهة Reqable |
| 403 HTML من الخادم | WAF يحجب بصمة البروكسي (JA3) | رأس تمييز + قاعدة WAF مؤقتة (tebverse_session_addon.py) |
| التطبيق ينهر (شاشة سوداء) | استجابة غير JSON (403 HTML) | سلوك التطبيق نفسه — سجّله كتوصية متانة |

## بعد الالتقاط

1. صنّف النتائج (مثبت/استنتاج/فرضية) وحدّث تقرير التطبيق.
2. التنظيف: إيقاف Reqable/mitmdump، إزالة الشهادة، حذف النسخة المعدلة من الجهاز
   والقرص، إعادة تثبيت الأصل من مصدره.
