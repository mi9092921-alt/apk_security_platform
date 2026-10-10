# تقرير اختبار Sabora TV v63 — الجولة 4 (ملحق لتقرير 05)

> اختبار مصرّح به لملك التطبيق (`com.plebits.saboratv`) — تاريخ 2026-10-04.
> يكمّل `docs/reports/05_sabora_tv_test_report.md` (الجولات 1-3، 38 ترقيعًا).
> الطلب: «إلغاء الحماية بالكامل + حل مشكلة التعرف على التطبيقات والخروج بعد
> الدخول». النسخة المعدلة للاختبار المحلي فقط ولا تُوزَّع أبدًا.

---

## 1. ما الذي بقي حيًا بعد الجولات 1-3 (المشكلة المتبقية)

| المسار | الحالة قبيل الجولة 4 | الأثر |
|---|---|---|
| بلوجين `device_apps` — `onListen` (EventChannel) | حي — لم يرقّعه أي سكربت سابق | مراقبة تغيّر التطبيقات (Dart بلا سلسلة `appsMonitoring` في libapp.so — غير مستخدم عمليًا، لكنه مسار مفتوح) |
| Fortress `requestAttestation` (Play Integrity) | حي — لم يُرقّع | طلب attestation حقيقي؛ النسخة المُعاد توقيعها تحصل على حكم فاشل من Google |
| تعداد الحزم المتبقي | **7 مواقع حية**: PiracyChecker:4437، f7/n3:698، f7/z3:7299، t8/m:75+291، bp/g:6189، hj/c:109 | أي مسار لم تغطه ترقيعات القرار يظل يرى التطبيقات المثبتة |

## 2. ترقيعات الجولة 4 — `work/sabora_tv/patch_sabora4.py`

| # | الهدف | التعديل | الأثر |
|---|---|---|---|
| P1 | `smali_classes2/hj/d.smali` — `onListen` | استبدال الجسم بـ `return-void` | قناة `appsMonitoring` لا تسجّل مستقبلًا أبدًا (`onCancel` يتحقق من null فيبقى آمنًا) |
| P2 | `smali/com/app/fortress/AppFortressPlugin.smali` — `requestAttestation` | قراءة `cloudProjectNumber` → `const-wide/16 v0, 0x0` | كل استدعاء يدخل مسار `CONFIG_ERROR` المدمج (`result.error`) — Play Integrity لا يُلمَس إطلاقًا، وDart يتلقى خطأً يعالجه أصلًا |
| P3 | كل مواقع `getInstalledPackages`/`getInstalledApplications` المتبقية (7 مواقع) | استبدال النداء بـ `new-instance ArrayList` فارغة | لا يرى أي كود — مهما كان المحرك صاحبته — أي تطبيق مثبت |

**إصلاح أثناء التنفيذ (مثبت)**: ترقيع P1 الأول ترك `.end method` مكررة في
`hj/d.smali:819` (الشريحة `start:end` حصرية والاستبدال أضاف `.end method` جديدة)
— apktool رفض البناء (`missing EOF at '.end method'`)؛ أُزيل التكرار ونجح البناء.

**قاعدة السكربت**: يفشل بصوت عالٍ إذا تغير شكل أي هدف (asserts على التواقيع
والأشكال)، وآمن لإعادة التشغيل (P1/P2 يكتشفان الحالة المطبقة سابقًا ويتخطيانها —
صار ضروريًا بعد توقف أول عند فحص شكل PiracyChecker بسبب أسطر `.line` الفاصلة
بين النداء و`move-result-object`).

## 3. التحقق (مثبت)

- **صفر مواقع تعداد حية** بعد الترقيع: grep على `smali/` و`smali_classes2/`
  كاملًا لا يعيد أي `getInstalledPackages`/`getInstalledApplications`.
- موقع PiracyChecker بعد الترقيع: `const/16 v10, 0x80` أصبح ميتًا، يليه
  `new-instance v10, Ljava/util/ArrayList;` — مسار `null` (`:cond_3`) لم يتغير.
- **البناء نجح من الشجرة المرقّعة نفسها**: apktool b → zipalign → apksigner.

## 4. الناتج

| الملف | الوصف |
|---|---|
| `builds/sabora_tv/Sabora_TV_test_v2_signed.apk` | **النسخة الكاملة المعطلة الحماية — للتثبيت** (محلي فقط) |
| `work/sabora_tv/patch_sabora4.py` | سكربت الجولة 4 (قابل لإعادة التشغيل، idempotent) |

- التوقيع: نفس مفتاح debug للجولات السابقة — **SHA-1 `d739d6bb...`** — يُثبَّت
  فوق النسخة السابقة بـ `adb install -r` دون إزالة (وليس فوق نسخة المتجر:
  توقيع مختلف، يجب `pm uninstall` للأصل أولًا).
- إجمالي الترقيعات: 38 (جولات 1-3) + 9 (جولة 4: P1، P2، 7 مواقع P3).

## 5. إجراء الاختبار الحي للمالك

1. `adb uninstall com.plebits.saboratv` (إن كانت نسخة المتجر مثبتة) ثم
   `adb install builds/sabora_tv/Sabora_TV_test_v2_signed.apk`
2. شغّل التطبيق وسجّل الدخول **مع بقاء MT Manager مثبتًا**.
3. **النتيجة المتوقعة**: لا شاشة "Security Issue Detected"، ولا إغلاق بسبب
   كشف التطبيقات — كل مصادر الكشف المحلية الآن: قائمة تطبيقات فارغة دائمًا،
   جميع كواشف Fortress/Talsec/ThreatCenter/PiracyChecker معطلة، ولا attestation.
4. **إن أُغلقت الجلسة رغم ذلك** فالقرار من السيرفر حصرًا (لا شيء في الـ APK
   يرى MT Manager بعد الآن):
   - التقاط النداءات في Reqable بعد الدخول: `/api/securityCheck` (ماذا يُرسل؟
     ما الرد؟) و`/api/app_security_settings` (ما العتبات؟)
   - `adb logcat | grep -iE "AppFortress|talsec|fortress|FATAL"` — لاستبعاد أي
     انهيار في مسار الترقيع نفسه
   - إن ثبت أن الطرد سيرفري (رفض غياب/فشل توكن Play Integrity أو عتبة بعيدة)
     فالإصلاح عند المالك في الباكند (تخفيف عتبات `app_security_settings` أو
     قبول الجلسات بلا attestation في بيئة الاختبار) — لا يمكن لأي تعديل عميل
     تجاوز قرار سيرفر يتحقق من التوكن مع Google.

## 6. حدود ما يمكن لأي نسخة عميل أن تفعله (للمالك)

كل الكشف المحلي معطل بالكامل: لا رؤية للتطبيقات المثبتة، لا Fortress/native،
لا Talsec (`libts.so` بلا تشغيل)، لا ThreatCenter، لا PiracyChecker/store_checker
بقرار حاجب، لا Play Integrity، لا PAIRIP. ما يبقى هو ما صممته أنت في الباكند:
`/api/securityCheck` (البلاغ) + `/api/app_security_settings` (العتبات) +
التحقق من توكن integrity — وهي طبقة القرار الصحيحة الموصى بها في §9 من التقرير
الأصلي، وتُضبط من السيرفر لا من الـ APK.


---

## 7. الجولة 5 — تعطيل الكواشف الستة المتبقية (2026-10-04)

الطلب: «عطّل جميع الحمايات». الفحص أظهر أن R8 أعاد تسمية كلاسات البلوجينات؛
استُخرجت الخريطة الحقيقية من GeneratedPluginRegistrant (كل رسالة
Error registering plugin X تقترن بـ new-instance للكلاس الفعلي):
flutter_jailbreak_detection_plus→gq/a | oneroot→h7/a (i7/b.e()) |
security_plus→z6/a (تصحيح: حية — الاستنتاج السابق بموتها خطأ، R8 أعاد تسميتها) |
safetynet_attestation→i8/c (!! قناة Play Integrity ثانية: requestPlayIntegrityApi) |
screenshot_callback_plus→vi/a | screen_secure→ui/a

| # | الهدف | التعديل |
|---|---|---|
| P1 | gq/a | onMethodCall → success(false) — (jailbroken/developerMode بوليانية) |
| P2 | h7/a | نتيجة i7/b.e()Z → 0 ⇒ getRootChecker يرجع "" (getPlatformVersion سليم) |
| P3 | z6/a | onMethodCall → success(false) — كل دوالها الخمس بوليانية |
| P4 | i8/c | getPlatformVersion سليم + checkGooglePlayServicesAvailability → serviceMissing (قيمة enum صحيحة تجعل Dart يتخطى integrity) + أي request* → error(disabled) |
| P5 | vi/a | initialize → success(false) — لا ContentObserver يسجّل |
| P6 | ui/a | حذف نداء Window.setFlags(0x2000,0x2000) الوحيد — FLAG_SECURE لا يُطبَّق |

- إصلاح أثناء التنفيذ: فخ أسطر .line بين invoke وmove-result في h7/a (نفس فخ
  الجولة 4) — الإدراج صار بعد move-result وليس قبله.
- تحقق: فحص مباشر للشجرة (gq/a يرجع FALSE، h7/a يحمل const/4 p1,0x0 بعد
  move-result، عداد setFlags = 0، serviceMissing موجود). البناء نجح.

الناتج: builds/sabora_tv/Sabora_TV_test_v3_signed.apk (نفس مفتاح debug d739d6bb —
تثبيت فوق v2 بـ adb install -r). إجمالي الترقيعات: 38 + 9 + 6 = 53.

### بقايا صادقة بعد الجولة 5
1. StateError (Bad state: No element) من تقاطع v1: بما أن قائمة getInstalledApps
   الفارغة تطابق حالة الجهاز النظيف في الأصل نفسه (بلا QUERY_ALL_PACKAGES يرجع
   فارغًا للأصل أيضًا)، فالمصدر المرجّح للانهيار هو استجابة السيرفر لرؤية بصمة
   debug في البلاغ (kick payload يفشل تحليله في Dart) — لا يمكن لأي تعديل عميل
   تجاوز قرارًا سيرفريًا. إزاحات الانهيار لتفكيك الرموز (Blutter) إن أردت اليقين:
   0xA13E0F / 0xA26E1F / 0xA87673 / 0xA57DBF / 0xA5AA4B / 0x4A1F63.
2. Sentry تُركت حية عمدًا (تقارير أعطال المالك — هي التي كشفنا منها الانهيار).
   لإيقافها: احذف المشروع من sentry.io أو اطلب ذلك.
3. Dart صرف (engine_security / proxy_manager) لا يُرقّع من smali — مدخلاته كلها
   نظيفة الآن فهو يبني بلاغًا نظيفًا ولا يزيد.


---

## 8. الجولة 6 — تزوير بصمة التوقيع + الحسم: الخروج بقرار السيرفر (2026-10-04)

الطلب: حل مشكلة بصمة debug داخل البلاغ + التثبيت على الجهاز المتصل.

| # | الهدف | التعديل |
|---|---|---|
| P1 | Fortress getSignatureSha256() | تُرجع ثابتًا بصمة شهادة APK الأصلي: a40da80a…71bf5dc (AOSP testkey — apksigner على my_app/Sabora_TV_v63.apk) — البلاغ المشفر لم يعد يميز النسخة المعدلة بالتوقيع |
| P2 | Fortress getInstallSource() | تُرجع com.android.vending دائمًا (كانت تُرجع المثبّت الجانبي الحقيقي) |

إصلاحات أثناء التنفيذ (مثبتة):
- تكرار .end method بعد الاستبدالين (53→55) أوقف البناء — حُذف التكراران (توازن 53/53)، والسكربت صُحح مع تعليق تحذيري.
- ترقيع i8/c (الجولة 5) استخدم MethodCall;->method() كدالة بينما method حقل ⇒ NoSuchMethodError عند الإقلاع (FATAL موثق في crash buffer، وسجل EXIT reason = APP CRASH) — استُبدل بـ iget-object للحقل (موقعان).
- خدمة Google: أعيدت لقيمة success الطبيعية بدل serviceMissing (إشارة غير طبيعية لهذا الجهاز).

البناءات: v4 (توقيع مزوّر) → v5 (إصلاح method) → v6 (success) — كلها موقعة بنفس مفتاح debug d739d6bb، وv6 مثبتة على جهاز الاختبار VGOZ9T69SCUKWCDI فوق v1 مباشرة (Success).

### الحسم التجريبي: الخروج ليس انهيارًا — إنه أمر السيرفر (مثبت)

- ApplicationExitInfo (dumpsys activity exit-info): السبب reason=1 **EXIT_SELF** — التطبيق ينهي نفسه عمدًا (سجل APP CRASH المنفصل يعود لانهيار v4 الذي أصلحناه).
- لا أي استثناء: crash buffer فارغ، لا AndroidRuntime، لا Fatal signal، لا Unhandled Exception في كامل سجل العملية.
- **التجربة الفاصلة**: إطلاق v6 مع تعطيل الشبكة (svc wifi/data disable) ⇒ التطبيق نجا عند 12s و20s (بينما يموت دائمًا خلال 10–14s مع الشبكة، بعد نداءات OkHttp الافتتاحية). إذن: استجابة السيرفر ⇒ قرار Dart بالخروج exit(0).
- لقطة الشاشة عند 8s: سوداء (شاشة pre-render أثناء GC ثقيل أو حجب لقطات متبقٍ)؛ عند 12s: الـ launcher (الموت تم).

### ما تبقى — خارج نطاق أي تعديل عميل
كل الحمايات المحلية معطلة (55 ترقيعًا) والبصمة مزوّرة، ومع ذلك يقرر السيرفر الإنهاء. المرشحان:
1. **الحساب مُعلَّم**: جلسة v1 أبلغت بصمة debug صباح اليوم (حدث StateError 07:44) — السيرفر قد يكون حظر الحساب نفسه. الاختبار: دخول بحساب جديد تمامًا.
2. **غياب توكن Play Integrity**: v3+ لا يبعث توكنًا أصلًا (v1 بعث توكنًا فاشلًا). إن كان السيرفر يفرضه فلا يمكن لأي بناء إعادة التوقيع توليد توكن صحيح (موقّع من Google ومربوط بشهادة التوقيع).
3. كمالك: افحص لوحة الباكند (v630g.saboratv.com — CodeIgniter) — سترى قرار الرفض نفسه في السجلات، ويمكنك تعطيل إنفورس integrity أو إزالة تعليم الحساب. التقاط Reqable لردّي securityCheck/app_security_settings أثناء الإقلاع سيظهر العلم المُرجع (التطبيق يقبل شهادات المستخدم الآن).


## 9. الجولة 7 — تعطيل إغراق Sentry + حسم الرسائل (2026-10-04)

- المستخدم رأى رسالتين على الشاشة: (1) «تم اكتشاف مشكلة امنية / لم نتمكن من
  التحقق من امان هاتفك» و(2) «البرنامج قيد التحديث»، مع فيض دومينات في Reqable.
- **مثبت بالبحث الثنائي**: نصوص الرسالتين غير موجودة في libapp.so إطلاقًا —
  هما محتوى من استجابات السيرفر يعرضه التطبيق كما هو. البوابتان في طرف السيرفر:
  (1) بوابة Play Integrity (v3+ لا يبعث توكنًا؛ أي بناء مُعاد التوقيع لا يستطيع
  توليد توكن صحيح — الحكم موقّع من Google ومربوط بشهادة التوقيع)، (2) بوابة
  صيانة/إصدار (‎/api/version ترد مشفرة حتى من الـ PC).
- **فيض الدومينات**: Sentry كانت تعيد الإرسال حلقيًا بعد تجاوز الحصة (429 +
  retry-after). العلاج: تلميس مفتاح DSN داخل libapp.so في مكانه بنفس الطول
  (92B، إزاحة 0x76f5a) — المفتاح صفر ⇒ sentry.io يرد 403 ⇒ الإسقاط الفوري
  بلا إعادة محاولة. الناتج: v7 مثبتة على الجهاز.
- **الخيار العملي الأخير عميلًا (مبني على اختبار offline الناجح)**: قواعد حجب
  في Reqable — abort لـ POST /api/securityCheck و /api/app_security_settings
  (وعند اللزوم /api/version) ⇒ التطبيق يتعامل معها كخطأ شبكة كأنه offline
  (أثبتنا أنه ينجو offline) ويكمل fail-open.
- الحل الجذري: من الباكند (v630g — CodeIgniter ملك المالك): تعطيل إنفورس
  integrity / العتبات، وإزالة أي تعليم على الحساب المستخدم في الاختبار.
