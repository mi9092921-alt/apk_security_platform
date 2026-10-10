# Playbook: أنماط تجاوز الحماية الذاتية المحلية

> مستخرج من جولات الحملة (كل نمط مُطبق فعليًا وبتقريره). للاستخدام على تطبيقات
> المالك فقط.

---

## المبدأ

كل فحص أمني **محلي** (Java/Kotlin/smali أو JNI native) قابل للتعطيل بترقيع
سطر/دالة — حتى حزم RASP التجارية. الحمايات التي **لا تُعطل محليًا** هي الحكم
عن بعد: attestation من Play Integrity، App Check، وقرار الخادم. **صمّم على هذا
الأساس**: الكشف المحلي يرفع كلفة المهاجم، لكن القرار يجب أن يُبنى في الخادم.

---

## الأنماط الثمانية

### 1. فحص Developer Mode
- **الشكل**: `Settings$Secure/$Global.getInt("development_settings_enabled")`
  — إما حوار أصلي من MainActivity أو MethodChannel/EventChannel يغذي Dart.
- **الترقيع**: فرض النتيجة 0 (`const/4 reg, 0x0`) بعد كل `getInt` في كل المواقع.
- **أمثلة**: TebVerse (`work/tebverse/patch_devmode.py` — موقعان)، MIDEO
  (`work/mideo/patch_mideo_devwatcher.py` — EventChannel يراقب 3 إعدادات لحظيًا).

### 2. فحص التوقيع الذاتي
- **الشكل**: PackageManager → SHA-256 للتوقيع الحالي مقابل قائمة بيضاء من ثوابت
  base64 داخل smali (غالبًا مُبهم R8 مثل `j3.smali`).
- **الترقيع**: استبدال الثوابت ببصمة debug keystore المستخدم في التوقيع.
- **مثال**: TebVerse `j3.smali` — البصمات لم تكن مخزنة hex في أي ملف آخر (نقطة واحدة).

### 3. RootBeer (كشف الجذر)
- **الشكل**: `libtoolChecker.so` (com.scottyab.rootbeer) — رموز فحص su.
- **الترقيع**: يُعطل عبر أصحابه (الفحص المجمع) أو قواعد القرار.

### 4. حزم RASP التجارية/المخصصة
- **الشكل**: Fortress (قناة `com.app.fortress/security` + JNI)، Talsec freeRASP
  (pigeon bridge + `libts.so` مع فحص ذاكرة ضد Frida)، flutter_protector،
  SecurityPlus، flutter_security_toolkit/ThreatCenter، signature_checker
  (PiracyChecker)، store_checker.
- **الترقيع** (Sabora — 38 ترقيعًا): كواشف→false، native×6→unbound،
  `nativeCheck`→false، `start` لا يشغل محرك RASP (نجاح وهمي)، كولباكات
  PiracyChecker `doNotAllow`→TRUE، `getSource`→`com.android.vending` دائمًا.
- **تنبيه بنيوي**: R8 قد يجعل الكولباكات تبدو كودًا ميتًا — تحقق قبل الافتراض
  (كانت PiracyChecker على وشك أن تُصنّف خطأً كودًا ميتًا في Sabora).

### 5. كواشف JNI native
- **الشكل**: `libapp_fortress_native.so` (proxy/vpn/root/emulator/hook/frida)
  — قراءة ProxySelector، LinkProperties، خصائص النظام، `/proc/net/route`،
  منافذ frida الافتراضية…
- **الترقيع**: فك ربط الدوال native (`unbound`) وإرجاع false من الجانب Java.
- ⚠️ كشف البروكسي/الـ VPN ثنائي الطبقة (Java + JNI) — أعطِل الطبقتين (Sabora §5).

### 6. تعداد التطبيقات المثبتة
- **الشكل**: بلوجين `g123k/device_apps` + قائمة تطبيقات مشبوهة **مخزنة في
  libapp.so نفسه** (Reqable، HttpCanary، MT Manager، Http Toolkit…).
- **الترقيع**: `getInstalledApps` → قائمة فارغة دائمًا، `isAppInstalled` →
  false؛ الدوال الوظيفية (openApp/uninstallApp…) تبقى سليمة (Sabora `patch_sabora3.py`).

### 7. حماية الشاشة (FLAG_SECURE)
- **الشكل**: قد تكون ثلاثية — `addFlags(0x2000)` في MainActivity **وفرض متأخر
  من Dart عبر قنوات متعددة** (Fortress `setScreenProtection`، flutter_protector
  `setFlags/clearFlags`، Talsec `blockScreenCapture`).
- **الترقيع**: `addFlags(0)` + تعطيل القنوات الثلاث — وإلا يبقى `screencap` يعيد
  0 بايت رغم إزالة العلم من الـ Manifest (ما حدث فعلًا في Sabora).
- **ملاحظة**: أبقِ التعطيل لجلسة الاختبار فقط؛ في الإصدار الرسمي هي ميزة.

### 8. PAIRIP LicenseCheck
- انظر [pairip-licensecheck-disable.md](pairip-licensecheck-disable.md).

---

## جرد الحملة: من عطّل ماذا

| التطبيق | الحمايات المكتشفة | المصير | السكربتات |
|---|---|---|---|
| Mento | PAIRIP فقط | ✂️ سطر واحد | `tools/02` |
| TebVerse | DevMode ×2 + فحص توقيع + RootBeer | ✂️ الثلاثة (v3) | `work/tebverse/patch_devmode.py` + تعديل `j3.smali` يدويًا |
| MIDEO | PAIRIP + 7 كلاسات Kotlin (محاكيات/جذر/Frida/شاشة/USB) + DevModeWatcher | ✂️ PAIRIP + DevModeWatcher (البقية Java قابلة للتعطيل عند الحاجة) | `work/mideo/patch_mideo_devwatcher.py` |
| Sabora TV | PAIRIP + 5 حزم + pinning + مخزن CA خاص + FLAG_SECURE ثلاثي + تعداد التطبيقات | ✂️ كلها — 38 ترقيعًا | `work/sabora_tv/patch_sabora{,2,3}.py` |

## قواعد سكربتات الترقيع (ممارسة Sabora)

- **يفشل بصوت عالٍ** إن لم يجد هدفه — لا نجاح صامت أبدًا.
- الأصل يُحفظ دائمًا `.orig` داخل شجرة الفك.
- idempotent — إعادة التشغيل لا تكرر التعديل.
- سجّل كل ترقيع (ملف، موقع، قبل/بعد) في تقرير التطبيق.

## حدود النموذج (لماذا لا يُطمئن التعطيل)

- **Play Integrity لا يُعطل محليًا**: Google نفسها رفضت حكم النسخة المعدلة
  ("App attestation failed" — مثبت بالاستجابة الخام في reports/02 §9.1).
- الحزم الخمس ليست طبقة قرارات — لكن بلاغ الخادم (`securityCheck`) والإنفورس
  البعيد (`app_security_settings` + Play Integrity) نموذج Sabora يظل التصميم
  الصحيح: الكشف محليًا هو الأضعف، والقرار في الخادم هو الأقوى.
