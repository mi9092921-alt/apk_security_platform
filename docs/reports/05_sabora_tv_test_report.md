# تقرير اختبار Sabora TV v63 — اختبار مصرّح به لملك التطبيق

> **السياق**: اختبار على تطبيق المالك نفسه (`com.plebits.saboratv` — Sabora TV
> v63، تطبيق **Flutter**) بتاريخ 2026-10-02. الهدف: تعطيل LicenseCheck، تجهيز
> اعتراض كامل للترافيك على جهاز حقيقي، وفهم منطق التطبيق. النسخة المعدلة
> **للاختبار المحلي فقط ولا تُوزَّع أبدًا**.
>
> **منهجية الأدلة** (قاعدة المشروع): كل نتيجة **مثبت** (مشاهَد في سجل/كود) أو
> **استنتاج** (مرجّح بمساره) أو **فرضية** (غير مختبرة — لا تُقدم كحقيقة).

---

## 1. الملخص التنفيذي

| السؤال | الإجابة |
|---|---|
| ما هو أصعب تطبيق في الحملة؟ | **نعم — بفارق كبير.** 5 حزم حماية متوازية + pinning + مخزن CA خاص |
| LicenseCheck (PAIRIP) موجود؟ | نعم — عُطّل بحذف سطر واحد (كما Mento/MIDEO) |
| كم طبقة حماية ذاتية؟ | **5 حزم**: Fortress مخصص + Talsec freeRASP + flutter_protector + signature_checker (PiracyChecker) + ThreatCenter + store_checker |
| هل كشف البروكسي/الـ VPN حقيقي؟ | **نعم — ثنائي الطبقة**: فحوص Java شاملة + فحوص JNI native (`libapp_fortress_native.so`) |
| الطرد بعد الدخول من السيرفر؟ | **الآلية موجودة ومثبتة بالكود**: `/api/securityCheck` (بلاغ) + `/api/app_security_settings` (إعدادات عن بعد) + Play Integrity (nonce + cloudProjectNumber) |
| هل عُطّل كل شيء؟ | **نعم — 38 ترقيعًا** في Java/smali + NSC + ترقيع BoringSSL داخل libflutter.so |
| النسخة المعدلة | `builds/sabora_tv/Sabora_TV_test_signed.apk` (توقيع debug `d739d6bb...`) — **جاهزة للتثبيت** |

## 2. البنية الثابتة (مثبت)

```
package: com.plebits.saboratv | Flutter (Dart AOT) | arm64-v8a فقط | 62.6MB
minSdk ? → targetSdk 36 (Android 16 compile)
```

| المكوّن | الهوية | الدور |
|---|---|---|
| `libapp.so` (11.5MB) + `libflutter.so` | Flutter/Dart AOT | منطق التطبيق كله |
| `libapp_fortress_native.so` (14KB) | **Fortress JNI** | كواشف native: proxy/vpn/root/emulator/hook/frida:27042 |
| `libts.so` (7.3MB!) | **Talsec RASP native** | `scan_for_frida_server_all_ports` + كشف `/memfd:frida-agent` (فحص ذاكرة) |
| `certs.ts` (أصول) | **مخزن CA خاص بـ Dart — 148 شهادة** | SecurityContext مستقل تمامًا عن مخزن النظام |
| `libsentry-android.so` | Sentry | تقارير أعطال (+ `enable-root-check`) |
| libmodft2/pdfium/png, jniPdfium | عارض PDF | محتوى تعليمي |

**بصمات في الـ Manifest** (مثبت):
- `android:name="com.pairip.application.Application"` — PAIRIP هو كلاس الدخول
- `<uses-permission android:name="com.android.vending.CHECK_LICENSE"/>`
- `decryption_api_key = /6ADFidAgnlZEtNUNhuXr2dwZC2e7wHYJNG8HsSa2ss=` (AES-256)
- `verification_key = MFkw...` (مفتاح EC P-256 عام — تحقق تواقيع من جهة العميل)
- **`<queries>`: ~150 حزمة يفحص وجودها** — Reqable وHttpCanary وPCAPdroid وHTTP
  Toolkit وVPN_APPS وMagisk/Xposed ومحاكيات وأدوات إخفاء الجذر وضرب FLAG_SECURE

### معلومات الدومينات (مثبت من NSC وسلاسل Dart)
| الدومين | الدور | الحماية |
|---|---|---|
| `v630g.saboratv.com` | **الباكند الأساسي** (API) | system-CAs فقط (Dart) + certs.ts |
| `app.saboratv.com/api/version` | بوابة الإصدار | — |
| `cdn.saboratv.com` + `cdn2` | محتوى | **pin-set بـ 8 مفاتيح SHA-256** |
| `vz-8ee2837d-c66.b-cdn.net` | Bunny CDN (فيديو) | **pin-set بـ مفتاحين** |

## 3. فهم منطق التطبيق — نموذج الأمن (مثبت بالكود)

### 3.1 خريطة الباكند (من سلاسل libapp.so)
المصادقة: `/api/login?phone=yes&email=`، `/api/refresh_token`، `/api/update_password`،
`/api/userdata?auth_token=` — **توكن auth_token يمر في الـ URL** (لا الهيدرات!)
المحتوى: `/api/home_page/`، `/api/fetch_courses_mobile`، `/api/course_details_by_id`،
`/api/watch_video?data=`، `/api/start_watching`، `/api/send_watch_logs` (تتبع مشاهدة)
المدفوعات: `/api/createPayment?data=`، `/api/enroll_to_paid_course`
**الأمن**: `/api/securityCheck(` + `/api/app_security_settings` + `/api/user_logged`

### 3.2 نموذج البلاغ الأمني — `EngineSecurityCheckModel`
يجمع Dart نتائج المصادر كلها ويبعثها للسيرفر (يُستنتج أنه عند الأحداث/الدخول):

| البادئة | المصدر | الحقول |
|---|---|---|
| `fProtector*` / `fProtect*` | **Fortress** (القناة `com.app.fortress/security`) | IsProxyActive, IsVPNActive, IsVPNInterfaceActive, IsRooted, IsEmulator, IsDeveloperOpts |
| `aFis*` | حزمة aFis | isProxy, isVpn, isRooted, isEmulator, isHooked, isDebugger |
| `securityPlus*` | SecurityPlus | IsRooted, IsEmulator, IsDeveloper |
| `FSecurityToolkit*` | **flutter_security_toolkit** (ThreatCenterApi) | IsRooted, IsHooking, IsEmulator |
| أخرى | flutter_protector | isProxySet, isVpnConnected, checkForSniffingApps... |

**رسالة الحجب** (مثبتة في libapp.so):
> "Security Issue Detected" — "- Disable VPN/Proxy" / "- Disable hooking tools" /
> "- Not opening from emulator" / "For security reasons, you can only use the
> software after consulting technical support."

### 3.3 آلية الطرد بعد الدخول — الجواب المثبت
1. `/api/securityCheck(` — **نقطة بلاغ فعلية للسيرفر**: التطبيق يرسل حالة الأمن
   (EngineSecurityCheckModel) — **السيرفر يملك قرار إنهاء الجلسة**
2. `/api/app_security_settings` — **إعدادات أمنية تُجلب عن بُعد**: عتبات الحجب
   قابلة للتبديل من الخادم دون تحديث التطبيق (kill-switch)
3. `requestAttestation` (Fortress) — **Play Integrity Standard API** بـ nonce +
   `cloudProjectNumber`: الحكم يُحسب على خوادم Google عن بصمة التوقيع؛ النسخة
   المُعاد توقيعها ستحصل على حكم غير مطابق (نفس سيناريو Mento §8)
4. Fortress يفحص **مصدر التثبيت** ضد قائمة متاجر موثوقة (Play/Amazon/Huawei/
   Samsung/Oppo/Xiaomi)

> **خلاصة النموذج**: الكشف محلي (5 حزم) + البلاغ للسيرفر (securityCheck) +
> الإنفورس هجين (app_security_settings عن بعد + Play Integrity عبر Google).
> هذا أقوى تصميم في الحملة — لكنه بقي **سطرًا واحدًا لكل فحص** عن التعطيل.

## 4. الحصيلة الكاملة للحمايات وما حدث لكل واحدة

| # | الحماية | موقعها | المصير في النسخة المعدلة |
|---|---|---|---|
| 1 | **PAIRIP LicenseCheck** | `com/pairip/application/Application.smali` | ✂️ حذف نداء `checkLicense` |
| 2 | **Fortress** (18 دالة) | `com/app/fortress/` + JNI | ✂️ 10 كواشف→false، native×6→unbound، `nativeCheck`→false، `isFromTrustedSource`/`verifySignature`→true |
| 3 | **Talsec freeRASP** | `e7/d` (pigeon bridge) + `libts.so` | ✂️ حالة `start` لا تشغّل المحرك أبدًا (نجاح وهمي — libts.so لا يُحمّل منطق RASP) |
| 4 | **flutter_protector** | `oi/k` + مساعدات | ✂️ `e()`(root)/`f()`(vpn-iface)→false + isProxySet/isVpnConnected/isDeveloperOptionsEnabled→false |
| 5 | **فحص تطبيقات الالتقاط** | `jp/b.h` (الوحيد لـ oi/i) | ✂️ no-op — Reqable/HttpCanary المثبتة لا تُرى |
| 6 | **signature_checker** (PiracyChecker) | `k8/g` + كولباك `k8/a..f` | ✂️ كل `doNotAllow` يسلّم TRUE — كل الفحوص "صالحة" (⚠️ PiracyChecker **ليس** كودًا ميتًا — صُحّح الافتراض) |
| 7 | **store_checker** | `dq/a` | ✂️ `getSource` يرجع `com.android.vending` دائمًا |
| 8 | **ThreatCenter** | `l8/a` | ✂️ hooks/root/simulator→false |
| 9 | **Pinning + NSC** | `network_security_config.xml` | ✂️ إزالة pin-sets (CDN) + إضافة `user` anchors في base+domains |
| 10 | **Dart TLS** (لا يقرأ NSC إطلاقًا) | `libflutter.so` BoringSSL | ✂️ `ssl_crypto_x509_session_verify_cert_chain`→`return 1` عند 0x753f78 |
| 11 | **FLAG_SECURE** | `MainActivity` | ✂️ `addFlags(0x2000)`→`addFlags(0)` — لأخذ لقطات أدلة أثناء الاختبار فقط |

**السكربتات**: `work/sabora_tv/sabora_tv/patch_sabora.py` (22) + `patch_sabora2.py` (16) +
`patch_sabora3.py` (2 دالة device_apps + 3 نقاط فرض FLAG_SECURE) — كلاها
يفشل بصوت عالٍ لو لم يجد هدفه (لا نجاح صامت).

### 4.1 التحقق الحي على الجهاز الحقيقي (VGOZ9T69SCUKWCDI — مثبت)
| الخطوة | النتيجة |
|---|---|
| إزالة الأصل + تثبيت النسخة المعدلة | `Success` ×2 |
| إقلاع التطبيق | pid مستقر — **لا logcat لـ LicenseClient/Talsec/AppFortress إطلاقًا** |
| Crash؟ | صفر FATAL |
| لقطة شاشة | محجوبة بقفل الجهاز (Keyguard) — تُلقط بعد فتح المالك للجهاز |

## 5. نقاط دقيقة وُثّقت أثناء الهندسة العكسية

0. **جولة 3 — قائمة الأدوات المشبوهة مخزنة في Dart نفسه** (مثبت، 2026-10-02):
   سلاسل `bin.mt.plus`، `com.guoshi.httpcanary(.premium)`، `com.reqable.android`،
   `mobi.acpm.*`، `tech.httptoolkit...` موجودة في `libapp.so` وغائبة كليًا عن
   smali — أي أن Dart يجلب **قائمة تطبيقاتك المثبتة** عبر بلوجين
   `g123k/device_apps` ويقارنها بقائمته المحلية. على جهاز الاختبار المثبت عليه
   MT Manager وReqable كانا سيُكتشفان. الترقيع (سكربت `patch_sabora3.py`):
   - `getInstalledApps` → قائمة فارغة دائمًا
   - `isAppInstalled` → false دائمًا
   - الدوال الوظيفية (openApp/openAppSettings/getApp/uninstallApp) بقيت سليمة
1. **حماية الشاشة الثلاثية فرضت FLAG_SECURE وقت التشغيل** (مثبت): لقطة
   screencap رجعت 0-byte بعد الإقلاع رغم إزالة `addFlags(0x2000)` من
   MainActivity — Dart يستدعي فرض الحماية لاحقًا عبر 3 قنوات. اعتُلّ الثلاث:
   - Fortress `setScreenProtection(Z)Z` → يرجع true بلا لمس النافذة
   - flutter_protector `oi/k.h(Z)V` (setFlags/clearFlags) → no-op
   - Talsec `g7/j.c(Activity,Z)` (blockScreenCapture impl) → no-op


1. **كشف البروكسي ثنائي الطبقة** (مثبت): Fortress native يقرأ `ProxySelector`,
   `Proxy.getDefaultHost()`, `LinkProperties.getHttpProxy()`, `Settings.Global/
   Secure "http_proxy"`, خصائص النظام (`http.proxyHost`, `socksProxyHost`,
   `wifi.http_proxy.host`, `net.gprs.http-proxy`) — **وفوقها فحص native JNI**.
   لذلك "حساسية البروكسي" التي لاحظتها حقيقية وليست انطباعًا.
2. **كشف الـ VPN يشمل واجهات** `tun/tap/ppp/ipsec/utun` + `TRANSPORT_VPN` +
   `/proc/net/route` — أي أن **Reqable نفسه (VPN محلي) كان سيُكشف** لو بقي
   كاشف Fortress/Talsec/flutter_protector حيًا.
3. **مخزن `certs.ts` (148 CA)** يعني أن Dart يستبدل مخزن الثقة كليًا — ترقيع
   المحرك (return 1) يتجاوز ذلك بنيويًا بلا لمس الملف.
4. **خطأ أداة 05 اكتُشف وأُصلح** (مثبت): مفتاح التخزين المؤقت لم يكن يتضمن
   revision المحرك — أعاد استخدام نسخة TebVerse الرمزية ففشلت البصمة. الإصلاح:
   `unstripped_{rev}_{abi}.so`. بعد الإصلاح: بصمة فريدة 32B عند 0x753f78،
   المحرك rev `a10d8ac38de835021c8d2f920dbf50a920ccc030`.
5. **تسلسل R8 جعل PiracyChecker يبدو كودًا ميتًا** (استنتاج صُحح بقراءة أعمق):
   كلاسات `k8/*` هي كولباكات signature_checker — أصلًا مكتبة javiersantos
   PiracyChecker تعمل كمحرك تحقق للتوقيع/المتجر/التطبيقات غير المصرح بها.

## 6. خطة الاعتراض على الجهاز الحقيقي (الخطوة التالية للمالك)

> نفس إجراء Mento الناجح (§7 في docs/reports/02_mento_traffic_interception.md) — لكن هذه
> المرة كل حواجز الكشف مُعطلة داخل التطبيق نفسه.

1. **فك قفل الشاشة → تثبيت النسخة**: `adb install -r builds/sabora_tv/Sabora_TV_test_signed.apk`
   (الأصل موجود على الجهاز؟ يجب `pm uninstall` أولاً — توقيع مختلف)
2. **Reqable**: تثبيت من Play → منح VPN → تثبيت شهادة CA كـ **مستخدم**
   (النسخة المعدلة تثق بشهادات المستخدم عبر NSC، وDart يقبل كل شيء عبر ترقيع المحرك)
3. **شغّل التطبيق** — ما يُتوقع ملاحظته في Reqable:
   - `GET https://app.saboratv.com/api/version?data=...` — بوابة الإصدار
   - `POST/GET https://v630g.saboratv.com/api/...` — **جلسة الباكند مفكوكة بالكامل**
     (login، userdata، home_page... لاحظ `auth_token` في الـ URL)
   - `GET https://v630g.saboratv.com/api/app_security_settings` — **اقرأ الرد**:
     يكشف عتبات الحجب عن بعد
   - نداءات `/api/securityCheck` — راقب ماذا يُرسل التطبيق وحالة الاستجابة
   - فيديو من `vz-...b-cdn.net`/`cdn.saboratv.com` — مفكوك (الـ pinning أُزيل)
4. **بعد تسجيل الدخول**: راقب أي نداء يلي الدخول مباشرة — إن جاء `securityCheck`
   بحالة "secure" واستمرت الجلسة فالبلاغ كان المصدر الوحيد للطرد؛ إن طُردت
   الجلسة فالإنفورس إضافي في السيرفر (يفحص توكن Play Integrity ربما) — سيظهر
   في نفس الجلسة المفكوكة
5. **إن لم يُفك شيء Dart**: راجع أن Reqable يعمل فعلًا (أيقونة VPN) — الشهادة
   المستخدمة من الجولات السابقة تكفي

### نقاط ملحقة أثناء الجولة
- إن ظهرت شاشة "Security Issue Detected": التقط logcat (`adb logcat | grep -iE
  "AppFortress|talsec|TalsecScreenProtector"`) — يعطي أي فحص بقي حيًا (لا يُتوقع)
- Play Integrity: إذا رفض السيرفر الجلسة بسبب attestation، ستظهر النداءات
  `playintegrity.googleapis.com` في الجلسة — الدليل على إنفورس السيرفر

## 7. المخرجات والملفات

| الملف | الوصف |
|---|---|
| `builds/sabora_tv/Sabora_TV_test_signed.apk` | **النسخة المعدلة الموقعة — للتثبيت** (محلية فقط) |
| `work/sabora_tv/sabora_tv/sabora_decoded/` | شجرة smali المفكوكة بالترقيعات |
| `work/sabora_tv/sabora_tv/patch_sabora.py` + `patch_sabora2.py` | سكربتا الترقيع (38 ترقيعًا موثقًا) |
| `work/flutter_engine/patch_evidence_arm64.json` | أدلة ترقيع المحرك (offset, pattern, stub) |
| `res/xml/network_security_config.xml.orig` (داخل شجرة الفك) | NSC الأصلي |
| `libflutter.so.orig` (داخل شجرة الفك) | المحرك الأصلي |

## 8. التنظيف (عند الانتهاء)

- إيقاف Reqable وإزالة شهادته من مخزن المستخدم
- حذف النسخة المعدلة من الهاتف وإعادة تثبيت الأصل
- `work/sabora_tv/sabora_tv/sabora_decoded/` (~271MB) — تُحذف؛ يُحتفظ بالسكربتات وأدلة الترقيع
- **النسخة المعدلة تقبل أي شهادة TLS — لا تُوزَّع ولا تُخزَّن خارج بيئة الاختبار**

## 9. التوصيات الأمنية للمالك (من واقع هذا الاختبار)

1. **لا تعتمد على حزم الحماية خمسة كطبقة قرارات** — كلها سطر-ترقيع واحد؛
   اعتمد القرار على السيرفر حصراً (وهذا موجود عندك — أبقه)
2. **`/api/app_security_settings` ممتاز** — حوّل الحجب المحلي أيضًا لقرار سيرفر
   (التطبيق يبلّغ، والسيرفر يقفل الجلسة — الكشف المحلي يستهدف تعطيله دائمًا)
3. **Play Integrity**: تأكد أن `/api/securityCheck` وlogin يرفضان حكم
   integrity غير مطابق للتوقيع الرسمي (أثبتت الجلسات السابقة أن Google نفسها
   ترفض التوقيعات غير الرسمية — الربط من طرفك كافٍ)
4. **`auth_token` في الـ URL** (مثبت في مسارات API): الـ URLs تُسجَّل في سجلات
   الخوادم/البروكسي/CDN — انقل التوكن لهيدر `Authorization`؛ الـ URLs المذكورة
   أعلاه تُظهره بارزًا
5. **حساسية البروكسي** التي صممتها تعمل ضد المهاجم العادي على جهاز نظيف
   (يبني APK ويفشل في توقيعه) — لكنها ليست حاجزًا أمام من يملك أدوات إعادة
   البناء؛ المفتاح يبقى في (3)

---

## 10. الجولة 4 — إلغاء الحماية بالكامل وحل "يعرف أنني مثبّت MT Manager" (2026-10-04)

> طلب المالك بعد الملاحظة الحية: التطبيق يغلق بعد تسجيل الدخول مباشرة ويعرف
> أن MT Manager مثبّت على الجهاز. هذه الجولة تُغلق كل المسارات المتبقية.

### 10.1 سبب المشاهدة (مثبت)
- قائمة المراقبة (**142 حزمة** بينها `bin.mt.plus`) مضمنة في `<queries>` بالـ
  Manifest وفي Dart، والتطبيق **بلا** `QUERY_ALL_PACKAGES` — فالقائمة هي حرفيًا
  ما يستطيع التطبيق رؤيته على Android 11+.
- Dart يجلب قائمة تطبيقات الجهاز عبر بلوجين `g123k/device_apps` ويقارنها بالقائمة
  ثم يبعث `/api/securityCheck` بعد الدخول — والسيرفر يملك قرار إنهاء الجلسة (§3.3).
- على النسخة الأصلية هذا سلوك تصميمي. على نسخة الجولات 1-3: `getInstalledApps`
  قائمة فارغة و`isAppInstalled` false (§5.0) — فأي طرد لاحق مصدره السيرفر
  (Play Integrity للتوقيع debug، أو عتبات `app_security_settings`).

### 10.2 ترقيعات الجولة 4 (`work/sabora_tv/patch_sabora4.py` — قابل لإعادة التشغيل)
| # | الهدف | الأثر |
|---|---|---|
| P1 | `hj/d.smali` `onListen` → `return-void` | قناة `appsMonitoring` لا تسجّل مستقبلًا أبدًا (Dart لا يشير إليها في libapp.so — حماية مضاعفة؛ `onCancel` آمن لأنه يفحص null) |
| P2 | `AppFortressPlugin.requestAttestation`: قراءة `cloudProjectNumber` → `const-wide/16 v0, 0x0` | كل استدعاء يدخل مسار `CONFIG_ERROR` المدمج (`result.error`) — **Play Integrity لا يُلمَس إطلاقًا** |
| P3 | 7 مواقع `getInstalledPackages`/`getInstalledApplications` متبقية → `ArrayList` فارغ | PiracyChecker (4437)، f7/n3 (698)، f7/z3 (7299)، t8/m (75، 287)، bp/g (6189)، hj/c (109) — **لا يرى أي كود أي تطبيق مثبت** |

- إصلاحان أثناء التنفيذ: تكرار `.end method` في `hj/d.smali` بعد P1 (أُزيل)،
  وفرع idempotency في P2 (تشغيل أول متوقف حفظ P1/P2 قبل التوقف عند فحص شكل
  `PiracyChecker` — سببه أسطر `.line` الفاصلة بين invoke و`move-result-object`).
- **تحقق**: صفر مواقع تعداد حية بعد الترقيع (grep على `smali` و`smali_classes2`)؛
  البناء نجح من الشجرة المرقّعة نفسها.

### 10.3 الناتج
`builds/sabora_tv/Sabora_TV_test_v2_signed.apk` — debug `d739d6bb...` (نفس مفتاح
v1 فيُثبَّت فوقها بـ `adb install -r` بلا إزالة). يشمل الجولات 1-3 (38 ترقيعًا)
+ الجولة 4 (P1-P3).

### 10.4 حدود ما يفعله العميل (مهم للمالك)
كل الكشف المحلي معطل: لا رؤية للتطبيقات المثبتة، لا Fortress/Talsec/
ThreatCenter/PiracyChecker/store_checker، لا Play Integrity، لا PAIRIP. إن
أُغلقت الجلسة بعد الدخول رغم ذلك فالقرار من السيرفر حصرًا: (أ) رفض غياب توكن
integrity، أو (ب) عتبات `app_security_settings`. التمييز عمليًا: التقاط نداء
`/api/securityCheck` بعد الدخول في Reqable (الحقول كلها secure؟ ما الرد؟) —
وإن ثبت أن القرار سيرفري فعلاً فعلاجه عند المالك في الباكند وليس في الـ APK.
