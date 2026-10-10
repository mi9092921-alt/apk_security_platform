# عدّة حملة الاختبار — الأتمتة + أدوات الخطوات الخمس

> ⚠️ **للاستخدام المصرّح به فقط**: هذه العدّة لتجارب المالك على تطبيقاته
> وأجهزته — كما هو موثق في README.md وdocs/campaign-overview.md.
> النسخ الناتجة **للتجارب المحلية ولا توزَّع أبدًا** (وتقبل أي شهادة TLS
> بعد أداة 05).

## الأمر الواحد — أداة الحملة الموحدة (ابدأ من هنا)

```bash
# تكشف Flutter/PAIRIP بنفسها وتشغّل الخطوات المناسبة فقط: 01→02→03→05→04
python tools/00_run_campaign.py my_app/TARGET.apk --dry-run   # معاينة الخطة
python tools/00_run_campaign.py my_app/TARGET.apk             # تنفيذ كامل
```

المخرجات: `work/<name>/<name>_decoded` + `builds/<name>/<name>_test_signed.apk`.
بعدها (إن وُجدت حمايات ذاتية): الأداتان 07 و06 على شجرة الفك، ثم إعادة البناء بأداة 04.

## الخط الكامل يدويًا (4 أوامر — 5 لتطبيقات Flutter)

```bash
NAME=TARGET   # مثال: MIDEO → NAME=MIDEO
APK=my_app/${NAME}_vXX.apk

# 1) فك الـ APK إلى smali + موارد
python tools/01_decode_apk.py "$APK" --out work/$NAME/${NAME}_decoded -f

# 2) تعطيل PAIRIP LicenseCheck (حذف نداء checkLicense — سطر واحد)
python tools/02_disable_licensecheck.py --dir work/$NAME/${NAME}_decoded

# 3) تجهيز اعتراض الترافيك لمكدس Java (ثقة شهادات المستخدم — بلا root)
python tools/03_setup_traffic_interception.py --dir work/$NAME/${NAME}_decoded

# 3.5) لتطبيقات Flutter فقط: تعطيل التحقق من الشهادات في محرك Dart
#      (Flutter يتجاهل NSC وشهادات المستخدم — يقرأ مخزن النظام فقط)
python tools/05_patch_flutter_tls.py --dir work/$NAME/${NAME}_decoded

# 4) تجميع + محاذاة + توقيع
python tools/04_rebuild_and_sign.py --dir work/$NAME/${NAME}_decoded \
    -o builds/$NAME/${NAME}_test_signed.apk

# تثبيت على جهاز متصل (بعد uninstall للأصل — توقيع مختلف)
adb install -r builds/$NAME/${NAME}_test_signed.apk
```

كل خطوة **متسقة (idempotent)** — إعادة تشغيلها على مجلد معدل مسبقًا لا تكرر التعديل.
الـ defaults مضبوطة على أمثلة الحملة الأولى (Mento للأدوات 01–04، TebVerse للأداة 05).

## ما تفعله كل خطوة بالضبط

| السكربت | العمل | المرجع |
|---|---|---|
| `01_decode_apk.py` | apktool decode (ينزّل apktool.jar تلقائيًا إن غاب) | — |
| `02_disable_licensecheck.py` | يحذف `invoke-static ... LicenseClient;->checkLicense` من `com/pairip/application/Application.smali` | [docs/reports/01_mento_licensecheck_disable.md](../docs/reports/01_mento_licensecheck_disable.md) |
| `03_setup_traffic_interception.py` | ينشئ/يرقّع `network_security_config.xml` (system+user trust) ويضيف السمة للـ manifest — **ترقية TebVerse**: يفحص محتوى NSC الموجود ويضيف user anchors داخل كل trust-anchors نظامية فقط (base + domains) | [docs/reports/03_tebverse_test_report.md](../docs/reports/03_tebverse_test_report.md) §5 |
| `04_rebuild_and_sign.py` | apktool build → zipalign → apksigner (debug keystore تلقائي) ويطبع بصمة SHA-1 — **نفس البصمة التي تظهر كـ `X-Android-Cert` في الترافيك** | — |
| `05_patch_flutter_tls.py` | لتطبيقات Flutter: يحدد revision محرك Flutter من داخل `libflutter.so`، ينزّل بناءه غير المقشّر من خوادم Google، يجد `ssl_crypto_x509_session_verify_cert_chain` ببصمة بايتات فريدة ويستبدل بدايتها بـ `return 1` — مكدس Dart يقبل أي شهادة بعدها (يتطلب `pyelftools`) | [docs/reports/03_tebverse_test_report.md](../docs/reports/03_tebverse_test_report.md) §14 |

### دروس مسجلة على الأداة 05 (من MIDEO وSabora)

- **مفتاح الكاش** أصبح `unstripped_{rev}_{abi}.so` — كان يعيد استخدام نسخة
  تتبعها المرة السابقة فتفشل البصمة (Sabora).
- **معلق**: التحديث إلى أسلوب artifacts.zip + المطابقة القناعية (تعليمات
  تعتمد على الموقع تُتجاهل) — المنهجية الجاهزة والمنفذة في
  `work/mideo/patch_mideo_flutter_tls.py` (MIDEO: فرق بناءات symbols.zip عن
  artifacts.zip لنفس الـ revision).

**أدوات عامة إضافية (لأي تطبيق أندرويد):**

| الأداة | العمل |
|---|---|
| `00_run_campaign.py` | الأمر الواحد أعلاه: كشف تلقائي + خط كامل + قائمة ما بعد البناء |
| `06_signature_whitelist.py` | استبدال قائمة تواقيع فحص التوقيع الذاتي (ثوابت base64 لـ SHA-256 داخل فئات PackageManager) — يحسب بصمة debug keystore تلقائيًا |
| `07_devmode_bypass.py` | تعطيل عام لفحوص Developer Mode في أي شجرة smali (يحل محل سكربتات Mento/MIDEO المخصصة) |
| `find_licensecheck.py` | بحث LicenseCheck/PAIRIP في APK مباشرة أو مجلد dex |
| `08_secret_hunt.py` | **المرحلة الجديدة** — صيد المفاتيح ونقاط الاتصال بالسيرفرات: يفحص كل أعضاء الـ APK (dex/assets/arsc/.so) بـ 32 قاعدة أسرار + جرد HTTPS/WSS/IP + ملفات حساسة. القيم الكاملة في JSON محلي فقط والملخص مخفي. التفاصيل: [docs/reports/06](../docs/reports/06_secret_hunt_campaign.md) |

## تعديلات خاصة بكل تطبيق (سلكربت داخل work/<app>/)

| السكربت | التطبيق | الغرض |
|---|---|---|
| `work/tebverse/patch_devmode.py` | TebVerse | تعطيل فحص Developer Mode (نمط عام لأي تطبيق يقرأ `development_settings_enabled`) |
| `work/mideo/patch_mideo_devwatcher.py` | MIDEO | تعطيل DevModeWatcher (EventChannel — 3 قراءات → 0) |
| `work/mideo/patch_mideo_flutter_tls.py` | MIDEO | ترقيع Flutter TLS بالمطابقة القناعية (أسلوب artifacts) |
| `work/sabora_tv/patch_sabora{,2,3}.py` | Sabora TV | 38 ترقيعًا: 5 حزم حماية + FLAG_SECURE الثلاثي + تعداد التطبيقات |
| ~~تعديل `j3.smali` يدويًا~~ | TebVerse | **أُتمت**: `tools/06_signature_whitelist.py` يعمم نفس النتيجة لأي تطبيق |

قواعد السكربتات: يفشل بصوت عالٍ إن لم يجد هدفه، يحفظ `.orig`، idempotent —
الأنماط العامة موثقة في
[docs/methodology/self-protection-bypass-patterns.md](../docs/methodology/self-protection-bypass-patterns.md).

## متطلبات

- Python 3.10+، Java (JDK) على PATH
- متطلبات الأدوات: `pip install -r tools/requirements.txt` (pyelftools للأداة 05، curl_cffi لسكربتات الـ recon، mitmproxy لإضافات الالتقاط)
- Android SDK build-tools (يكتشفها من `ANDROID_HOME` أو `C:\Users\Mosta\AppData\Local\Android\Sdk`)

## بعد التثبيت: رؤية الجلسة

الإجراء الكامل (بما فيه Flutter والدرس المسجل عن بروكسي Wi-Fi) في
[docs/methodology/traffic-interception-playbook.md](../docs/methodology/traffic-interception-playbook.md) —
الخلاصة: **Reqable على الجهاز (VPN شفاف) + شهادة كـ مستخدم + تحديث فلتر
Application لكل هدف جديد**، وبلا أي بروكسي Wi-Fi يدوي.
(لجلسة محاكي مجذر بـ mitmproxy: إضافة `work/mento/capture_addon.py`
لاستخراج التوكنات و`work/tebverse/tebverse_session_addon.py` لرأس تمييز الجلسة
أمام WAF.)

## تنبيهات

- النسخة الناتجة بتوقيع debug — **Play Integrity سيكتشفها ويرفض توكن App Check
  الخاص بها** (403 "App attestation failed" — مثبت في
  [docs/reports/02_mento_traffic_interception.md](../docs/reports/02_mento_traffic_interception.md) §9) — هذا سلوك مقصود يثبت عمل الحماية
- أي نقطة نهاية في خادمك تقبل طلبات من هذه النسخة بلا توكن App Check = **ثغرة إنفورس مفقودة** (النموذج: `requestSignUpOtp` في نفس التقرير)
- احذف النسخ المعدلة من الأجهزة والقرص بعد الانتهاء — خريطة التنظيف في [work/INDEX.md](../work/INDEX.md)

## أدوات مراقبة الإقلاع الحية — ماذا يحدث وأي الحمايات تشتعل؟

الأداتان 09 و10 تجيبان سؤال «**ماذا يحدث لحظة تشغيل التطبيق وأي الحمايات تشتعل؟**»
— الأولى تعمل بلا Frida على أي بنية (أصلية أو معدلة)، والثانية تلاحق كل استدعاء
حماية بخطافات حية (تحتاج frida-server على الجهاز). الخريطة النظرية لما ترصده
موجودة في [docs/app_logic/](../docs/app_logic/) لكل تطبيق.

### `09_boot_monitor.py` — مراقب الإقلاع (بدون Frida)

ثلاث قنوات متزامنة → خط زمني موحد: logcat مصنّف آليًا (PAIRIP/Talsec/Fortress/
RootBeer/Integrity/الأعطال/أول الدومينات) + لقطات واجهة دورية تلتقط حوارات
الحماية نصيًا (حتى الحوارات المرسومة من Dart — أسلوب TebVerse) + نبض العملية
(إقلاع بارد `am start -W` ولحظة الموت).

```bash
python tools/09_boot_monitor.py --package com.plebits.saboratv             # 90 ثانية مراقبة
python tools/09_boot_monitor.py --package com.teb.learners --duration 120  # ...
```

المخرجات: `work/<NAME>/boot_monitor/` — `report.md` (خلاصة الحمايات + الحوارات
+ الخط الزمني) + `boot_log.txt` + `events.jsonl` + لقطات شاشة عند كل حوار.
**يعمل على النسخة الأصلية آمنًا** — لا يحتاج root ولا يكشف نفسه.

### `10_frida_boot_trace.py` — تتبع عميق بخطافات Frida

يحوّل إجابة «من يفحص ماذا» إلى مستوى الكود: مخارج العملية مع **تتبع الكلاس
المستدعي** (وأنت تختار: منع الخروج ليستمر التطبيق رغم الفحوص — وضع الاستكشاف —
أو مراقبة فقط لترى أي حماية تقتل)، حوارات الأمان، قراءات إعدادات التطوير،
قراءة التوقيع مع **طباعة SHA-256 لكل شهادة يقارنها التطبيق**، فحوص ملفات
su/magisk/frida، الأوامر المنفذة، تحميل natives بترتيبها، VPN/بروكسي، **نداءات
Dart→Java عبر MethodChannel** (فحوص Fortress/devmode)، ووجهات TCP الأولى، ثم
جرد كلاسات/مكتبات الحماية الحية بعد N ثانية.

```bash
# على نسخة معدلة (builds/) — استكشاف حر بعد تعطيل الحمايات:
python tools/10_frida_boot_trace.py --package com.plebits.saboratv
# على النسخة الأصلية — شاهد أي حماية تقتل العملية ولماذا:
python tools/10_frida_boot_trace.py --package com.teb.learners --observe-exit
```

المخرجات: `work/<NAME>/frida_trace/` — `report.md` + `events.jsonl`.
يتطلب frida-server 17.x يعمل على الجهاز (السكربت يطبع أوامر التجهيز عند غيابه).
**ملاحظة من التحليل**: TebVerse/MIDEO/Sabora الأصلية تكتشف Frida (منافذ 27042/
`/memfd:frida-agent`) — على الأصلية استخدم `--observe-exit` لتشاهد كشفها ثم
موتها؛ والاستكشاف الممتد يكون على النسخ المعدلة في `builds/`.

## الفحص الثابت — تسلسل الإقلاع والحمايات من الكود (بلا جهاز، بلا تشغيل)

### `11_static_recon.py` — فحص ثابت شامل لشجرة الفك

يجيب من الكود نفسه (smali + سلاسل libapp.so + manifest + NSC) السؤالين الأساسيين:

1. **ماذا يحدث عند الإقلاع؟** — سلسلة التشغيل الثابتة: ContentProviders
   (قبل Application.onCreate) → appComponentFactory → كلاس Application مع كل
   استدعاءات `attachBaseContext`/`onCreate` معلّمة آليًا (PAIRIP/Talsec/Sentry/
   Firebase/…) → Activity الابتدائي → كل قنوات MethodChannel المسجلة في Java
   (تكشف حزم الحماية باسمها: `talsec.app/freerasp/methods`، `com.app.fortress/security`…).
2. **ما هي الحمايات؟** — 20 عائلة فحص على كل ملفات smali + <queries> + NSC وpinning
   (مع تحذير انتهاء صلاحية pins) + حمايات Dart من سلاسل libapp.so + مكتبات native،
   ثم **خريطة «من يقتل التطبيق»**: كل killProcess/System.exit بكلاسه ودالته ونصوصه المجاورة.

```bash
python tools/11_static_recon.py --dir work/_archive/2026-10-campaign/decoded_trees/sabora_decoded --name Sabora_TV_v63
# مع إعادة استخدام ملف سلاسل جاهز:
python tools/11_static_recon.py --dir work/$NAME/${NAME}_decoded --name MIDEO --strings work/mideo/mideo_libapp_strings.txt
```

المخرجات: `work/<NAME>/static_recon/{report.md, protections.json}` — قراءة فقط،
لا يعدّل شجرة الفك. تقارير جاهزة للأربعة: `work/{Mento_v23,TebVerse_v33,MIDEO_v18,Sabora_TV_v63}/static_recon/`.

> ملاحظة: الأداتان 09/10 (المراقبة الحية) تظلان متاحتين لتأكيد ما يحدث وقت
> التشغيل الفعلي — الأداة 11 هي خط الفحص الأول لأنها بلا جهاز ولا كشف.
