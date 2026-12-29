# الفهرس الرئيسي — منصة التحليل الأمني وحملة اختبار التطبيقات

> ابدأ من هنا. هذا الملف يربط كل شيء: المنصة، التوثيق، التقارير، الأدوات، وبيانات العمل.

---

## 1. خريطة المستودع

```
apk_security_platform/
├── README.md                  ← دليل المنصة نفسها (الاستخدام، الترخيص، حدودها)
├── STATUS.md                  ← حالة بناء المنصة والتحقق الواقعي
├── cli.py                     ← نقطة الدخول: python cli.py scan <apk>
├── core/ … orchestrator/      ← وحدات المنصة (انظر README §بنية المشروع)
├── rules/                     ← قواعد YAML للماسحات الـ 12
├── tests/                     ← 196 اختبارًا للمنصة + 14 لأدوات الحملة
├── example_run/               ← تقرير جاهز للمنصة (FluffyChat v2.5.0)
├── tools/                     ← عدّة الحملة: 00 (الأمر الواحد) + 01–05 + 06/07 — tools/README_TOOLS.md
├── my_app/                    ← ملفات APK المملوكة الأصلية (مصادر الفحص)
├── builds/                    ← كل النسخ المعدلة الموقعة في مكان واحد — builds/README.md
├── docs/                      ← التوثيق الكامل (هذا المجلد)
│   ├── INDEX.md               ← أنت هنا
│   ├── campaign-overview.md   ← نظرة شاملة على حملة الاختبار
│   ├── reports/               ← قالب التقرير (00) + تقارير الاختبار الخمسة (بترتيب زمني)
│   └── methodology/           ← Playbooks قابلة لإعادة الاستخدام
└── work/                      ← بيانات الجلسات + _archive (الأرشيف المؤقت) — work/INDEX.md
```

`work/_archive/2026-10-campaign/`: الأرشيف المؤقت (أشجار الفك، نسخ محرك Flutter،
dumps الاعتراض، النسخ الوسيطة — ≈2GB، **لا شيء حُذف**) — انظر README الأرشيف.
`.work/` المخفية أُرشفت داخله، و`tools/find_licensecheck.py` المعممة لم تعد تعتمد عليها.

---

## 2. حملة اختبار التطبيقات (سبتمبر – أكتوبر 2026)

اختبار مصرّح على أربعة تطبيقات يملكها المالك. الخلاصة والمعلق المجمع في
[campaign-overview.md](campaign-overview.md).

| # | التطبيق | الحزمة | الإطار | التقرير | النسخة الفعالة | الحالة |
|---|---|---|---|---|---|---|
| 1 | Mento v2.3.0 | `com.ahmedmancy.MentoApp` | React Native | [01](reports/01_mento_licensecheck_disable.md) · [02](reports/02_mento_traffic_interception.md) | `builds/mento/Mento_intercept_signed.apk` | مكتمل — اعتراض كامل + ثغرة إنفورس App Check موثقة بكود إصلاح |
| 2 | TebVerse v1.0.33 | `com.teb.learners` | Flutter | [03](reports/03_tebverse_test_report.md) | `builds/tebverse/TebVerse_test_v4_signed.apk` | مكتمل — اعتراض Dart ناجح على هاتف بلا root + هجوم خارجي على الباكد |
| 3 | MIDEO v1.0.18 | `com.medkingApp.mideo` | Flutter | [04](reports/04_mideo_test_report.md) | `builds/mideo/MIDEO_test_signed.apk` | مكتمل — جلسة حية ناجحة (`video/info` مفكوك) + اكتشاف Firestore |
| 4 | Sabora TV v63 | `com.plebits.saboratv` | Flutter | [05](reports/05_sabora_tv_test_report.md) | `builds/sabora_tv/Sabora_TV_test_signed.apk` | الترقيع مكتمل (38 ترقيعًا) — جلسة الاعتراض هي الخطوة الجاية |
| 5 | courseifya v1.0.4 | `com.gemy.elaraby.courseifya.app` | Flutter | [07](reports/07_courseifya_test_report.md) | `builds/courseifya/courseifya_test_signed.apk` | النسخة جاهزة (PAIRIP+NSC+ترقيع محرك) — التثبيت والاعتراض معلقان على adb |
| — | **المرحلة الجديدة (2026-10-02): صيد المفاتيح ونقاط الاتصال** | الأربعة | الجميع | [06](reports/06_secret_hunt_campaign.md) | `work/<app>/secret_hunt/` | مكتمل — فحص كل أعضاء الـ APK بـ 32 قاعدة أسرار + جرد نقاط اتصال؛ مفتاح Google API في 3 تطبيقات + `.env` كامل في MIDEO |

---

## 3. التوثيق المنهجي (Playbooks)

| الملف | متى تستخدمه |
|---|---|
| [methodology/traffic-interception-playbook.md](methodology/traffic-interception-playbook.md) | قبل أي جولة اعتراض ترافيك — هاتف بلا root (Reqable) أو محاكي مجذر (mitmproxy) |
| [methodology/flutter-tls-patch.md](methodology/flutter-tls-patch.md) | لأي تطبيق Flutter — ترقيع BoringSSL بأداة 05 + الفخان المسجلان |
| [methodology/pairip-licensecheck-disable.md](methodology/pairip-licensecheck-disable.md) | إذا وجدت PAIRIP في الـ APK — أداة 02 |
| [methodology/self-protection-bypass-patterns.md](methodology/self-protection-bypass-patterns.md) | عند مواجهة فحوص ذاتية (Developer Mode، توقيع، جذر، RASP…) — الأنماط الثمانية |

---

## 4. الأدوات

**الأمر الواحد**: `python tools/00_run_campaign.py my_app/TARGET.apk` — يكشف
Flutter/PAIRIP بنفسه ويشغّل الخطوات المناسبة ويطبع قائمة ما بعد البناء.

**الخط القياسي يدويًا** (التفاصيل في [tools/README_TOOLS.md](../tools/README_TOOLS.md)):

| الأداة | العمل |
|---|---|
| `01_decode_apk.py` | فك APK إلى smali + موارد |
| `02_disable_licensecheck.py` | تعطيل PAIRIP (حذف سطر) |
| `03_setup_traffic_interception.py` | NSC بثقة شهادات المستخدم (مكدس Java) |
| `05_patch_flutter_tls.py` | ترقيع TLS لمحرك Flutter (مكدس Dart) |
| `04_rebuild_and_sign.py` | بناء + محاذاة + توقيع (debug keystore) |

**أدوات عامة إضافية:**

| الأداة | العمل |
|---|---|
| `00_run_campaign.py` | الأمر الواحد أعلاه |
| `06_signature_whitelist.py` | استبدال قائمة تواقيع فحص التوقيع الذاتي |
| `07_devmode_bypass.py` | تعطيل عام لفحوص Developer Mode |
| `08_secret_hunt.py` | **صيد المفاتيح ونقاط الاتصال** — المرحلة الجديدة، يعمل على الـ APK الأصلي مباشرة |
| `find_licensecheck.py` | بحث LicenseCheck/PAIRIP في APK أو dex |

**تعديلات خاصة بكل تطبيق** — سكربتات منفصلة داخل `work/<app>/` (قائمة كاملة في work/INDEX.md).

---

## 5. تحذيرات ثابتة

- **النسخ المعدلة بعد أداة 05 تقبل أي شهادة TLS** — أخطر من النسخة الأصلية: مجمعة في `builds/<app>/`، محلية فقط، تُحذف بعد كل جولة، ولا توزَّع أبدًا.
- **`work/` يحوي بيانات جلسات حقيقية** (توكنات منتهية الصلاحية، لقطات شاشة، سجلات اعتراض) — راجع [work/INDEX.md](../work/INDEX.md) قبل أي مشاركة، ونظّف وفق توصيات التقارير.
- لا فحص لأي تطبيق غير مملوك — إقرار الاستخدام في README.md ملزم.

---

## 6. أوامر سريعة

```bash
# فحص ثابت بالمنصة
python cli.py scan my_app/<target>.apk --work-dir work/<target>_scan --json

# خط التعديل الكامل لأي APK (كشف تلقائي Flutter/PAIRIP)
python tools/00_run_campaign.py my_app/TARGET.apk --dry-run   # معاينة
python tools/00_run_campaign.py my_app/TARGET.apk             # تنفيذ
# ثم الحمايات الذاتية إن وُجدت:
python tools/07_devmode_bypass.py --dir work/TARGET/TARGET_decoded
python tools/06_signature_whitelist.py --dir work/TARGET/TARGET_decoded

# تشغيل الاختبارات (المنصة + أدوات الحملة)
python -m pytest tests/ -v
```
