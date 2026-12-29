# خريطة مجلد العمل (`work/`)

> ⚠️ **هذا المجلد يحوي بيانات جلسات اختبار حقيقية** (سكربتات جلسات، لقطات
> شاشة، سجلات). لا يُشارك ولا يُرفع لأي مستودع. الأدوات الثقيلة (~2GB: أشجار
> الفك، نسخ محرك Flutter، dumps الاعتراض، النسخ الوسيطة) أُرشفت في
> [`_archive/2026-10-campaign/`](2026-10-campaign/README.md) — **لا شيء حُذف**.
>
> **النسخ المعدلة (APKs)** في [`builds/<app>/`](../builds/README.md) — وليست هنا.

---

## المشترك (جذر work/)

| المسار | المحتوى |
|---|---|
| `apktool.jar` | apktool 2.11.1 — تُنزّله أداة 01 تلقائيًا إن غاب |
| `flutter_engine/` | **أدلة ترقيع المحرك فقط**: `patch_evidence_{arm64,arm32,mideo_arm64}.json` (النسخ الثقيلة أُرشفت) |
| `_archive/2026-10-campaign/` | الأرشيف المؤقت — انظر README داخله |
| `<APK-stem>/secret_hunt/` | **تقارير المرحلة الجديدة** (أداة 08): `secret_hunt_report.json` (**قيم مفاتيح كاملة — حساس جدًا، لا يُرفع أبدًا**) + `secret_hunt_summary.md` (قيم مخفية). مجلدات: `Mento_v23/`، `TebVerse_v33/`، `MIDEO_v18/`، `Sabora_TV_v63/` |

## `work/courseifya_v1.0.4/` + `work/courseifya/` — courseifya v1.0.4 (Flutter)

| المجموعة | الملفات |
|---|---|
| فحص | `static_recon/` (تسلسل الإقلاع + جرد الحمايات — في `work/courseifya/`) · `secret_hunt/` + `quick_scan/` (تقرير المنصة PARTIAL/4 نتائج) + `full_scan/` (Ghidra عالق عند IMPORT — بلا قيمة Dart-AOT) |
| ترقيع | `courseifya_v1.0.4_decoded/` (الشجرة النظيفة المرقعة: PAIRIP+NSC+Flutter) + سجلات `patch05_*`/`build_*`/`decode2_*` |
| إعادة صيد | `work/courseifya_new/courseifya_v1.0.4/secret_hunt/` (تأكيد اليوم) |

(النسخة الفعالة في `builds/courseifya/` — التقرير [07](../docs/reports/07_courseifya_test_report.md).)

## `work/mento/` — Mento v2.3.0 (React Native)

| المجموعة | الملفات |
|---|---|
| أدوات الجلسة | `capture_addon.py` (mitmproxy: استخراج توكنات/هيدرات) · `batch_decompile.py` (Ghidra) |
| تحليل | `mento_logic/` (JS bundle + INDEX.md) · `mento_v23_scan/` (فحص المنصة) · `manifest_check/` |
| أدلة بصرية | `emo_screen*.png` (جلسة المحاكي) · `mento_test_ca.cer` |

(النسخ المعدلة في `builds/mento/` — الأشجار المفكوكة وdumps الجلسة أُرشفت.)

## `work/tebverse/` — TebVerse v1.0.33 (Flutter)

| المجموعة | الملفات |
|---|---|
| سكربتات | `patch_devmode.py` (Developer Mode — عُمم في `tools/07`) · `attacker_recon{,2..5}.py` (هجوم خارجي على tebverse.wefaq.site) · `tebverse_session_addon.py` (رأس تمييز أمام WAF) |
| فحص | `tebverse_scan/` (تقرير المنصة) |
| أدلة بصرية | `teb_emu*.png` · `teb_v3.png` · `teb_v4_*.png` (الإقلاع النظيف + رد الخادم مفكوكًا) |

(النسخ v1–v4 في `builds/tebverse/` — الفعالة v4؛ القديمة أُرشفت.)

## `work/mideo/` — MIDEO v1.0.18 (Flutter)

| المجموعة | الملفات |
|---|---|
| سكربتات | `patch_mideo_devwatcher.py` (DevModeWatcher — عُمم في `tools/07`) · `patch_mideo_flutter_tls.py` (**منهجية artifacts + مطابقة قناعية** — أساس تحديث أداة 05 المعلق) · `_tmp_extract_strings.py` |
| استكشاف | `mideo_libapp_strings.txt` (22,315 سلسلة) |
| أدلة بصرية | `mideo_live_1..11.png` · `req1..19.png` (قائمة Application + أول تدفق) · `ui*.xml` (uiautomator) |

(النسخة الفعالة في `builds/mideo/` — الشجرة المفكوكة وdumps الجلسة أُرشفت.)

## `work/sabora_tv/` — Sabora TV v63 (Flutter)

| المجموعة | الملفات |
|---|---|
| سكربتات | `patch_sabora.py` + `patch_sabora2.py` + `patch_sabora3.py` (38 ترقيعًا — يفشلون بصوت عالٍ) |
| استكشاف | `sabora_libapp_strings.txt` |
| أدلة بصرية | `sabora_live_2..4.png` (إقلاع نظيف) |

(النسخة الجاهزة في `builds/sabora_tv/` — الشجرة المفكوكة أُرشفت.)

---

## الملفات الحساسة ومكانها الآن

| النوع | المكان | السبب |
|---|---|---|
| dumps الاعتراض وسجلات mitm | `_archive/2026-10-campaign/captures/` | تحوي توكنات جلسة المالك (منتهية غالبًا) |
| النسخ المعدلة | `builds/<app>/` | تقبل أي شهادة TLS — **لا توزَّع أبدًا** |
| لقطات الشاشة | `work/<app>/*.png` | قد تُظهر بيانات واجهة وحسابات |

## التنظيف (قرار المالك — لا يُنفذ آليًا)

- بعد التأكد من عدم الحاجة للاستعادة:
  `rm -rf work/_archive/2026-10-campaign` (≈2GB — التفاصيل في README الأرشيف).
- **الأدلة الدائمة التي تبقى**: `work/flutter_engine/patch_evidence_*.json` +
  سكربتات الترقيع في `work/<app>/` + كل التوثيق في `docs/`.
