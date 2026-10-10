# Playbook: ترقيع TLS لمحرك Flutter (BoringSSL) — أداة 05

> للاستخدام على تطبيقات المالك فقط. النسخة الناتجة تقبل **أي** شهادة — أخطر من
> NSC: لا توزَّع، تُحذف بعد كل جولة.

---

## لماذا هذا مطلوب أصلًا

محرك Flutter يحمل BoringSSL الخاص به، و`dart:io` **لا يقرأ** NSC أندرويد ولا
شهادات المستخدم — يقرأ مخزن النظام فقط. على جهاز بلا root لا يوجد أي "إعداد"
يجعل Dart يثق بشهادة الاعتراض؛ الحل الاحترافي هو **تعديل المحرك نفسه**.
(TebVerse report §14.1 — الجدول الذي أقفل الفجوة.)

## ماذا تفعل `tools/05_patch_flutter_tls.py`

1. **تحديد هوية المحرك**: سلسلة 40-hex داخل `libflutter.so` → revision المحرك.
2. **تنزيل البناء غير المقشّر** لنفس الـ revision من `flutter_infra_release`
   (android-arm64 + android-arm32) — بايتات الكود متطابقة مع المقشّر.
3. **تحديد الدالة بالرمز** في النسخة الرمزية:
   `bssl::ssl_crypto_x509_session_verify_cert_chain` — البوابة التي يمر بها كل
   اتصال HTTPS من Dart لتقرير قبول سلسلة الشهادات.
4. **بصمة بايتات**: أول 32 بايت من الدالة تُبحث في `libflutter.so` المقشّر —
   يجب أن تكون **فريدة** (وإلا فشل بصوت عالٍ؛ لا نجاح صامت).
5. **الترقيع**: استبدال بداية الدالة بقيمة إرجاع true:
   - arm64: `MOV W0,#1; RET` (`20 00 80 52 C0 03 5F D6`)
   - arm32: `MOVS R0,#1; BX LR` (`01 20 70 47`)
   - الأصل يُحفظ `libflutter.so.orig`، الحجم لا يتغير.
6. **أدلة**: `work/flutter_engine/patch_evidence_{arm64,arm32}.json` (الإزاحة،
   البصمة، الـ stub، الـ revision).

```bash
python tools/05_patch_flutter_tls.py --dir work/TARGET/TARGET_decoded
python tools/04_rebuild_and_sign.py --dir work/TARGET/TARGET_decoded -o work/TARGET/TARGET_test_signed.apk
```

## الفخ 1 — بناءان مختلفان لنفس الـ revision (MIDEO)

لكل revision تصدر Google **بناءين مختلفين**:

| البناء | الحجم | ملاحظة |
|---|---|---|
| `symbols.zip` | ~165MB | النسخة الرمزية الكاملة |
| `artifacts.zip → flutter.jar → libflutter.so` | ~163MB | **غير مقشّر هو الآخر** (symtab كامل) |

- الملف داخل الـ APK قد يكون **النسخة المقشّرة من بناء artifacts** وليس من
  symbols — فالتطابق الحرفي مع symbols يفشل رغم صحة الـ revision (حدث في MIDEO).
- كشف الـ revision من داخل `libflutter.so` **غير موثوق دائمًا**: 36 "مرشحًا"
  كانت جداول بيانات صدفة في MIDEO.
- **الحل المنفذ** (`work/mideo/patch_mideo_flutter_tls.py`): استخراج الدالة من
  نسخة artifacts بالرمز، ثم **مطابقة قناعية** تتجاهل التعليمات المعتمدة على
  الموقع (B/BL/CBZ/TBNZ/ADRP/ADR/LDR-literal) — تطابق فريد عند `0x753dc8`.

📌 **معلق مسجل**: تحديث أداة 05 لتجرب artifacts.zip (أو كليهما) بالمطابقة
القناعية — المنهجية الجاهزة في سكربت MIDEO.

## الفخ 2 — مفتاح الكاش (Sabora — أُصلح)

مفتاح التخزين المؤقت لم يكن يتضمن revision المحرك → أعاد استخدام نسخة TebVerse
الرمزية → بصمة خاطئة. الإصلاح: `unstripped_{rev}_{abi}.so`.
(Sabora: rev `a10d8ac38de835021c8d2f920dbf50a920ccc030`، ترقيع عند `0x753f78`.)

## نقاط إضافية

- **مخازن CA الخاصة** (مثل `certs.ts` في Sabora — 148 شهادة عبر SecurityContext)
  يتجاوزها الترقيع بنيويًا بلا لمس الملف.
- **التحقق المستقل بعد البناء**: تأكد من القوالب في مواضعها الصحيحة داخل الـ
  APK النهائي لكل ABI.
- **إثبات النجاح النهائي هو الجولة الحية**: v3 (قبل الترقيع) فشلت المصافحة، v4
  (بعده) وصل رد Laravel فعليًا — على نفس الهاتف ونفس الشهادة (TebVerse §14.3).
