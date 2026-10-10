# 06 — المرحلة الجديدة: صيد المفاتيح ونقاط الاتصال بالسيرفرات (أكتوبر 2026)

> **النطاق:** فحص مصرّح به على تطبيقات المالك الأربعة. القيم في هذا التقرير
> **مخفية (masked)** عمدًا — القيم الكاملة في تقارير JSON المحلية فقط
> (`work/<app>/secret_hunt/secret_hunt_report.json`) ولا تُرفع أو تُشارك.

---

## 1. ما الذي أُضيف في هذه المرحلة؟

المنصة الأساسية (`cli.py scan`) تفحص **المكتبات الأصلية (`.so`) فقط** — وهذا
صحيح لنطاقها المتمركز حول ELF، لكنه يترك ملفات حيث تختبئ معظم مفاتيح API
الحقيقية. المرحلة الجديدة تغلق هذه الفجوة بوحدة `secret_hunt/`:

| المكوّن | ما يفعل |
|---|---|
| `rules/secrets.yaml` | توسّع من 4 إلى **32 قاعدة**: Google/Firebase، AWS، Stripe، SendGrid، Slack، GitHub، OpenAI/Anthropic، JWT، روابط ببيانات دخول (`user:pass@`)، سلاسل اتصال قواعد بيانات، كلمات مرور keystore، Discord webhooks، Telegram bots… |
| `strings_scanner/extractor.py` | `extract_strings_utf16le` — يغلق فجوة UTF-16LE الموثقة (resources.arsc وAXML حيث تقبع مفاتيح Firebase) |
| `secret_hunt/` | فحص **كل** أعضاء الـ APK (dex، assets، res، arsc، .so) + جرد نقاط اتصال + ملفات حساسة + ارتباط بنيوي لرؤوس PEM |
| `tools/08_secret_hunt.py` | أداة الحملة: `python tools/08_secret_hunt.py my_app/*.apk` — JSON كامل (محلي) + ملخص Markdown مخفي |

القواعد نفسها تخدم خط المنصة الأساسي أيضًا (ماسح `secrets_scanner` يقرأ نفس
الملف) — مصدر حقيقة واحد.

## 2. نتائج التشغيل على التطبيقات الأربعة

| التطبيق | التغطية | CRITICAL | HIGH | MEDIUM | INFO | ملاحظة الشهر |
|---|---|---|---|---|---|---|
| Mento v2.3.0 (RN) | 1317/1430 عضوًا، 410K نص، 30ث | 0 | 0 | 1 | 32 | مفتاح Google API في resources.arsc |
| TebVerse v1.0.33 (Flutter) | 755/1426، 708K نص، 54ث | 0 | 0 | 1 | 19 | مفتاح Google API في resources.arsc |
| MIDEO v1.0.18 (Flutter) | 1029/1118، 957K نص، 59ث | 0 | 0 | 9 | 29 | **ملف `.env` كامل داخل flutter_assets** |
| Sabora TV v63 (Flutter) | 999/1151، 405K نص، 41ث | 0 | 0 | 2 | 12 | مفتاح Google API مضمّن في نص Dart + `usesCleartextTraffic` |

### النتائج الجديرة بالإجراء

1. **مفتاح Google API (AIza…) في `resources.arsc` لكل من Mento وTebVerse
   وMIDEO** — وهذا متوقع لتطبيقات Firebase/خرائط (المفتاح محدود الاستخدام
   من جهة العميل)، لكنه يستحق:
   - التحقق أن المفتاح **مقيد** في Google Cloud Console (تقييد التطبيق
     بالبصمة SHA-256 + تقييد API specific) — المفتاح غير المقيد يصلح لأي
     استهلاك مدفوع باسمك.
2. **MIDEO — `assets/flutter_assets/.env`** يبحت كاملًا داخل الـ APK: ملف
   الإعدادات يحوي `BASE_URL` **وكل مسارات API** (~55 مسارًا: تسجيل دخول،
   اختبارات، مهام، ملفات…). لا بيانات اعتماد فيه، لكنه يكشف كامل سطح الـ
   API لأي فاحص. التوصية: نقل `BASE_URL` والمسارات إلى ثوابت Dart مُبهَمة
   أو على الأقل إدراك أن الخريطة متاحة للعموم (هذه المعرفة سبقت حملة
   اعتراض MIDEO — تأكدت منها الآن بشكل آلي).
3. **Sabora TV — مفتاح Google API مضمّن في نص Dart داخل `libapp.so`**
   ضمن سلسلة أطول (نمط `?key=AIza…`) + `usesCleartextTraffic="true"` في
   الـ manifest. التوصية: تقييد المفتاح، ومراجعة الحاجة للـ cleartext.
4. **Sabora TV — خدمات طرف ثالث ظاهرة في الجرد:** `api.onesignal.com`
   (إشعارات) و`api.vimeo.com` (فيديو) — جرد معلوماتي لا إجراء فوري.
5. **رؤوس PEM في MIDEO** (`libmpv.so` و`classes7.dex` وtika
   mimetypes) — أثبت الارتباط البنيوي أنها **جداول ثوابت مكتبات** (openssl/
   curl/tika) لا مفاتيح منشورة، فخُفّضت تلقائيًا CRITICAL→MEDIUM مع مبرر
   في حقل `quality`. لا إجراء.

### الجرد (نقاط الاتصال) — كيف تقرأه

كل تقرير يحوي جرد نقاط فريد مرتبًا بالتكرار مع وسوم: `api-hint` / `cleartext`
/ `localhost` / `private-ip`. الحقيقة على الأرض: الأغلبية الساحقة هي
**نصوص نمطية للمكتبات** (`schemas.android.com`، `google/api/*.proto`
embeds، `api.flutter.dev`). القيمة الحقيقية: فلترة `api-hint` + `cleartext`
معرفةِ المضيف. جرد عناوين IP العام مبني على فلاتر سياقية (استبعاد
سلاسل الإصدارات) لكنه يبقى **مرشحين للمراجعة** لا إثباتًا — عناوين مثل
`1.3.101.110` هي في الحقيقة OIDs تشفير وليست مضيفين.

## 3. دروس جودة القواعد من التشغيل الحقيقي (كل درس ← اختبار انحدار)

هذه المرحلة كررت درس FluffyChat ثلاث مرات على APKs حقيقية، وكل درس صار
اختبارًا في `tests/test_secret_hunt.py`:

1. **NET-005 (IP literals)**: ~80 إيجادًا زائفًا لكل تطبيق من ثوابت
   إصدارات dex (`0.4.13.0`, `2.16.1.1`). حُذفت من ملف القواعد ونقلت إلى
   جرد الأداة بفلاتر (حدود نظيفة `(?<![\d.])`/`(?![\d.])` + استبعاد
   `0.x` + استبعاد كل-الأرقام-الأحادية). `test_ip_inventory_filters_dotted_version_noise`
2. **`\s+` عبر الأسطر**: `Bearer\s+token` التهم فاصل السطر ونسب الإصابة
   لكلمة "Bearer" المجردة (TebVerse). النمط صار `[ \t]+` والمُطابِق يبلغ
   النطاق الكامل لأي مطابقة متعددة الأسطر. `test_bearer_rule_does_not_match_across_lines`,
   `test_multi_line_match_reports_full_span`
3. **جداول PEM النمطية**: رؤوس `-----BEGIN…KEY-----` في جداول أخطاء
   openssl/curl وتعريفات MIME (MIDEO) تنتج CRITICAL زائفًا. الارتباط
   البنيوي: كتلة حقيقية = BEGIN + ≥2 أسطر base64 + END متتابعة.
   `test_pem_header_lookup_table_downgraded`
4. **شهادات CA العامة**: `assets/cert/*.pem` في Sabora TV هي حزم
   certifi — العِلم بالمحتوى (`PRIVATE KEY` داخل الملف) هو الذي يقرر
   التصنيف. `test_pem_files_flagged_by_content_not_extension_alone`
5. **منافذ غير رقمية**: `parsed.port` يرمي ValueError على `host:word`
   من نصوص حقيقية — صار `_safe_port` (Mento).

## 4. منهجية وحدود (صدق النطاق)

- تحليل نصوص ثابت (ASCII + UTF-16LE) لكل أعضاء الـ APK — **بلا تحقق شبكي
  أو ديناميكي**: الإصابة تثبت *وجود* قيمة بشكل مفتاح، لا صلاحيتها.
  التحقق اليدوي والتدوير خطوة بشرية.
- القيم الكاملة **فقط** في JSON المحلي؛ الملخصات والكونسول مخفية.
- إلغاء تكرار المحتوى: الأعضاء المتطابقون بايت-ببايت (نسخ libapp.so عبر
  ABI) تُفحص مرة واحدة وتُنسب لكل النسخ — تسريع ~4× لتطبيقات Flutter.
- UTF-16BE والنصوص غير-ASCII خارج النطاق (موثق في المستخرج).

## 5. إعادة التشغيل

```bash
python tools/08_secret_hunt.py my_app/NAME.apk                    # تطبيق واحد
python tools/08_secret_hunt.py my_app/*.apk                       # الكل
python tools/08_secret_hunt.py my_app/NAME.apk --min-confidence 0.5 --fail-on high
```

المخرجات: `work/<اسم>/secret_hunt/secret_hunt_report.json` (قيم كاملة —
محلي فقط) + `secret_hunt_summary.md` (مخفي — آمن للتوثيق).
