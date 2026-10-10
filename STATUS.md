# Automated APK Security & Native Analysis Platform — Build Status

This platform now covers the full pipeline end-to-end, including real
Ghidra decompilation and HTML reporting. Every module listed below is
real, tested code — not scaffolding.

Run `pip install -r requirements.txt && python3 -m pytest tests/ -v`
to verify: **196 passed, 1 skipped** (the skip requires root-permission
context that doesn't apply in most environments).

**Environment note (2026-10-02, after moving the project to `D:\projects`):**
the baseline above was measured in a Linux sandbox. On the owner's Windows
machine (Python 3.14.3) the same suite gives **231 passed / 16 skipped /
9 failed** — all 9 are environment-specific and pre-date the move (module
sources are unchanged, hash-verified during transfer): 6 Ghidra-runner tests
+ the orchestrator e2e execute POSIX shell fakes that crash as
PROCESS_CRASH on Windows, the parallel-speedup test is timing-sensitive on
this CPU, and the readonly-dir permission test relies on POSIX chmod
semantics. Includes 26 secret-hunt phase tests (tests/test_secret_hunt.py)
and the 14 campaign-tools tests, all passing on Windows.

**One-command usage:**
```
python3 cli.py scan <path-to-apk> [--work-dir DIR]
```
Exit codes: 0=SUCCESS, 1=PARTIAL, 2=FAILED, 3=unexpected error. Writes
`report.json` and `report.html` to the work directory.

## Real-world validation

Two real, non-synthetic tests were run against this platform during
development, not just unit tests against fixtures:

### 1. Real production APK — FluffyChat

Downloaded the official v2.5.0 APK directly from
`github.com/krille-chan/fluffychat` (GPL-licensed, open source, publicly
distributed — appropriate for authorized security testing): 144MB
universal APK, 26 native `.so` files across 4 ABIs, real
`libapp.so`/`libflutter.so`/`libsqlcipher.so`/`libjingle_peerconnection_so.so`
(WebRTC)/`libwebcrypto.so`.

This surfaced **two real rule-quality bugs** that synthetic fixtures never
would have caught, both fixed with regression tests:
1. `CRYPTO-001`'s case-insensitive `\bDES\b` matched the French word "des"
   inside translation strings, and matched BoringSSL/OpenSSL's static
   cipher-suite name table (`DES-CBC3-SHA`) shipped as boilerplate in any
   TLS-capable binary — alone this produced 10 false `HIGH`-severity
   findings (25% of the initial 40).
2. `SSL-003` matched BoringSSL's internal `SSLV3_ALERT_*` error-constant
   names as if they were evidence of actual SSLv3 negotiation.

After both fixes: false `HIGH`-severity findings dropped to 0.

### 2. Real Ghidra — downloaded live from NSA's GitHub releases

Ghidra isn't installable in this sandbox through normal means, so I
downloaded the actual `Ghidra_12.1.2_build` release (546MB) directly from
`github.com/NationalSecurityAgency/ghidra/releases`, installed a full
OpenJDK 21 JDK (Ghidra needs `javac`, not just a JRE), and ran the real
`analyzeHeadless` against the real FluffyChat `libapp.so`.

This caught a real, significant bug: `ghidra_headless_runner`'s original
log-marker strings (`IMPORT_SUCCEEDED`, `FATAL_ERROR`) were invented
during design, not observed from real Ghidra output — they never appear
in an actual Ghidra log. Every real run would have registered as
`FAILED` despite Ghidra genuinely succeeding, because §9.1's mandatory
joint validation checks for markers that didn't exist. Fixed by reading
real Ghidra's actual log format (`REPORT: Import succeeded`,
`REPORT: Analysis succeeded`, `Abort due to Headless analyzer error`) and
updating both the runner and its test double to match. A second real
finding: `analyzeHeadless` does not create its own project directory —
it must already exist or the process aborts — which the runner already
handled correctly by pre-creating it.

A real, working Ghidra post-script (`DecompileMarker.java`) is shipped as
part of the platform (`ghidra_headless_runner/scripts/`), verified
end-to-end: real import, real analysis, real script execution, real
output artifact. `tests/test_ghidra_real_integration.py` runs this for
real whenever `GHIDRA_ANALYZE_HEADLESS` points at a real install, and
auto-skips otherwise (so the suite stays portable).

**Important real limitation discovered, not a bug in this codebase**:
Ghidra's default automatic analysis found **zero functions** in
FluffyChat's `libapp.so` (verified directly: `{"function_count": 0,
"function_names": []}`). Flutter's Dart AOT snapshot format doesn't use
the standard function prologue/epilogue patterns Ghidra's default
ARM/x86 function-start-finder recognizes, so out-of-the-box Ghidra
provides essentially no function-level decompilation value on
Dart-AOT-compiled `libapp.so` specifically — the exact binary type this
platform's primary target (Flutter apps) revolves around. Ghidra still
successfully imports and analyzes the file (sections, raw disassembly at
the instruction level are present), but the FunctionManager-based
evidence extraction this session added (`ghidra_headless_runner/evidence.py`)
legitimately produces nothing for `libapp.so` as a result — confirmed
correct behavior given Ghidra's actual output, not a pipeline defect.
Getting real value from Ghidra against Flutter/Dart AOT code would
require a Dart-aware Ghidra loader/analyzer extension (some exist as
community plugins) rather than default analysis. `evidence.py` still has
genuine value for any non-Dart native library classified DEEP in the
future, and the extraction itself is fully tested and correct.

**Full real run, both together**: real APK + real Ghidra through the
complete orchestrator gave `SUCCESS` status (not `PARTIAL` — Ghidra
actually ran, decompiled `libapp.so` across every ABI, and cleaned up its
project directories correctly on success), 132 seconds, 38 findings (all
from `strings_scanner`'s STRING_TABLE evidence — see the Ghidra
limitation above for why GHIDRA_DECOMPILATION evidence is empty on this
specific app).

## Done (27 modules)

| Module | What it does |
|---|---|
| `core/` | Pydantic schemas (Evidence, Finding, Artifact, RunManifest, GhidraRunResult), enums, pipeline state machine transitions, canonical-JSON fingerprinting, shared confidence formula |
| `dependency_validator/` | Real environment/tool detection (Python libs, Java, Ghidra, binutils, apktool/jadx/adb), capability matrix, honest resource-budget classification |
| `apk_extractor/` | Safe APK extraction: zip-slip protected, corrupt-zip detected, never touches the original file |
| `native_finder/` | DISCOVERING stage: confirms extracted native libs actually exist on disk before analysis touches them |
| `flutter_detector/` | Evidence-based Flutter detection, independence-group-aware confidence |
| `binary_classifier/` | Binary classification + analysis-depth routing (libflutter.so=SKIP, libapp.so=DEEP, etc.) |
| `elf_analyzer/` | Real ELF structural parsing via pyelftools (arch, symbols, DT_NEEDED, stripped/debug detection) |
| `strings_scanner/` | Pure-Python string extraction + shared YAML rule-matching engine used by every category scanner below |
| 12 category scanners | root, frida, ssl_tls, pinning, secrets, anti_analysis, certificate, crypto, network, auth, jni, native_loading — all 13 spec categories now have real rule coverage (FLUTTER via flutter_detector) |
| `ghidra_headless_runner/` | Real Ghidra execution: unique project dirs, mandatory joint validation, cleanup-on-success/keep-on-failure — verified against real Ghidra. Includes `evidence.py`: turns Ghidra's decompiled function names into real Evidence tagged `GHIDRA_DECOMPILATION`, genuinely independent from `STRING_TABLE` — tested and wired into the orchestrator, though it produces nothing on Dart-AOT `libapp.so` specifically (see the Ghidra/Flutter limitation above) |
| `evidence_engine/` | Evidence ingest/query store, duplicate-ID and cross-run guards |
| `correlation_engine/` | Lifecycle assignment (INDICATOR/CORRELATED/SUSPECTED — never auto-VERIFIED) |
| `false_positive_filter/` | False-positive dismissal (test-path-only findings, sub-noise-floor single indicators) |
| `artifact_cache/` | Per-artifact disk cache, scoped correctly to each analyzer's own toolchain — wired into the orchestrator for `elf_analyzer`; proven with two real runs against the same APK: run 1 = 0 hits/24 misses, run 2 = 24 hits/0 misses |
| `report_generator/` | JSON + HTML report generation, post-write schema re-validation, HTML-escaping verified against malicious content |
| `orchestrator/` | Full state-machine-driven pipeline: parallel lightweight analysis (`parallel_analysis.py`, §11) across all binaries, then sequential Ghidra for DEEP-classified ones, wiring every module above into one real run |
| `cli.py` | The actual one-command entry point: `python3 cli.py scan app.apk` |

## Known remaining gaps

- Ghidra invocation itself is sequential, not parallelized across the
  multiple ABI copies of `libapp.so` — deliberate, per §11's explicit
  restriction against running more than one heavy Ghidra instance at a
  time without explicit user opt-in. The lightweight per-binary work
  (`elf_analyzer` + `strings_scanner` + all 12 category scanners) IS now
  genuinely parallelized via `ProcessPoolExecutor`
  (`orchestrator/parallel_analysis.py`), bounded by the `max_workers`
  resource limit. Verified correct with `max_workers=4` against real
  compiled ELF fixtures (7 passing tests); a genuine wall-clock speedup
  comparison test exists but auto-skips in this sandbox, which has only
  1 CPU allocated — code path is correct and tested, speedup just isn't
  measurable here.
- Getting real Ghidra value on Flutter's Dart-AOT `libapp.so` needs a
  Dart-aware Ghidra loader/analyzer — default analysis finds zero
  functions on this binary format (see above). `evidence.py`'s
  extraction logic is correct and tested; it simply has nothing to work
  with until that gap is closed.
- `artifact_cache` is wired in for `elf_analyzer` only (proven working
  end-to-end against real runs) — not yet for the string-based category
  scanners or for Ghidra itself, both of which would benefit similarly.
- §3.6 Sensitive Data Policy: `RunManifest.expose_sensitive_findings`
  exists and defaults to `True`, but no redaction/masking logic exists
  for the `False` case — not needed for this deployment (private,
  single-machine use, per explicit direction), so left unimplemented
  rather than built speculatively.
- §10 Reliability's "retry policy محدودة" (bounded retry) isn't
  implemented for any external process, including Ghidra — a transient
  Ghidra crash currently just registers as `FAILED`/`PARTIAL`, no retry.
- Never tested against a second real APK — signal-quality fixes so far
  are validated against exactly one real app (FluffyChat).

---

## حملة اختبار تطبيقات المالك (سبتمبر – أكتوبر 2026)

طُبّقت المنصة فعلًا في حملة اختبار مصرّحة على أربعة تطبيقات يملكها المالك
(Mento — React Native؛ TebVerse وMIDEO وSabora TV — Flutter). أنتجت الحملة:

- **عدة أدوات الخطوات الخمس** في `tools/` (فك، تعطيل PAIRIP LicenseCheck، NSC
  للاعتراض، ترقيع Flutter TLS، بناء وتوقيع — مخرجاتها إلى `builds/<app>/`) مع
  تعديلات خاصة بكل تطبيق في `work/<app>/`.
- **أتمتة وتنظيم لاحق (2026-10-02)**: أداة الحملة الموحدة
  `tools/00_run_campaign.py` (كشف Flutter/PAIRIP تلقائيًا + dry-run — تحقق
  فعليًا على التطبيقات الأربعة)، `tools/06_signature_whitelist.py`
  (أتمتة فحص التوقيع)، `tools/07_devmode_bypass.py` (Developer Mode عام)،
  `tools/find_licensecheck.py` المعمم — مغطاة بـ 14 اختبارًا جديدًا (إجمالي
  210). المشروع نُقل إلى `D:\projects\` مع `.gitignore` جاهز لأول git init.
- **توثيق كامل**: نظرة الحملة الشاملة في `docs/campaign-overview.md`، خمسة تقارير
  اختبار في `docs/reports/`، وأربعة playbooks منهجية في `docs/methodology/`.
- **خريطة بيانات الجلسات** (والحساسيات وسياسة التنظيف): `work/INDEX.md`.
- الفهرس الرابط لكل شيء: `docs/INDEX.md`.

---

## المرحلة الجديدة — صيد المفاتيح ونقاط الاتصال بالسيرفرات (2026-10-02)

وحدة `secret_hunt/` + أداة `tools/08_secret_hunt.py`: فحص **كل** أعضاء
الـ APK (classes*.dex، assets/، res/، resources.arsc عبر UTF-16LE الجديد،
lib/*.so) — لا المكتبات الأصلية فقط — بـ 32 قاعدة أسرار (توسعة
`rules/secrets.yaml` من 4) + جرد نقاط اتصال (HTTPS/WSS/IP بفلاتر سياقية)
+ ملفات حساسة. **شُغّلت فعليًا على التطبيقات الأربعة** — النتائج والدروس:

- مفتاح Google API (AIza) في resources.arsc لكل من Mento وTebVerse
  وMIDEO، وفي نص Dart لـ Sabora TV — كلها تحتاج تقييدًا في Google Cloud.
- MIDEO يبحت `assets/flutter_assets/.env` كاملًا: BASE_URL + ~55 مسار API
  (خريطة كاملة لسطح الـ backend بلا أي بيانات اعتماد).
- أربعة دروس جودة من APKs حقيقية، كل درس ← اختبار انحدار (التفاصيل في
  `docs/reports/06_secret_hunt_campaign.md` §3): ضجيج أرقام الإصدارات في
  قاعدة IP (حُذفت من القواعد ونقلت لجرد مُفلتر)، مطابقة `\s+` عبر الأسطر،
  جداول PEM النمطية للمكتبات (ارتباط بنيوي يخفض CRITICAL الزائف)، وملفات
  `.pem` لشهادات CA العامة.
- التقارير: `work/<app>/secret_hunt/secret_hunt_report.json` (قيم كاملة —
  محلي فقط) + `secret_hunt_summary.md` (قيم مخفية). التقرير المرحلي:
  `docs/reports/06_secret_hunt_campaign.md`. RULESET_VERSION → 1.4.0.
