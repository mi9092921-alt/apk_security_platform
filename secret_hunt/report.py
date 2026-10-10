"""secret_hunt.report — writers for the secret-hunt phase outputs.

- JSON report: the full record INCLUDING unmasked secret values — local
  machine only (same policy as the platform's report.json).
- Markdown summary: MASKED values only, safe to paste into docs/reports.
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path

from secret_hunt.models import SecretHuntReport

_MAX_ENDPOINT_ROWS = 60
_MAX_HITS_PER_RULE = 25

_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

_WRAP = textwrap.TextWrapper(width=96, subsequent_indent="  ")


def write_json_report(report: SecretHuntReport, path: str) -> str:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report.model_dump(mode="json"), f, ensure_ascii=False, indent=2)
    return path


def write_markdown_summary(report: SecretHuntReport, path: str) -> str:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(_render_markdown(report))
    return path


def _render_markdown(r: SecretHuntReport) -> str:
    lines: list[str] = []
    name = Path(r.apk_path).name
    lines.append(f"# مسح المفاتيح ونقاط الاتصال — {name}")
    lines.append("")
    lines.append(f"- **الملف:** `{name}` (SHA-256 `{r.apk_sha256[:16]}…`, {r.apk_size_bytes:,} بايت)")
    lines.append(f"- **وقت المسح:** {r.scan_time_utc} | **الأداة:** {r.tool_version}")
    s = r.stats
    lines.append(
        f"- **التغطية:** {s.members_scanned}/{s.members_total} عضوًا من الـ APK "
        f"({s.bytes_scanned:,} بايت) — {s.ascii_strings:,} نص ASCII + "
        f"{s.utf16_strings:,} نص UTF-16LE — {s.rules_applied} قاعدة — "
        f"{s.duration_seconds} ثانية"
    )
    lines.append("")

    lines.append("## الملخص حسب الخطورة")
    lines.append("")
    lines.append("| الخطورة | العدد |")
    lines.append("|---|---|")
    for sev in _SEVERITY_ORDER:
        lines.append(f"| {sev} | {r.severity_counts.get(sev, 0)} |")
    total = sum(r.severity_counts.values())
    lines.append(f"| **الإجمالي** | **{total}** |")
    lines.append("")

    if r.sensitive_files:
        lines.append("## ملفات حساسة داخل الـ APK")
        lines.append("")
        for sf in r.sensitive_files:
            lines.append(f"- `{sf.member}` — {sf.reason}")
        lines.append("")

    if r.hits:
        lines.append("## المفاتيح والأسرار المكتشفة (قيم مخفية)")
        lines.append("")
        lines.append("> القيم الكاملة غير المخفية موجودة في تقرير JSON المحلي فقط. "
                     "لا تُرفع ولا تُشارك.")
        lines.append("")
        by_rule: dict[str, list] = {}
        for h in r.hits:
            by_rule.setdefault(h.rule_id, []).append(h)
        for rule_id in sorted(by_rule, key=lambda rid: (-by_rule[rid][0].confidence, rid)):
            group = by_rule[rule_id][: _MAX_HITS_PER_RULE]
            first = group[0]
            extra = ""
            if len(by_rule[rule_id]) > _MAX_HITS_PER_RULE:
                extra = f" (أول {len(group)} من {len(by_rule[rule_id])})"
            lines.append(f"### `{rule_id}` — {first.severity} "
                         f"(ثقة {first.confidence:.2f}, موفّر: {first.provider}){extra}")
            lines.append("")
            lines.append("| القيمة المخفية | الملفات | مرات الظهور |")
            lines.append("|---|---|---|")
            for h in group:
                files = ", ".join(f"`{m}`" for m in h.files[:4])
                if len(h.files) > 4:
                    files += f" و{len(h.files) - 4} أخرى"
                lines.append(f"| `{h.value_masked}` | {files} | {h.occurrences} |")
            lines.append("")
    else:
        lines.append("## المفاتيح والأسرار المكتشفة")
        lines.append("")
        lines.append("لا شيء فوق حد الثقة المحدد — نظيف في هذا النطاق.")
        lines.append("")

    if r.endpoints:
        lines.append("## جرد نقاط الاتصال بالسيرفرات")
        lines.append("")
        lines.append(f"{len(r.endpoints)} نقطة فريدة (مرتبة بحسب تكرار الظهور):")
        lines.append("")
        lines.append("| النوع | المضيف | المخطط | الظهور | وسوم | عينة |")
        lines.append("|---|---|---|---|---|---|")
        for e in r.endpoints[:_MAX_ENDPOINT_ROWS]:
            flags = ", ".join(e.flags) if e.flags else "—"
            sample = e.sample if len(e.sample) <= 60 else e.sample[:57] + "…"
            lines.append(f"| {e.kind} | `{e.host}` | {e.scheme} | {e.occurrences} | {flags} | `{sample}` |")
        if len(r.endpoints) > _MAX_ENDPOINT_ROWS:
            lines.append("")
            lines.append(f"_(و{len(r.endpoints) - _MAX_ENDPOINT_ROWS} نقطة أخرى — الكل في الـ JSON)_")
        lines.append("")

    if r.notes:
        lines.append("## ملاحظات المنهجية (صدق النطاق)")
        lines.append("")
        for n in r.notes:
            wrapped = _WRAP.wrap(n)
            lines.extend(f"> {w}" for w in wrapped)
        lines.append("")

    return "\n".join(lines) + "\n"


def print_console_summary(report: SecretHuntReport) -> None:
    """Masked-only console output (stdout is a shareable surface too)."""
    name = Path(report.apk_path).name
    print(f"\n=== مسح المفاتيح: {name} ===")
    s = report.stats
    print(f"  التغطية: {s.members_scanned}/{s.members_total} عضوًا، "
          f"{s.ascii_strings + s.utf16_strings:,} نص، {s.rules_applied} قاعدة، {s.duration_seconds}ث")
    counts = " | ".join(f"{sev}: {report.severity_counts.get(sev, 0)}" for sev in _SEVERITY_ORDER)
    print(f"  المفاتيح: {counts}")
    for sev in _SEVERITY_ORDER:
        for h in report.hits:
            if h.severity == sev:
                print(f"    [{h.severity}] {h.rule_id}: {h.value_masked}  ({', '.join(h.files[:3])})")
    crit = len(report.endpoints)
    print(f"  نقاط الاتصال الفريدة: {crit}")
    top = report.endpoints[:8]
    for e in top:
        flags = ",".join(e.flags) if e.flags else "-"
        print(f"    {e.scheme}://{e.host} ×{e.occurrences} [{flags}]")
    if report.sensitive_files:
        print(f"  ملفات حساسة داخل الـ APK: {len(report.sensitive_files)}")
        for sf in report.sensitive_files[:6]:
            print(f"    {sf.member} — {sf.reason}")
