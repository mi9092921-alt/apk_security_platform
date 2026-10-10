"""
report_generator.generator
=============================
§5: report_generator is the ONLY module allowed to produce report-format
output — analyzers upstream never do (already enforced by construction:
nothing before this point writes report.json/report.html).
"""

from __future__ import annotations

import html
import json
import os
from typing import Any

from pydantic import BaseModel, Field

from core.enums import Severity
from core.models import Finding, RunManifest

REPORT_SCHEMA_VERSION = "1.0.0"

_SEVERITY_COLOR = {
    Severity.CRITICAL: "#7f1d1d",
    Severity.HIGH: "#b91c1c",
    Severity.MEDIUM: "#b45309",
    Severity.LOW: "#0369a1",
    Severity.INFO: "#4b5563",
}
_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class JSONReport(BaseModel):
    schema_version: str = REPORT_SCHEMA_VERSION
    run_manifest: RunManifest
    findings: list[Finding] = Field(default_factory=list)


class ReportValidationError(ValueError):
    pass


def generate_json_report(manifest: RunManifest, findings: list[Finding]) -> JSONReport:
    return JSONReport(run_manifest=manifest, findings=findings)


def write_json_report(report: JSONReport, output_path: str) -> str:
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    tmp_path = output_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(report.model_dump(mode="json"), f, indent=2, ensure_ascii=False)
    os.replace(tmp_path, output_path)  # atomic — no partially-written report on disk
    return output_path


def validate_written_report(output_path: str) -> JSONReport:
    """§3 Definition of Done: 'صحة schema المخرجات' is checked by actually
    re-reading what was written to disk and re-validating it through the
    Pydantic model — not by trusting that write_json_report() succeeded."""
    if not os.path.isfile(output_path):
        raise ReportValidationError(f"report file does not exist: {output_path}")
    try:
        with open(output_path, "r", encoding="utf-8") as f:
            raw: dict[str, Any] = json.load(f)
    except json.JSONDecodeError as e:
        raise ReportValidationError(f"report is not valid JSON: {e}") from e
    try:
        return JSONReport(**raw)
    except Exception as e:  # pydantic.ValidationError subclasses Exception
        raise ReportValidationError(f"report does not match JSONReport schema: {e}") from e


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def generate_html_report(manifest: RunManifest, findings: list[Finding]) -> str:
    """Self-contained single-file HTML report (inline CSS, no external
    assets/CDN dependency — must render offline). All analyzed-content
    strings (rationale, source paths, matched values) are HTML-escaped
    since they originate from untrusted APK content, not from this tool."""
    sorted_findings = sorted(
        findings,
        key=lambda f: (_SEVERITY_ORDER.index(f.severity), -f.confidence),
    )

    rows = []
    for f in sorted_findings:
        color = _SEVERITY_COLOR.get(f.severity, "#4b5563")
        rows.append(f"""
        <tr>
          <td><code>{_esc(f.finding_id)}</code></td>
          <td><span class="badge" style="background:{color}">{_esc(f.severity.value)}</span></td>
          <td>{_esc(f.category.value)}</td>
          <td>{_esc(f.lifecycle_status.value)}</td>
          <td>{f.confidence:.2f}</td>
          <td>{_esc(', '.join(f.source_files))}</td>
          <td>{_esc(f.rationale)}</td>
          <td>{_esc(f.recommended_next_step)}</td>
        </tr>""")

    stage_rows = []
    for s in manifest.stages:
        stage_rows.append(f"""
        <tr>
          <td>{_esc(s.name)}</td>
          <td>{_esc(s.status.value)}</td>
          <td>{_esc(s.reason or '')}</td>
        </tr>""")

    dismissed_count = sum(1 for f in findings if f.lifecycle_status.value == "DISMISSED")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>APK Security Report — {_esc(manifest.run_id)}</title>
<style>
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; color: #111827; background: #f9fafb; }}
  h1 {{ font-size: 1.4rem; }}
  .meta {{ color: #4b5563; font-size: 0.9rem; margin-bottom: 1.5rem; }}
  .meta code {{ background: #e5e7eb; padding: 0.1rem 0.35rem; border-radius: 4px; }}
  table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; background: white; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 0.5rem 0.7rem; text-align: left; font-size: 0.85rem; vertical-align: top; }}
  th {{ background: #f3f4f6; }}
  .badge {{ color: white; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }}
  .status-SUCCESS {{ color: #15803d; font-weight: 600; }}
  .status-PARTIAL {{ color: #b45309; font-weight: 600; }}
  .status-FAILED {{ color: #b91c1c; font-weight: 600; }}
  .summary {{ display: flex; gap: 1.5rem; margin-bottom: 1.5rem; }}
  .summary div {{ background: white; border: 1px solid #e5e7eb; border-radius: 8px; padding: 0.8rem 1.2rem; }}
  .summary .n {{ font-size: 1.4rem; font-weight: 700; }}
</style>
</head>
<body>
<h1>APK Security &amp; Native Analysis Report</h1>
<div class="meta">
  run_id: <code>{_esc(manifest.run_id)}</code> &nbsp;|&nbsp;
  apk_sha256: <code>{_esc(manifest.apk_sha256)}</code> &nbsp;|&nbsp;
  pipeline: <code>{_esc(manifest.pipeline_version)}</code> &nbsp;|&nbsp;
  ruleset: <code>{_esc(manifest.ruleset_version)}</code>
</div>
<div class="summary">
  <div>Status<br><span class="n status-{_esc(manifest.status.value)}">{_esc(manifest.status.value)}</span></div>
  <div>Findings<br><span class="n">{manifest.findings_count}</span></div>
  <div>Dismissed (false-positive filtered)<br><span class="n">{dismissed_count}</span></div>
</div>

<h2>Findings</h2>
<table>
<tr><th>ID</th><th>Severity</th><th>Category</th><th>Lifecycle</th><th>Confidence</th><th>Source(s)</th><th>Rationale</th><th>Recommended next step</th></tr>
{''.join(rows) if rows else '<tr><td colspan="8">No findings.</td></tr>'}
</table>

<h2>Pipeline Stages</h2>
<table>
<tr><th>Stage</th><th>Status</th><th>Reason</th></tr>
{''.join(stage_rows)}
</table>

</body>
</html>"""


def write_html_report(html_content: str, output_path: str) -> str:
    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
    tmp_path = output_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        f.write(html_content)
    os.replace(tmp_path, output_path)  # atomic, matching write_json_report
    return output_path

