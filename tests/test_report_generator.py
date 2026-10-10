import os

import pytest

from core.enums import LifecycleStatus, Severity, StageStatus, VerificationStatus
from core.models import Finding, RunManifest
from report_generator.generator import (
    ReportValidationError,
    generate_json_report,
    validate_written_report,
    write_json_report,
)

APK_SHA = "a" * 64


def _manifest() -> RunManifest:
    return RunManifest(
        run_id="R-test-report",
        status=StageStatus.SUCCESS,
        apk_sha256=APK_SHA,
        pipeline_version="6.0.0",
        ruleset_version="1.0.0",
    )


def _finding() -> Finding:
    return Finding(
        finding_id="F-0001",
        run_id="R-test-report",
        category="ROOT",
        severity=Severity.LOW,
        confidence=0.55,
        lifecycle_status=LifecycleStatus.INDICATOR,
        evidence=["EV-1"],
        source_files=["lib/arm64-v8a/libapp.so"],
        rationale="test finding",
        recommended_next_step="review",
        verification_status=VerificationStatus.NOT_REQUIRED,
    )


def test_write_and_validate_round_trip(tmp_path):
    report = generate_json_report(_manifest(), [_finding()])
    out = str(tmp_path / "report.json")
    write_json_report(report, out)
    validated = validate_written_report(out)
    assert validated.run_manifest.run_id == "R-test-report"
    assert len(validated.findings) == 1
    assert validated.findings[0].finding_id == "F-0001"


def test_write_is_atomic_no_tmp_left(tmp_path):
    report = generate_json_report(_manifest(), [])
    out = str(tmp_path / "report.json")
    write_json_report(report, out)
    import os
    files = os.listdir(str(tmp_path))
    assert files == ["report.json"]


def test_validate_missing_file_raises():
    with pytest.raises(ReportValidationError):
        validate_written_report("/nonexistent/report.json")


def test_validate_corrupt_json_raises(tmp_path):
    out = tmp_path / "report.json"
    out.write_text("{not valid json at all")
    with pytest.raises(ReportValidationError):
        validate_written_report(str(out))


def test_validate_wrong_schema_raises(tmp_path):
    out = tmp_path / "report.json"
    out.write_text('{"totally": "wrong shape"}')
    with pytest.raises(ReportValidationError):
        validate_written_report(str(out))


def test_report_with_no_findings_is_valid(tmp_path):
    report = generate_json_report(_manifest(), [])
    out = str(tmp_path / "report.json")
    write_json_report(report, out)
    validated = validate_written_report(out)
    assert validated.findings == []


def test_html_report_contains_finding_data(tmp_path):
    from report_generator.generator import generate_html_report, write_html_report
    html_content = generate_html_report(_manifest(), [_finding()])
    assert "F-0001" in html_content
    assert "ROOT" in html_content
    assert "test finding" in html_content
    assert "<!DOCTYPE html>" in html_content

    out = str(tmp_path / "report.html")
    write_html_report(html_content, out)
    assert os.path.isfile(out)
    with open(out) as f:
        assert f.read() == html_content


def test_html_report_escapes_malicious_content_from_analyzed_apk(tmp_path):
    """Rationale/source_files originate from untrusted APK strings — a
    matched value containing HTML/script content must be escaped, not
    injected raw into the report."""
    from report_generator.generator import generate_html_report
    malicious = Finding(
        finding_id="F-0002",
        run_id="R-test-report",
        category="SECRETS",
        severity=Severity.HIGH,
        confidence=0.7,
        lifecycle_status=LifecycleStatus.INDICATOR,
        evidence=["EV-1"],
        source_files=["<script>alert(1)</script>.so"],
        rationale="matched value: <img src=x onerror=alert(1)>",
        recommended_next_step="review",
        verification_status=VerificationStatus.NOT_REQUIRED,
    )
    html_content = generate_html_report(_manifest(), [malicious])
    assert "<script>alert(1)</script>" not in html_content
    assert "<img src=x onerror=alert(1)>" not in html_content
    assert "&lt;script&gt;" in html_content


def test_html_report_with_no_findings_renders_placeholder_row(tmp_path):
    from report_generator.generator import generate_html_report
    html_content = generate_html_report(_manifest(), [])
    assert "No findings." in html_content


def test_html_report_shows_pipeline_stages(tmp_path):
    from report_generator.generator import generate_html_report
    from core.models import StageRecord
    manifest = _manifest().model_copy(update={
        "stages": [StageRecord(stage_id="S-1", name="apk_extractor", status=StageStatus.SUCCESS)]
    })
    html_content = generate_html_report(manifest, [])
    assert "apk_extractor" in html_content
