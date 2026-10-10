from core.enums import IndependenceGroup, LifecycleStatus, VerificationStatus
from core.models import Evidence
from correlation_engine.correlator import correlate
from false_positive_filter.filter import apply_false_positive_rules, apply_to_all
from strings_scanner.extractor import extract_strings
from root_detection_scanner.scanner import scan as scan_root

RUN_ID = "R-test-fp"
ARTIFACT_ID = "A-libapp.so-abc"


def _ev(eid: str, source: str, confidence: float, group=IndependenceGroup.STRING_TABLE) -> Evidence:
    return Evidence(
        evidence_id=eid,
        run_id=RUN_ID,
        artifact_id=ARTIFACT_ID,
        stage_id="S-test",
        type="string_match",
        value="/system/bin/su",
        source=source,
        detector="test_detector",
        confidence=confidence,
        independence_group=group,
        metadata={"category": "ROOT", "severity_hint": "LOW"},
    )


def test_test_path_only_finding_is_dismissed():
    ev = _ev("EV-1", "androidTest/java/com/example/RootCheckTest.smali", 0.55)
    findings = correlate([ev], RUN_ID)
    dismissed = apply_false_positive_rules(findings[0], {"EV-1": ev})
    assert dismissed.lifecycle_status == LifecycleStatus.DISMISSED
    assert "test/sample" in dismissed.rationale
    assert dismissed.verification_status == VerificationStatus.NOT_REQUIRED


def test_app_path_finding_is_not_dismissed_by_test_path_rule():
    ev = _ev("EV-1", "lib/arm64-v8a/libapp.so", 0.55)
    findings = correlate([ev], RUN_ID)
    result = apply_false_positive_rules(findings[0], {"EV-1": ev})
    # Confidence 0.55 rule-level equals the correlation-level 1-group tier —
    # NOT below NOISE_FLOOR (0.3), so this should survive.
    assert result.lifecycle_status != LifecycleStatus.DISMISSED


def test_single_weak_indicator_below_noise_floor_is_dismissed():
    # Mirrors FRIDA-002's real declared confidence (0.2) — a bare port
    # number alone, exactly the scenario the noise-floor rule exists for.
    ev = _ev("EV-1", "lib/arm64-v8a/libapp.so", 0.2)
    findings = correlate([ev], RUN_ID)
    assert findings[0].lifecycle_status == LifecycleStatus.INDICATOR
    result = apply_false_positive_rules(findings[0], {"EV-1": ev})
    assert result.lifecycle_status == LifecycleStatus.DISMISSED
    assert "noise floor" in result.rationale


def test_correlated_finding_is_never_touched_by_noise_floor_rule():
    # Even if individual evidence confidence is low, 2+ independent groups
    # already means CORRELATED — the noise-floor rule only applies to bare
    # INDICATOR findings, so this must survive untouched.
    ev1 = _ev("EV-1", "lib/arm64-v8a/libapp.so", 0.2, group=IndependenceGroup.STRING_TABLE)
    ev2 = _ev("EV-2", "lib/arm64-v8a/libapp.so", 0.2, group=IndependenceGroup.APK_FILE_LISTING)
    findings = correlate([ev1, ev2], RUN_ID)
    assert findings[0].lifecycle_status == LifecycleStatus.CORRELATED
    result = apply_false_positive_rules(findings[0], {"EV-1": ev1, "EV-2": ev2})
    assert result.lifecycle_status == LifecycleStatus.CORRELATED


def test_already_dismissed_finding_is_not_reevaluated():
    ev = _ev("EV-1", "androidTest/RootCheckTest.smali", 0.55)
    findings = correlate([ev], RUN_ID)
    once = apply_false_positive_rules(findings[0], {"EV-1": ev})
    twice = apply_false_positive_rules(once, {"EV-1": ev})
    assert once.rationale == twice.rationale  # not appended a second time


def test_apply_to_all_processes_a_list():
    ev1 = _ev("EV-1", "androidTest/RootCheckTest.smali", 0.55)
    ev2 = _ev("EV-2", "lib/arm64-v8a/libapp.so", 0.9, group=IndependenceGroup.CERTIFICATE_STORE)
    ev2 = ev2.model_copy(update={"evidence_id": "EV-2", "value": "distinct_value"})
    findings = correlate([ev1], RUN_ID) + correlate([ev2], RUN_ID)
    results = apply_to_all(findings, {"EV-1": ev1, "EV-2": ev2})
    assert len(results) == 2


def test_end_to_end_real_scanner_output_survives_false_positive_filter(tmp_path):
    """Full real pipeline slice: crafted binary -> strings_scanner ->
    root_detection_scanner -> correlation_engine -> false_positive_filter.
    A genuine root indicator in app code (not test code) must survive all
    the way through as an actionable Finding."""
    data = bytes([0x00, 0x01, 0x02, 0xFF]) + b"/system/bin/su" + bytes([0x00, 0x03]) \
        + bytes([0x00, 0x01]) + b"com.topjohnwu.magisk" + bytes([0x00])
    fixture = tmp_path / "libapp.so"
    fixture.write_bytes(data)

    extraction = extract_strings(str(fixture), min_length=4)
    evidence, _ = scan_root(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    findings = correlate(evidence, RUN_ID)
    evidence_by_id = {e.evidence_id: e for e in evidence}
    final = apply_to_all(findings, evidence_by_id)

    assert len(final) == 1
    assert final[0].lifecycle_status != LifecycleStatus.DISMISSED
    assert final[0].category.value == "ROOT"
