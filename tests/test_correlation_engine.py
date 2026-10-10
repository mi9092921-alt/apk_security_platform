from core.enums import FindingCategory, IndependenceGroup, LifecycleStatus, Severity, VerificationStatus
from core.models import Evidence
from correlation_engine.correlator import correlate

RUN_ID = "R-test-corr"
ARTIFACT_ID = "A-libapp.so-abc"


def _ev(eid: str, group: IndependenceGroup, category: str = "ROOT",
        confidence: float = 0.6, severity_hint: str = "LOW",
        source: str = "lib/arm64-v8a/libapp.so") -> Evidence:
    return Evidence(
        evidence_id=eid,
        run_id=RUN_ID,
        artifact_id=ARTIFACT_ID,
        stage_id="S-test",
        type="string_match",
        value=f"value_{eid}",
        source=source,
        detector="test_detector",
        confidence=confidence,
        independence_group=group,
        metadata={"category": category, "severity_hint": severity_hint},
    )


def test_single_group_produces_indicator():
    evidence = [_ev("EV-1", IndependenceGroup.STRING_TABLE)]
    findings = correlate(evidence, RUN_ID)
    assert len(findings) == 1
    f = findings[0]
    assert f.lifecycle_status == LifecycleStatus.INDICATOR
    assert f.confidence == 0.55
    assert f.verification_status == VerificationStatus.NOT_REQUIRED


def test_two_distinct_groups_is_correlated_not_suspected():
    """2 independent groups -> confidence 0.9 (the 2-group tier), which is
    below SUSPECTED_CONFIDENCE_THRESHOLD (0.95) -> CORRELATED. This pins
    down the fix for a dead-branch bug where CORRELATED was unreachable."""
    evidence = [
        _ev("EV-1", IndependenceGroup.STRING_TABLE),
        _ev("EV-2", IndependenceGroup.APK_FILE_LISTING),
    ]
    findings = correlate(evidence, RUN_ID)
    f = findings[0]
    assert f.confidence == 0.9
    assert f.lifecycle_status == LifecycleStatus.CORRELATED
    assert f.verification_status == VerificationStatus.PENDING


def test_three_distinct_groups_is_suspected():
    evidence = [
        _ev("EV-1", IndependenceGroup.STRING_TABLE),
        _ev("EV-2", IndependenceGroup.FLUTTER_ASSETS),
        _ev("EV-3", IndependenceGroup.MANIFEST_XML),
    ]
    findings = correlate(evidence, RUN_ID)
    f = findings[0]
    assert f.confidence == 0.97  # 3+-group tier
    assert f.lifecycle_status == LifecycleStatus.SUSPECTED
    assert f.verification_status == VerificationStatus.UNVERIFIED


def test_never_emits_verified():
    """Hard guarantee from the module docstring — even with many
    independent groups (3+), correlation_engine must never claim VERIFIED."""
    evidence = [
        _ev("EV-1", IndependenceGroup.STRING_TABLE),
        _ev("EV-2", IndependenceGroup.FLUTTER_ASSETS),
        _ev("EV-3", IndependenceGroup.MANIFEST_XML),
        _ev("EV-4", IndependenceGroup.CERTIFICATE_STORE),
    ]
    findings = correlate(evidence, RUN_ID)
    assert all(f.lifecycle_status != LifecycleStatus.VERIFIED for f in findings)


def test_different_categories_produce_separate_findings():
    evidence = [
        _ev("EV-1", IndependenceGroup.STRING_TABLE, category="ROOT"),
        _ev("EV-2", IndependenceGroup.STRING_TABLE, category="FRIDA"),
    ]
    findings = correlate(evidence, RUN_ID)
    assert len(findings) == 2
    categories = {f.category for f in findings}
    assert categories == {FindingCategory.ROOT, FindingCategory.FRIDA}


def test_severity_takes_the_maximum_among_contributing_evidence():
    evidence = [
        _ev("EV-1", IndependenceGroup.STRING_TABLE, severity_hint="LOW"),
        _ev("EV-2", IndependenceGroup.FLUTTER_ASSETS, severity_hint="HIGH"),
    ]
    findings = correlate(evidence, RUN_ID)
    assert findings[0].severity == Severity.HIGH


def test_evidence_without_category_metadata_is_skipped():
    ev = Evidence(
        evidence_id="EV-nocategory",
        run_id=RUN_ID,
        artifact_id=ARTIFACT_ID,
        stage_id="S-test",
        type="raw_structural_fact",
        value="x",
        source="lib/arm64-v8a/libapp.so",
        detector="elf_analyzer",
        confidence=0.9,
        independence_group=IndependenceGroup.ELF_SYMBOL_TABLE,
        metadata={},  # no category — e.g. raw elf_analyzer output, not a scanner match
    )
    findings = correlate([ev], RUN_ID)
    assert findings == []


def test_findings_reference_only_evidence_that_was_passed_in():
    evidence = [_ev("EV-1", IndependenceGroup.STRING_TABLE)]
    findings = correlate(evidence, RUN_ID)
    assert findings[0].evidence == ["EV-1"]
