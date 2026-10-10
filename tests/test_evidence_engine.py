import pytest

from core.enums import FindingCategory, IndependenceGroup
from core.models import Evidence
from evidence_engine.engine import (
    CrossRunContaminationError,
    DuplicateEvidenceIdError,
    EvidenceEngine,
)

RUN_ID = "R-test-engine"


def _ev(eid: str, artifact_id: str = "A-1", category: str = "ROOT",
        group: IndependenceGroup = IndependenceGroup.STRING_TABLE) -> Evidence:
    return Evidence(
        evidence_id=eid,
        run_id=RUN_ID,
        artifact_id=artifact_id,
        stage_id="S-test",
        type="string_match",
        value="some_value",
        source="lib/arm64-v8a/libapp.so",
        detector="test_detector",
        confidence=0.5,
        independence_group=group,
        metadata={"category": category},
    )


def test_ingest_and_retrieve():
    engine = EvidenceEngine(RUN_ID)
    engine.ingest([_ev("EV-1"), _ev("EV-2")])
    assert engine.count() == 2
    assert engine.get("EV-1") is not None
    assert engine.get("EV-nonexistent") is None


def test_duplicate_evidence_id_rejected():
    engine = EvidenceEngine(RUN_ID)
    engine.ingest([_ev("EV-1")])
    with pytest.raises(DuplicateEvidenceIdError):
        engine.ingest([_ev("EV-1")])


def test_cross_run_contamination_rejected():
    engine = EvidenceEngine(RUN_ID)
    foreign = _ev("EV-1")
    foreign = foreign.model_copy(update={"run_id": "R-different-run"})
    with pytest.raises(CrossRunContaminationError):
        engine.ingest([foreign])


def test_by_artifact_filters_correctly():
    engine = EvidenceEngine(RUN_ID)
    engine.ingest([
        _ev("EV-1", artifact_id="A-1"),
        _ev("EV-2", artifact_id="A-2"),
        _ev("EV-3", artifact_id="A-1"),
    ])
    a1 = engine.by_artifact("A-1")
    assert {e.evidence_id for e in a1} == {"EV-1", "EV-3"}


def test_by_category_filters_correctly():
    engine = EvidenceEngine(RUN_ID)
    engine.ingest([
        _ev("EV-1", category="ROOT"),
        _ev("EV-2", category="FRIDA"),
    ])
    root_evidence = engine.by_category(FindingCategory.ROOT)
    assert [e.evidence_id for e in root_evidence] == ["EV-1"]


def test_by_independence_group_filters_correctly():
    engine = EvidenceEngine(RUN_ID)
    engine.ingest([
        _ev("EV-1", group=IndependenceGroup.STRING_TABLE),
        _ev("EV-2", group=IndependenceGroup.FLUTTER_ASSETS),
    ])
    string_group = engine.by_independence_group(IndependenceGroup.STRING_TABLE)
    assert [e.evidence_id for e in string_group] == ["EV-1"]


def test_all_returns_everything_ingested():
    engine = EvidenceEngine(RUN_ID)
    engine.ingest([_ev("EV-1"), _ev("EV-2"), _ev("EV-3")])
    assert len(engine.all()) == 3
