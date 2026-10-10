"""
evidence_engine.engine
=========================
§5's pipeline: analyzer -> Evidence -> Evidence Engine -> Correlation ->
Findings. This module IS that middle step — every analyzer's Evidence list
gets ingested here before correlation_engine ever sees it. That single
choke point is where we catch: duplicate evidence_ids (a real bug in an
analyzer, not something to silently accept), evidence tagged with the
wrong run_id (cross-run contamination), and it's what gives correlation_engine
simple query methods instead of every analyzer having to know how to filter.
"""

from __future__ import annotations

from collections import defaultdict

from core.enums import FindingCategory, IndependenceGroup
from core.models import Evidence


class DuplicateEvidenceIdError(ValueError):
    pass


class CrossRunContaminationError(ValueError):
    pass


class EvidenceEngine:
    def __init__(self, run_id: str):
        self.run_id = run_id
        self._by_id: dict[str, Evidence] = {}
        self._by_artifact: dict[str, list[str]] = defaultdict(list)

    def ingest(self, evidence_list: list[Evidence]) -> None:
        for ev in evidence_list:
            if ev.run_id != self.run_id:
                raise CrossRunContaminationError(
                    f"evidence {ev.evidence_id} has run_id={ev.run_id!r}, "
                    f"expected {self.run_id!r} — refusing to ingest evidence from a different run"
                )
            if ev.evidence_id in self._by_id:
                raise DuplicateEvidenceIdError(
                    f"evidence_id {ev.evidence_id!r} already ingested — an analyzer "
                    "generated a colliding ID, which would silently merge two distinct "
                    "pieces of evidence if allowed through"
                )
            self._by_id[ev.evidence_id] = ev
            self._by_artifact[ev.artifact_id].append(ev.evidence_id)

    def get(self, evidence_id: str) -> Evidence | None:
        return self._by_id.get(evidence_id)

    def all(self) -> list[Evidence]:
        return list(self._by_id.values())

    def by_artifact(self, artifact_id: str) -> list[Evidence]:
        return [self._by_id[eid] for eid in self._by_artifact.get(artifact_id, [])]

    def by_category(self, category: FindingCategory) -> list[Evidence]:
        return [
            e for e in self._by_id.values()
            if e.metadata.get("category") == category.value
        ]

    def by_artifact_and_category(self, artifact_id: str, category: FindingCategory) -> list[Evidence]:
        return [e for e in self.by_artifact(artifact_id) if e.metadata.get("category") == category.value]

    def by_independence_group(self, group: IndependenceGroup) -> list[Evidence]:
        return [e for e in self._by_id.values() if e.independence_group == group]

    def count(self) -> int:
        return len(self._by_id)
