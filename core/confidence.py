"""
core.confidence
=================
§3.2.1's rule — confidence must scale with the number of DISTINCT
independence_groups carrying positive evidence, never with raw evidence
count — is used by more than one module (flutter_detector today,
correlation_engine now). Extracted here once so both call the same
formula instead of maintaining two copies that could drift apart.
"""

from __future__ import annotations

from core.models import Evidence

# Confidence by count of distinct independence_groups represented.
# 0 groups -> no signal at all. 1 group -> a single (possibly duplicated)
# source, still just one independent line of evidence. 2 groups -> genuine
# corroboration from unrelated sources. 3+ -> strong multi-source agreement.
_CONFIDENCE_BY_DISTINCT_GROUPS: dict[int, float] = {
    0: 0.0,
    1: 0.55,
    2: 0.9,
}
_CONFIDENCE_FOR_3_PLUS_GROUPS = 0.97


def confidence_from_distinct_groups(evidence: list[Evidence]) -> float:
    n_groups = len({e.independence_group for e in evidence})
    if n_groups >= 3:
        return _CONFIDENCE_FOR_3_PLUS_GROUPS
    return _CONFIDENCE_BY_DISTINCT_GROUPS.get(n_groups, 0.0)


def distinct_independence_group_count(evidence: list[Evidence]) -> int:
    return len({e.independence_group for e in evidence})
