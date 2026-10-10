"""
false_positive_filter.filter
===============================
§7 False Positive Control. This module deliberately does NOT try to be
clever — it applies a small number of narrow, explainable rules, each
with a rationale appended to the Finding, because an opaque auto-dismiss
is exactly the kind of hidden decision §0 rule 8 forbids.

§3.2: DISMISSED is reachable from ANY prior lifecycle state, not just after
VERIFIED — both rules here can fire on a bare INDICATOR.
"""

from __future__ import annotations

import re

from core.enums import LifecycleStatus, VerificationStatus
from core.models import Evidence, Finding

# Source paths that are clearly test/sample/example code, not shipped
# application logic — a root-check string sitting in a test fixture isn't
# evidence the *app* checks for root.
_TEST_PATH_RE = re.compile(r"(^|/)(test|androidTest|sample|examples?)(/|$)", re.IGNORECASE)

# Below this average per-rule confidence, a SINGLE uncorroborated indicator
# is treated as noise rather than a real (if weak) signal. This only
# applies to INDICATOR-level findings — anything CORRELATED+ already has
# independent corroboration and is never touched by this rule.
NOISE_FLOOR = 0.3


def _dismiss(finding: Finding, reason: str) -> Finding:
    data = finding.model_dump()
    data["lifecycle_status"] = LifecycleStatus.DISMISSED
    data["verification_status"] = VerificationStatus.NOT_REQUIRED
    data["rationale"] = f"{finding.rationale} | DISMISSED: {reason}"
    return Finding(**data)


def _rule_test_sample_paths_only(finding: Finding, contributing: list[Evidence]) -> Finding | None:
    if finding.source_files and all(_TEST_PATH_RE.search(p) for p in finding.source_files):
        return _dismiss(
            finding,
            "all source_files are within test/sample/example paths — §7 exclusion "
            "for documentation/test-string false positives",
        )
    return None


def _rule_single_indicator_below_noise_floor(finding: Finding, contributing: list[Evidence]) -> Finding | None:
    if finding.lifecycle_status != LifecycleStatus.INDICATOR or not contributing:
        return None
    avg_rule_confidence = sum(e.confidence for e in contributing) / len(contributing)
    if avg_rule_confidence < NOISE_FLOOR:
        return _dismiss(
            finding,
            f"sole uncorroborated evidence has average per-rule confidence "
            f"{avg_rule_confidence:.2f}, below noise floor {NOISE_FLOOR} — §7: not "
            "escalated from a single weak indicator",
        )
    return None


_RULES = (
    _rule_test_sample_paths_only,
    _rule_single_indicator_below_noise_floor,
)


def apply_false_positive_rules(finding: Finding, evidence_by_id: dict[str, Evidence]) -> Finding:
    if finding.lifecycle_status == LifecycleStatus.DISMISSED:
        return finding  # already dismissed elsewhere — no-op, not re-evaluated

    contributing = [evidence_by_id[eid] for eid in finding.evidence if eid in evidence_by_id]

    for rule in _RULES:
        result = rule(finding, contributing)
        if result is not None:
            return result

    return finding


def apply_to_all(findings: list[Finding], evidence_by_id: dict[str, Evidence]) -> list[Finding]:
    return [apply_false_positive_rules(f, evidence_by_id) for f in findings]
