"""
correlation_engine.correlator
================================
§3.2 Finding Lifecycle — turns grouped Evidence into a Finding with an
honest lifecycle_status. Two hard rules enforced here:

1. Confidence comes from core.confidence.confidence_from_distinct_groups
   (§3.2.1) — never from raw evidence count.
2. This module NEVER outputs lifecycle_status=VERIFIED. Static string/ELF
   matching is corroborating evidence, not proof — §3.2 explicitly warns
   against handing out "confirmed vulnerability" easily, and
   core.models.Finding's own validator would reject VERIFIED without a
   matching verification_status=VERIFIED, which nothing in this pipeline
   is yet positioned to set (that would require an actual verification
   step — e.g. a Ghidra-decompiled control-flow check — not built yet).

Grouping policy: evidence is grouped by (artifact_id, category) — every
category's evidence about the same binary becomes one candidate Finding.
Different categories on the same binary are deliberately NOT merged (a
ROOT indicator and a FRIDA indicator are different findings, even in the
same file) — that would conflate unrelated concerns into one Finding.
"""

from __future__ import annotations

from collections import defaultdict

from core.confidence import confidence_from_distinct_groups, distinct_independence_group_count
from core.enums import FindingCategory, LifecycleStatus, Severity, VerificationStatus
from core.models import Evidence, Finding

ANALYZER_NAME = "correlation_engine"
ANALYZER_VERSION = "1.0.0"

# Category -> default severity_hint fallback if evidence metadata doesn't
# carry one (defensive default; scanners are expected to always set it).
_DEFAULT_SEVERITY = Severity.LOW

# Confidence at/above this, WITH 2+ independent groups, promotes CORRELATED -> SUSPECTED.
# Set above the 2-group tier (0.9) and at/below the 3+-group tier (0.97), so
# 2 independent groups land at CORRELATED and 3+ independent groups land at
# SUSPECTED — NOT 0.85, which sat below both tiers and made CORRELATED an
# unreachable dead branch (2 groups would always jump straight past it).
SUSPECTED_CONFIDENCE_THRESHOLD = 0.95


def _severity_from_evidence(evidence: list[Evidence]) -> Severity:
    """Takes the HIGHEST severity_hint among contributing evidence — a
    Finding's potential impact is bounded by its most serious indicator,
    not diluted by weaker ones alongside it."""
    order = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    hints = []
    for e in evidence:
        raw = e.metadata.get("severity_hint")
        if raw:
            try:
                hints.append(Severity(raw))
            except ValueError:
                continue
    if not hints:
        return _DEFAULT_SEVERITY
    return max(hints, key=order.index)


def _lifecycle_for(evidence: list[Evidence], confidence: float) -> LifecycleStatus:
    n_groups = distinct_independence_group_count(evidence)
    if n_groups <= 1:
        return LifecycleStatus.INDICATOR
    if n_groups >= 2 and confidence < SUSPECTED_CONFIDENCE_THRESHOLD:
        return LifecycleStatus.CORRELATED
    return LifecycleStatus.SUSPECTED  # never VERIFIED — see module docstring


def _verification_status_for(lifecycle: LifecycleStatus) -> VerificationStatus:
    return {
        LifecycleStatus.INDICATOR: VerificationStatus.NOT_REQUIRED,
        LifecycleStatus.CORRELATED: VerificationStatus.PENDING,
        LifecycleStatus.SUSPECTED: VerificationStatus.UNVERIFIED,
    }.get(lifecycle, VerificationStatus.UNVERIFIED)


def _rationale_for(evidence: list[Evidence], category: FindingCategory, n_groups: int) -> str:
    rule_ids = sorted({e.detector for e in evidence})
    values = sorted({e.value for e in evidence})[:5]  # cap for readability
    return (
        f"{len(evidence)} evidence item(s) across {n_groups} independent source(s) "
        f"matched {category.value} indicators via {rule_ids}. Sample matched values: {values}."
    )


def _recommended_next_step_for(lifecycle: LifecycleStatus, category: FindingCategory) -> str:
    if lifecycle == LifecycleStatus.INDICATOR:
        return (
            f"Single-source {category.value} indicator — corroborate with an independent "
            "evidence source (e.g. Ghidra decompilation, a different detector) before treating "
            "as actionable."
        )
    if lifecycle == LifecycleStatus.CORRELATED:
        return f"Multiple independent {category.value} indicators agree — manual review recommended."
    return (
        f"Confidence threshold reached for {category.value} — recommend manual verification "
        "and, if confirmed, remediation."
    )


def group_evidence_for_correlation(evidence: list[Evidence]) -> dict[tuple[str, str], list[Evidence]]:
    """Groups by (artifact_id, category). Evidence without a 'category' in
    metadata is skipped — correlation_engine only handles category-tagged
    evidence (i.e. output of rule-based scanners); structural facts like
    raw ELFAnalysisResult data aren't Findings material by themselves."""
    groups: dict[tuple[str, str], list[Evidence]] = defaultdict(list)
    for e in evidence:
        category = e.metadata.get("category")
        if not category:
            continue
        groups[(e.artifact_id, category)].append(e)
    return groups


def correlate(
    evidence: list[Evidence],
    run_id: str,
    finding_id_prefix: str = "F",
) -> list[Finding]:
    findings: list[Finding] = []
    groups = group_evidence_for_correlation(evidence)
    counter = 0

    for (artifact_id, category_str), group_evidence in sorted(groups.items()):
        counter += 1
        category = FindingCategory(category_str)
        confidence = confidence_from_distinct_groups(group_evidence)
        n_groups = distinct_independence_group_count(group_evidence)
        lifecycle = _lifecycle_for(group_evidence, confidence)
        verification_status = _verification_status_for(lifecycle)
        severity = _severity_from_evidence(group_evidence)

        findings.append(Finding(
            finding_id=f"{finding_id_prefix}-{counter:04d}",
            run_id=run_id,
            category=category,
            severity=severity,
            confidence=confidence,
            lifecycle_status=lifecycle,
            evidence=[e.evidence_id for e in group_evidence],
            source_files=sorted({e.source for e in group_evidence}),
            rationale=_rationale_for(group_evidence, category, n_groups),
            recommended_next_step=_recommended_next_step_for(lifecycle, category),
            verification_status=verification_status,
        ))

    return findings
