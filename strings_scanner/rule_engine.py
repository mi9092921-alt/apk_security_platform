"""
strings_scanner.rule_engine
=============================
§13 — each security category (SSL_TLS, PINNING, ROOT, FRIDA, ...) gets its
own YAML rules file and its own thin scanner module. This module is the
ONE shared mechanism they all call — loading + matching logic lives here
exactly once, so "don't merge every category into one giant scanner" (§13
warning) doesn't turn into "reimplement matching logic 13 times" either.

Output discipline (§5): this produces Evidence only — never a Finding,
never a report line. independence_group is always STRING_TABLE here
because every match in this module comes from the same underlying source
(printable-string scan of the file) — see §3.2.1 in core.enums.
"""

from __future__ import annotations

import re
from typing import Optional

import yaml
from pydantic import BaseModel, Field, field_validator

from core.enums import FindingCategory, IndependenceGroup, Severity
from core.models import ArtifactLocation, Evidence
from strings_scanner.extractor import ExtractedString

ANALYZER_NAME_PREFIX = "strings_scanner"
RULE_ENGINE_VERSION = "1.0.0"


class StringRule(BaseModel):
    rule_id: str
    category: FindingCategory
    description: str
    positive_patterns: list[str]  # regexes
    negative_patterns: list[str] = Field(default_factory=list)
    exclude_if_source_matches: list[str] = Field(default_factory=list)  # regex on source_path
    confidence: float = Field(ge=0.0, le=1.0)
    severity_hint: Severity
    case_sensitive: bool = False

    @field_validator("positive_patterns")
    @classmethod
    def _must_have_at_least_one_pattern(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("StringRule must declare at least one positive_pattern")
        return v


class SuppressedMatch(BaseModel):
    rule_id: str
    value: str
    reason: str


def load_rules_from_yaml(path: str) -> list[StringRule]:
    with open(path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f)
    if not raw or "rules" not in raw:
        raise ValueError(f"{path}: expected a top-level 'rules:' list")
    return [StringRule(**r) for r in raw["rules"]]


def _compiled(patterns: list[str], case_sensitive: bool) -> list[re.Pattern]:
    flags = 0 if case_sensitive else re.IGNORECASE
    return [re.compile(p, flags) for p in patterns]


def match_strings_against_rules(
    strings: list[ExtractedString],
    rules: list[StringRule],
    run_id: str,
    artifact_id: str,
    source_path: str,
    stage_id: str,
    independence_group: IndependenceGroup = IndependenceGroup.STRING_TABLE,
) -> tuple[list[Evidence], list[SuppressedMatch]]:
    evidence: list[Evidence] = []
    suppressed: list[SuppressedMatch] = []
    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        # Salted with stage_id + artifact_id so two different scanners (e.g.
        # root_detection_scanner and frida_detection_scanner) processing the
        # SAME artifact can never collide — a plain per-call counter starting
        # at 1 every time caused exactly that collision in practice.
        return f"EV-{stage_id}-{artifact_id}-{counter:04d}"

    for rule in rules:
        if any(re.search(p, source_path, re.IGNORECASE) for p in rule.exclude_if_source_matches):
            continue  # entire rule is out of scope for this source (§7: e.g. libflutter.so exclusions)

        positive_compiled = _compiled(rule.positive_patterns, rule.case_sensitive)
        negative_compiled = _compiled(rule.negative_patterns, rule.case_sensitive)

        for s in strings:
            matched_pattern: Optional[str] = None
            for pat, compiled in zip(rule.positive_patterns, positive_compiled):
                if compiled.search(s.value):
                    matched_pattern = pat
                    break
            if matched_pattern is None:
                continue

            if any(compiled.search(s.value) for compiled in negative_compiled):
                suppressed.append(SuppressedMatch(
                    rule_id=rule.rule_id,
                    value=s.value,
                    reason="matched a negative_pattern — treated as false-positive indicator",
                ))
                continue

            evidence.append(Evidence(
                evidence_id=next_id(),
                run_id=run_id,
                artifact_id=artifact_id,
                stage_id=stage_id,
                type=f"string_match:{rule.rule_id}",
                value=s.value,
                source=source_path,
                location=ArtifactLocation(offset=hex(s.offset)),
                detector=f"{ANALYZER_NAME_PREFIX}:{rule.rule_id}",
                confidence=rule.confidence,
                independence_group=independence_group,
                metadata={
                    "category": rule.category.value,
                    "severity_hint": rule.severity_hint.value,
                    "matched_pattern": matched_pattern,
                    "rule_description": rule.description,
                },
            ))

    return evidence, suppressed
