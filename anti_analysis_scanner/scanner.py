"""
anti_analysis_scanner.scanner
================================
Owns exactly one thing: rules/debug.yaml (§13 groups DEBUG under
anti_analysis_scanner, not a generically-named "debug_scanner").
"""

from __future__ import annotations

import os

from strings_scanner.extractor import ExtractedString
from strings_scanner.rule_engine import (
    StringRule,
    SuppressedMatch,
    load_rules_from_yaml,
    match_strings_against_rules,
)
from core.models import Evidence

_RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "rules", "debug.yaml")

STAGE_ID = "S-anti_analysis_scanner"


def load_debug_rules() -> list[StringRule]:
    return load_rules_from_yaml(os.path.normpath(_RULES_PATH))


def scan(
    strings: list[ExtractedString],
    run_id: str,
    artifact_id: str,
    source_path: str,
) -> tuple[list[Evidence], list[SuppressedMatch]]:
    rules = load_debug_rules()
    return match_strings_against_rules(strings, rules, run_id, artifact_id, source_path, STAGE_ID)
