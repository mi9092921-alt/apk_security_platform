import os

import pytest
from pydantic import ValidationError

from core.enums import FindingCategory, IndependenceGroup, Severity
from strings_scanner.extractor import ExtractedString
from strings_scanner.rule_engine import (
    StringRule,
    load_rules_from_yaml,
    match_strings_against_rules,
)

RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "rules")
RUN_ID = "R-test-rules"
ARTIFACT_ID = "A-libapp.so-abc"


def _es(value: str, offset: int = 0) -> ExtractedString:
    return ExtractedString(value=value, offset=offset, length=len(value))


def test_load_real_root_yaml():
    rules = load_rules_from_yaml(os.path.join(RULES_DIR, "root.yaml"))
    assert len(rules) >= 3
    assert all(r.category == FindingCategory.ROOT for r in rules)


def test_load_real_frida_yaml():
    rules = load_rules_from_yaml(os.path.join(RULES_DIR, "frida.yaml"))
    assert len(rules) >= 3
    assert all(r.category == FindingCategory.FRIDA for r in rules)


def test_string_rule_requires_at_least_one_positive_pattern():
    with pytest.raises(ValidationError):
        StringRule(
            rule_id="X-001",
            category=FindingCategory.ROOT,
            description="bad rule",
            positive_patterns=[],
            confidence=0.5,
            severity_hint=Severity.LOW,
        )


def test_match_root_su_path():
    rules = load_rules_from_yaml(os.path.join(RULES_DIR, "root.yaml"))
    strings = [_es("/system/bin/su", 100), _es("totally_unrelated_string", 200)]
    evidence, suppressed = match_strings_against_rules(
        strings, rules, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so", "S-test"
    )
    matched_values = [e.value for e in evidence]
    assert "/system/bin/su" in matched_values
    assert "totally_unrelated_string" not in matched_values
    su_evidence = next(e for e in evidence if e.value == "/system/bin/su")
    assert su_evidence.independence_group == IndependenceGroup.STRING_TABLE
    assert su_evidence.metadata["category"] == "ROOT"


def test_match_frida_server_binary():
    rules = load_rules_from_yaml(os.path.join(RULES_DIR, "frida.yaml"))
    strings = [_es("frida-server", 50)]
    evidence, _ = match_strings_against_rules(
        strings, rules, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so", "S-test"
    )
    assert any(e.value == "frida-server" for e in evidence)


def test_negative_pattern_suppresses_match():
    rule = StringRule(
        rule_id="TEST-NEG-001",
        category=FindingCategory.ROOT,
        description="test negative pattern",
        positive_patterns=["su_check"],
        negative_patterns=["su_check_disabled"],
        confidence=0.5,
        severity_hint=Severity.LOW,
    )
    strings = [_es("su_check_disabled", 0), _es("su_check_enabled", 10)]
    evidence, suppressed = match_strings_against_rules(
        strings, [rule], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so", "S-test"
    )
    values = [e.value for e in evidence]
    assert "su_check_enabled" in values
    assert "su_check_disabled" not in values
    assert len(suppressed) == 1
    assert suppressed[0].value == "su_check_disabled"


def test_exclude_if_source_matches_skips_libflutter():
    rule = StringRule(
        rule_id="TEST-EXC-001",
        category=FindingCategory.ROOT,
        description="test source exclusion",
        positive_patterns=["isRooted"],
        exclude_if_source_matches=[r"libflutter\.so$"],
        confidence=0.5,
        severity_hint=Severity.INFO,
    )
    strings = [_es("isRooted", 0)]

    evidence_from_flutter, _ = match_strings_against_rules(
        strings, [rule], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libflutter.so", "S-test"
    )
    assert evidence_from_flutter == []

    evidence_from_app, _ = match_strings_against_rules(
        strings, [rule], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so", "S-test"
    )
    assert len(evidence_from_app) == 1


def test_weak_signal_rule_has_low_confidence():
    # ROOT-003 (test-keys) is documented as a deliberately weak single
    # signal — assert the YAML actually encodes that, not just the docstring.
    rules = load_rules_from_yaml(os.path.join(RULES_DIR, "root.yaml"))
    test_keys_rule = next(r for r in rules if r.rule_id == "ROOT-003-build-tags-test-keys")
    assert test_keys_rule.confidence <= 0.4


def test_evidence_ids_are_unique_across_multiple_rule_matches():
    rules = load_rules_from_yaml(os.path.join(RULES_DIR, "root.yaml"))
    strings = [_es("/system/bin/su"), _es("/sbin/su"), _es("com.topjohnwu.magisk")]
    evidence, _ = match_strings_against_rules(
        strings, rules, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so", "S-test"
    )
    ids = [e.evidence_id for e in evidence]
    assert len(ids) == len(set(ids))
