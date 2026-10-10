import json

from core.enums import IndependenceGroup
from ghidra_headless_runner.evidence import extract_ghidra_evidence

RUN_ID = "R-test-ghidra-evidence"
ARTIFACT_ID = "A-libapp.so-abc123"


def _write_output(tmp_path, function_names: list[str]) -> str:
    path = tmp_path / "decompiled.json"
    path.write_text(json.dumps({
        "function_count": len(function_names),
        "program": "libapp.so",
        "function_names": function_names,
    }))
    return str(path)


def test_root_indicator_function_name_detected(tmp_path):
    output = _write_output(tmp_path, ["checkRootMethod", "compute_hash", "onCreate"])
    evidence = extract_ghidra_evidence([output], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched = {e.value for e in evidence}
    assert "checkRootMethod" in matched


def test_evidence_tagged_with_ghidra_decompilation_group_not_string_table(tmp_path):
    output = _write_output(tmp_path, ["checkRootMethod"])
    evidence = extract_ghidra_evidence([output], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert len(evidence) >= 1
    assert all(e.independence_group == IndependenceGroup.GHIDRA_DECOMPILATION for e in evidence)


def test_no_function_names_produces_no_evidence(tmp_path):
    output = _write_output(tmp_path, [])
    evidence = extract_ghidra_evidence([output], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert evidence == []


def test_missing_output_file_returns_empty_not_crash(tmp_path):
    evidence = extract_ghidra_evidence(
        [str(tmp_path / "nonexistent.json")], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so"
    )
    assert evidence == []


def test_malformed_json_output_returns_empty_not_crash(tmp_path):
    bad = tmp_path / "decompiled.json"
    bad.write_text("{not valid json")
    evidence = extract_ghidra_evidence([str(bad)], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert evidence == []


def test_evidence_ids_unique_across_all_rule_categories(tmp_path):
    """Regression guard for the exact ID-collision class caught earlier
    between root_detection_scanner and frida_detection_scanner — here
    exercised across all 12 rule categories running against the SAME
    function-name list for the SAME artifact in one call."""
    output = _write_output(tmp_path, [
        "checkRootMethod",            # ROOT
        "frida_server_check",         # FRIDA-ish (won't necessarily match but harmless)
        "X509TrustManager",           # SSL_TLS / CERTIFICATE
        "CertificatePinner",          # PINNING
        "RegisterNatives",            # JNI
        "dlopen_wrapper",             # NATIVE_LOADING-ish
    ])
    evidence = extract_ghidra_evidence([output], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    ids = [e.evidence_id for e in evidence]
    assert len(ids) == len(set(ids)), f"collision detected: {ids}"
    assert len(evidence) >= 3  # several of the above should genuinely match


def test_multiple_output_artifacts_are_all_read(tmp_path):
    out1 = _write_output(tmp_path / "a", ["checkRootMethod"]) if False else None
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    out1 = _write_output(tmp_path / "a", ["checkRootMethod"])
    out2 = _write_output(tmp_path / "b", ["CertificatePinner"])
    evidence = extract_ghidra_evidence([out1, out2], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched = {e.value for e in evidence}
    assert "checkRootMethod" in matched
    assert "CertificatePinner" in matched


def test_clean_function_names_produce_no_evidence(tmp_path):
    output = _write_output(tmp_path, ["onCreate", "computeLayout", "parseJson", "dispose"])
    evidence = extract_ghidra_evidence([output], RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert evidence == []
