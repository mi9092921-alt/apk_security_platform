from strings_scanner.extractor import extract_strings
from root_detection_scanner.scanner import scan as scan_root
from frida_detection_scanner.scanner import scan as scan_frida

RUN_ID = "R-test-e2e"
ARTIFACT_ID = "A-libapp.so-abc123"


def _write_fixture(tmp_path, name: str, embedded_strings: list[str]) -> str:
    """Builds a binary-ish blob: random-ish non-printable padding around
    each embedded string, mimicking how strings sit inside a real .so
    among binary opcode bytes — not just a plain text file."""
    path = tmp_path / name
    data = bytearray()
    for s in embedded_strings:
        data += bytes([0x00, 0x01, 0x02, 0xFF]) + s.encode("ascii") + bytes([0x00, 0x03])
    path.write_bytes(bytes(data))
    return str(path)


def test_root_detection_end_to_end(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", [
        "/system/bin/su",
        "com.topjohnwu.magisk",
        "some_totally_unrelated_function_name",
    ])
    extraction = extract_strings(fixture, min_length=4)
    evidence, suppressed = scan_root(
        extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so"
    )
    matched_values = {e.value for e in evidence}
    assert "/system/bin/su" in matched_values
    assert "com.topjohnwu.magisk" in matched_values
    assert "some_totally_unrelated_function_name" not in matched_values
    for e in evidence:
        assert e.detector.startswith("strings_scanner:ROOT-")


def test_frida_detection_end_to_end(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", [
        "frida-server",
        "unrelated_noise_string",
    ])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_frida(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched_values = {e.value for e in evidence}
    assert "frida-server" in matched_values
    assert "unrelated_noise_string" not in matched_values


def test_clean_binary_produces_no_root_or_frida_evidence(tmp_path):
    """A binary with none of the known indicators must not manufacture
    findings — the negative control that proves the scanner isn't
    trigger-happy."""
    fixture = _write_fixture(tmp_path, "libclean.so", [
        "normal_application_logic_function",
        "another_benign_string_constant",
        "https://api.eduzone.example.com/v1",
    ])
    extraction = extract_strings(fixture, min_length=4)
    root_evidence, _ = scan_root(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libclean.so")
    frida_evidence, _ = scan_frida(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libclean.so")
    assert root_evidence == []
    assert frida_evidence == []


def test_root_scan_excludes_libflutter_by_default(tmp_path):
    fixture = _write_fixture(tmp_path, "libflutter.so", ["isRooted", "detectRootManagementApps"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_root(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libflutter.so")
    # ROOT-004 specifically excludes libflutter.so — those two strings must
    # not surface as evidence against the shared engine binary.
    assert all(e.metadata.get("matched_pattern") not in ("isRooted", "detectRootManagementApps")
               for e in evidence) or evidence == []


def test_evidence_ids_unique_across_multiple_scanners_on_same_artifact(tmp_path):
    """Regression guard for a real collision bug: root_detection_scanner and
    frida_detection_scanner each generated an independent counter starting
    at 1, so both produced 'EV-str-00001' for the SAME artifact — a
    collision that evidence_engine correctly rejects. This is exactly how
    the orchestrator calls multiple scanners per binary in practice."""
    fixture = _write_fixture(tmp_path, "libapp.so", ["/system/bin/su", "frida-server"])
    extraction = extract_strings(fixture, min_length=4)
    root_evidence, _ = scan_root(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    frida_evidence, _ = scan_frida(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    all_ids = [e.evidence_id for e in root_evidence] + [e.evidence_id for e in frida_evidence]
    assert len(all_ids) == len(set(all_ids)), f"collision detected: {all_ids}"
