from strings_scanner.extractor import extract_strings
from ssl_tls_scanner.scanner import load_ssl_tls_rules, scan as scan_ssl_tls
from pinning_scanner.scanner import load_pinning_rules, scan as scan_pinning
from secrets_scanner.scanner import load_secrets_rules, scan as scan_secrets
from anti_analysis_scanner.scanner import load_debug_rules, scan as scan_debug

RUN_ID = "R-test-extended"
ARTIFACT_ID = "A-libapp.so-abc123"


def _write_fixture(tmp_path, name: str, embedded_strings: list[str]) -> str:
    path = tmp_path / name
    data = bytearray()
    for s in embedded_strings:
        data += bytes([0x00, 0x01, 0x02, 0xFF]) + s.encode("ascii") + bytes([0x00, 0x03])
    path.write_bytes(bytes(data))
    return str(path)


# --- YAML loads cleanly for all four ---------------------------------------

def test_all_four_rule_files_load():
    assert len(load_ssl_tls_rules()) >= 3
    assert len(load_pinning_rules()) >= 2
    assert len(load_secrets_rules()) >= 3
    assert len(load_debug_rules()) >= 2


# --- ssl_tls_scanner ---------------------------------------------------------

def test_ssl_tls_permissive_hostname_verifier_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", [
        "ALLOW_ALL_HOSTNAME_VERIFIER", "unrelated_noise",
    ])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_ssl_tls(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched = {e.value for e in evidence}
    assert "ALLOW_ALL_HOSTNAME_VERIFIER" in matched
    hv_evidence = next(e for e in evidence if e.value == "ALLOW_ALL_HOSTNAME_VERIFIER")
    assert hv_evidence.metadata["severity_hint"] == "HIGH"


def test_ssl_tls_clean_binary_produces_no_evidence(tmp_path):
    fixture = _write_fixture(tmp_path, "libclean.so", ["normal_function_name", "another_one"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_ssl_tls(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libclean.so")
    assert evidence == []


def test_ssl_tls_protocol_version_excluded_for_vetted_tls_libraries(tmp_path):
    """Regression guard for a real false-positive found testing against a
    production APK: BoringSSL's internal alert-constant names (e.g.
    "SSLV3_ALERT_BAD_CERTIFICATE") are a compile-time symbol table kept
    for backward-compatible error reporting across ALL protocol versions
    — their presence in libjingle_peerconnection_so.so is not evidence
    the app negotiates SSLv3."""
    fixture = _write_fixture(tmp_path, "libjingle_peerconnection_so.so", [
        "SSLV3_ALERT_BAD_CERTIFICATE", "SSLV3_ALERT_BAD_RECORD_MAC",
    ])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_ssl_tls(
        extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libjingle_peerconnection_so.so"
    )
    assert evidence == []


def test_ssl_tls_protocol_version_still_detected_in_app_code(tmp_path):
    """The fix must not silence real signal — SSLv3 referenced in the
    app's own code (not an excluded vetted library) must still surface."""
    fixture = _write_fixture(tmp_path, "libapp.so", ["forcing SSLv3 for legacy server"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_ssl_tls(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert len(evidence) >= 1


# --- pinning_scanner ----------------------------------------------------

def test_pinning_certificate_pinner_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["CertificatePinner", "noise"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_pinning(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert any(e.value == "CertificatePinner" for e in evidence)


def test_pinning_sha256_pin_literal_detected(tmp_path):
    pin_literal = "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    fixture = _write_fixture(tmp_path, "libapp.so", [pin_literal])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_pinning(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert any(e.value == pin_literal for e in evidence)


# --- secrets_scanner --------------------------------------------------------

def test_secrets_private_key_header_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["-----BEGIN RSA PRIVATE KEY-----"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_secrets(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert len(evidence) == 1
    assert evidence[0].metadata["severity_hint"] == "CRITICAL"


def test_secrets_aws_example_placeholder_key_suppressed(tmp_path):
    """AWS's own documented example key must be suppressed as a known
    placeholder, not flagged as a real leaked credential."""
    fixture = _write_fixture(tmp_path, "libapp.so", ["AKIAIOSFODNN7EXAMPLE"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, suppressed = scan_secrets(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert evidence == []
    assert len(suppressed) == 1


def test_secrets_real_looking_aws_key_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["AKIAABCDEFGHIJKLMNOP"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_secrets(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert any(e.value == "AKIAABCDEFGHIJKLMNOP" for e in evidence)


def test_secrets_generic_key_value_placeholder_suppressed(tmp_path):
    # Must be >=16 chars to even reach the positive pattern (SECRET-004
    # requires a 16+ char value) — a placeholder shorter than that never
    # matches positive_patterns at all, so there'd be nothing to suppress.
    fixture = _write_fixture(tmp_path, "libapp.so", ['api_key="your_key_here_placeholder"'])
    extraction = extract_strings(fixture, min_length=4)
    evidence, suppressed = scan_secrets(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert evidence == []
    assert len(suppressed) >= 1


def test_secrets_short_placeholder_matches_neither_positive_nor_suppressed(tmp_path):
    """Documents the boundary explicitly: a value shorter than the rule's
    own 16-char minimum doesn't reach positive_patterns at all, so it's
    correctly neither flagged NOR suppressed — there's nothing to suppress."""
    fixture = _write_fixture(tmp_path, "libapp.so", ['api_key="your_key_here"'])  # 14 chars
    extraction = extract_strings(fixture, min_length=4)
    evidence, suppressed = scan_secrets(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert evidence == []
    assert suppressed == []


# --- anti_analysis_scanner (DEBUG) ------------------------------------------

def test_debug_ptrace_anti_debug_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["ptrace", "PTRACE_TRACEME"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_debug(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched = {e.value for e in evidence}
    assert "ptrace" in matched
    assert "PTRACE_TRACEME" in matched


def test_debug_debugger_detection_excluded_for_libflutter(tmp_path):
    fixture = _write_fixture(tmp_path, "libflutter.so", ["isDebuggerConnected"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_debug(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libflutter.so")
    assert all(e.value != "isDebuggerConnected" for e in evidence)
