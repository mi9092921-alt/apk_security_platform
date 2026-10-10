from strings_scanner.extractor import extract_strings
from certificate_scanner.scanner import load_certificate_rules, scan as scan_certificate
from crypto_scanner.scanner import load_crypto_rules, scan as scan_crypto
from network_scanner.scanner import load_network_rules, scan as scan_network
from auth_scanner.scanner import load_auth_rules, scan as scan_auth

RUN_ID = "R-test-final4"
ARTIFACT_ID = "A-libapp.so-abc123"


def _write_fixture(tmp_path, name: str, embedded_strings: list[str]) -> str:
    path = tmp_path / name
    data = bytearray()
    for s in embedded_strings:
        data += bytes([0x00, 0x01, 0x02, 0xFF]) + s.encode("ascii") + bytes([0x00, 0x03])
    path.write_bytes(bytes(data))
    return str(path)


def test_all_four_rule_files_load():
    assert len(load_certificate_rules()) >= 2
    assert len(load_crypto_rules()) >= 3
    assert len(load_network_rules()) >= 2
    assert len(load_auth_rules()) >= 2


# --- certificate_scanner -----------------------------------------------

def test_certificate_accept_all_trust_manager_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["AcceptAllTrustManager", "noise"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_certificate(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched = {e.value for e in evidence}
    assert "AcceptAllTrustManager" in matched
    ev = next(e for e in evidence if e.value == "AcceptAllTrustManager")
    assert ev.metadata["severity_hint"] == "HIGH"


def test_certificate_keystore_file_reference_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["release_keystore.jks"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_certificate(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert any("jks" in e.value for e in evidence)


# --- crypto_scanner --------------------------------------------------------

def test_crypto_weak_ecb_cipher_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["AES/ECB/PKCS5Padding"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_crypto(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert any("ECB" in e.value for e in evidence)
    ev = next(e for e in evidence if "ECB" in e.value)
    assert ev.metadata["severity_hint"] == "HIGH"


def test_crypto_clean_binary_no_evidence(tmp_path):
    fixture = _write_fixture(tmp_path, "libclean.so", ["normal_function", "AES/GCM/NoPadding"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_crypto(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libclean.so")
    # AES/GCM is a strong AEAD mode — must NOT trigger the ECB rule.
    assert evidence == []


def test_crypto_des_does_not_match_french_word_des(tmp_path):
    """Regression guard for a real false-positive found testing against a
    production APK: case-insensitive \\bDES\\b matched the French/Spanish
    word "des" inside translation strings (e.g. "des informations sur
    l'appel"). The rule must be case-sensitive so only the uppercase
    algorithm name matches."""
    fixture = _write_fixture(tmp_path, "libapp.so", [
        "des informations sur l'appel", "la liste des messages", "todos los archivos",
    ])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_crypto(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert evidence == []


def test_crypto_des_excluded_for_static_cipher_suite_libraries(tmp_path):
    """Regression guard: OpenSSL/BoringSSL's static cipher-suite name
    table (e.g. "DES-CBC3-SHA") ships as boilerplate inside any TLS-
    capable binary — it's not evidence the app chose a weak cipher.
    libjingle_peerconnection_so.so (WebRTC/BoringSSL) and libsqlcipher.so
    are excluded by source-path pattern for exactly this reason."""
    fixture = _write_fixture(tmp_path, "libjingle_peerconnection_so.so", ["DES-CBC3-SHA", "DES-CFB1"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_crypto(
        extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libjingle_peerconnection_so.so"
    )
    assert evidence == []


def test_crypto_des_uppercase_in_app_code_still_detected(tmp_path):
    """The fix must not silence real signal — an actual uppercase DES
    reference in application code (not an excluded vetted library) must
    still be flagged."""
    fixture = _write_fixture(tmp_path, "libapp.so", ["Cipher.getInstance(\"DES\")"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_crypto(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert len(evidence) >= 1


# --- network_scanner --------------------------------------------------------

def test_network_cleartext_traffic_flag_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["usesCleartextTraffic"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_network(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert any(e.value == "usesCleartextTraffic" for e in evidence)


def test_network_w3c_namespace_url_suppressed(tmp_path):
    """The classic false-positive source for 'http://' scanning — an XML
    namespace URL, not evidence of insecure app networking."""
    fixture = _write_fixture(tmp_path, "libapp.so", ["http://www.w3.org/2001/XMLSchema"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, suppressed = scan_network(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert evidence == []
    assert len(suppressed) == 1


def test_network_real_http_url_detected_but_low_confidence(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["http://api.internal-service.example-corp.net"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_network(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    assert len(evidence) == 1
    assert evidence[0].confidence <= 0.2  # deliberately weak standalone signal


# --- auth_scanner ------------------------------------------------------

def test_auth_debug_login_bypass_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["skipLogin", "bypassAuth"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_auth(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched = {e.value for e in evidence}
    assert "skipLogin" in matched
    assert "bypassAuth" in matched


def test_auth_bypass_excluded_for_libflutter(tmp_path):
    fixture = _write_fixture(tmp_path, "libflutter.so", ["skipLogin"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_auth(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libflutter.so")
    assert evidence == []
