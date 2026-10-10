from strings_scanner.extractor import extract_strings
from jni_scanner.scanner import load_jni_rules, scan as scan_jni
from native_loading_scanner.scanner import load_native_loading_rules, scan as scan_native_loading

RUN_ID = "R-test-jni-natload"
ARTIFACT_ID = "A-libapp.so-abc123"


def _write_fixture(tmp_path, name: str, embedded_strings: list[str]) -> str:
    path = tmp_path / name
    data = bytearray()
    for s in embedded_strings:
        data += bytes([0x00, 0x01, 0x02, 0xFF]) + s.encode("ascii") + bytes([0x00, 0x03])
    path.write_bytes(bytes(data))
    return str(path)


def test_rule_files_load():
    assert len(load_jni_rules()) >= 3
    assert len(load_native_loading_rules()) >= 3


# --- jni_scanner ------------------------------------------------------------

def test_jni_dynamic_registration_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["RegisterNatives", "JNI_OnLoad", "noise"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_jni(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched = {e.value for e in evidence}
    assert "RegisterNatives" in matched
    assert "JNI_OnLoad" in matched


def test_jni_excluded_for_libflutter(tmp_path):
    fixture = _write_fixture(tmp_path, "libflutter.so", ["RegisterNatives", "FindClass"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_jni(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libflutter.so")
    assert evidence == []


def test_jni_clean_binary_no_evidence(tmp_path):
    fixture = _write_fixture(tmp_path, "libclean.so", ["normal_function", "compute_result"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_jni(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libclean.so")
    assert evidence == []


# --- native_loading_scanner --------------------------------------------

def test_native_loading_dlopen_detected(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["dlopen", "dlsym", "android_dlopen_ext"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_native_loading(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so")
    matched = {e.value for e in evidence}
    assert "dlopen" in matched
    assert "android_dlopen_ext" in matched


def test_native_loading_system_load_vs_loadlibrary_distinguished(tmp_path):
    """System.load(path) is the flagged pattern (arbitrary path);
    System.loadLibrary(name) is the normal, expected API and must be
    suppressed by NATLOAD-002's negative pattern."""
    fixture = _write_fixture(tmp_path, "libapp.so", [
        'System.load("/data/data/com.app/files/payload.so")',
        'System.loadLibrary("app")',
    ])
    extraction = extract_strings(fixture, min_length=4)
    evidence, suppressed = scan_native_loading(
        extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libapp.so"
    )
    matched_values = {e.value for e in evidence}
    assert any("System.load(" in v for v in matched_values)
    assert not any('System.loadLibrary("app")' == v for v in matched_values)


def test_native_loading_clean_binary_no_evidence(tmp_path):
    fixture = _write_fixture(tmp_path, "libclean.so", ["normal_function", "compute_result"])
    extraction = extract_strings(fixture, min_length=4)
    evidence, _ = scan_native_loading(extraction.strings, RUN_ID, ARTIFACT_ID, "lib/arm64-v8a/libclean.so")
    assert evidence == []
