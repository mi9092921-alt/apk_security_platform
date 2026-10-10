import shutil
import subprocess

import pytest

from strings_scanner.extractor import extract_strings, extract_strings_from_bytes

GCC = shutil.which("gcc")
pytestmark_gcc = pytest.mark.skipif(GCC is None, reason="gcc not available")


def test_extract_strings_from_bytes_basic():
    data = b"\x00\x00\x00hello world\x00\x01\x02another_string_here\xff\xfe"
    result = extract_strings_from_bytes(data, min_length=4)
    values = [s.value for s in result.strings]
    assert "hello world" in values
    assert "another_string_here" in values
    assert result.truncated is False
    assert result.total_bytes_scanned == len(data)


def test_extract_strings_respects_min_length():
    data = b"\x00ab\x00cd\x00abcdef\x00"
    result = extract_strings_from_bytes(data, min_length=4)
    values = [s.value for s in result.strings]
    assert "ab" not in values
    assert "cd" not in values
    assert "abcdef" in values


def test_extract_strings_offsets_are_correct():
    data = b"\x00\x00XXXX\x00" + b"needle_string" + b"\x00\x00"
    result = extract_strings_from_bytes(data, min_length=4)
    match = next(s for s in result.strings if s.value == "needle_string")
    assert data[match.offset: match.offset + match.length] == b"needle_string"


def test_extract_strings_truncates_at_max_strings():
    data = b"\x00".join([f"string_{i:04d}".encode() for i in range(100)])
    result = extract_strings_from_bytes(data, min_length=4, max_strings=10)
    assert len(result.strings) == 10
    assert result.truncated is True


def test_extract_strings_excludes_non_printable_bytes():
    data = bytes([0x00, 0x01, 0x02, 0xFF, 0xFE]) + b"visible_text" + bytes([0x00, 0x03])
    result = extract_strings_from_bytes(data, min_length=4)
    assert [s.value for s in result.strings] == ["visible_text"]


def test_extract_strings_empty_file(tmp_path):
    p = tmp_path / "empty.bin"
    p.write_bytes(b"")
    result = extract_strings(str(p))
    assert result.strings == []
    assert result.truncated is False


@pytest.mark.skipif(GCC is None, reason="gcc not available")
def test_extract_strings_from_real_compiled_binary(tmp_path):
    c_path = tmp_path / "sample.c"
    c_path.write_text(
        "const char *marker = \"UNIQUE_TEST_MARKER_STRING_XYZ\";\n"
        "int my_exported_function(int x) { return x * 2; }\n"
    )
    so_path = tmp_path / "libsample.so"
    result = subprocess.run(
        ["gcc", "-shared", "-fPIC", "-o", str(so_path), str(c_path)],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode != 0:
        pytest.skip(f"compile failed: {result.stderr}")

    extraction = extract_strings(str(so_path), min_length=4)
    values = [s.value for s in extraction.strings]
    assert "UNIQUE_TEST_MARKER_STRING_XYZ" in values
    assert "my_exported_function" in values
