import os
import shutil
import subprocess

import pytest

from core.enums import StageStatus
from elf_analyzer.analyzer import analyze_elf, analyze_elf_batch

GCC = shutil.which("gcc")
STRIP = shutil.which("strip")

SAMPLE_C = """
extern int X509_verify_cert(void *ctx);
int my_exported_function(int x) { return x * 2; }
int verify_wrapper(void *ctx) { return X509_verify_cert(ctx); }
"""

pytestmark = pytest.mark.skipif(
    GCC is None, reason="gcc not available — cannot build real ELF fixtures"
)


def _compile_so(tmp_path, name: str, debug: bool, strip_binary: bool) -> str:
    c_path = tmp_path / f"{name}.c"
    c_path.write_text(SAMPLE_C)
    so_path = tmp_path / f"{name}.so"
    lib_dir = "/usr/lib/x86_64-linux-gnu"
    shim_dir = tmp_path / "libshim"
    shim_dir.mkdir(exist_ok=True)
    for lib in ("libssl.so", "libcrypto.so"):
        target = shim_dir / lib
        if not target.exists():
            real = f"{lib_dir}/{lib}.3"
            if os.path.exists(real):
                os.symlink(real, target)

    cmd = ["gcc", "-shared", "-fPIC", "-o", str(so_path), str(c_path),
           "-L", str(shim_dir), "-Wl,-rpath," + lib_dir, "-lssl", "-lcrypto"]
    if debug:
        cmd.append("-g")
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if result.returncode != 0:
        pytest.skip(f"could not compile test fixture: {result.stderr}")

    if strip_binary:
        if STRIP is None:
            pytest.skip("strip not available")
        subprocess.run([STRIP, "--strip-all", str(so_path)], check=True, timeout=10)

    return str(so_path)


@pytest.fixture
def debug_so(tmp_path):
    return _compile_so(tmp_path, "sample_debug", debug=True, strip_binary=False)


@pytest.fixture
def stripped_so(tmp_path):
    return _compile_so(tmp_path, "sample_stripped", debug=False, strip_binary=True)


def test_analyze_real_elf_reports_correct_architecture(debug_so):
    result = analyze_elf("A-1", debug_so)
    assert result.status == StageStatus.SUCCESS
    assert result.architecture == "x86_64"
    assert result.bit_width == 64
    assert result.endianness == "little"
    assert result.is_shared_object is True


def test_debug_build_is_not_stripped_and_has_debug_sections(debug_so):
    result = analyze_elf("A-2", debug_so)
    assert result.stripped is False
    assert result.has_debug_info is True
    assert "my_exported_function" in result.dynamic_symbols


def test_stripped_build_is_stripped(stripped_so):
    result = analyze_elf("A-3", stripped_so)
    assert result.status == StageStatus.SUCCESS
    assert result.stripped is True
    assert result.has_debug_info is False
    # Stripping removes .symtab (our stripped flag) but .dynsym (needed for
    # dynamic linking) survives — the exported function must still be visible.
    assert "my_exported_function" in result.dynamic_symbols


def test_dt_needed_captures_real_linked_library(debug_so):
    result = analyze_elf("A-4", debug_so)
    assert any("libcrypto" in lib for lib in result.imported_libraries), (
        f"expected libcrypto in DT_NEEDED, got {result.imported_libraries}"
    )


def test_section_names_include_standard_elf_sections(debug_so):
    result = analyze_elf("A-5", debug_so)
    assert ".dynsym" in result.section_names
    assert ".dynstr" in result.section_names


def test_analyze_elf_missing_file():
    result = analyze_elf("A-6", "/nonexistent/libfoo.so")
    assert result.status == StageStatus.FAILED
    assert "not found" in result.reason


def test_analyze_elf_not_an_elf_file(tmp_path):
    bad = tmp_path / "not_elf.so"
    bad.write_bytes(b"this is plain text, not ELF at all" * 10)
    result = analyze_elf("A-7", str(bad))
    assert result.status == StageStatus.FAILED
    assert "not a valid ELF" in result.reason


def test_analyze_elf_truncated_file_handled_gracefully(debug_so):
    # Truncate a real ELF mid-structure — must FAIL cleanly, not crash.
    truncated = debug_so + ".truncated"
    with open(debug_so, "rb") as src:
        data = src.read()
    with open(truncated, "wb") as dst:
        dst.write(data[: len(data) // 4])
    result = analyze_elf("A-8", truncated)
    assert result.status == StageStatus.FAILED
    assert result.reason is not None


def test_analyze_elf_symbol_cap_enforced(debug_so):
    result = analyze_elf("A-9", debug_so, max_symbols=1)
    assert result.status == StageStatus.PARTIAL
    assert result.symbols_truncated is True
    assert len(result.dynamic_symbols) <= 1


def test_analyze_elf_batch(debug_so, stripped_so):
    results = analyze_elf_batch([("A-10", debug_so), ("A-11", stripped_so)])
    assert len(results) == 2
    assert all(r.status == StageStatus.SUCCESS for r in results)


def test_analyze_elf_empty_file(tmp_path):
    empty = tmp_path / "empty.so"
    empty.write_bytes(b"")
    result = analyze_elf("A-12", str(empty))
    assert result.status == StageStatus.FAILED
