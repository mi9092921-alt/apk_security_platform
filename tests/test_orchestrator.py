import json
import zipfile

from core.enums import StageStatus
from orchestrator.orchestrator import run_pipeline

FAKE_ELF_HEADER = b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 8


def _synthetic_libapp_bytes() -> bytes:
    """A byte blob that is NOT a real parseable ELF (so elf_analyzer will
    report FAILED for it — deliberately, to also prove the orchestrator
    tolerates a per-binary elf_analyzer failure without aborting the run),
    but DOES contain real printable root/frida indicator strings for
    strings_scanner to find."""
    blob = bytearray(FAKE_ELF_HEADER)
    blob += bytes([0x00, 0x01, 0x02, 0xFF]) + b"/system/bin/su" + bytes([0x00])
    blob += bytes([0x00, 0x01]) + b"com.topjohnwu.magisk" + bytes([0x00])
    blob += bytes([0x00, 0x01]) + b"frida-server" + bytes([0x00])
    blob += b"\x00" * 200  # padding so it's not a trivially tiny file
    return bytes(blob)


def _build_synthetic_apk(path: str) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"fake_binary_xml" * 5)
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 50)
        zf.writestr("lib/arm64-v8a/libapp.so", _synthetic_libapp_bytes())
        zf.writestr("lib/arm64-v8a/libflutter.so", FAKE_ELF_HEADER + b"\x00" * 100)
        zf.writestr("assets/flutter_assets/kernel_blob.bin", b"\x00" * 20)


def test_full_pipeline_end_to_end(tmp_path):
    apk_path = str(tmp_path / "eduzone_sample.apk")
    _build_synthetic_apk(apk_path)
    work_dir = str(tmp_path / "work")

    result = run_pipeline(apk_path, work_dir)

    # --- state machine reached a real terminal state ---
    assert result.manifest.status in (StageStatus.SUCCESS, StageStatus.PARTIAL)

    # --- stages were actually recorded, not skipped silently ---
    stage_ids = {s.stage_id for s in result.manifest.stages}
    assert "S-dependency_validator" in stage_ids
    assert "S-apk_extractor" in stage_ids
    assert "S-flutter_detector" in stage_ids
    assert "S-binary_classifier" in stage_ids
    assert "S-correlation_engine" in stage_ids
    assert "S-report_generator" in stage_ids
    assert "S-report_validation" in stage_ids

    # --- Ghidra unavailable in this sandbox -> honest PARTIAL, never SUCCESS ---
    ghidra_stage = next(s for s in result.manifest.stages if s.stage_id == "S-ghidra_headless_runner")
    assert ghidra_stage.status == StageStatus.SKIPPED_WITH_REASON
    assert result.manifest.status == StageStatus.PARTIAL

    # --- real findings actually surfaced from the embedded indicator strings ---
    categories_found = {f.category.value for f in result.findings}
    assert "ROOT" in categories_found
    assert "FRIDA" in categories_found
    assert result.manifest.findings_count == len(result.findings)

    # --- run_manifest identity discipline (§3.5) ---
    assert len(result.manifest.apk_sha256) == 64
    assert result.manifest.analysis_fingerprint is not None
    assert len(result.manifest.analysis_fingerprint) == 64

    # --- report.json actually exists on disk and round-trips ---
    assert result.report_path is not None
    with open(result.report_path) as f:
        on_disk = json.load(f)
    assert on_disk["run_manifest"]["run_id"] == result.manifest.run_id
    assert len(on_disk["findings"]) == len(result.findings)


def test_pipeline_fails_cleanly_on_invalid_apk(tmp_path):
    bad_apk = tmp_path / "not_an_apk.apk"
    bad_apk.write_bytes(b"definitely not a zip")
    work_dir = str(tmp_path / "work")

    result = run_pipeline(str(bad_apk), work_dir)

    assert result.manifest.status == StageStatus.FAILED
    assert result.findings == []
    assert result.report_path is None
    failed_stage = next(s for s in result.manifest.stages if s.status == StageStatus.FAILED)
    assert failed_stage.reason is not None


def test_pipeline_fails_cleanly_on_missing_manifest(tmp_path):
    apk_path = str(tmp_path / "no_manifest.apk")
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("lib/arm64-v8a/libapp.so", FAKE_ELF_HEADER)
    work_dir = str(tmp_path / "work")

    result = run_pipeline(apk_path, work_dir)
    assert result.manifest.status == StageStatus.FAILED


def test_pipeline_run_ids_are_unique_across_runs(tmp_path):
    apk_path = str(tmp_path / "eduzone_sample.apk")
    _build_synthetic_apk(apk_path)

    r1 = run_pipeline(apk_path, str(tmp_path / "work1"))
    r2 = run_pipeline(apk_path, str(tmp_path / "work2"))
    assert r1.manifest.run_id != r2.manifest.run_id
    # Same APK content -> same identity hash, different run_id.
    assert r1.manifest.apk_sha256 == r2.manifest.apk_sha256


def test_elf_analyzer_failure_on_one_binary_does_not_abort_the_run(tmp_path):
    """libapp.so in the fixture is deliberately not a valid ELF (see
    _synthetic_libapp_bytes docstring) — the run must still complete and
    still find the string-based ROOT/FRIDA evidence, proving a per-binary
    elf_analyzer failure is isolated, not fatal to the whole pipeline."""
    apk_path = str(tmp_path / "eduzone_sample.apk")
    _build_synthetic_apk(apk_path)
    work_dir = str(tmp_path / "work")

    result = run_pipeline(apk_path, work_dir)
    analyzing_stage = next(
        s for s in result.manifest.stages if s.stage_id == "S-elf_analyzer+strings_scanner"
    )
    assert analyzing_stage.status == StageStatus.PARTIAL
    assert "ELF" in (analyzing_stage.reason or "")
    # Findings still came through despite the ELF parse failure.
    assert len(result.findings) > 0


def test_string_scanning_runs_even_when_elf_parse_fails(tmp_path):
    """Regression guard for a real bug: string-based scanners must not be
    skipped just because elf_analyzer failed on the same binary — they
    read raw bytes independently and have no dependency on a successful
    ELF structural parse."""
    apk_path = str(tmp_path / "eduzone_sample.apk")
    _build_synthetic_apk(apk_path)
    work_dir = str(tmp_path / "work")

    result = run_pipeline(apk_path, work_dir)
    categories_found = {f.category.value for f in result.findings}
    assert "ROOT" in categories_found, (
        "ROOT evidence from libapp.so's embedded strings must surface even "
        "though libapp.so itself fails ELF structural parsing"
    )
    assert "FRIDA" in categories_found
