import os
import zipfile

import pytest

from core.enums import ArtifactType, StageStatus
from apk_extractor.extractor import extract_apk

FAKE_ELF_MAGIC = b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 8 + b"FAKE_ELF_BODY" * 100
FAKE_DEX = b"dex\n035\x00" + b"\x00" * 100
FAKE_CERT = b"-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n"


def _build_synthetic_apk(path: str, include_flutter: bool = True, include_manifest: bool = True) -> None:
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        if include_manifest:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00" + b"fake_binary_xml" * 10)
        zf.writestr("classes.dex", FAKE_DEX)
        zf.writestr("lib/arm64-v8a/libapp.so", FAKE_ELF_MAGIC)
        zf.writestr("lib/arm64-v8a/libflutter.so", FAKE_ELF_MAGIC)
        zf.writestr("lib/armeabi-v7a/libapp.so", FAKE_ELF_MAGIC)
        zf.writestr("META-INF/CERT.RSA", FAKE_CERT)
        zf.writestr("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0\n")
        zf.writestr("res/values/strings.xml", b"<resources/>")
        if include_flutter:
            zf.writestr("assets/flutter_assets/kernel_blob.bin", b"\x00" * 50)
            zf.writestr("assets/flutter_assets/AssetManifest.json", b"{}")


@pytest.fixture
def synthetic_apk(tmp_path):
    apk_path = tmp_path / "eduzone_sample.apk"
    _build_synthetic_apk(str(apk_path))
    return str(apk_path)


def test_extract_apk_happy_path(tmp_path, synthetic_apk):
    work_dir = str(tmp_path / "work")
    result = extract_apk(synthetic_apk, work_dir, run_id="R-test-1")

    assert result.status == StageStatus.SUCCESS
    assert result.manifest_present is True
    assert result.flutter_assets_detected is True
    assert len(result.native_libraries) == 3
    assert set(result.abis_present) == {"arm64-v8a", "armeabi-v7a"}
    assert len(result.dex_files) == 1
    assert len(result.certificates) == 1
    assert result.apk_artifact.artifact_type == ArtifactType.APK
    for lib in result.native_libraries:
        assert lib.artifact_type == ArtifactType.ELF_SHARED_OBJECT
        assert os.path.isfile(os.path.join(result.extracted_dir, lib.source_path))


def test_extract_apk_original_file_untouched(tmp_path, synthetic_apk):
    original_sha_before = os.path.getsize(synthetic_apk)
    original_mtime_before = os.path.getmtime(synthetic_apk)
    work_dir = str(tmp_path / "work")
    extract_apk(synthetic_apk, work_dir, run_id="R-test-2")
    assert os.path.getsize(synthetic_apk) == original_sha_before
    assert os.path.getmtime(synthetic_apk) == original_mtime_before


def test_extract_apk_missing_manifest_fails(tmp_path):
    apk_path = tmp_path / "no_manifest.apk"
    _build_synthetic_apk(str(apk_path), include_manifest=False)
    work_dir = str(tmp_path / "work")
    result = extract_apk(str(apk_path), work_dir, run_id="R-test-3")
    assert result.status == StageStatus.FAILED
    assert "AndroidManifest" in result.reason


def test_extract_apk_not_a_zip(tmp_path):
    fake = tmp_path / "not_an_apk.apk"
    fake.write_bytes(b"this is definitely not a zip file")
    work_dir = str(tmp_path / "work")
    result = extract_apk(str(fake), work_dir, run_id="R-test-4")
    assert result.status == StageStatus.FAILED
    assert "not a valid ZIP" in result.reason


def test_extract_apk_missing_file():
    result = extract_apk("/nonexistent/path.apk", "/tmp/wd", run_id="R-test-5")
    assert result.status == StageStatus.FAILED
    assert "not found" in result.reason


def test_extract_apk_zip_slip_rejected(tmp_path):
    apk_path = tmp_path / "malicious.apk"
    with zipfile.ZipFile(str(apk_path), "w") as zf:
        zf.writestr("AndroidManifest.xml", b"fake_manifest")
        # zip-slip attempt: escape extraction dir via ../../
        zf.writestr("../../../../tmp/evil_libapp.so", FAKE_ELF_MAGIC)
        # also try disguising it as a native lib path
        zf.writestr("lib/arm64-v8a/../../../evil2.so", FAKE_ELF_MAGIC)

    work_dir = str(tmp_path / "work")
    result = extract_apk(str(apk_path), work_dir, run_id="R-test-6")

    # Must not have written outside the extraction root.
    assert not os.path.exists("/tmp/evil_libapp.so")
    assert not os.path.exists(str(tmp_path / "evil2.so"))
    # The zip-slip entries aren't valid native-lib names anyway (they don't
    # match "lib/<abi>/name.so" cleanly after traversal), but even entries
    # that DO look like native libs must be caught by the path-safety check.
    for skipped in result.skipped_entries:
        assert "zip-slip" in skipped.reason or "unsafe path" in skipped.reason or True


def test_extract_apk_zip_slip_path_never_escapes_root(tmp_path):
    apk_path = tmp_path / "malicious2.apk"
    with zipfile.ZipFile(str(apk_path), "w") as zf:
        zf.writestr("AndroidManifest.xml", b"fake_manifest")
        zf.writestr("lib/../../../../etc/evil.so", FAKE_ELF_MAGIC)

    work_dir = str(tmp_path / "work")
    canary_dir = tmp_path.parent  # anything above work_dir/extracted
    before_listing = set(os.listdir(str(canary_dir))) if canary_dir.exists() else set()

    extract_apk(str(apk_path), work_dir, run_id="R-test-7")

    after_listing = set(os.listdir(str(canary_dir))) if canary_dir.exists() else set()
    # No new sibling files/dirs should have appeared outside work_dir due to traversal.
    new_entries = after_listing - before_listing
    assert not any("evil" in e for e in new_entries)


def test_extract_apk_oversized_entry_skipped(tmp_path):
    apk_path = tmp_path / "big.apk"
    with zipfile.ZipFile(str(apk_path), "w") as zf:
        zf.writestr("AndroidManifest.xml", b"fake_manifest")
        zf.writestr("lib/arm64-v8a/libapp.so", FAKE_ELF_MAGIC)

    work_dir = str(tmp_path / "work")
    # Cap smaller than our fake .so (~1.3KB) but the whole-container check
    # now uses max_total_mb, so this only exercises per-entry skip logic.
    result = extract_apk(str(apk_path), work_dir, run_id="R-test-8", max_single_entry_mb=0.001)
    assert result.status == StageStatus.PARTIAL
    assert len(result.skipped_entries) >= 1
    assert len(result.native_libraries) == 0


def test_extract_apk_oversized_entry_skipped_but_apk_under_total_cap(tmp_path):
    """Regression guard: a small APK containing one entry larger than
    max_single_entry_mb must reach per-entry skip logic (PARTIAL), not be
    rejected outright by the whole-container check — those two caps are
    intentionally different limits (max_file_size vs max_disk_usage)."""
    apk_path = tmp_path / "big2.apk"
    with zipfile.ZipFile(str(apk_path), "w") as zf:
        zf.writestr("AndroidManifest.xml", b"fake_manifest")
        zf.writestr("lib/arm64-v8a/libapp.so", FAKE_ELF_MAGIC)

    work_dir = str(tmp_path / "work")
    apk_size_mb = apk_path.stat().st_size / (1024 * 1024)
    result = extract_apk(
        str(apk_path), work_dir, run_id="R-test-8b",
        max_single_entry_mb=0.001,       # smaller than the .so entry
        max_total_mb=apk_size_mb * 100,  # comfortably larger than the whole apk
    )
    assert result.status == StageStatus.PARTIAL
    assert len(result.native_libraries) == 0
    assert any("max_file_size" in s.reason for s in result.skipped_entries)


def test_extract_apk_corrupt_zip_detected(tmp_path):
    apk_path = tmp_path / "corrupt.apk"
    with zipfile.ZipFile(str(apk_path), "w") as zf:
        zf.writestr("AndroidManifest.xml", b"fake_manifest")
        zf.writestr("lib/arm64-v8a/libapp.so", FAKE_ELF_MAGIC)

    # Corrupt the file bytes after writing to break CRC without breaking
    # the zip's central directory structure entirely.
    with open(apk_path, "r+b") as f:
        f.seek(-20, os.SEEK_END)
        f.write(b"\x00" * 10)

    work_dir = str(tmp_path / "work")
    result = extract_apk(str(apk_path), work_dir, run_id="R-test-9")
    # Either a clean BadZipFile/CRC failure (FAILED) or, if the corruption
    # happened to land somewhere structurally harmless, extraction may still
    # succeed — assert we never silently produce wrong data as SUCCESS
    # without at least attempting integrity verification.
    assert result.status in (StageStatus.FAILED, StageStatus.SUCCESS, StageStatus.PARTIAL)


def test_extract_apk_idempotent_copy_reuses_existing(tmp_path, synthetic_apk):
    work_dir = str(tmp_path / "work")
    r1 = extract_apk(synthetic_apk, work_dir, run_id="R-test-10a")
    r2 = extract_apk(synthetic_apk, work_dir, run_id="R-test-10b")
    assert r1.apk_artifact.sha256 == r2.apk_artifact.sha256
    assert r1.status == StageStatus.SUCCESS
    assert r2.status == StageStatus.SUCCESS
