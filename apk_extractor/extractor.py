"""
apk_extractor.extractor
========================
Pipeline stage: EXTRACTING (§3.1).

Rule §0.6 in force here specifically: the user's original APK is NEVER
opened for extraction in place — it is copied into work_dir first, and
every subsequent operation touches only that copy. The original path is
read-only from this module's perspective after the initial copy.

Also implements zip-slip protection (a malicious "../../etc/passwd" style
entry name must not escape the extraction directory) and a size cap per
entry, since this tool explicitly may be pointed at untrusted APKs.
"""

from __future__ import annotations

import os
import shutil
import zipfile
from pathlib import Path
from typing import Optional

from pydantic import BaseModel, Field

from core.enums import ArtifactType, StageStatus
from core.fingerprint import sha256_of_file
from core.models import Artifact, Provenance

ANALYZER_NAME = "apk_extractor"
ANALYZER_VERSION = "1.0.0"

DEFAULT_MAX_SINGLE_ENTRY_MB = 500  # mirrors max_file_size default in resource_budget
DEFAULT_MAX_TOTAL_EXTRACTED_MB = 10240  # mirrors max_disk_usage default

NATIVE_LIB_PREFIX = "lib/"
DEX_SUFFIX = ".dex"
MANIFEST_NAME = "AndroidManifest.xml"
FLUTTER_ASSETS_PREFIX = "assets/flutter_assets/"
CERT_SUFFIXES = (".RSA", ".DSA", ".EC")
META_INF_PREFIX = "META-INF/"


class SkippedEntry(BaseModel):
    name: str
    reason: str


class ExtractionResult(BaseModel):
    status: StageStatus
    reason: Optional[str] = None
    apk_artifact: Optional[Artifact] = None
    extracted_dir: Optional[str] = None
    manifest_present: bool = False
    native_libraries: list[Artifact] = Field(default_factory=list)
    dex_files: list[Artifact] = Field(default_factory=list)
    certificates: list[Artifact] = Field(default_factory=list)
    flutter_assets_detected: bool = False
    abis_present: list[str] = Field(default_factory=list)
    skipped_entries: list[SkippedEntry] = Field(default_factory=list)
    total_uncompressed_mb: float = 0.0


def _make_artifact_id(name: str, sha256: str) -> str:
    return f"A-{name}-{sha256[:12]}"


def _is_safe_member_path(member_name: str, extract_root: Path) -> Optional[Path]:
    """Resolves a zip member name against extract_root and returns the
    resolved path ONLY if it stays inside extract_root — otherwise None.
    Blocks zip-slip (../ traversal) and absolute-path entries."""
    if member_name.startswith("/") or member_name.startswith("\\"):
        return None
    candidate = (extract_root / member_name).resolve()
    try:
        candidate.relative_to(extract_root.resolve())
    except ValueError:
        return None
    return candidate


def _copy_original_to_workdir(apk_path: str, work_dir: str) -> tuple[str, str]:
    """§0.6 — read the user's original file exactly once, copy it into
    work_dir, and return (copied_path, sha256). All further operations use
    copied_path; apk_path is never touched again."""
    if not os.path.isfile(apk_path):
        raise FileNotFoundError(apk_path)
    sha = sha256_of_file(apk_path)
    input_dir = os.path.join(work_dir, "input")
    os.makedirs(input_dir, exist_ok=True)
    copied_path = os.path.join(input_dir, f"{sha}.apk")
    if not os.path.exists(copied_path):
        # shutil.copy2 preserves nothing writable back to the source — this
        # is a one-directional copy, source is opened read-only.
        shutil.copy2(apk_path, copied_path)
    return copied_path, sha


def _classify_and_collect(
    zf: zipfile.ZipFile,
    extract_root: Path,
    run_id: str,
    apk_artifact_id: str,
    max_single_entry_mb: float,
    max_total_mb: float,
) -> tuple[list[Artifact], list[Artifact], list[Artifact], bool, bool, list[str], list[SkippedEntry], float]:
    native_libraries: list[Artifact] = []
    dex_files: list[Artifact] = []
    certificates: list[Artifact] = []
    manifest_present = False
    flutter_assets_detected = False
    abis: set[str] = set()
    skipped: list[SkippedEntry] = []
    total_bytes = 0
    max_single_bytes = max_single_entry_mb * 1024 * 1024
    max_total_bytes = max_total_mb * 1024 * 1024

    for info in zf.infolist():
        name = info.filename
        if name.endswith("/"):
            continue  # directory entry

        if name == MANIFEST_NAME:
            manifest_present = True

        if name.startswith(FLUTTER_ASSETS_PREFIX):
            flutter_assets_detected = True

        is_native_lib = name.startswith(NATIVE_LIB_PREFIX) and name.endswith(".so")
        is_dex = name.endswith(DEX_SUFFIX)
        is_cert = name.startswith(META_INF_PREFIX) and name.upper().endswith(CERT_SUFFIXES)

        if not (is_native_lib or is_dex or is_cert):
            continue  # extractor only materializes files later stages need

        if info.file_size > max_single_bytes:
            skipped.append(SkippedEntry(
                name=name,
                reason=f"entry size {info.file_size} bytes exceeds max_file_size cap ({max_single_entry_mb}MB)",
            ))
            continue

        if total_bytes + info.file_size > max_total_bytes:
            skipped.append(SkippedEntry(
                name=name,
                reason=f"would exceed max_disk_usage cap ({max_total_mb}MB) for this run",
            ))
            continue

        target = _is_safe_member_path(name, extract_root)
        if target is None:
            skipped.append(SkippedEntry(
                name=name,
                reason="zip-slip / unsafe path rejected (entry would escape extraction directory)",
            ))
            continue

        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
        total_bytes += info.file_size

        file_sha = sha256_of_file(str(target))
        provenance = Provenance(
            source_artifact=apk_artifact_id,
            transformation="zip_extraction",
            analyzer=ANALYZER_NAME,
            analyzer_version=ANALYZER_VERSION,
            output_hash=file_sha,
            parent_artifacts=[apk_artifact_id],
        )

        if is_native_lib:
            parts = name.split("/")
            abi = parts[1] if len(parts) > 2 else "unknown"
            abis.add(abi)
            artifact = Artifact(
                artifact_id=_make_artifact_id(Path(name).name, file_sha),
                artifact_type=ArtifactType.ELF_SHARED_OBJECT,
                sha256=file_sha,
                size_bytes=info.file_size,
                source_path=name,
                source_abi=abi,
                derived_from=apk_artifact_id,
                provenance=provenance,
            )
            native_libraries.append(artifact)
        elif is_dex:
            artifact = Artifact(
                artifact_id=_make_artifact_id(Path(name).name, file_sha),
                artifact_type=ArtifactType.DEX,
                sha256=file_sha,
                size_bytes=info.file_size,
                source_path=name,
                derived_from=apk_artifact_id,
                provenance=provenance,
            )
            dex_files.append(artifact)
        elif is_cert:
            artifact = Artifact(
                artifact_id=_make_artifact_id(Path(name).name, file_sha),
                artifact_type=ArtifactType.CERTIFICATE,
                sha256=file_sha,
                size_bytes=info.file_size,
                source_path=name,
                derived_from=apk_artifact_id,
                provenance=provenance,
            )
            certificates.append(artifact)

    total_mb = round(total_bytes / (1024 * 1024), 3)
    return (native_libraries, dex_files, certificates, manifest_present,
            flutter_assets_detected, sorted(abis), skipped, total_mb)


def extract_apk(
    apk_path: str,
    work_dir: str,
    run_id: str,
    max_single_entry_mb: float = DEFAULT_MAX_SINGLE_ENTRY_MB,
    max_total_mb: float = DEFAULT_MAX_TOTAL_EXTRACTED_MB,
) -> ExtractionResult:
    try:
        copied_path, apk_sha = _copy_original_to_workdir(apk_path, work_dir)
    except FileNotFoundError:
        return ExtractionResult(status=StageStatus.FAILED, reason=f"APK not found: {apk_path}")

    # The whole-APK size is gated against max_total_mb (max_disk_usage), NOT
    # max_single_entry_mb (max_file_size). An APK necessarily contains and
    # therefore is at least as large as any single entry inside it, so
    # gating the container itself with the per-entry cap would make
    # per-entry skip logic unreachable — the container check would always
    # fail first. max_file_size is a per-extracted-artifact limit.
    if os.path.getsize(copied_path) > max_total_mb * 1024 * 1024:
        return ExtractionResult(
            status=StageStatus.FAILED,
            reason=f"APK itself exceeds max_disk_usage cap ({max_total_mb}MB) — refusing to open",
        )

    if not zipfile.is_zipfile(copied_path):
        return ExtractionResult(status=StageStatus.FAILED, reason="not a valid ZIP/APK archive")

    apk_artifact_id = _make_artifact_id("apk", apk_sha)
    apk_artifact = Artifact(
        artifact_id=apk_artifact_id,
        artifact_type=ArtifactType.APK,
        sha256=apk_sha,
        size_bytes=os.path.getsize(copied_path),
        source_path=apk_path,
        provenance=Provenance(
            transformation="original_copy",
            analyzer=ANALYZER_NAME,
            analyzer_version=ANALYZER_VERSION,
            output_hash=apk_sha,
        ),
    )

    extract_root = Path(work_dir) / "extracted" / apk_sha
    extract_root.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(copied_path, "r") as zf:
            bad_entry = zf.testzip()
            if bad_entry is not None:
                return ExtractionResult(
                    status=StageStatus.FAILED,
                    reason=f"corrupt zip entry (CRC mismatch): {bad_entry}",
                    apk_artifact=apk_artifact,
                )
            (native_libraries, dex_files, certificates, manifest_present,
             flutter_assets_detected, abis, skipped, total_mb) = _classify_and_collect(
                zf, extract_root, run_id, apk_artifact_id, max_single_entry_mb, max_total_mb,
            )
    except zipfile.BadZipFile as e:
        return ExtractionResult(
            status=StageStatus.FAILED,
            reason=f"BadZipFile: {e}",
            apk_artifact=apk_artifact,
        )

    if not manifest_present:
        return ExtractionResult(
            status=StageStatus.FAILED,
            reason="AndroidManifest.xml not found — not a valid APK",
            apk_artifact=apk_artifact,
            extracted_dir=str(extract_root),
            skipped_entries=skipped,
        )

    status = StageStatus.SUCCESS
    reason = None
    if skipped:
        status = StageStatus.PARTIAL
        reason = f"{len(skipped)} entries skipped (see skipped_entries)"

    return ExtractionResult(
        status=status,
        reason=reason,
        apk_artifact=apk_artifact,
        extracted_dir=str(extract_root),
        manifest_present=manifest_present,
        native_libraries=native_libraries,
        dex_files=dex_files,
        certificates=certificates,
        flutter_assets_detected=flutter_assets_detected,
        abis_present=abis,
        skipped_entries=skipped,
        total_uncompressed_mb=total_mb,
    )
