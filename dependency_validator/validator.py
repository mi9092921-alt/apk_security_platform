"""
dependency_validator.validator
================================
Entry point for the pipeline's VALIDATING stage (§3.1, §4).

Produces a DependencyValidationResult that the orchestrator (not yet built)
will embed into run_manifest.json's `capabilities` and `resource_limits`
fields, and use to decide whether to transition to EXTRACTING, or to
FAILED (blocking gap: a REQUIRED capability with no fallback).
"""

from __future__ import annotations

import os
import shutil
from typing import Optional

from pydantic import BaseModel, Field

from core.enums import StageStatus
from core.models import CapabilityEntry, ResourceLimit
from dependency_validator.capability_matrix import (
    build_capability_matrix,
    detect_os_architecture,
    matrix_has_blocking_gap,
)
from dependency_validator.resource_budget import default_resource_limits, platform_summary

MIN_FREE_DISK_MB = 512  # below this, extraction/Ghidra project creation is unsafe to attempt


class DiskSpaceCheck(BaseModel):
    work_dir: str
    free_mb: float
    sufficient: bool
    minimum_required_mb: int = MIN_FREE_DISK_MB


class PermissionCheck(BaseModel):
    work_dir: str
    readable: bool
    writable: bool


class DependencyValidationResult(BaseModel):
    status: StageStatus
    os_info: dict[str, str]
    capabilities: list[CapabilityEntry]
    resource_limits: list[ResourceLimit]
    disk_space: DiskSpaceCheck
    permissions: PermissionCheck
    path_env: str
    blocking_gaps: list[str] = Field(default_factory=list)  # capability names
    reason: Optional[str] = None  # set when status != SUCCESS


def check_disk_space(work_dir: str) -> DiskSpaceCheck:
    os.makedirs(work_dir, exist_ok=True)
    usage = shutil.disk_usage(work_dir)
    free_mb = usage.free / (1024 * 1024)
    return DiskSpaceCheck(
        work_dir=work_dir,
        free_mb=round(free_mb, 1),
        sufficient=free_mb >= MIN_FREE_DISK_MB,
    )


def check_permissions(work_dir: str) -> PermissionCheck:
    os.makedirs(work_dir, exist_ok=True)
    return PermissionCheck(
        work_dir=work_dir,
        readable=os.access(work_dir, os.R_OK),
        writable=os.access(work_dir, os.W_OK),
    )


def validate_environment(
    work_dir: str,
    configured_ghidra_home: Optional[str] = None,
) -> DependencyValidationResult:
    os_info = detect_os_architecture()
    os_info.update(platform_summary())

    capabilities = build_capability_matrix(configured_ghidra_home)
    resource_limits = default_resource_limits()
    disk = check_disk_space(work_dir)
    perms = check_permissions(work_dir)
    path_env = os.environ.get("PATH", "")

    blocking = matrix_has_blocking_gap(capabilities)
    blocking_names = [c.name for c in blocking]

    reasons: list[str] = []
    if blocking_names:
        reasons.append(f"required capabilities unavailable with no fallback: {blocking_names}")
    if not disk.sufficient:
        reasons.append(f"insufficient disk space: {disk.free_mb}MB free, {disk.minimum_required_mb}MB required")
    if not (perms.readable and perms.writable):
        reasons.append(f"work_dir {work_dir!r} is not both readable and writable")

    if reasons:
        status = StageStatus.FAILED
        reason = "; ".join(reasons)
    else:
        # Non-blocking optional gaps (e.g. apktool missing) still get
        # recorded on the capability entries themselves (impact_if_unavailable)
        # but do not fail VALIDATING — that's the whole point of "optional".
        status = StageStatus.SUCCESS
        reason = None

    return DependencyValidationResult(
        status=status,
        os_info=os_info,
        capabilities=capabilities,
        resource_limits=resource_limits,
        disk_space=disk,
        permissions=perms,
        path_env=path_env,
        blocking_gaps=blocking_names,
        reason=reason,
    )


def render_dependency_report_text(result: DependencyValidationResult) -> str:
    """Human-readable Dependency Report (§4) — separate from the structured
    JSON, for a terminal/log-facing summary."""
    lines = [
        f"=== Dependency Report ({result.status.value}) ===",
        f"OS: {result.os_info.get('os')} {result.os_info.get('os_release')} ({result.os_info.get('architecture')})",
        f"Disk free: {result.disk_space.free_mb}MB (sufficient={result.disk_space.sufficient})",
        f"work_dir permissions: readable={result.permissions.readable} writable={result.permissions.writable}",
        "",
        "Capabilities:",
    ]
    for c in result.capabilities:
        avail = "YES" if c.available else "NO"
        line = f"  [{avail}] {c.name}  required={c.required.value}"
        if c.version:
            line += f"  version={c.version}"
        if c.path:
            line += f"  path={c.path}"
        if not c.available and c.fallback:
            line += f"  fallback={c.fallback}"
        if not c.available and c.impact_if_unavailable:
            line += f"  impact={c.impact_if_unavailable}"
        lines.append(line)
    if result.reason:
        lines.append("")
        lines.append(f"BLOCKING: {result.reason}")
    return "\n".join(lines)
