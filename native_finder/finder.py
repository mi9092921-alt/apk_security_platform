"""
native_finder.finder
======================
Pipeline stage: DISCOVERING (§3.1). Narrow, single responsibility: given
what apk_extractor claims it extracted, confirm each native library
Artifact actually exists on disk at the expected path before any
downstream stage (elf_analyzer, strings_scanner) tries to open it.

This used to be inlined directly in orchestrator.py — pulled out into its
own module so it has its own tests and its own StageStatus determination,
consistent with every other pipeline stage.
"""

from __future__ import annotations

import os

from pydantic import BaseModel, Field

from core.enums import StageStatus
from core.models import Artifact

STAGE_ID = "S-native_finder"


class DiscoveryResult(BaseModel):
    status: StageStatus
    reason: str | None = None
    # (artifact_id, absolute_path, source_path) for every lib confirmed on disk
    found: list[tuple[str, str, str]] = Field(default_factory=list)
    missing: list[str] = Field(default_factory=list)  # source_path of any lib not found


def discover_native_libraries(native_libraries: list[Artifact], extracted_dir: str) -> DiscoveryResult:
    found: list[tuple[str, str, str]] = []
    missing: list[str] = []

    for lib in native_libraries:
        abs_path = os.path.join(extracted_dir, lib.source_path)
        if os.path.isfile(abs_path):
            found.append((lib.artifact_id, abs_path, lib.source_path))
        else:
            missing.append(lib.source_path)

    if not native_libraries:
        # Zero native libs is a legitimate (if unusual) state for a non-native
        # app — not itself a failure, just nothing for this stage to find.
        return DiscoveryResult(status=StageStatus.SUCCESS, found=[], missing=[])

    if missing and not found:
        return DiscoveryResult(
            status=StageStatus.FAILED,
            reason=f"none of the {len(native_libraries)} extracted native libraries "
                   f"exist on disk: {missing}",
            found=found,
            missing=missing,
        )

    if missing:
        return DiscoveryResult(
            status=StageStatus.PARTIAL,
            reason=f"missing on disk: {missing}",
            found=found,
            missing=missing,
        )

    return DiscoveryResult(status=StageStatus.SUCCESS, found=found, missing=[])
