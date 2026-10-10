"""
core.models
===========
Pydantic schemas for every entity that crosses a module boundary. Analyzers
must only ever construct/return these types (§5 "فصل صارم بين التحليل والتقرير") —
never raw dicts, never report-format strings.

schema_version (§3.4) is embedded per-entity so a future major-version
change can be detected by an older reader instead of failing silently.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from core.enums import (
    AnalysisScope,
    ArtifactType,
    CapabilityRequirement,
    FindingCategory,
    IndependenceGroup,
    LifecycleStatus,
    ResourceLimitKind,
    Severity,
    StageStatus,
    TerminationReason,
    VerificationStatus,
    is_lifecycle_verification_consistent,
)

SHA256_RE = re.compile(r"^[a-f0-9]{64}$")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_sha256(v: str) -> str:
    if not SHA256_RE.match(v):
        raise ValueError(f"not a valid lowercase sha256 hex digest: {v!r}")
    return v


class SchemaVersionedModel(BaseModel):
    """Base for any entity written to disk as a standalone JSON artifact."""
    schema_version: str = "1.0.0"


# ---------------------------------------------------------------------------
# §3.2.2 Provenance
# ---------------------------------------------------------------------------

class Provenance(BaseModel):
    source_artifact: Optional[str] = None  # artifact_id
    transformation: str
    analyzer: str
    analyzer_version: str
    input_hash: Optional[str] = None
    output_hash: Optional[str] = None
    timestamp: str = Field(default_factory=utc_now_iso)
    parent_artifacts: list[str] = Field(default_factory=list)

    @field_validator("input_hash", "output_hash")
    @classmethod
    def _check_hash(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        return _validate_sha256(v)


# ---------------------------------------------------------------------------
# §3.5.1 Artifact identity
# ---------------------------------------------------------------------------

class ArtifactLocation(BaseModel):
    section: Optional[str] = None
    offset: Optional[str] = None  # hex string, e.g. "0x8F21A"


class Artifact(SchemaVersionedModel):
    artifact_id: str
    artifact_type: ArtifactType
    sha256: str
    size_bytes: int = Field(ge=0)
    source_path: str
    source_abi: Optional[str] = None
    derived_from: Optional[str] = None  # parent artifact_id or apk_sha256
    provenance: Optional[Provenance] = None

    @field_validator("sha256")
    @classmethod
    def _check_sha256(cls, v: str) -> str:
        return _validate_sha256(v)


# ---------------------------------------------------------------------------
# §6 Evidence & Finding model
# ---------------------------------------------------------------------------

class Evidence(SchemaVersionedModel):
    evidence_id: str
    run_id: str
    artifact_id: str
    stage_id: str
    type: str
    value: str
    source: str
    location: Optional[ArtifactLocation] = None
    detector: str
    confidence: float = Field(ge=0.0, le=1.0)
    independence_group: IndependenceGroup
    metadata: dict[str, Any] = Field(default_factory=dict)
    provenance: Optional[Provenance] = None


class Finding(SchemaVersionedModel):
    finding_id: str
    run_id: str
    category: FindingCategory
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    analysis_scope: AnalysisScope = AnalysisScope.STATIC
    lifecycle_status: LifecycleStatus
    evidence: list[str] = Field(default_factory=list)  # evidence_ids
    source_files: list[str] = Field(default_factory=list)
    rationale: str
    recommended_next_step: str
    verification_status: VerificationStatus

    @model_validator(mode="after")
    def _check_lifecycle_verification_consistency(self) -> "Finding":
        if not is_lifecycle_verification_consistent(self.lifecycle_status, self.verification_status):
            raise ValueError(
                f"Finding {self.finding_id}: lifecycle_status=VERIFIED requires "
                f"verification_status=VERIFIED, got {self.verification_status}"
            )
        return self

    @model_validator(mode="after")
    def _check_evidence_present_unless_dismissed_or_indicator(self) -> "Finding":
        # A finding above INDICATOR must actually reference evidence — an
        # empty evidence list at CORRELATED+ would be an ungrounded claim.
        if self.lifecycle_status not in (LifecycleStatus.INDICATOR, LifecycleStatus.DISMISSED):
            if not self.evidence:
                raise ValueError(
                    f"Finding {self.finding_id}: lifecycle_status={self.lifecycle_status} "
                    "requires at least one evidence_id"
                )
        return self


# ---------------------------------------------------------------------------
# §4.1 Capability Matrix
# ---------------------------------------------------------------------------

class CapabilityEntry(BaseModel):
    name: str
    available: bool
    version: Optional[str] = None
    path: Optional[str] = None
    required: CapabilityRequirement
    fallback: Optional[str] = None  # None means NONE
    impact_if_unavailable: Optional[str] = None

    @model_validator(mode="after")
    def _required_with_no_fallback_and_unavailable_must_say_so(self) -> "CapabilityEntry":
        if (
            self.required == CapabilityRequirement.REQUIRED
            and not self.available
            and not self.fallback
            and not self.impact_if_unavailable
        ):
            raise ValueError(
                f"Capability {self.name}: REQUIRED, unavailable, no fallback — "
                "impact_if_unavailable must be documented"
            )
        return self


# ---------------------------------------------------------------------------
# §4.3 Resource Budget
# ---------------------------------------------------------------------------

class ResourceLimit(BaseModel):
    name: str
    value: Any
    kind: ResourceLimitKind
    unit: Optional[str] = None


# ---------------------------------------------------------------------------
# §9 / §9.1 Ghidra contract
# ---------------------------------------------------------------------------

class ToolchainFingerprint(BaseModel):
    tool: str
    version: Optional[str] = None
    path: Optional[str] = None
    arguments_hash: Optional[str] = None
    exit_code: Optional[int] = None
    duration_ms: Optional[int] = None


class GhidraRunResult(BaseModel):
    status: StageStatus
    project_created: bool = False
    import_completed: bool = False
    analysis_completed: bool = False
    post_script_completed: bool = False
    output_artifacts: list[str] = Field(default_factory=list)  # artifact_ids
    stdout_path: Optional[str] = None
    stderr_path: Optional[str] = None
    ghidra_log_path: Optional[str] = None
    script_log_path: Optional[str] = None
    exit_code: Optional[int] = None
    termination_reason: TerminationReason
    toolchain_fingerprint: Optional[ToolchainFingerprint] = None

    @model_validator(mode="after")
    def _success_requires_all_markers(self) -> "GhidraRunResult":
        # Mirrors §9.1's mandatory joint validation rule at the type level:
        # SUCCESS may never be set unless every completion marker is true.
        if self.status == StageStatus.SUCCESS:
            all_markers = (
                self.project_created
                and self.import_completed
                and self.analysis_completed
                and self.post_script_completed
                and self.exit_code == 0
                and bool(self.output_artifacts)
            )
            if not all_markers:
                raise ValueError(
                    "GhidraRunResult.status=SUCCESS requires project_created, "
                    "import_completed, analysis_completed, post_script_completed, "
                    "exit_code==0, and at least one output_artifact — got a partial "
                    "set of markers. Use PARTIAL or FAILED instead."
                )
        return self


# ---------------------------------------------------------------------------
# §8.1 Flutter Detector
# ---------------------------------------------------------------------------

class FlutterDetectionResult(BaseModel):
    is_flutter: bool
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)  # evidence_ids
    engine_detected: bool = False
    app_aot_detected: bool = False
    flutter_assets_detected: bool = False
    flutter_version_indicator: str = "unverified"
    architecture_consistency: bool = False


# ---------------------------------------------------------------------------
# §8.2 General Framework Detector
# ---------------------------------------------------------------------------
#
# logic_layer_recoverability answers "how much of the app's own logic can
# static tooling get back?" — the honest per-framework reality:
#   SOURCE_LEVEL          logic ships as plain JS/HTML assets (RN non-Hermes
#                         bundle, Cordova www/) — readable as-is
#   DECOMPILABLE_BYTECODE Hermes bytecode — binary, but hermes-dec/hbctool can
#                         decompile it back toward JS
#   UNCLASSIFIED_BUNDLE   a JS bundle exists but its content was not read
#                         (no archive access / read failure)
#   DEX_DECOMPILABLE      native Android — DEX decompiles to readable
#                         Java/Kotlin (quality degrades under R8 obfuscation)
#   OPAQUE_AOT            Dart AOT snapshot (libapp.so) — no reliable
#                         Dart-source recovery exists
#   OPAQUE_IL2CPP         Unity IL2CPP/Mono scripting — no reliable C#-source
#                         recovery exists

class FrameworkDetectionResult(SchemaVersionedModel):
    detected_framework: FrameworkKind
    confidence: float = Field(ge=0.0, le=1.0)
    evidence: list[str] = Field(default_factory=list)  # evidence_ids
    per_framework: dict[str, float] = Field(default_factory=dict)
    signals: list[str] = Field(default_factory=list)  # matched artifact names
    logic_layer: str
    logic_layer_recoverability: Literal[
        "SOURCE_LEVEL", "DECOMPILABLE_BYTECODE", "UNCLASSIFIED_BUNDLE",
        "DEX_DECOMPILABLE", "OPAQUE_AOT", "OPAQUE_IL2CPP",
    ]
    bundle_content_classified: bool = False


# ---------------------------------------------------------------------------
# §3.3 Run Manifest
# ---------------------------------------------------------------------------

class StageRecord(BaseModel):
    stage_id: str
    name: str
    status: StageStatus
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    reason: Optional[str] = None  # required when SKIPPED_WITH_REASON or FAILED


class RunManifest(SchemaVersionedModel):
    run_id: str
    status: StageStatus
    apk_sha256: str
    started_at: str = Field(default_factory=utc_now_iso)
    finished_at: Optional[str] = None
    pipeline_version: str
    ruleset_version: str
    analysis_fingerprint: Optional[str] = None
    toolchain: dict[str, ToolchainFingerprint] = Field(default_factory=dict)
    capabilities: list[CapabilityEntry] = Field(default_factory=list)
    resource_limits: list[ResourceLimit] = Field(default_factory=list)
    stages: list[StageRecord] = Field(default_factory=list)
    artifacts: list[str] = Field(default_factory=list)  # artifact_ids
    findings_count: int = 0
    expose_sensitive_findings: bool = True  # §3.6 — logged so a reader knows
    apk_metadata: dict[str, Any] = Field(default_factory=dict)  # filename/size/mtime — NOT identity

    @field_validator("apk_sha256")
    @classmethod
    def _check_apk_sha256(cls, v: str) -> str:
        return _validate_sha256(v)

    @model_validator(mode="after")
    def _skipped_or_failed_stages_must_have_reason(self) -> "RunManifest":
        for s in self.stages:
            if s.status in (StageStatus.SKIPPED_WITH_REASON, StageStatus.FAILED) and not s.reason:
                raise ValueError(f"stage {s.stage_id} has status={s.status} but no reason recorded")
        return self
