"""
orchestrator.orchestrator
============================
The actual "one command, no manual intervention" entry point (§0). This is
where every module built so far gets wired together for real.

Honest scope for this iteration (documented, not hidden — §0 rule 9):
  - If Ghidra is genuinely unavailable, the ANALYZING stage follows the
    exact §3.1 canonical example: "Ghidra FAILED → Native static analysis
    fallback → PARTIAL" — never a false SUCCESS.
  - Ghidra's decompiled function names ARE fed back as Evidence (see
    ghidra_headless_runner/evidence.py), tagged GHIDRA_DECOMPILATION —
    but on Flutter's Dart-AOT libapp.so specifically, Ghidra's default
    analysis finds zero functions (a real Ghidra/Dart-AOT limitation
    confirmed against a real binary — see STATUS.md), so this currently
    contributes nothing for the platform's primary target app type.
  - artifact_cache is wired in for elf_analyzer only (the clearest, purely
    structural, toolchain-independent cache target) — not yet for the
    string-based category scanners or Ghidra itself.
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone

from core.enums import AnalysisDepth, PipelineState, StageStatus
from core.fingerprint import compute_analysis_fingerprint
from core.models import Evidence, Finding, RunManifest, StageRecord
from dependency_validator.validator import validate_environment
from apk_extractor.extractor import extract_apk
from native_finder.finder import discover_native_libraries
from flutter_detector.detector import FlutterDetectionInput, detect_flutter
from binary_classifier.classifier import classify_all
from evidence_engine.engine import EvidenceEngine
from correlation_engine.correlator import correlate
from false_positive_filter.filter import apply_to_all
from report_generator.generator import (
    generate_html_report,
    generate_json_report,
    validate_written_report,
    write_html_report,
    write_json_report,
)
from orchestrator.pipeline_manager import IllegalTransitionError, PipelineManager
from orchestrator.parallel_analysis import BinaryAnalysisJob as ParallelJob, analyze_binaries_in_parallel
from ghidra_headless_runner.runner import run_ghidra_headless
from ghidra_headless_runner.evidence import extract_ghidra_evidence
from artifact_cache.cache import ArtifactCache

PIPELINE_VERSION = "6.0.0"
RULESET_VERSION = "1.4.0"  # secret-hunt phase: secrets.yaml 4→32 rules, network.yaml +NET-004/005/006

GHIDRA_SCRIPT_PATH = os.path.join(os.path.dirname(__file__), "..", "ghidra_headless_runner", "scripts")
GHIDRA_SCRIPT_NAME = "DecompileMarker.java"
GHIDRA_TIMEOUT_SECONDS = 300

# Deliberately outside any per-run work_dir (which is typically ephemeral —
# cli.py defaults to tempfile.mkdtemp()) so the cache actually persists
# ACROSS runs, which is the entire point of §12/§3.5.1. A caller that wants
# isolation can still pass an explicit cache_dir to run_pipeline().
DEFAULT_CACHE_DIR = os.path.expanduser("~/.cache/apk_security_platform/artifacts")


class PipelineResult:
    def __init__(
        self, manifest: RunManifest, findings: list[Finding],
        report_path: str | None, html_report_path: str | None = None,
    ):
        self.manifest = manifest
        self.findings = findings
        self.report_path = report_path
        self.html_report_path = html_report_path


def _new_run_id() -> str:
    now = datetime.now(timezone.utc)
    return f"R-{now.strftime('%Y-%m-%d')}-{uuid.uuid4().hex[:6]}"


def _resource_limit_value(resource_limits: list, name: str, default: float) -> float:
    for rl in resource_limits:
        if rl.name == name:
            return float(rl.value)
    return default


def run_pipeline(apk_path: str, work_dir: str, cache_dir: str | None = None) -> PipelineResult:
    pm = PipelineManager()
    run_id = _new_run_id()
    stages: list[StageRecord] = []
    artifacts: list[str] = []
    artifact_cache = ArtifactCache(cache_dir or DEFAULT_CACHE_DIR)

    def record(stage_id: str, name: str, status: StageStatus, reason: str | None = None):
        stages.append(StageRecord(stage_id=stage_id, name=name, status=status, reason=reason))

    def finalize_failed(reason: str) -> PipelineResult:
        try:
            pm.transition(PipelineState.FAILED)
        except IllegalTransitionError:
            pass
        manifest = RunManifest(
            run_id=run_id,
            status=StageStatus.FAILED,
            apk_sha256="0" * 64,  # unknown at this point if VALIDATING itself failed
            pipeline_version=PIPELINE_VERSION,
            ruleset_version=RULESET_VERSION,
            stages=stages,
            artifacts=artifacts,
            findings_count=0,
        )
        return PipelineResult(manifest, [], None)

    # --- VALIDATING ---------------------------------------------------
    pm.transition(PipelineState.VALIDATING)
    dep_result = validate_environment(work_dir)
    record("S-dependency_validator", "dependency_validator", dep_result.status,
           dep_result.reason)
    if dep_result.status == StageStatus.FAILED:
        return finalize_failed(dep_result.reason or "dependency validation failed")

    resource_limits = dep_result.resource_limits
    max_entry_mb = _resource_limit_value(resource_limits, "max_file_size", 500.0)
    max_total_mb = _resource_limit_value(resource_limits, "max_disk_usage", 10240.0)

    # --- EXTRACTING -----------------------------------------------------
    pm.transition(PipelineState.EXTRACTING)
    extraction = extract_apk(apk_path, work_dir, run_id, max_entry_mb, max_total_mb)
    record("S-apk_extractor", "apk_extractor", extraction.status, extraction.reason)
    if extraction.status == StageStatus.FAILED:
        return finalize_failed(extraction.reason or "extraction failed")
    if extraction.apk_artifact:
        artifacts.append(extraction.apk_artifact.artifact_id)

    # --- DISCOVERING ------------------------------------------------------
    pm.transition(PipelineState.DISCOVERING)
    discovery = discover_native_libraries(extraction.native_libraries, extraction.extracted_dir)
    record("S-native_finder", "native_finder", discovery.status, discovery.reason)
    native_lib_paths = discovery.found  # list[(artifact_id, abs_path, source_path)]
    for artifact_id, _abs_path, _source_path in native_lib_paths:
        artifacts.append(artifact_id)

    # --- CLASSIFYING --------------------------------------------------
    pm.transition(PipelineState.CLASSIFYING)
    native_lib_filenames_by_abi: dict[str, list[str]] = {}
    for lib in extraction.native_libraries:
        native_lib_filenames_by_abi.setdefault(lib.source_abi or "unknown", []).append(
            os.path.basename(lib.source_path)
        )
    flutter_input = FlutterDetectionInput(
        native_lib_filenames_by_abi=native_lib_filenames_by_abi,
        flutter_assets_detected=extraction.flutter_assets_detected,
    )
    flutter_result, flutter_evidence = detect_flutter(
        flutter_input, run_id, extraction.apk_artifact.artifact_id
    )
    classifications = classify_all([(aid, sp) for aid, _, sp in native_lib_paths])
    record("S-flutter_detector", "flutter_detector", StageStatus.SUCCESS)
    record("S-binary_classifier", "binary_classifier", StageStatus.SUCCESS)

    depth_by_artifact = {c.artifact_id: c.analysis_depth for c in classifications}

    # --- ANALYZING --------------------------------------------------------
    pm.transition(PipelineState.ANALYZING)
    evidence_engine = EvidenceEngine(run_id)

    ghidra_cap = next((c for c in dep_result.capabilities if c.name == "ghidra"), None)
    ghidra_available = bool(ghidra_cap and ghidra_cap.available)
    analyzing_had_fallback = False
    ghidra_failures: list[str] = []
    if not ghidra_available:
        record("S-ghidra_headless_runner", "ghidra_headless_runner", StageStatus.SKIPPED_WITH_REASON,
               "Ghidra unavailable — native static analysis fallback used (§3.1 canonical example)")
        analyzing_had_fallback = True

    elf_failures: list[str] = []
    artifact_sha256_by_id = {lib.artifact_id: lib.sha256 for lib in extraction.native_libraries}
    cache_hits = 0
    cache_misses = 0

    # --- Pass 1: parallel lightweight analysis (§11) -----------------------
    # elf_analyzer + strings_scanner + all 12 category scanners are pure
    # CPU-bound Python work with zero shared state across binaries — safe
    # and genuinely faster to parallelize across processes. Ghidra is
    # deliberately excluded from this pass (see Pass 2 below).
    jobs = [
        ParallelJob(artifact_id, abs_path, source_path, artifact_sha256_by_id.get(artifact_id))
        for artifact_id, abs_path, source_path in native_lib_paths
        if depth_by_artifact.get(artifact_id, AnalysisDepth.LIGHT) != AnalysisDepth.SKIP
    ]
    max_workers = int(_resource_limit_value(resource_limits, "max_workers", 1))
    parallel_results = analyze_binaries_in_parallel(
        jobs, run_id, artifact_cache.cache_dir, max_workers
    )
    for result in parallel_results:
        if result.cache_hit:
            cache_hits += 1
        else:
            cache_misses += 1
        if result.elf_failure_reason:
            elf_failures.append(result.elf_failure_reason)
        if result.evidence_dicts:
            evidence_engine.ingest([Evidence.model_validate(d) for d in result.evidence_dicts])

    # --- Pass 2: sequential Ghidra (§11: only one heavy instance at a time
    # unless the user explicitly opts in — never parallelized here) --------
    for artifact_id, abs_path, source_path in native_lib_paths:
        depth = depth_by_artifact.get(artifact_id, AnalysisDepth.LIGHT)
        # §8: only DEEP-classified binaries (i.e. libapp.so — the actual
        # compiled application logic) earn Ghidra's cost. libflutter.so is
        # SKIP entirely; STANDARD/LIGHT binaries get string/ELF analysis
        # only, not full decompilation.
        if ghidra_available and depth == AnalysisDepth.DEEP:
            ghidra_result = run_ghidra_headless(
                ghidra_cap.path, abs_path, work_dir, artifact_id,
                script_path=GHIDRA_SCRIPT_PATH, script_name=GHIDRA_SCRIPT_NAME,
                analysis_timeout_seconds=GHIDRA_TIMEOUT_SECONDS,
            )
            if ghidra_result.status != StageStatus.SUCCESS:
                ghidra_failures.append(
                    f"{source_path}: status={ghidra_result.status.value} "
                    f"termination={ghidra_result.termination_reason.value}"
                )
            elif ghidra_result.output_artifacts:
                # Feed Ghidra's function-name evidence in alongside the
                # string-scanner evidence for this same binary — a
                # genuinely independent observation method (§3.2.1), not
                # a duplicate of the STRING_TABLE-tagged matches above.
                ghidra_ev = extract_ghidra_evidence(
                    ghidra_result.output_artifacts, run_id, artifact_id, source_path
                )
                if ghidra_ev:
                    evidence_engine.ingest(ghidra_ev)

    analyzing_status = StageStatus.SUCCESS
    if elf_failures:
        analyzing_status = StageStatus.PARTIAL
    if analyzing_had_fallback:
        analyzing_status = StageStatus.PARTIAL
    record("S-elf_analyzer+strings_scanner", "elf_analyzer + strings_scanner + category scanners",
           analyzing_status, "; ".join(elf_failures) if elf_failures else None)
    record("S-artifact_cache", "artifact_cache",
           StageStatus.SUCCESS, f"elf_analyzer cache: {cache_hits} hits, {cache_misses} misses")

    if ghidra_available:
        ghidra_stage_status = StageStatus.PARTIAL if ghidra_failures else StageStatus.SUCCESS
        record("S-ghidra_headless_runner", "ghidra_headless_runner", ghidra_stage_status,
               "; ".join(ghidra_failures) if ghidra_failures else None)

    # --- CORRELATING ------------------------------------------------------
    pm.transition(PipelineState.CORRELATING)
    findings = correlate(evidence_engine.all(), run_id)
    evidence_by_id = {e.evidence_id: e for e in evidence_engine.all()}
    findings = apply_to_all(findings, evidence_by_id)
    record("S-correlation_engine", "correlation_engine + false_positive_filter", StageStatus.SUCCESS)

    # --- REPORTING ----------------------------------------------------
    pm.transition(PipelineState.REPORTING)
    any_failed_or_partial = any(
        s.status in (StageStatus.PARTIAL, StageStatus.FAILED, StageStatus.SKIPPED_WITH_REASON)
        for s in stages
    )
    overall_status = StageStatus.PARTIAL if any_failed_or_partial else StageStatus.SUCCESS

    fingerprint, _algo = compute_analysis_fingerprint(
        extraction.apk_artifact.sha256, "orchestrator-" + PIPELINE_VERSION, RULESET_VERSION,
        {}, {},
    )

    manifest = RunManifest(
        run_id=run_id,
        status=overall_status,
        apk_sha256=extraction.apk_artifact.sha256,
        pipeline_version=PIPELINE_VERSION,
        ruleset_version=RULESET_VERSION,
        analysis_fingerprint=fingerprint,
        capabilities=dep_result.capabilities,
        resource_limits=resource_limits,
        stages=stages,
        artifacts=artifacts,
        findings_count=len(findings),
    )
    report = generate_json_report(manifest, findings)
    report_path = os.path.join(work_dir, "report.json")
    write_json_report(report, report_path)
    html_report_path = os.path.join(work_dir, "report.html")
    write_html_report(generate_html_report(manifest, findings), html_report_path)
    record("S-report_generator", "report_generator", StageStatus.SUCCESS)

    # --- VALIDATING_REPORT --------------------------------------------
    pm.transition(PipelineState.VALIDATING_REPORT)
    try:
        validate_written_report(report_path)
        record("S-report_validation", "report_validation", StageStatus.SUCCESS)
    except Exception as e:
        record("S-report_validation", "report_validation", StageStatus.FAILED, str(e))
        return finalize_failed(f"report failed post-write validation: {e}")

    # --- terminal ----------------------------------------------------------
    final_any_failed_or_partial = any(
        s.status in (StageStatus.PARTIAL, StageStatus.FAILED, StageStatus.SKIPPED_WITH_REASON)
        for s in stages
    )
    if final_any_failed_or_partial:
        pm.transition(PipelineState.PARTIAL)
        manifest = manifest.model_copy(update={"status": StageStatus.PARTIAL, "stages": stages})
    else:
        pm.transition(PipelineState.COMPLETED)
        manifest = manifest.model_copy(update={"status": StageStatus.SUCCESS, "stages": stages})

    # Re-write with the final stage list/status (stages accumulate after the
    # first write above, e.g. S-report_generator/S-report_validation) so the
    # manifest on disk reflects the true final state, not a mid-run snapshot.
    final_report = generate_json_report(manifest, findings)
    write_json_report(final_report, report_path)
    write_html_report(generate_html_report(manifest, findings), html_report_path)

    return PipelineResult(manifest, findings, report_path, html_report_path)
