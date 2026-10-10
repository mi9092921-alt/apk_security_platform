"""
orchestrator.parallel_analysis
=================================
§11 Parallelism Policy — the lightweight per-binary work (ELF structural
parsing, string extraction, all 12 category rule scanners) is genuinely
CPU-bound Python (regex matching, struct parsing), so real parallelism
needs separate processes, not threads (the GIL would serialize threaded
"parallelism" back into sequential work for this kind of load).

Ghidra is deliberately NOT parallelized here — §11 explicitly restricts
running more than one heavy Ghidra instance at a time "إلا بتحديد صريح من
المستخدم" (unless the user explicitly opts in), and this module doesn't
touch Ghidra at all; orchestrator.py runs it in a separate, sequential
pass after this one.

Each worker function is a plain, picklable, top-level function — no
closures over orchestrator state — because ProcessPoolExecutor must be
able to serialize the call across the process boundary.
"""

from __future__ import annotations

from concurrent.futures import ProcessPoolExecutor, as_completed
from typing import Any, NamedTuple

from core.enums import StageStatus
from elf_analyzer.analyzer import ELFAnalysisResult, analyze_elf
from strings_scanner.extractor import extract_strings
from artifact_cache.cache import ArtifactCache

from root_detection_scanner.scanner import scan as scan_root
from frida_detection_scanner.scanner import scan as scan_frida
from ssl_tls_scanner.scanner import scan as scan_ssl_tls
from pinning_scanner.scanner import scan as scan_pinning
from secrets_scanner.scanner import scan as scan_secrets
from anti_analysis_scanner.scanner import scan as scan_debug
from certificate_scanner.scanner import scan as scan_certificate
from crypto_scanner.scanner import scan as scan_crypto
from network_scanner.scanner import scan as scan_network
from auth_scanner.scanner import scan as scan_auth
from jni_scanner.scanner import scan as scan_jni
from native_loading_scanner.scanner import scan as scan_native_loading

ELF_ANALYZER_VERSION = "elf_analyzer-1.0.0"

_ENABLED_STRING_SCANNERS = (
    scan_root, scan_frida, scan_ssl_tls, scan_pinning, scan_secrets, scan_debug,
    scan_certificate, scan_crypto, scan_network, scan_auth, scan_jni, scan_native_loading,
)


class BinaryAnalysisJob(NamedTuple):
    artifact_id: str
    abs_path: str
    source_path: str
    artifact_sha256: str | None


class BinaryAnalysisResult(NamedTuple):
    artifact_id: str
    source_path: str
    evidence_dicts: list[dict[str, Any]]  # Evidence.model_dump() — picklable across the process boundary
    elf_failure_reason: str | None
    cache_hit: bool


def _analyze_one_binary(job: BinaryAnalysisJob, run_id: str, cache_dir: str) -> BinaryAnalysisResult:
    """Runs in a worker process. Must not touch any shared/orchestrator
    state — everything it needs is in `job`, and everything it returns is
    plain, picklable data (dicts), not live Evidence/pydantic objects tied
    to this process's imports."""
    artifact_cache = ArtifactCache(cache_dir)

    elf_result: ELFAnalysisResult | None = None
    cache_hit = False
    if job.artifact_sha256:
        cached = artifact_cache.lookup(job.artifact_sha256, ELF_ANALYZER_VERSION, "n/a", {}, {})
        if cached is not None:
            elf_result = ELFAnalysisResult.model_validate(cached)
            cache_hit = True

    if elf_result is None:
        elf_result = analyze_elf(job.artifact_id, job.abs_path)
        if job.artifact_sha256 and elf_result.status != StageStatus.FAILED:
            artifact_cache.store(
                job.artifact_sha256, ELF_ANALYZER_VERSION, "n/a", {}, {},
                elf_result.model_dump(mode="json"),
            )

    elf_failure_reason = None
    if elf_result.status == StageStatus.FAILED:
        elf_failure_reason = f"{job.source_path}: {elf_result.reason}"

    extraction_strings = extract_strings(job.abs_path)
    evidence_dicts: list[dict[str, Any]] = []
    for scanner in _ENABLED_STRING_SCANNERS:
        ev, _suppressed = scanner(extraction_strings.strings, run_id, job.artifact_id, job.source_path)
        evidence_dicts.extend(e.model_dump(mode="json") for e in ev)

    return BinaryAnalysisResult(
        artifact_id=job.artifact_id,
        source_path=job.source_path,
        evidence_dicts=evidence_dicts,
        elf_failure_reason=elf_failure_reason,
        cache_hit=cache_hit,
    )


def analyze_binaries_in_parallel(
    jobs: list[BinaryAnalysisJob],
    run_id: str,
    cache_dir: str,
    max_workers: int,
) -> list[BinaryAnalysisResult]:
    if not jobs:
        return []

    # A single job (or max_workers<=1) isn't worth process-pool overhead —
    # run it directly in-process. This also keeps the common single-binary
    # test case simple and avoids spawning processes needlessly.
    if len(jobs) == 1 or max_workers <= 1:
        return [_analyze_one_binary(job, run_id, cache_dir) for job in jobs]

    results: list[BinaryAnalysisResult] = []
    with ProcessPoolExecutor(max_workers=max_workers) as pool:
        futures = {
            pool.submit(_analyze_one_binary, job, run_id, cache_dir): job
            for job in jobs
        }
        for future in as_completed(futures):
            results.append(future.result())

    # as_completed() returns in completion order, not submission order —
    # restore a deterministic order (by source_path) so RunManifest output
    # doesn't vary run-to-run purely due to scheduling timing (§3 Definition
    # of Done implies reproducible artifacts, not racy ordering).
    results.sort(key=lambda r: r.source_path)
    return results
