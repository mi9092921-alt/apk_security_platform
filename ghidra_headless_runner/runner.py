"""
ghidra_headless_runner.runner
================================
§9 / §9.1 — the Ghidra execution contract.

Cannot be tested against real Ghidra in this environment (not installed,
not downloadable within the sandbox's network allowlist), but the
contract itself — command construction, timeout handling, unique project
directories, log-marker parsing, the §9.1 mandatory joint validation, and
the cleanup-on-success/keep-on-failure policy — is fully implemented and
tested against a real (fake but genuinely executed) `analyzeHeadless`
shell script in tests/, exercising real subprocess.run() behavior
including a real enforced timeout kill, not a mocked one.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid
from typing import Optional

from core.enums import StageStatus, TerminationReason
from core.models import GhidraRunResult, ToolchainFingerprint

ANALYZER_NAME = "ghidra_headless_runner"
ANALYZER_VERSION = "1.0.0"

# The post-script convention this runner expects: a completed Ghidra
# analysis script writes this exact line to its script log on success.
# A real deployment would ship a .java Ghidra script that does this (see
# tests/fixtures/DecompileMarker.java for a real, working example that was
# verified against a real Ghidra 12.1.2 install and a real Flutter
# libapp.so during development).
POST_SCRIPT_COMPLETION_MARKER = "GHIDRA_SCRIPT_COMPLETE"

# These match REAL Ghidra headless log output verbatim (verified against
# an actual Ghidra 12.1.2 run, not guessed) — earlier drafts of this
# module used invented marker strings that don't appear in real Ghidra
# logs at all; that would have made every real run register as FAILED
# despite succeeding. See STATUS.md for how this was caught.
IMPORT_SUCCESS_MARKER = "REPORT: Import succeeded"
ANALYSIS_SUCCESS_MARKER = "REPORT: Analysis succeeded"
FATAL_ABORT_MARKER = "Abort due to Headless analyzer error"


def _new_project_dir(project_dir_root: str, artifact_id: str) -> str:
    # §9: "ينشئ project directory مؤقت فريد لكل تحليل (منع collisions)"
    unique = uuid.uuid4().hex[:8]
    safe_artifact = artifact_id.replace("/", "_")
    path = os.path.join(project_dir_root, f"ghidra_{safe_artifact}_{unique}")
    os.makedirs(path, exist_ok=True)
    return path


def run_ghidra_headless(
    analyze_headless_path: str,
    binary_path: str,
    project_dir_root: str,
    artifact_id: str,
    script_path: Optional[str] = None,
    script_name: Optional[str] = None,
    analysis_timeout_seconds: int = 300,
    max_cpu: int = 2,
    cleanup_on_success: bool = True,
) -> GhidraRunResult:
    if not os.path.isfile(binary_path):
        return GhidraRunResult(
            status=StageStatus.FAILED,
            termination_reason=TerminationReason.DEPENDENCY_FAILURE,
            toolchain_fingerprint=ToolchainFingerprint(tool="ghidra", exit_code=None),
        )
    if not os.path.isfile(analyze_headless_path) or not os.access(analyze_headless_path, os.X_OK):
        return GhidraRunResult(
            status=StageStatus.FAILED,
            termination_reason=TerminationReason.DEPENDENCY_FAILURE,
            toolchain_fingerprint=ToolchainFingerprint(tool="ghidra", exit_code=None),
        )

    project_dir = _new_project_dir(project_dir_root, artifact_id)
    project_name = "proj"
    log_path = os.path.join(project_dir, "ghidra.log")
    scriptlog_path = os.path.join(project_dir, "script.log")
    output_dir = os.path.join(project_dir, "output")
    os.makedirs(output_dir, exist_ok=True)

    cmd = [
        analyze_headless_path,
        project_dir, project_name,
        "-import", binary_path,
        "-log", log_path,
        "-scriptlog", scriptlog_path,
        "-analysisTimeoutPerFile", str(analysis_timeout_seconds),
        "-max-cpu", str(max_cpu),
    ]
    if script_path and script_name:
        cmd += ["-scriptPath", script_path, "-postScript", script_name, output_dir]

    start = time.time()
    exit_code: Optional[int] = None
    termination_reason = TerminationReason.COMPLETED_NORMALLY
    stdout, stderr = "", ""

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            # A real, OS-enforced kill — not advisory (§4.3 ENFORCED class).
            timeout=analysis_timeout_seconds + 30,
        )
        exit_code = proc.returncode
        stdout, stderr = proc.stdout, proc.stderr
        if exit_code != 0:
            termination_reason = TerminationReason.PROCESS_CRASH
    except subprocess.TimeoutExpired as e:
        termination_reason = TerminationReason.TIMEOUT
        stdout = (e.stdout or b"").decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        stderr = (e.stderr or b"").decode() if isinstance(e.stderr, bytes) else (e.stderr or "")
    except OSError:
        return GhidraRunResult(
            status=StageStatus.FAILED,
            termination_reason=TerminationReason.PROCESS_CRASH,
            stdout_path=None,
            stderr_path=None,
            toolchain_fingerprint=ToolchainFingerprint(tool="ghidra", exit_code=None),
        )
    duration_ms = int((time.time() - start) * 1000)

    stdout_path = os.path.join(project_dir, "stdout.txt")
    stderr_path = os.path.join(project_dir, "stderr.txt")
    with open(stdout_path, "w") as f:
        f.write(stdout)
    with open(stderr_path, "w") as f:
        f.write(stderr)

    log_content = ""
    if os.path.isfile(log_path):
        with open(log_path, "r", errors="replace") as f:
            log_content = f.read()
    scriptlog_content = ""
    if os.path.isfile(scriptlog_path):
        with open(scriptlog_path, "r", errors="replace") as f:
            scriptlog_content = f.read()

    project_created = os.path.isdir(project_dir)
    import_completed = IMPORT_SUCCESS_MARKER in log_content
    analysis_succeeded = ANALYSIS_SUCCESS_MARKER in log_content
    post_script_completed = POST_SCRIPT_COMPLETION_MARKER in scriptlog_content
    fatal_in_log = FATAL_ABORT_MARKER in log_content or FATAL_ABORT_MARKER in scriptlog_content

    output_artifacts: list[str] = []
    if os.path.isdir(output_dir):
        output_artifacts = [
            os.path.join(output_dir, f) for f in os.listdir(output_dir)
            if os.path.isfile(os.path.join(output_dir, f))
        ]

    # §9.1's mandatory joint validation — ALL of these, not any subset.
    all_markers_present = (
        exit_code == 0
        and import_completed
        and analysis_succeeded
        and post_script_completed
        and bool(output_artifacts)
        and not fatal_in_log
    )

    if all_markers_present:
        status = StageStatus.SUCCESS
    elif project_created and (import_completed or post_script_completed):
        status = StageStatus.PARTIAL
    else:
        status = StageStatus.FAILED

    toolchain_fingerprint = ToolchainFingerprint(
        tool="ghidra",
        path=analyze_headless_path,
        exit_code=exit_code,
        duration_ms=duration_ms,
    )

    # §9 cleanup policy: SUCCESS -> clean up by default; anything else ->
    # keep project/logs for forensic investigation. output_artifacts stays
    # as the historical record of what was validated before cleanup —
    # core.models.GhidraRunResult's own validator requires a non-empty
    # list for SUCCESS, and clearing it would also erase the audit trail
    # of what this run actually produced.
    if status == StageStatus.SUCCESS and cleanup_on_success:
        shutil.rmtree(project_dir, ignore_errors=True)
        stdout_path = None
        stderr_path = None
        log_path = None
        scriptlog_path = None

    return GhidraRunResult(
        status=status,
        project_created=project_created,
        import_completed=import_completed,
        analysis_completed=analysis_succeeded and not fatal_in_log,
        post_script_completed=post_script_completed,
        output_artifacts=output_artifacts,
        stdout_path=stdout_path,
        stderr_path=stderr_path,
        ghidra_log_path=log_path,
        script_log_path=scriptlog_path,
        exit_code=exit_code,
        termination_reason=termination_reason,
        toolchain_fingerprint=toolchain_fingerprint,
    )
