import os


from core.enums import StageStatus, TerminationReason
from ghidra_headless_runner.runner import run_ghidra_headless

FAKE_ANALYZE_HEADLESS = os.path.join(
    os.path.dirname(__file__), "fixtures", "fake_analyze_headless.sh"
)


def _touch_binary(tmp_path, name: str) -> str:
    p = tmp_path / name
    p.write_bytes(b"\x7fELF" + b"\x00" * 20)
    return str(p)


def test_full_success_path(tmp_path):
    binary = _touch_binary(tmp_path, "libapp.so")
    result = run_ghidra_headless(
        FAKE_ANALYZE_HEADLESS, binary, str(tmp_path / "projects"),
        artifact_id="A-libapp", script_path="/fake/scripts", script_name="Decompile.java",
        analysis_timeout_seconds=30, cleanup_on_success=True,
    )
    assert result.status == StageStatus.SUCCESS
    assert result.exit_code == 0
    assert result.import_completed is True
    assert result.post_script_completed is True
    assert len(result.output_artifacts) == 1
    assert result.termination_reason == TerminationReason.COMPLETED_NORMALLY
    assert result.toolchain_fingerprint.tool == "ghidra"
    assert result.toolchain_fingerprint.exit_code == 0


def test_success_cleans_up_project_dir_by_default(tmp_path):
    binary = _touch_binary(tmp_path, "libapp.so")
    projects_root = tmp_path / "projects"
    result = run_ghidra_headless(
        FAKE_ANALYZE_HEADLESS, binary, str(projects_root),
        artifact_id="A-libapp", script_path="/fake/scripts", script_name="Decompile.java",
        analysis_timeout_seconds=30, cleanup_on_success=True,
    )
    assert result.status == StageStatus.SUCCESS
    # §9: project dir removed on SUCCESS — nothing should remain under projects_root.
    remaining = list(projects_root.iterdir()) if projects_root.exists() else []
    assert remaining == []
    # But the result itself still records what WAS produced (audit trail).
    assert len(result.output_artifacts) == 1


def test_failure_keeps_project_dir_for_forensics(tmp_path):
    binary = _touch_binary(tmp_path, "trigger_fail.so")
    projects_root = tmp_path / "projects"
    result = run_ghidra_headless(
        FAKE_ANALYZE_HEADLESS, binary, str(projects_root),
        artifact_id="A-libapp", script_path="/fake/scripts", script_name="Decompile.java",
        analysis_timeout_seconds=30,
    )
    assert result.status == StageStatus.FAILED
    assert result.exit_code == 1
    assert result.termination_reason == TerminationReason.PROCESS_CRASH
    # §9: kept on failure — the project dir must still exist for investigation.
    remaining = list(projects_root.iterdir())
    assert len(remaining) == 1
    assert result.ghidra_log_path is not None
    assert os.path.isfile(result.ghidra_log_path)


def test_fatal_error_marker_in_log_forces_non_success(tmp_path):
    """§9.1: exit_code==0 alone is NOT sufficient — a fatal error recorded
    in the log must prevent SUCCESS even when the process exits cleanly."""
    binary = _touch_binary(tmp_path, "trigger_fatal.so")
    result = run_ghidra_headless(
        FAKE_ANALYZE_HEADLESS, binary, str(tmp_path / "projects"),
        artifact_id="A-libapp", script_path="/fake/scripts", script_name="Decompile.java",
        analysis_timeout_seconds=30,
    )
    assert result.exit_code == 0  # the process itself exited cleanly...
    assert result.status != StageStatus.SUCCESS  # ...but must not be SUCCESS


def test_missing_post_script_output_forces_partial_not_success(tmp_path):
    """Import succeeds but the post-script never ran / produced output —
    §9.1's joint validation must reject this as SUCCESS even with a clean
    exit code and a completed import."""
    binary = _touch_binary(tmp_path, "trigger_no_postscript.so")
    result = run_ghidra_headless(
        FAKE_ANALYZE_HEADLESS, binary, str(tmp_path / "projects"),
        artifact_id="A-libapp", script_path="/fake/scripts", script_name="Decompile.java",
        analysis_timeout_seconds=30,
    )
    assert result.import_completed is True
    assert result.post_script_completed is False
    assert result.output_artifacts == []
    assert result.status in (StageStatus.PARTIAL, StageStatus.FAILED)
    assert result.status != StageStatus.SUCCESS


def test_real_timeout_is_actually_enforced(tmp_path):
    """Not a mocked timeout — the fake double genuinely sleeps 120s and
    the runner's subprocess.run(timeout=...) genuinely kills it early.
    Uses a short analysis_timeout_seconds so the test itself stays fast."""
    binary = _touch_binary(tmp_path, "trigger_timeout.so")
    result = run_ghidra_headless(
        FAKE_ANALYZE_HEADLESS, binary, str(tmp_path / "projects"),
        artifact_id="A-libapp", script_path="/fake/scripts", script_name="Decompile.java",
        analysis_timeout_seconds=1,  # + 30s buffer in the runner = 31s max wait
    )
    assert result.termination_reason == TerminationReason.TIMEOUT
    assert result.status != StageStatus.SUCCESS


def test_missing_analyze_headless_binary_fails_as_dependency_failure(tmp_path):
    binary = _touch_binary(tmp_path, "libapp.so")
    result = run_ghidra_headless(
        "/nonexistent/analyzeHeadless", binary, str(tmp_path / "projects"),
        artifact_id="A-libapp",
    )
    assert result.status == StageStatus.FAILED
    assert result.termination_reason == TerminationReason.DEPENDENCY_FAILURE


def test_missing_target_binary_fails_as_dependency_failure(tmp_path):
    result = run_ghidra_headless(
        FAKE_ANALYZE_HEADLESS, "/nonexistent/libapp.so", str(tmp_path / "projects"),
        artifact_id="A-libapp",
    )
    assert result.status == StageStatus.FAILED
    assert result.termination_reason == TerminationReason.DEPENDENCY_FAILURE


def test_unique_project_dirs_across_concurrent_style_calls(tmp_path):
    """§9: project directory must be unique per analysis — verify two
    back-to-back runs for the same artifact_id never collide."""
    binary = _touch_binary(tmp_path, "trigger_fail.so")  # keeps project dir (not cleaned up)
    projects_root = tmp_path / "projects"
    run_ghidra_headless(FAKE_ANALYZE_HEADLESS, binary, str(projects_root), artifact_id="A-same")
    run_ghidra_headless(FAKE_ANALYZE_HEADLESS, binary, str(projects_root), artifact_id="A-same")
    dirs = [d for d in projects_root.iterdir() if d.is_dir()]
    assert len(dirs) == 2
    assert dirs[0].name != dirs[1].name
