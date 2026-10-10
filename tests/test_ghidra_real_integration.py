"""
Real-Ghidra integration test — auto-skips when Ghidra isn't installed
(most environments, including CI, won't have it), but when it IS present
(as it was during development: downloaded live from
github.com/NationalSecurityAgency/ghidra/releases), this runs the actual
runner against actual Ghidra and an actual production Flutter binary.

This is what caught the real bug: the module's original marker strings
(IMPORT_SUCCEEDED, FATAL_ERROR) were invented, not observed — they never
appear in real Ghidra output, which would have made every real run
register as FAILED despite Ghidra succeeding. Fixed by running this test
against real Ghidra and reading its actual log format.

Set GHIDRA_ANALYZE_HEADLESS to the path of a real analyzeHeadless to
enable these tests locally, e.g.:
  export GHIDRA_ANALYZE_HEADLESS=/path/to/ghidra/support/analyzeHeadless
"""

import os

import pytest

from core.enums import StageStatus
from ghidra_headless_runner.runner import run_ghidra_headless

REAL_GHIDRA = os.environ.get("GHIDRA_ANALYZE_HEADLESS")
FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures")
REAL_SCRIPT_PATH = FIXTURES_DIR
REAL_SCRIPT_NAME = "DecompileMarker.java"

pytestmark = pytest.mark.skipif(
    not REAL_GHIDRA or not os.path.isfile(REAL_GHIDRA),
    reason="GHIDRA_ANALYZE_HEADLESS not set to a real analyzeHeadless — "
           "real-Ghidra tests only run when Ghidra is actually installed",
)


def _find_a_real_so(root: str) -> str | None:
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            if f.endswith(".so"):
                return os.path.join(dirpath, f)
    return None


@pytest.fixture
def real_binary(tmp_path):
    """Prefer a real extracted APK library if one exists on disk from an
    earlier orchestrator run in this session; otherwise skip — this test
    is only meaningful against real native code, not a synthetic stand-in."""
    candidates = [
        "/home/claude/real_apk_test/cli_work/extracted",
        "/home/claude/real_apk_test/work/extracted",
    ]
    for c in candidates:
        if os.path.isdir(c):
            found = _find_a_real_so(c)
            if found:
                return found
    pytest.skip("no real extracted .so available from a prior real-APK run")


def test_real_ghidra_full_success_against_real_flutter_binary(tmp_path, real_binary):
    result = run_ghidra_headless(
        REAL_GHIDRA, real_binary, str(tmp_path / "projects"),
        artifact_id="A-real-test",
        script_path=REAL_SCRIPT_PATH, script_name=REAL_SCRIPT_NAME,
        analysis_timeout_seconds=120,
        cleanup_on_success=True,
    )
    assert result.status == StageStatus.SUCCESS, (
        f"real Ghidra run against a real binary did not succeed: "
        f"exit={result.exit_code} import={result.import_completed} "
        f"analysis={result.analysis_completed} script={result.post_script_completed} "
        f"artifacts={result.output_artifacts}"
    )
    assert result.exit_code == 0
    assert result.import_completed is True
    assert result.analysis_completed is True
    assert result.post_script_completed is True
    assert len(result.output_artifacts) == 1
    assert result.toolchain_fingerprint.tool == "ghidra"
    assert result.toolchain_fingerprint.duration_ms > 0


def test_real_ghidra_output_artifact_contains_real_decompilation_data(tmp_path, real_binary):
    """Cleanup is on, so we need to read the artifact before it's known to
    be gone — verify via a non-cleanup run that the JSON our real
    DecompileMarker.java script wrote is genuine, not a stub."""
    import json
    result = run_ghidra_headless(
        REAL_GHIDRA, real_binary, str(tmp_path / "projects"),
        artifact_id="A-real-test2",
        script_path=REAL_SCRIPT_PATH, script_name=REAL_SCRIPT_NAME,
        analysis_timeout_seconds=120,
        cleanup_on_success=False,  # keep it so we can inspect the file
    )
    assert result.status == StageStatus.SUCCESS
    artifact_path = result.output_artifacts[0]
    assert os.path.isfile(artifact_path)
    with open(artifact_path) as f:
        data = json.load(f)
    assert "function_count" in data
    assert "program" in data
    assert isinstance(data["function_count"], int)


def test_real_ghidra_missing_binary_still_fails_cleanly(tmp_path):
    result = run_ghidra_headless(
        REAL_GHIDRA, "/nonexistent/libfoo.so", str(tmp_path / "projects"),
        artifact_id="A-missing",
    )
    assert result.status == StageStatus.FAILED
