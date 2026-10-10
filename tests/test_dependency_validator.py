import os

import pytest
from pydantic import ValidationError

from core.enums import CapabilityRequirement, StageStatus
from core.models import CapabilityEntry
from dependency_validator.capability_matrix import (
    build_capability_matrix,
    detect_ghidra,
    detect_java,
    detect_optional_tools,
    detect_python,
    detect_python_libraries,
    matrix_has_blocking_gap,
)
from dependency_validator.resource_budget import default_resource_limits, _memory_limit_kind
from dependency_validator.validator import (
    check_disk_space,
    check_permissions,
    render_dependency_report_text,
    validate_environment,
)
from core.enums import ResourceLimitKind


# ---------------------------------------------------------------------------
# CapabilityEntry construction rule (core.models) as exercised by real detectors
# ---------------------------------------------------------------------------

def test_capability_entry_required_unavailable_no_fallback_no_impact_rejected():
    with pytest.raises(ValidationError):
        CapabilityEntry(
            name="fake_tool",
            available=False,
            required=CapabilityRequirement.REQUIRED,
            # no fallback, no impact_if_unavailable -> must be rejected
        )


def test_detect_python_always_available_in_this_process():
    entry = detect_python()
    assert entry.available is True
    assert entry.version is not None


def test_detect_python_libraries_pydantic_and_pyelftools_and_lief_present():
    # These were pip-installed earlier in this environment — real proof,
    # not a mock.
    entries = detect_python_libraries()
    by_name = {e.name: e for e in entries}
    assert by_name["python-lib:pydantic"].available is True
    assert by_name["python-lib:pyelftools"].available is True
    assert by_name["python-lib:lief"].available is True


def test_detect_ghidra_returns_valid_entry_regardless_of_presence():
    # Whether or not Ghidra is installed on the host running this test,
    # the returned entry must satisfy CapabilityEntry's own invariants
    # (this would raise ValidationError if unavailable+no-fallback slipped through).
    entry = detect_ghidra()
    assert entry.name == "ghidra"
    if not entry.available:
        assert entry.fallback is not None


def test_detect_java_returns_valid_entry():
    entry = detect_java()
    assert entry.name == "java"
    if not entry.available:
        assert entry.impact_if_unavailable is not None


def test_detect_optional_tools_all_have_fallback_declared():
    entries = detect_optional_tools()
    assert len(entries) == len(set(e.name for e in entries))  # no duplicate names
    for e in entries:
        assert e.required == CapabilityRequirement.OPTIONAL
        assert e.fallback  # every optional tool must declare what replaces it


def test_matrix_has_blocking_gap_flags_required_unavailable_no_fallback():
    matrix = [
        CapabilityEntry(name="a", available=True, required=CapabilityRequirement.REQUIRED),
        CapabilityEntry(name="b", available=False, required=CapabilityRequirement.REQUIRED,
                         impact_if_unavailable="blocks everything"),
        CapabilityEntry(name="c", available=False, required=CapabilityRequirement.OPTIONAL,
                         fallback="skip"),
    ]
    gaps = matrix_has_blocking_gap(matrix)
    assert [g.name for g in gaps] == ["b"]


def test_build_capability_matrix_runs_end_to_end():
    matrix = build_capability_matrix()
    names = {c.name for c in matrix}
    assert "python" in names
    assert "java" in names
    assert "ghidra" in names
    assert "python-lib:pydantic" in names


# ---------------------------------------------------------------------------
# Resource budget classification honesty (§4.3)
# ---------------------------------------------------------------------------

def test_memory_limit_kind_matches_actual_platform_mechanism():
    kind = _memory_limit_kind()
    if os.name == "posix":
        assert kind == ResourceLimitKind.ENFORCED
    else:
        assert kind == ResourceLimitKind.MONITORED


def test_default_resource_limits_output_size_is_honestly_advisory():
    # report_generator doesn't exist yet — claiming ENFORCED here would
    # violate §4.3's "no claiming enforcement that isn't real" rule.
    limits = {l.name: l for l in default_resource_limits()}
    assert limits["max_output_size"].kind == ResourceLimitKind.ADVISORY


def test_default_resource_limits_analysis_time_is_enforced():
    limits = {l.name: l for l in default_resource_limits()}
    assert limits["max_analysis_time"].kind == ResourceLimitKind.ENFORCED


# ---------------------------------------------------------------------------
# validate_environment end-to-end against the real sandbox filesystem
# ---------------------------------------------------------------------------

def test_check_disk_space_on_real_tmp_dir(tmp_path):
    result = check_disk_space(str(tmp_path))
    assert result.free_mb > 0


def test_check_permissions_on_writable_tmp_dir(tmp_path):
    result = check_permissions(str(tmp_path))
    assert result.readable is True
    assert result.writable is True


def test_check_permissions_on_readonly_dir(tmp_path):
    # os.access(W_OK) as root ignores file mode bits entirely (POSIX
    # behavior, not a bug) — this test only proves anything when run as a
    # non-root user, which most CI/dev environments are but this sandbox
    # is not. Documented rather than silently skipped or faked green.
    if os.geteuid() == 0:
        pytest.skip("running as root — os.access() cannot observe mode-bit restrictions")
    ro_dir = tmp_path / "readonly"
    ro_dir.mkdir()
    os.chmod(ro_dir, 0o500)  # r-x, no write
    try:
        result = check_permissions(str(ro_dir))
        assert result.writable is False
    finally:
        os.chmod(ro_dir, 0o700)  # restore so tmp_path cleanup can delete it


def test_validate_environment_end_to_end(tmp_path):
    result = validate_environment(str(tmp_path))
    assert result.status in (StageStatus.SUCCESS, StageStatus.FAILED)
    # In THIS sandbox, python/pydantic/pyelftools/lief are confirmed present,
    # and tmp_path is always readable+writable+has space — so if Ghidra/java
    # absence is the only gap and ghidra has a fallback, status must be SUCCESS.
    by_name = {c.name: c for c in result.capabilities}
    ghidra_blocking = not by_name["ghidra"].available and not by_name["ghidra"].fallback
    java_blocking = not by_name["java"].available and not by_name["java"].fallback
    if not ghidra_blocking and not java_blocking:
        assert result.status == StageStatus.SUCCESS


def test_render_dependency_report_text_contains_key_sections(tmp_path):
    result = validate_environment(str(tmp_path))
    text = render_dependency_report_text(result)
    assert "Dependency Report" in text
    assert "Capabilities:" in text
    assert "python" in text
