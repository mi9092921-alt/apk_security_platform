"""
dependency_validator.resource_budget
=====================================
§4.3 — declares the resource limit config and classifies each limit's
enforcement `kind` honestly, based on mechanisms that actually exist on
this platform:

  ENFORCED  — the OS/runtime itself will kill/reject on breach
              (subprocess timeout, POSIX RLIMIT_AS, pre-flight size check
              that refuses to open a file before processing it)
  MONITORED — measured and logged, but breach does not stop the process
              automatically (e.g. peak memory on Windows without a
              cgroup-equivalent)
  ADVISORY  — a target value with no runtime mechanism behind it at all

This module only DECLARES the classification. The component that actually
applies each limit (process_manager, to be built as part of orchestrator)
must honor the declared kind — claiming a limit is ENFORCED here obligates
that future code to truly enforce it, per §4.3's "ممنوع الادعاء" rule.
"""

from __future__ import annotations

import os
import platform

from core.enums import ResourceLimitKind
from core.models import ResourceLimit


def _memory_limit_kind() -> ResourceLimitKind:
    """POSIX (Linux/macOS) exposes resource.setrlimit(RLIMIT_AS, ...), which
    the OS genuinely enforces (the process gets killed/OOM on breach).
    Windows has no equivalent without a Job Object wrapper we haven't built
    — so on Windows this is honestly MONITORED, not ENFORCED."""
    if os.name == "posix":
        import importlib.util
        if importlib.util.find_spec("resource") is not None:
            return ResourceLimitKind.ENFORCED
        return ResourceLimitKind.MONITORED
    return ResourceLimitKind.MONITORED


def default_resource_limits() -> list[ResourceLimit]:
    memory_kind = _memory_limit_kind()
    return [
        ResourceLimit(
            name="max_analysis_time",
            value=3600,
            unit="seconds",
            # subprocess.run(..., timeout=...) genuinely kills the child
            # process on breach — this is a real OS-level enforcement path.
            kind=ResourceLimitKind.ENFORCED,
        ),
        ResourceLimit(
            name="max_memory",
            value=4096,
            unit="MB",
            kind=memory_kind,
        ),
        ResourceLimit(
            name="max_workers",
            value=min(4, os.cpu_count() or 1),
            unit="processes",
            # Enforced by our own scheduler refusing to spawn beyond the cap
            # — deterministic in-process control, not OS-level, but still a
            # hard ceiling our own code will not exceed.
            kind=ResourceLimitKind.ENFORCED,
        ),
        ResourceLimit(
            name="max_disk_usage",
            value=10240,
            unit="MB",
            # We can measure written bytes after the fact but have not built
            # a preemptive disk quota — honestly MONITORED until that exists.
            kind=ResourceLimitKind.MONITORED,
        ),
        ResourceLimit(
            name="max_file_size",
            value=500,
            unit="MB",
            # A pre-flight os.path.getsize() check before opening a file for
            # analysis can genuinely refuse to proceed — enforceable now.
            kind=ResourceLimitKind.ENFORCED,
        ),
        ResourceLimit(
            name="max_strings",
            value=200000,
            unit="count",
            # A bounded loop with an explicit break is a real enforcement
            # mechanism in our own code, not just a target.
            kind=ResourceLimitKind.ENFORCED,
        ),
        ResourceLimit(
            name="max_output_size",
            value=100,
            unit="MB",
            # report_generator does not yet exist — no bounded writer is
            # implemented, so this is advisory until that module enforces it.
            kind=ResourceLimitKind.ADVISORY,
        ),
    ]


def platform_summary() -> dict[str, str]:
    return {
        "os_name": os.name,
        "platform_system": platform.system(),
        "memory_enforcement_mechanism": (
            "RLIMIT_AS (resource.setrlimit)" if os.name == "posix" else "none available"
        ),
    }
