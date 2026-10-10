"""
dependency_validator.capability_matrix
=======================================
§4 / §4.1 — pure discovery. Never assumes a tool is in PATH; never installs
anything (§4.2 is enforced by the simple fact that this module has no
subprocess call that writes to the system — only `which`/`--version`-style
read-only probes).

Every detector returns a CapabilityEntry. A capability that is REQUIRED and
unavailable MUST carry either a fallback or an impact_if_unavailable string
— core.models.CapabilityEntry already rejects construction otherwise, so a
detector that forgets this fails loudly at build time, not silently later.
"""

from __future__ import annotations

import importlib.util
import os
import platform
import re
import shutil
import subprocess
import sys

from core.enums import CapabilityRequirement
from core.models import CapabilityEntry

PROBE_TIMEOUT_SECONDS = 5  # every --version probe is bounded — §4.4 discipline


def _run_version_probe(cmd: list[str]) -> tuple[bool, str]:
    """Runs a read-only --version style probe. Returns (ok, combined_output).
    Never raises — a missing/broken tool is data, not an exception."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=PROBE_TIMEOUT_SECONDS,
        )
        combined = (proc.stdout or "") + (proc.stderr or "")
        return True, combined.strip()
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as e:
        return False, str(e)


def detect_os_architecture() -> dict[str, str]:
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "architecture": platform.machine(),
    }


def detect_python() -> CapabilityEntry:
    version = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    return CapabilityEntry(
        name="python",
        available=True,
        version=version,
        path=sys.executable,
        required=CapabilityRequirement.REQUIRED,
    )


# Required Python libraries and the module name actually used to import them
# (package name on PyPI can differ from the import name — pyelftools -> elftools).
REQUIRED_PY_LIBS: dict[str, str] = {
    "pydantic": "pydantic",
    "pyelftools": "elftools",
    "lief": "lief",
}


def detect_python_libraries() -> list[CapabilityEntry]:
    entries = []
    for pkg_name, import_name in REQUIRED_PY_LIBS.items():
        spec = importlib.util.find_spec(import_name)
        available = spec is not None
        version = None
        if available:
            try:
                mod = importlib.import_module(import_name)
                version = getattr(mod, "__version__", "unknown")
            except Exception:
                version = "unknown"
        entries.append(
            CapabilityEntry(
                name=f"python-lib:{pkg_name}",
                available=available,
                version=version,
                required=CapabilityRequirement.REQUIRED,
                fallback=None,
                impact_if_unavailable=(
                    None if available
                    else f"{pkg_name} is required — analysis cannot proceed without it"
                ),
            )
        )
    return entries


_JAVA_VERSION_RE = re.compile(r'version "?(\d+)(?:\.(\d+))?')


def detect_java() -> CapabilityEntry:
    java_path = shutil.which("java")
    if not java_path:
        return CapabilityEntry(
            name="java",
            available=False,
            required=CapabilityRequirement.REQUIRED,
            fallback=None,
            impact_if_unavailable="Ghidra headless cannot run without a compatible JRE/JDK",
        )
    ok, output = _run_version_probe([java_path, "-version"])
    version = None
    if ok:
        m = _JAVA_VERSION_RE.search(output)
        if m:
            version = m.group(1)  # major version, e.g. "17", "21"
    return CapabilityEntry(
        name="java",
        available=ok,
        version=version,
        path=java_path,
        required=CapabilityRequirement.REQUIRED,
        fallback=None,
        impact_if_unavailable=None if ok else "java -version probe failed",
    )


def detect_ghidra(configured_ghidra_home: str | None = None) -> CapabilityEntry:
    """§9: analyzeHeadless has no extension on Unix, .bat on Windows.
    Search order: explicit config -> GHIDRA_HOME/GHIDRA_INSTALL_DIR env -> PATH."""
    script_name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
    candidates: list[str] = []

    if configured_ghidra_home:
        candidates.append(os.path.join(configured_ghidra_home, "support", script_name))

    for env_var in ("GHIDRA_HOME", "GHIDRA_INSTALL_DIR"):
        env_val = os.environ.get(env_var)
        if env_val:
            candidates.append(os.path.join(env_val, "support", script_name))

    which_hit = shutil.which(script_name)
    if which_hit:
        candidates.append(which_hit)

    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return CapabilityEntry(
                name="ghidra",
                available=True,
                path=path,
                required=CapabilityRequirement.REQUIRED,
            )

    return CapabilityEntry(
        name="ghidra",
        available=False,
        required=CapabilityRequirement.REQUIRED,
        fallback="native static analysis fallback (elf_analyzer + strings_scanner only, no decompilation)",
        impact_if_unavailable=(
            "Deep/decompiled analysis stages will be SKIPPED_WITH_REASON; "
            "findings will rely on ELF/strings/symbol evidence only, reducing "
            "coverage for logic hidden behind compiled control flow"
        ),
    )


# Optional system tools. name -> (which_name, fallback_description)
OPTIONAL_SYSTEM_TOOLS: dict[str, tuple[str, str]] = {
    "readelf": ("readelf", "pyelftools (Python-native ELF parsing)"),
    "nm": ("nm", "pyelftools symbol table parsing"),
    "objdump": ("objdump", "lief-based disassembly-adjacent inspection (reduced detail)"),
    "strings": ("strings", "Python-native strings extraction (regex over raw bytes)"),
    "apktool": ("apktool", "manual APK zip extraction (no smali disassembly)"),
    "jadx": ("jadx", "no Java-source-level decompilation; DEX analysis skipped"),
    "adb": ("adb", "NONE — adb is for dynamic/device workflows, out of scope for static analysis (§1)"),
}


def detect_optional_tools() -> list[CapabilityEntry]:
    entries = []
    for name, (which_name, fallback) in OPTIONAL_SYSTEM_TOOLS.items():
        path = shutil.which(which_name)
        available = path is not None
        version = None
        if available and name != "adb":
            ok, output = _run_version_probe([path, "--version"])
            if ok and output:
                version = output.splitlines()[0][:120]
        entries.append(
            CapabilityEntry(
                name=name,
                available=available,
                version=version,
                path=path,
                required=CapabilityRequirement.OPTIONAL,
                fallback=fallback,
                impact_if_unavailable=(
                    None if available
                    else f"falling back to: {fallback}"
                ),
            )
        )
    return entries


def build_capability_matrix(configured_ghidra_home: str | None = None) -> list[CapabilityEntry]:
    """Single entry point: returns the full capability matrix (§4.1)."""
    matrix = [detect_python()]
    matrix.extend(detect_python_libraries())
    matrix.append(detect_java())
    matrix.append(detect_ghidra(configured_ghidra_home))
    matrix.extend(detect_optional_tools())
    return matrix


def matrix_has_blocking_gap(matrix: list[CapabilityEntry]) -> list[CapabilityEntry]:
    """Returns REQUIRED capabilities that are unavailable AND have no
    fallback — these force the pipeline into FAILED, not PARTIAL, at
    VALIDATING (§3.1: a stage depending on a failed one needs an explicit
    fallback or it cannot proceed)."""
    return [
        c for c in matrix
        if c.required == CapabilityRequirement.REQUIRED
        and not c.available
        and not c.fallback
    ]
