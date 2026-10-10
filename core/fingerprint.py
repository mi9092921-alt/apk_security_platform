"""
core.fingerprint
=================
§3.5  analysis_fingerprint  — identity of a full run, for run-level cache hit/miss.
§3.5.1 artifact_cache_key   — identity of ONE native artifact's analysis result,
                              scoped only to the toolchain that specific
                              analyzer actually depends on.

fingerprint_algorithm identifier travels alongside every computed value so
a future algorithm change (e.g. sha256-canonical-json-v2) can be detected
by an older reader instead of silently comparing incompatible hashes.
"""

from __future__ import annotations

import hashlib
from typing import Any

from core.canonical_json import canonical_json_string

FINGERPRINT_ALGORITHM = "sha256-canonical-json-v1"

SHA256_HEX_LEN = 64


def _sha256_hex(*parts: str) -> str:
    h = hashlib.sha256()
    for p in parts:
        h.update(p.encode("utf-8"))
        h.update(b"\x00")  # separator to prevent concatenation collisions
    return h.hexdigest()


def compute_analysis_fingerprint(
    apk_sha256: str,
    analyzer_version: str,
    ruleset_version: str,
    toolchain_fingerprint: dict[str, Any],
    configuration: dict[str, Any],
) -> tuple[str, str]:
    """Returns (fingerprint_hex, fingerprint_algorithm).

    apk_sha256 is the ONLY identity input for the APK itself — filename,
    size, and mtime are deliberately excluded (§3.5: they are metadata,
    not identity, and must never affect cache hit/miss).
    """
    normalized_config = canonical_json_string(configuration)
    normalized_toolchain = canonical_json_string(toolchain_fingerprint)
    fp = _sha256_hex(
        apk_sha256,
        analyzer_version,
        ruleset_version,
        normalized_toolchain,
        normalized_config,
    )
    return fp, FINGERPRINT_ALGORITHM


def compute_artifact_cache_key(
    artifact_sha256: str,
    analyzer_version: str,
    ruleset_version: str,
    relevant_toolchain_fingerprint: dict[str, Any],
    analyzer_configuration: dict[str, Any],
) -> tuple[str, str]:
    """§3.5.1 — deliberately narrower than compute_analysis_fingerprint:
    only the toolchain fingerprint of the SPECIFIC analyzer using this
    artifact is included, so e.g. elf_analyzer's cache entry does not
    invalidate when only the Ghidra version changes."""
    normalized_config = canonical_json_string(analyzer_configuration)
    normalized_toolchain = canonical_json_string(relevant_toolchain_fingerprint)
    key = _sha256_hex(
        artifact_sha256,
        analyzer_version,
        ruleset_version,
        normalized_toolchain,
        normalized_config,
    )
    return key, FINGERPRINT_ALGORITHM


def sha256_of_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    """Streaming SHA-256 for potentially large APK/.so files — never loads
    the whole file into memory (§4.3 resource discipline)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()
