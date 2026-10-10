"""
artifact_cache.cache
=======================
§12 / §3.5.1 — SHA-256-of-artifact-content is the cache identity, scoped
per-analyzer via compute_artifact_cache_key (core.fingerprint) so a
Ghidra version bump doesn't invalidate elf_analyzer's cache entry and
vice versa. Every entry records which ruleset/analyzer version produced
it, so a stale entry under updated rules is a MISS, not a false HIT.
"""

from __future__ import annotations

import json
import os
from typing import Any, Optional

from pydantic import BaseModel

from core.fingerprint import compute_artifact_cache_key

CACHE_SCHEMA_VERSION = "1.0.0"


class CacheEntry(BaseModel):
    schema_version: str = CACHE_SCHEMA_VERSION
    cache_key: str
    fingerprint_algorithm: str
    artifact_sha256: str
    analyzer_version: str
    ruleset_version: str
    result: dict[str, Any]  # the analyzer's own result, serialized as dict


class ArtifactCache:
    """File-per-entry disk cache under cache_dir/<cache_key>.json.
    One entry = one (artifact, analyzer, ruleset, toolchain-subset,
    config) combination — never the whole run."""

    def __init__(self, cache_dir: str):
        self.cache_dir = cache_dir
        os.makedirs(cache_dir, exist_ok=True)
        self.hits = 0
        self.misses = 0

    def _path_for(self, cache_key: str) -> str:
        return os.path.join(self.cache_dir, f"{cache_key}.json")

    def lookup(
        self,
        artifact_sha256: str,
        analyzer_version: str,
        ruleset_version: str,
        relevant_toolchain_fingerprint: dict[str, Any],
        analyzer_configuration: dict[str, Any],
    ) -> Optional[dict[str, Any]]:
        cache_key, _algo = compute_artifact_cache_key(
            artifact_sha256, analyzer_version, ruleset_version,
            relevant_toolchain_fingerprint, analyzer_configuration,
        )
        path = self._path_for(cache_key)
        if not os.path.isfile(path):
            self.misses += 1
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = json.load(f)
            entry = CacheEntry(**raw)
        except (json.JSONDecodeError, ValueError, OSError):
            # Corrupt cache entry — treat as a MISS, never crash the run
            # over a cache problem (§0 rule 8: fail visibly, but don't let
            # a caching optimization become a hard failure point).
            self.misses += 1
            return None

        if entry.cache_key != cache_key:
            # Defense in depth: a hash collision or file mixup would be
            # catastrophic (silently returning the wrong analysis result).
            self.misses += 1
            return None

        self.hits += 1
        return entry.result

    def store(
        self,
        artifact_sha256: str,
        analyzer_version: str,
        ruleset_version: str,
        relevant_toolchain_fingerprint: dict[str, Any],
        analyzer_configuration: dict[str, Any],
        result: dict[str, Any],
    ) -> str:
        cache_key, algo = compute_artifact_cache_key(
            artifact_sha256, analyzer_version, ruleset_version,
            relevant_toolchain_fingerprint, analyzer_configuration,
        )
        entry = CacheEntry(
            cache_key=cache_key,
            fingerprint_algorithm=algo,
            artifact_sha256=artifact_sha256,
            analyzer_version=analyzer_version,
            ruleset_version=ruleset_version,
            result=result,
        )
        path = self._path_for(cache_key)
        tmp_path = path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(entry.model_dump(), f)
        os.replace(tmp_path, path)  # atomic on POSIX — no partial-write cache corruption
        return cache_key

    def stats(self) -> dict[str, int]:
        return {"hits": self.hits, "misses": self.misses}
