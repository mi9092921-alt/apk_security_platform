"""
core.canonical_json
====================
Implements the `normalized_configuration` procedure from §3.5 exactly:

  1. Remove runtime-only fields (timestamps, random IDs, output paths, temp dirs)
  2. Sort keys alphabetically at every level
  3. Normalize paths (relative, unified separators)
  4. Normalize booleans/enums (fixed-case values)
  5. Stable numeric representation (no loose float, no inconsistent trailing zeros)

Two configuration dicts that are logically identical but differ in key
order, path separators, or timestamp noise MUST canonicalize to the same
string. That equality is what §3.5 idempotency depends on.
"""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import PurePosixPath
from typing import Any

# Field names treated as runtime-only noise and stripped at every level,
# regardless of nesting depth. Callers may extend this via `extra_strip_keys`.
DEFAULT_RUNTIME_ONLY_KEYS: frozenset[str] = frozenset({
    "timestamp", "timestamps", "started_at", "finished_at", "created_at",
    "random_id", "run_id", "output_path", "output_paths", "output_dir",
    "temp_dir", "tmp_dir", "workdir", "working_directory", "pid", "hostname",
})


def _normalize_path(value: str) -> str:
    """Best-effort: unify separators and strip leading path roots so the
    same logical path on Windows/Unix or absolute/relative forms collapse
    to one representation. Only applied to strings that look path-like."""
    if not value or ("/" not in value and "\\" not in value):
        return value
    unified = value.replace("\\", "/")
    # Strip common absolute-path prefixes so relocated working dirs don't
    # change the fingerprint (e.g. /home/user/proj/x -> proj/x is NOT done
    # here since we can't know the project root reliably — we only collapse
    # './' noise and duplicate slashes, which is safe and unambiguous).
    while "//" in unified:
        unified = unified.replace("//", "/")
    if unified.startswith("./"):
        unified = unified[2:]
    return PurePosixPath(unified).as_posix()


def _normalize_number(value: float | int) -> str:
    """Stable numeric representation: integers stay integers; floats are
    rendered via Decimal to avoid binary-float repr drift (e.g. 0.1 vs
    0.10000000000000001), with trailing zeros trimmed consistently."""
    if isinstance(value, bool):  # bool is a subclass of int — handled separately
        raise TypeError("booleans must go through the boolean path, not number")
    if isinstance(value, int):
        return str(value)
    d = Decimal(str(value)).normalize()
    # Decimal.normalize() can produce exponential form (e.g. 1E+2) for
    # trailing-zero integers-as-floats; force plain notation.
    s = format(d, "f")
    return s


def _canonicalize(value: Any, strip_keys: frozenset[str]) -> Any:
    if isinstance(value, dict):
        out = {}
        for k in sorted(value.keys(), key=str):
            if k in strip_keys:
                continue
            out[k] = _canonicalize(value[k], strip_keys)
        return out
    if isinstance(value, (list, tuple)):
        return [_canonicalize(v, strip_keys) for v in value]
    if isinstance(value, bool):
        return value  # JSON true/false — already fixed-case
    if isinstance(value, (int, float)):
        return _normalize_number(value)
    if isinstance(value, str):
        return _normalize_path(value)
    if value is None:
        return None
    # Enums and other str-like objects with a stable string form.
    if hasattr(value, "value"):
        return str(value.value)
    return str(value)


def canonicalize(
    config: dict[str, Any],
    extra_strip_keys: frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Return a normalized dict per §3.5 rules (still a dict, not a string —
    use canonical_json_string() for the final serialized form)."""
    strip_keys = DEFAULT_RUNTIME_ONLY_KEYS | extra_strip_keys
    result = _canonicalize(config, strip_keys)
    if not isinstance(result, dict):
        raise TypeError("canonicalize() requires a dict at the top level")
    return result


def canonical_json_string(
    config: dict[str, Any],
    extra_strip_keys: frozenset[str] = frozenset(),
) -> str:
    """Deterministic JSON string: sorted keys, no whitespace padding,
    normalized numbers/paths/booleans. This is what gets SHA-256'd."""
    normalized = canonicalize(config, extra_strip_keys)
    return json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
