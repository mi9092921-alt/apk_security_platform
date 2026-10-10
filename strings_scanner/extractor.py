"""
strings_scanner.extractor
===========================
Extracts printable string runs from raw file bytes. This is a pure-Python
implementation on purpose — it IS the fallback declared for the `strings`
system tool in dependency_validator.capability_matrix, so it must not
itself depend on that tool being present.

Scope note: this extracts ASCII-printable runs only (matching the default
behavior of GNU `strings`). UTF-16LE extraction (common for binary XML
string pools in AndroidManifest.xml / resources.arsc, where manifest
meta-data API keys live) lives in extract_strings_utf16le below — it was
a documented gap until the secret-hunt phase (2026-10) legitimately
required it; the ASCII pass here is unchanged and remains the default.
"""

from __future__ import annotations

import re

from pydantic import BaseModel

DEFAULT_MIN_LENGTH = 4
DEFAULT_MAX_STRINGS = 200000  # §4.3 max_strings

# Printable ASCII range 0x20-0x7e, plus tab (0x09). Matches GNU strings'
# default notion of "printable" closely enough for security-string scanning.
_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e]{%d,}" % DEFAULT_MIN_LENGTH)


class ExtractedString(BaseModel):
    value: str
    offset: int  # byte offset into the file
    length: int


class StringExtractionResult(BaseModel):
    strings: list[ExtractedString]
    truncated: bool
    total_bytes_scanned: int
    encoding_coverage: list[str] = ["ascii"]  # documents what WAS scanned;
    # utf16le intentionally absent until implemented — see module docstring


def extract_strings(
    file_path: str,
    min_length: int = DEFAULT_MIN_LENGTH,
    max_strings: int = DEFAULT_MAX_STRINGS,
) -> StringExtractionResult:
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length) if min_length != DEFAULT_MIN_LENGTH \
        else _PRINTABLE_RUN_RE

    with open(file_path, "rb") as f:
        data = f.read()

    strings: list[ExtractedString] = []
    truncated = False
    for match in pattern.finditer(data):
        if len(strings) >= max_strings:
            truncated = True
            break
        raw = match.group(0)
        strings.append(ExtractedString(
            value=raw.decode("ascii"),
            offset=match.start(),
            length=len(raw),
        ))

    return StringExtractionResult(
        strings=strings,
        truncated=truncated,
        total_bytes_scanned=len(data),
    )


def extract_strings_from_bytes(
    data: bytes,
    min_length: int = DEFAULT_MIN_LENGTH,
    max_strings: int = DEFAULT_MAX_STRINGS,
) -> StringExtractionResult:
    """Same as extract_strings but for in-memory bytes — useful for testing
    and for callers that already hold the data (e.g. a bounded read of a
    huge file's first N bytes)."""
    pattern = re.compile(rb"[\x20-\x7e]{%d,}" % min_length) if min_length != DEFAULT_MIN_LENGTH \
        else _PRINTABLE_RUN_RE

    strings: list[ExtractedString] = []
    truncated = False
    for match in pattern.finditer(data):
        if len(strings) >= max_strings:
            truncated = True
            break
        raw = match.group(0)
        strings.append(ExtractedString(
            value=raw.decode("ascii"),
            offset=match.start(),
            length=len(raw),
        ))

    return StringExtractionResult(
        strings=strings,
        truncated=truncated,
        total_bytes_scanned=len(data),
    )


# UTF-16LE printable-ASCII run: each character is <printable>\x00. Covers the
# UTF-16LE string pools of binary Android XML (resources.arsc, AXML) without
# dragging in a full AXML parser — the same "printable runs" bargain as the
# ASCII pass. UTF-16BE and non-ASCII (é etc.) code units are still out of
# scope, documented here rather than silently missing (§2 rule 1).
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % DEFAULT_MIN_LENGTH)


def extract_strings_utf16le(
    data: bytes,
    min_length: int = DEFAULT_MIN_LENGTH,
    max_strings: int = DEFAULT_MAX_STRINGS,
) -> StringExtractionResult:
    """Extract printable runs from UTF-16LE-encoded bytes (binary XML
    string pools, resources.arsc). Purely additive — nothing in the
    default ASCII path changes."""
    pattern = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_length) \
        if min_length != DEFAULT_MIN_LENGTH else _UTF16LE_RUN_RE

    strings: list[ExtractedString] = []
    truncated = False
    for match in pattern.finditer(data):
        if len(strings) >= max_strings:
            truncated = True
            break
        raw = match.group(0)
        # By construction every second byte is \x00, so this decode cannot fail.
        strings.append(ExtractedString(
            value=raw.decode("utf-16-le"),
            offset=match.start(),
            length=len(raw),
        ))

    return StringExtractionResult(
        strings=strings,
        truncated=truncated,
        total_bytes_scanned=len(data),
        encoding_coverage=["utf-16le"],
    )
