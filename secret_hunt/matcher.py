"""secret_hunt.matcher — rule matching over whole-APK string blobs.

Reuses the shared StringRule schema + YAML loaders from
strings_scanner.rule_engine (same rules files the platform pipeline uses —
one source of truth), but matches against a per-member BLOB (all extracted
strings joined with newlines) instead of per-string, because this phase
scans hundreds of thousands of strings × 30+ rules per APK and per-string
Python looping would dominate runtime. Negative patterns are still applied
per matched string (same semantics as the platform engine).
"""

from __future__ import annotations

import bisect
import re
from dataclasses import dataclass, field

from strings_scanner.rule_engine import StringRule, load_rules_from_yaml

RULES_DIR_PARENT = __file__  # sibling of rules/ via package layout


@dataclass
class Blob:
    """Extracted strings of one APK member, joined into one text blob with a
    line-index → byte-offset map (blob lines == extracted strings exactly,
    because printable runs cannot contain newlines)."""
    text: str
    line_starts: list[int] = field(default_factory=list)   # blob offset of each line
    byte_offsets: list[int] = field(default_factory=list)  # file offset of each line

    @classmethod
    def build(cls, values: list[str], offsets: list[int]) -> "Blob":
        text_parts: list[str] = []
        line_starts: list[int] = []
        pos = 0
        for v in values:
            line_starts.append(pos)
            text_parts.append(v)
            pos += len(v) + 1  # +1 for the joining newline
        return cls(text="\n".join(text_parts), line_starts=line_starts, byte_offsets=list(offsets))

    def locate(self, blob_pos: int) -> tuple[int, str]:
        """blob offset → (byte offset in member, line value)."""
        idx = bisect.bisect_right(self.line_starts, blob_pos) - 1
        if idx < 0:
            return -1, ""
        line_start = self.line_starts[idx]
        line_end = self.text.find("\n", line_start)
        if line_end == -1:
            line_end = len(self.text)
        return self.byte_offsets[idx], self.text[line_start:line_end]


@dataclass
class RawMatch:
    rule_id: str
    severity: str
    confidence: float
    matched_pattern: str
    value: str
    member: str
    byte_offset: int


_GLOBAL_FLAG_RE = re.compile(r"\(\?([aiLmsux]+)\)")  # leading (?i)-style flags
_FLAG_CHAR_MAP = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL,
                  "x": re.VERBOSE, "a": re.ASCII, "u": re.UNICODE}


def _combined(positive: list[str], case_sensitive: bool) -> list[re.Pattern]:
    # One compiled alternation per rule instead of one per pattern — same
    # match set, far fewer blob scans. Inline global flags (rules use "(?i)"
    # per pattern, which the platform engine accepts because it compiles each
    # pattern standalone) must be stripped and OR-ed into the flags argument —
    # mid-alternation "(?i)" is a hard re.error.
    flags = 0 if case_sensitive else re.IGNORECASE
    parts: list[str] = []
    for p in positive:
        m = _GLOBAL_FLAG_RE.match(p)
        if m:
            for ch in m.group(1):
                flag = _FLAG_CHAR_MAP.get(ch)
                if flag is None:
                    raise ValueError(f"unsupported inline regex flag {ch!r} in rule pattern")
                flags |= flag
            p = p[m.end():]
        parts.append(f"(?:{p})")
    return [re.compile("|".join(parts), flags)]


def match_blob(blob: Blob, member: str, rules: list[StringRule],
               compiled_cache: dict[str, list[re.Pattern]]) -> list[RawMatch]:
    matches: list[RawMatch] = []
    for rule in rules:
        compiled = compiled_cache.get(rule.rule_id)
        if compiled is None:
            compiled = _combined(rule.positive_patterns, rule.case_sensitive)
            compiled_cache[rule.rule_id] = compiled
        negative = [re.compile(p, 0 if rule.case_sensitive else re.IGNORECASE)
                    for p in rule.negative_patterns]
        for regex in compiled:
            for m in regex.finditer(blob.text):
                byte_offset, value = blob.locate(m.start())
                if any(n.search(value) for n in negative):
                    continue
                # A match spanning multiple blob lines can only come from a
                # \s-class pattern swallowing the newline (real-run lesson:
                # "Bearer\s+token" matched across lines and got attributed
                # to the bare word "Bearer"). Report the exact matched span
                # so the value is never a truncated artifact.
                newline_after = blob.text.find("\n", m.start())
                if newline_after != -1 and m.end() > newline_after:
                    value = m.group(0)
                matches.append(RawMatch(
                    rule_id=rule.rule_id,
                    severity=rule.severity_hint.value,
                    confidence=rule.confidence,
                    matched_pattern=m.group(0)[:80],
                    value=value,
                    member=member,
                    byte_offset=byte_offset,
                ))
    return matches


def load_all_rules(paths: list[str]) -> list[StringRule]:
    rules: list[StringRule] = []
    for p in paths:
        rules.extend(load_rules_from_yaml(p))
    return rules
