"""secret_hunt.hunt — orchestration: APK in → SecretHuntReport out.

Produces the phase deliverable: every secret-shaped literal found anywhere
in the APK (deduped per rule+value, aggregated across members), a server
endpoint inventory, and sensitive-file flags. Full values in the JSON
report only; all display surfaces are masked (see masking.py).
"""

from __future__ import annotations

import hashlib
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from secret_hunt.apk_scan import walk_apk, sensitive_file_flags
from secret_hunt.endpoints import inventory_endpoints
from secret_hunt.matcher import Blob, load_all_rules, match_blob, RawMatch
from secret_hunt.masking import mask_value
from secret_hunt.models import ScanStats, SecretHit, SecretHuntReport, SensitiveFileFlag

TOOL_VERSION = "secret_hunt-1.0.0"

_RULES_FILES = [
    str(Path(__file__).resolve().parent.parent / "rules" / "secrets.yaml"),
    str(Path(__file__).resolve().parent.parent / "rules" / "network.yaml"),
]

_NOTES = [
    "Static string analysis (ASCII + UTF-16LE runs) of every APK member — "
    "no runtime or network verification: a hit proves PRESENCE of a "
    "secret-shaped value, not validity. Verify each high-severity hit "
    "manually and rotate any real credential immediately.",
    "Full (unmasked) secret values exist ONLY in this JSON file. The "
    "companion markdown summary and console output are masked. Do not "
    "commit, upload, or share this JSON.",
    "Hits are deduplicated per (rule, value) with aggregated member lists "
    "and occurrence counts.",
]


_PEM_B64_LINE_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_PEM_HEADER_RULE = "SECRET-002-private-key-header"


def _member_has_real_pem_block(text: str) -> bool:
    """Structural PEM check: a shipped private key is BEGIN, then ≥2 long
    base64 body lines, then END — all contiguous. Library lookup tables
    (openssl/curl error strings, tika-mimetypes.xml) list bare headers
    with no body; Java constant pairs ship BEGIN and END adjacent with
    nothing between (real-run lesson: MIDEO libmpv.so / classes7.dex)."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        if "-----BEGIN" not in line or "PRIVATE KEY" not in line:
            continue
        body_lines = 0
        for j in range(i + 1, min(i + 60, len(lines))):
            nxt = lines[j].strip()
            if not nxt:
                continue
            if _PEM_B64_LINE_RE.fullmatch(nxt):
                body_lines += 1
                continue
            if nxt.startswith("-----END") and "PRIVATE KEY" in nxt:
                if body_lines >= 2:
                    return True
                break
            break  # any other content before END → not a contiguous block
    return False


def _correlate_pem_headers(hits: list[SecretHit], blob_by_member: dict[str, Blob]) -> None:
    # The rule yields one hit per distinct header value — each needs its own
    # member check (a value may be header-only in libplayer.so but part of a
    # complete block in assets/real_key.pem).
    for pem_hit in (h for h in hits if h.rule_id == _PEM_HEADER_RULE):
        real_in = [
            m for m in pem_hit.files
            if _member_has_real_pem_block(blob_by_member.get(m, Blob("", [], [])).text)
        ]
        if real_in:
            continue  # at least one member carries a structurally complete key block
        pem_hit.severity = "MEDIUM"
        pem_hit.confidence = min(pem_hit.confidence, 0.5)
        pem_hit.quality = (
            "pem-header-only: no member containing this value has a structurally "
            "complete key block (BEGIN + ≥2 base64 body lines + END) — library "
            "lookup table constant (openssl/curl error strings, MIME definitions), "
            "not a shipped key. Downgraded CRITICAL→MEDIUM."
        )


def _provider_of(rule_id: str) -> str:
    body = rule_id.split("-", 2)[2] if rule_id.count("-") >= 2 else rule_id
    return body.split("-", 1)[0] if body else "generic"


def hunt_apk(apk_path: str, min_confidence: float = 0.3) -> SecretHuntReport:
    started = time.monotonic()
    apk = Path(apk_path)
    sha = hashlib.sha256(apk.read_bytes()).hexdigest()

    walk = walk_apk(str(apk))
    rules = load_all_rules(_RULES_FILES)
    compiled_cache: dict[str, list] = {}

    raw: list[RawMatch] = []
    for scan in walk.scans:
        raw.extend(match_blob(scan.blob, scan.member, rules, compiled_cache))

    # Dedup per (rule, value), aggregate files/occurrences, keep best offset info.
    # One value can be produced by several positive patterns of the SAME rule
    # (and byte-identical members repeat it verbatim) — the (rule, value,
    # member, offset) guard keeps occurrence counts honest.
    aggregated: dict[tuple[str, str], SecretHit] = {}
    seen_occurrences: set[tuple[str, str, str, int]] = set()
    for m in raw:
        if m.confidence < min_confidence:
            continue
        occurrence_key = (m.rule_id, m.value, m.member, m.byte_offset)
        if occurrence_key in seen_occurrences:
            continue
        seen_occurrences.add(occurrence_key)
        key = (m.rule_id, m.value)
        hit = aggregated.get(key)
        if hit is None:
            hit = SecretHit(
                rule_id=m.rule_id,
                provider=_provider_of(m.rule_id),
                severity=m.severity,
                confidence=m.confidence,
                value=m.value,
                value_masked=mask_value(m.value, m.rule_id),
                matched_pattern=m.matched_pattern,
                files=[],
                occurrences=0,
            )
            aggregated[key] = hit
        if m.member not in hit.files:
            hit.files.append(m.member)
        hit.occurrences += 1

    hits = sorted(aggregated.values(), key=lambda h: (-h.confidence, h.rule_id, h.value))

    blobs = [(s.member, s.blob) for s in walk.scans]
    members = [s.member for s in walk.scans] + walk.skipped_members
    blob_by_member = {s.member: s.blob for s in walk.scans}

    # correlation must run BEFORE severity_counts (it can downgrade severities)
    _correlate_pem_headers(hits, blob_by_member)

    def _holds_private_key(member: str) -> bool:
        blob = blob_by_member.get(member)
        return blob is not None and "PRIVATE KEY" in blob.text

    severity_counts: dict[str, int] = {}
    for h in hits:
        severity_counts[h.severity] = severity_counts.get(h.severity, 0) + 1

    stats = ScanStats(
        members_total=walk.members_total,
        members_scanned=walk.members_scanned,
        members_skipped=walk.members_skipped,
        bytes_scanned=walk.bytes_scanned,
        ascii_strings=walk.ascii_strings,
        utf16_strings=walk.utf16_strings,
        rules_applied=len(rules),
        duration_seconds=round(time.monotonic() - started, 2),
    )

    return SecretHuntReport(
        apk_path=str(apk),
        apk_sha256=sha,
        apk_size_bytes=apk.stat().st_size,
        scan_time_utc=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        tool_version=TOOL_VERSION,
        stats=stats,
        severity_counts=severity_counts,
        hits=hits,
        endpoints=inventory_endpoints(blobs),
        sensitive_files=[SensitiveFileFlag(member=m, reason=r.strip())
                         for m, r in sensitive_file_flags(members, _holds_private_key)],
        notes=list(_NOTES),
    )
