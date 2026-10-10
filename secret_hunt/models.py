"""secret_hunt.models — report schema for the secret-hunt phase."""

from __future__ import annotations

from pydantic import BaseModel, Field


class SecretHit(BaseModel):
    """One distinct (rule, value) pair found somewhere in the APK."""
    rule_id: str
    provider: str
    severity: str
    confidence: float
    value: str                      # FULL value — local JSON only, never masked output
    value_masked: str
    matched_pattern: str
    quality: str | None = None     # e.g. PEM header-only downgrade rationale
    files: list[str]                # APK members where this value occurs
    occurrences: int = 1


class EndpointHit(BaseModel):
    """One distinct server endpoint observed in the APK."""
    kind: str                       # "url" | "websocket" | "ip"
    scheme: str                     # https / http / ws / wss / raw-ip
    host: str
    port: int | None = None
    sample: str                     # one observed full URL (URLs are not secrets)
    occurrences: int = 1
    files: list[str]
    flags: list[str] = Field(default_factory=list)  # cleartext / api-hint / localhost / private-ip


class SensitiveFileFlag(BaseModel):
    member: str
    reason: str


class ScanStats(BaseModel):
    members_total: int
    members_scanned: int
    members_skipped: int
    bytes_scanned: int
    ascii_strings: int
    utf16_strings: int
    rules_applied: int
    duration_seconds: float


class SecretHuntReport(BaseModel):
    apk_path: str
    apk_sha256: str
    apk_size_bytes: int
    scan_time_utc: str
    tool_version: str
    stats: ScanStats
    severity_counts: dict[str, int]
    hits: list[SecretHit]
    endpoints: list[EndpointHit]
    sensitive_files: list[SensitiveFileFlag]
    notes: list[str] = Field(default_factory=list)
