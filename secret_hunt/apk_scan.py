"""secret_hunt.apk_scan — per-member string extraction across the whole APK.

Unlike the platform pipeline (which feeds only native libraries into the
string scanners — correct for its ELF-centric scope), the secret hunt reads
EVERY zip member that can carry a secret: classes*.dex, assets/ (JS bundles,
JSON configs, .env), res/ (binary AXML), resources.arsc (UTF-16LE pool) and
lib/*.so (Flutter Dart strings). Images/fonts/signatures are skipped.
"""

from __future__ import annotations

import hashlib
import zipfile
from dataclasses import dataclass, field

from strings_scanner.extractor import (
    DEFAULT_MAX_STRINGS,
    extract_strings_from_bytes,
    extract_strings_utf16le,
)
from secret_hunt.matcher import Blob

SKIP_SUFFIXES = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".tiff",
    ".ttf", ".otf", ".woff", ".woff2", ".eot",
    ".sf", ".rsa", ".dsa", ".idat",  # META-INF signatures
    ".mp3", ".mp4", ".m4a", ".aac", ".ogg", ".wav", ".webm", ".3gp", ".mkv",
    ".zip", ".jar", ".ap_",
)
SKIP_PREFIXES = ("META-INF/",)
SKIP_NAMES = {"classes.dex"}  # never skipped — listed here only to document intent

MAX_MEMBER_BYTES = 400 * 1024 * 1024  # sanity cap; real APK members are far smaller


@dataclass
class MemberScan:
    member: str
    blob: Blob
    ascii_count: int
    utf16_count: int
    bytes_scanned: int


@dataclass
class ApkWalkResult:
    members_total: int = 0
    members_scanned: int = 0
    members_skipped: int = 0
    bytes_scanned: int = 0
    ascii_strings: int = 0
    utf16_strings: int = 0
    scans: list[MemberScan] = field(default_factory=list)
    skipped_members: list[str] = field(default_factory=list)


def _should_skip(name: str, size: int) -> str | None:
    lowered = name.lower()
    if lowered.startswith(SKIP_PREFIXES):
        return "signature/meta"
    if lowered.endswith(SKIP_SUFFIXES):
        return "binary asset"
    if size > MAX_MEMBER_BYTES:
        return "over size cap"
    return None


def walk_apk(apk_path: str, max_strings_per_member: int = DEFAULT_MAX_STRINGS) -> ApkWalkResult:
    result = ApkWalkResult()
    seen_content: dict[str, MemberScan] = {}  # sha256(member bytes) → reusable scan
    with zipfile.ZipFile(apk_path) as z:
        infos = z.infolist()
        result.members_total = len(infos)
        for info in infos:
            if info.is_dir():
                result.members_skipped += 1
                continue
            skip_reason = _should_skip(info.filename, info.file_size)
            if skip_reason:
                result.members_skipped += 1
                result.skipped_members.append(f"{info.filename} ({skip_reason})")
                continue

            data = z.read(info)

            # Byte-identical members (the same libapp.so shipped per-ABI, or a
            # resource duplicated across splits) yield identical strings —
            # share one Blob instead of re-extracting/matching 4×.
            content_sha = hashlib.sha256(data).hexdigest()
            prior = seen_content.get(content_sha)
            if prior is not None:
                result.members_scanned += 1
                result.bytes_scanned += len(data)
                result.ascii_strings += prior.ascii_count
                result.utf16_strings += prior.utf16_count
                result.scans.append(MemberScan(
                    member=info.filename, blob=prior.blob,
                    ascii_count=prior.ascii_count, utf16_count=prior.utf16_count,
                    bytes_scanned=len(data),
                ))
                continue

            ascii_res = extract_strings_from_bytes(data, max_strings=max_strings_per_member)
            utf16_res = extract_strings_utf16le(data, max_strings=max_strings_per_member)

            values = [s.value for s in ascii_res.strings] + [s.value for s in utf16_res.strings]
            offsets = [s.offset for s in ascii_res.strings] + [s.offset for s in utf16_res.strings]
            blob = Blob.build(values, offsets)

            result.members_scanned += 1
            result.bytes_scanned += len(data)
            result.ascii_strings += len(ascii_res.strings)
            result.utf16_strings += len(utf16_res.strings)
            scan = MemberScan(
                member=info.filename, blob=blob,
                ascii_count=len(ascii_res.strings), utf16_count=len(utf16_res.strings),
                bytes_scanned=len(data),
            )
            result.scans.append(scan)
            seen_content[content_sha] = scan
    return result


def sensitive_file_flags(members: list[str], content_checker=None) -> list[tuple[str, str]]:
    """Names/paths in the APK that are themselves sensitive artifacts.

    content_checker(member) → bool lets the caller inspect member content
    (real-run lesson, Sabora TV v63: Flutter apps ship certifi-style CA
    bundles as assets/cert/*.pem — public trust anchors, not private keys —
    so .pem/.key flags are only raised when the content actually holds a
    PRIVATE KEY block; without a checker they are raised as 'verify'.)"""
    flags: list[tuple[str, str]] = []
    for name in members:
        lowered = name.lower()
        if lowered.endswith((".jks", ".bks", ".keystore", ".p12", ".pfx")):
            flags.append((name, "Signing keystore shipped inside the APK"))
        elif lowered.endswith((".pem", ".key")):
            if content_checker is not None:
                if content_checker(name):
                    flags.append((name, "Private-key material shipped inside the APK"))
            else:
                flags.append((name, "Key/certificate material shipped inside the APK — "
                                    "verify it is a public CA bundle, not a private key"))
        elif lowered.endswith(".env") or "/.env" in lowered or lowered == ".env":
            flags.append((name, ".env-style configuration file shipped inside the APK"))
        elif lowered.endswith("google-services.json") or lowered.endswith("googleservice-info.plist"):
            flags.append((name, "Firebase/Google-services configuration shipped as a loose asset"))
        elif lowered.endswith((".sqlite", ".db")) and any(
            k in lowered for k in ("user", "session", "token", "cred", "secret", "auth")
        ):
            flags.append((name, "Database file with auth-related name shipped inside the APK"))
    return flags
