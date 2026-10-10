"""secret_hunt.endpoints — server-endpoint inventory.

Dedicated URL/IP extraction (not rule files): the phase's deliverable is a
clean inventory of WHERE the app connects — hosts, schemes, occurrence
counts, files — with classification flags, not a pile of per-string
findings.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from secret_hunt.models import EndpointHit
from secret_hunt.matcher import Blob
from secret_hunt.masking import mask_url_credentials

# Trailing punctuation that a URL regex legitimately swallows in text context
# (markdown/code/JSON) but is not part of the URL.
_TRAILING = ".,;:)]}'\""

_URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s\"'<>\\]{3,}")
# Clean boundaries on both sides: "1.2.3.4" must not match inside
# "1.2.3.4.5" or "11.2.3.4" — without the lookarounds dotted version chains
# decompose into fake IPs.
_IP_RE = re.compile(
    r"(?<![\d.])((?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.)"
    r"{3}(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?![\d.])"
)

_PRIVATE_RE = re.compile(
    r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|0\.|22[4-9]\.|23[0-9]\.)"
)

# Hosts that indicate a managed/API backend rather than a CDN or docs site.
_API_HINT_HOST_RE = re.compile(
    r"(^|\.)((api[0-9-]*|graphql|ws|socket|gateway|backend|server)\.|"
    r"firebaseio\.com$|firebasedatabase\.app$|firebaseapp\.com$|cloudfunctions\.net$|"
    r"appspot\.com$|execute-api\.[a-z0-9-]+\.amazonaws\.com$|amazonaws\.com$|"
    r"supabase\.co$|appwrite\.(io|cloud)$|azurewebsites\.net$|azure-api\.net$|"
    r"herokuapp\.com$|onrender\.com$|netlify\.app$|vercel\.app$|fly\.dev$|"
    r"railway\.(app|io)$|amplifyapp\.com$|mongodbatlas\.com$)"
)


def _ip_is_version_noise(ip: str) -> bool:
    """Contextual filters for dotted-quad candidates. Dex metadata is full of
    dotted version constants ("2.16.1.1", "0.4.13.0") that no per-string rule
    can separate from real IPs — here we can: public IPs in shipped code are
    lone literals, and never start with 0 nor have every octet single-digit.
    (Real-run lesson: the rules-file version of this scan produced ~80 false
    findings per app — see rules/network.yaml note.)"""
    octets = [int(o) for o in ip.split(".")]
    if octets[0] == 0:
        return True
    if all(o < 10 for o in octets):
        return True
    return False


def _clean_url(raw: str) -> str:
    return raw.rstrip(_TRAILING)


def _safe_port(parsed) -> int | None:
    # urlparse raises ValueError for non-numeric "ports" (e.g. a
    # "host:word" pattern inside prose) — that's just not a usable endpoint.
    try:
        return parsed.port
    except ValueError:
        return None


def inventory_endpoints(blobs: list[tuple[str, Blob]]) -> list[EndpointHit]:
    """blobs: list of (member_name, Blob). Returns deduped endpoint inventory."""
    agg: dict[tuple[str, str, int | None], EndpointHit] = {}

    def record(kind: str, scheme: str, host: str, port: int | None,
               sample: str, member: str) -> None:
        key = (kind, f"{scheme}://{host}", port)
        hit = agg.get(key)
        if hit is None:
            hit = EndpointHit(kind=kind, scheme=scheme, host=host, port=port,
                              sample=mask_url_credentials(sample), files=[],
                              occurrences=0)
            hit.flags = _flags_for(scheme, host)
            agg[key] = hit
        hit.occurrences += 1
        if member not in hit.files:
            hit.files.append(member)

    for member, blob in blobs:
        for m in _URL_RE.finditer(blob.text):
            url = _clean_url(m.group(0))
            try:
                parsed = urlparse(url)
            except ValueError:
                continue
            host = parsed.hostname
            if not host or "." not in host and host != "localhost":
                continue
            record("websocket" if parsed.scheme in ("ws", "wss") else "url",
                   parsed.scheme, host.lower(), _safe_port(parsed), url, member)

        for m in _IP_RE.finditer(blob.text):
            ip = m.group(0)
            if _ip_is_version_noise(ip):
                continue
            record("ip", "raw-ip", ip, None, ip, member)

    return sorted(agg.values(), key=lambda h: (-h.occurrences, h.host))


def _flags_for(scheme: str, host: str) -> list[str]:
    flags: list[str] = []
    if scheme in ("http", "ws"):
        flags.append("cleartext")
    if host == "localhost" or host.endswith(".localhost"):
        flags.append("localhost")
    elif re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", host) and _PRIVATE_RE.match(host):
        flags.append("private-ip")
    if _API_HINT_HOST_RE.search(host):
        flags.append("api-hint")
    return flags
