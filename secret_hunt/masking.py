"""secret_hunt.masking — masked display for secret values.

The full value stays in the local JSON report only. Everything user-facing
(console, markdown summary) goes through mask_value() so a report can be
screenshotted or shared without leaking the credential it exists to flag.
"""

from __future__ import annotations

# Rules whose matched VALUE is a URL-ish string where the credential lives in
# the userinfo segment — masking the whole value would also hide the (useful,
# non-secret) host, so we mask just the credentials part.
_URLISH_RULES = ("SECRET-022", "SECRET-023", "SECRET-027")  # basic-auth-url, db-conn, discord-webhook


def mask_value(value: str, rule_id: str = "") -> str:
    if not value:
        return ""
    if any(rule_id.startswith(p) for p in _URLISH_RULES):
        return _mask_url_credentials(value)
    if len(value) <= 10:
        return "****(len=%d)" % len(value)
    keep = 4 if len(value) > 16 else 3
    return f"{value[:keep]}…{value[-keep:]}(len={len(value)})"


def mask_url_credentials(value: str) -> str:
    """Public: scrub user:password@ out of a URL while keeping the host —
    used for endpoint-inventory samples so no display surface carries
    embedded credentials."""
    return _mask_url_credentials(value)


def _mask_url_credentials(value: str) -> str:
    # scheme://user:pass@host → scheme://***:***@host  (host stays visible)
    sep = "://"
    i = value.find(sep)
    if i == -1:
        return mask_value(value)
    rest = value[i + len(sep):]
    at = rest.rfind("@")
    if at == -1:
        return value[:8] + "…(len=%d)" % len(value)
    userinfo = rest[:at]
    if ":" in userinfo:
        user, _, pw = userinfo.partition(":")
        masked_user = (user[:2] + "***") if len(user) > 2 else "***"
        return f"{value[:i + len(sep)]}{masked_user}:***@{rest[at + 1:]}"
    return f"{value[:i + len(sep)]}***@{rest[at + 1:]}"
