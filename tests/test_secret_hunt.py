"""tests/test_secret_hunt.py — المرحلة الجديدة: صيد المفاتيح ونقاط الاتصال.

Covers: the expanded rules still load through the platform's shared rule
engine, the UTF-16LE extractor addition, whole-APK member scanning (dex,
assets, AXML/resources, .so), secret dedup/aggregation, endpoint inventory
with flags, sensitive-file flagging, placeholder suppression, and the
masking guarantee (full values in JSON only, masked in markdown/console).
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest

RULES = Path(__file__).resolve().parent.parent / "rules"

from secret_hunt.hunt import hunt_apk
from secret_hunt.masking import mask_value
from secret_hunt.apk_scan import sensitive_file_flags
from secret_hunt.matcher import Blob, load_all_rules
from secret_hunt.report import write_json_report, write_markdown_summary
from strings_scanner.extractor import extract_strings_utf16le
from strings_scanner.rule_engine import match_strings_against_rules
from secrets_scanner.scanner import load_secrets_rules, scan as scan_secrets

# Format-valid but FAKE credentials (owner-approved fixtures — not real secrets).
FAKE_AWS_KEY = "AKIAABCDEFGHIJKLMNOP"
FAKE_GOOGLE_KEY = "AIza" + "A" * 35
FAKE_SLACK_TOKEN = "xoxb-" + "123456789012" + "-ABCDEFGHIJKLMNOPQRST"
FAKE_JWT = ("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
FAKE_BASIC_AUTH_URL = "https://admin:Sup3rS3cret@backend.internal-mento.net/v2/"
FAKE_MONGO_URL = "mongodb://svc_user:v3ryS3cretPW@cluster0.abc123.mongodb.net/prod"
FAKE_DISCORD_WEBHOOK = ("https://discord.com/api/webhooks/123456789012345678/"
                        "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789")
FAKE_SENDGRID = "SG.abcdefghijklmnop123.ABCDEFGHIJKLMNOPQRSTUVWXYZ12345678901234"
FAKE_OPENAI = "sk-proj-abcdefghijklmnopqrstuvwxyz123456"
FAKE_KEYSTORE_LINE = "storePassword=MyK3yStorePass1"
KEYSTORE_PW = "MyK3yStorePass1"
FAKE_FIREBASE_DB = "https://tebverse-prod-default-rtdb.europe-west1.firebasedatabase.app"
FAKE_TWILIO_SID = "AC" + "a1b2c3d4e5f60718293a4b5c6d7e8f90"


def _build_apk(tmp_path) -> str:
    """A synthetic APK carrying one secret per surface type the hunt covers."""
    path = tmp_path / "fake_app.apk"
    utf16_payload = ("google_api_key\x00\x01" + FAKE_GOOGLE_KEY).encode("utf-16-le")
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("AndroidManifest.xml", b"\x03\x00binary-ish\x00" + "manifest".encode("utf-16-le"))
        z.writestr("classes.dex", (
            f'Lkotlin/jvm/internal; noise padding\n'
            f'api_base=https://api.fakeapp-core.net/v1/\n'
            f'{FAKE_AWS_KEY}\n'
            f'{"secret_key = " + chr(34) + "SuperMinifiedLiteralToken123" + chr(34)}\n'
        ).encode("ascii"))
        z.writestr("assets/index.android.bundle", (
            f'const FB="{FAKE_FIREBASE_DB}";\n'
            f'const T="{FAKE_SLACK_TOKEN}";\n'
            f'const J="{FAKE_JWT}";\n'
            f'const A="{FAKE_BASIC_AUTH_URL}";\n'
            f'API_KEY="YOUR_API_KEY_HERE";\n'          # placeholder — must NOT be flagged
            f'storePassword={KEYSTORE_PW}\n'
            f'fetch("https://api.mento-proxy.net/v1/users");\n'
            f'ws.connect("wss://socket.fakeapp-live.com/ws");\n'
            f'img("http://cdn.fakeapp-cdn.net/lib.png");\n'
        ).encode("ascii"))
        z.writestr("assets/config/database.txt",
                   (FAKE_MONGO_URL + "\n" + FAKE_DISCORD_WEBHOOK + "\n"
                    + FAKE_TWILIO_SID + "\n" + FAKE_OPENAI + "\n").encode("ascii"))
        z.writestr("assets/google-services.json",
                   b'{"project_info": {"project_id": "fakeapp-prod"}}\n')
        z.writestr("res/values/strings.axml", b"\x02\x00junk" + utf16_payload)
        z.writestr("res/raw/upload_keystore.jks", b"\xde\xad\xbe\xef" * 32)
        z.writestr("lib/arm64-v8a/libapp.so",
                   b"\x7fELF" + b"\x00" * 64 + FAKE_GOOGLE_KEY.encode("ascii")
                   + b"\x00\x01" + FAKE_SENDGRID.encode("ascii") + b"\x00\x02")
        z.writestr("lib/armeabi-v7a/libapp.so",
                   b"\x7fELF" + b"\x00" * 64 + FAKE_GOOGLE_KEY.encode("ascii")
                   + b"\x00\x01" + FAKE_SENDGRID.encode("ascii") + b"\x00\x02")  # identical content
        z.writestr("res/drawable/logo.png", b"\x89PNG fake image bytes")
    return str(path)


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    apk = _build_apk(tmp_path_factory.mktemp("apk"))
    return hunt_apk(apk)


# --- the expanded ruleset loads through the shared platform engine ----------

def test_expanded_secrets_rules_load():
    rules = load_secrets_rules()
    assert len(rules) >= 25  # was 4 before the secret-hunt phase


def test_all_hunt_rules_load_and_validate():
    rules = load_all_rules([str(RULES / "secrets.yaml"), str(RULES / "network.yaml")])
    assert len(rules) >= 30


def test_platform_secrets_scanner_still_works_with_expanded_rules(tmp_path):
    """The pipeline's secrets_scanner shares the expanded YAML — the fake AWS
    key must flow through the ORIGINAL per-string path as Evidence too."""
    fixture = tmp_path / "libapp.so"
    fixture.write_bytes(b"\x00\x01" + FAKE_AWS_KEY.encode() + b"\x00\x02")
    from strings_scanner.extractor import extract_strings
    extraction = extract_strings(str(fixture))
    evidence, suppressed = scan_secrets(
        extraction.strings, "R-test", "A-1", "lib/arm64-v8a/libapp.so")
    assert any("SECRET-001" in e.type for e in evidence)
    assert suppressed == []


# --- UTF-16LE extractor addition --------------------------------------------

def test_utf16le_extractor_finds_binary_xml_strings():
    payload = ("google_api_key\x00\x01" + FAKE_GOOGLE_KEY).encode("utf-16-le")
    res = extract_strings_utf16le(payload)
    values = [s.value for s in res.strings]
    assert "google_api_key" in values
    assert FAKE_GOOGLE_KEY in values
    assert res.encoding_coverage == ["utf-16le"]


def test_ascii_pass_unchanged_by_utf16_addition():
    """Purely additive: UTF-16 bytes must not leak into the ASCII pass."""
    res = extract_strings_utf16le  # touch import
    from strings_scanner.extractor import extract_strings_from_bytes
    payload = "hello_world".encode("utf-16-le") + b"plain_ascii"
    ascii_res = extract_strings_from_bytes(payload)
    assert [s.value for s in ascii_res.strings] == ["plain_ascii"]


# --- whole-APK hunt ----------------------------------------------------------

def test_hunt_finds_secret_on_every_surface(report):
    by_rule = {h.rule_id: h for h in report.hits}
    assert FAKE_AWS_KEY in by_rule["SECRET-001-aws-access-key-id"].value
    assert FAKE_GOOGLE_KEY in by_rule["SECRET-003-google-api-key"].value
    assert FAKE_SLACK_TOKEN in by_rule["SECRET-017-slack-token"].value
    assert FAKE_JWT in by_rule["SECRET-021-embedded-jwt"].value
    assert FAKE_SENDGRID in by_rule["SECRET-015-sendgrid-api-key"].value


def test_hunt_utf16_detection_from_axml(report):
    """The manifest/resources UTF-16LE pool is now scanned — the Firebase
    wiring names inside AXML must surface even though they are not ASCII."""
    hit = next(h for h in report.hits if h.rule_id == "SECRET-010-firebase-config-metadata")
    assert any("res/" in f for f in hit.files)
    # the AIza value living in the same UTF-16 pool must be found too
    google = next(h for h in report.hits if h.rule_id == "SECRET-003-google-api-key")
    assert any("res/" in f for f in google.files)


def test_identical_members_deduped_but_both_attributed(report):
    google = next(h for h in report.hits if h.rule_id == "SECRET-003-google-api-key")
    so_files = [f for f in google.files if f.startswith("lib/")]
    assert len(so_files) == 2  # arm64 + armeabi copies share one scan, both listed


def test_placeholder_values_suppressed(report):
    assert not any("YOUR_API_KEY_HERE" in h.value for h in report.hits)


def test_connection_string_and_basic_auth_detected(report):
    def hit_with(rule_prefix: str, needle: str):
        return next(h for h in report.hits
                    if h.rule_id.startswith(rule_prefix) and needle in h.value)
    assert hit_with("SECRET-023", FAKE_MONGO_URL)
    assert hit_with("SECRET-022", FAKE_BASIC_AUTH_URL)
    assert hit_with("SECRET-027", FAKE_DISCORD_WEBHOOK)
    assert hit_with("SECRET-014", FAKE_TWILIO_SID)
    assert hit_with("SECRET-019", FAKE_OPENAI)
    # both credentialed lines are distinct (rule, value) hits under SECRET-022
    secret_022_values = [h.value for h in report.hits
                         if h.rule_id.startswith("SECRET-022")]
    assert len(secret_022_values) >= 2


def test_keystore_password_detected(report):
    assert any(h.rule_id == "SECRET-028-keystore-password-assignment"
               and "MyK3yStorePass1" in h.value for h in report.hits)


def test_sensitive_file_flags(report):
    flagged = {sf.member for sf in report.sensitive_files}
    assert "res/raw/upload_keystore.jks" in flagged
    assert "assets/google-services.json" in flagged


def test_pem_header_lookup_table_downgraded(tmp_path):
    """Real-run lesson (MIDEO v18): libmpv.so ships openssl's PEM error-string
    table and tika ships MIME definitions — bare "-----BEGIN ... KEY-----"
    strings with no key body. A structurally complete block (BEGIN + ≥2
    base64 body lines + END) keeps CRITICAL; header-only degrades to MEDIUM."""
    from secret_hunt.hunt import _member_has_real_pem_block
    assert _member_has_real_pem_block(
        "-----BEGIN PRIVATE KEY-----\n" + "A" * 60 + "\n" + "B" * 60
        + "\n-----END PRIVATE KEY-----\n")
    assert not _member_has_real_pem_block(
        "DEK-Info: AES-192-CBC,\n-----BEGIN EC PRIVATE KEY-----\npkcs12.c\n")
    assert not _member_has_real_pem_block(
        '<match value="-----BEGIN RSA PRIVATE KEY-----" type="string"/>\n'
        '<match value="-----END RSA PRIVATE KEY-----" type="string"/>\n')
    assert not _member_has_real_pem_block(
        "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n")  # Java constant pair

    real = ("-----BEGIN RSA PRIVATE KEY-----\n" + "A" * 60 + "\n" + "B" * 60
            + "\n-----END RSA PRIVATE KEY-----\n")
    apk = tmp_path / "pem.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("lib/arm64-v8a/libplayer.so",
                   b"DEK-Info: AES-192-CBC,\n-----BEGIN EC PRIVATE KEY-----\npkcs12.c\n")
        z.writestr("assets/real_key.pem", real.encode())
    rep = hunt_apk(str(apk))
    pem_rsa = next(h for h in rep.hits
                   if h.rule_id == "SECRET-002-private-key-header" and "RSA" in h.value)
    assert pem_rsa.severity == "CRITICAL"  # its member has a complete block
    pem_ec = next(h for h in rep.hits
                  if h.rule_id == "SECRET-002-private-key-header" and "EC" in h.value)
    assert pem_ec.severity == "MEDIUM"     # header-only in libplayer.so
    assert "pem-header-only" in (pem_ec.quality or "")
    # and the header-only variant alone is downgraded
    apk2 = tmp_path / "pem2.apk"
    with zipfile.ZipFile(apk2, "w") as z:
        z.writestr("lib/arm64-v8a/libplayer.so",
                   b"DEK-Info: AES-192-CBC,\n-----BEGIN EC PRIVATE KEY-----\npkcs12.c\n")
    rep2 = hunt_apk(str(apk2))
    pem2 = next(h for h in rep2.hits if h.rule_id == "SECRET-002-private-key-header")
    assert pem2.severity == "MEDIUM"
    assert "pem-header-only" in (pem2.quality or "")


def test_sensitive_file_flag_helper():
    flags = dict(sensitive_file_flags(["a/app.jks", "b/.env.production", "c/key.pem"]))
    assert "a/app.jks" in flags
    assert "b/.env.production" in flags
    assert "c/key.pem" in flags


def test_pem_files_flagged_by_content_not_extension_alone():
    """Real-run lesson (Sabora TV v63): Flutter apps ship certifi-style CA
    bundles as assets/cert/*.pem — public trust anchors. Extension alone
    must not claim 'private key'; the content decides."""
    def checker(member: str) -> bool:
        return member.endswith("private.pem")  # fake content discriminator
    flags = dict(sensitive_file_flags(
        ["assets/cert/GTS_Root_R1.pem", "assets/real/private.pem"], checker))
    assert "assets/cert/GTS_Root_R1.pem" not in flags
    assert "assets/real/private.pem" in flags
    # without a checker the flag stays, phrased as a verify request
    flags_nc = dict(sensitive_file_flags(["assets/cert/GTS_Root_R1.pem"]))
    assert "verify" in flags_nc["assets/cert/GTS_Root_R1.pem"]


def test_ip_inventory_filters_dotted_version_noise():
    """Real-run lesson (Mento v23): bare 4-octet version constants in dex
    metadata ("0.4.13.0", "1.3.2.3") match any IPv4 regex. The inventory
    filters them contextually — the rules-file variant of this scan was
    removed for producing ~80 false findings per app (rules/network.yaml)."""
    from secret_hunt.endpoints import _ip_is_version_noise, _IP_RE
    assert _ip_is_version_noise("0.4.13.0")        # public IPs never start with 0
    assert _ip_is_version_noise("1.3.2.3")         # every octet single-digit
    assert not _ip_is_version_noise("35.204.12.34")
    assert _IP_RE.search("connect to 35.204.12.34 now")
    assert not _IP_RE.search("chain 1.2.3.4.5 kept out")     # not 4 clean segments
    assert not _IP_RE.search("chain 1.22.3.4.5.6 kept out")  # dotted chain context
    assert _IP_RE.search("at 11.2.3.4 ok")  # standalone valid shape still matches


def test_endpoint_inventory_with_flags(report):
    eps = {(e.scheme, e.host): e for e in report.endpoints}
    api = eps[("https", "api.mento-proxy.net")]
    assert "api-hint" in api.flags
    ws = eps[("wss", "socket.fakeapp-live.com")]
    assert ws.kind == "websocket"
    cdn = eps[("http", "cdn.fakeapp-cdn.net")]
    assert "cleartext" in cdn.flags
    assert ("https", "backend.internal-mento.net") in eps


def test_firebase_db_url_hit_and_endpoint(report):
    fb = next(h for h in report.hits if h.rule_id == "SECRET-009-firebase-realtime-db-url")
    # the extracted string is the full code line; the URL must be inside it
    assert FAKE_FIREBASE_DB in fb.value
    assert any(e.host == "tebverse-prod-default-rtdb.europe-west1.firebasedatabase.app"
               for e in report.endpoints)


def test_min_confidence_filter(tmp_path):
    apk = tmp_path / "tiny.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("assets/a.txt", FAKE_AWS_KEY.encode())  # confidence 0.75
    high = hunt_apk(str(apk), min_confidence=0.75)
    assert any(h.rule_id == "SECRET-001-aws-access-key-id" for h in high.hits)
    stricter = hunt_apk(str(apk), min_confidence=0.9)
    assert not any(h.rule_id == "SECRET-001-aws-access-key-id" for h in stricter.hits)


def test_occurrence_count_not_inflated_by_multiple_patterns(tmp_path):
    """A value matched by two positive patterns of the SAME rule counts once."""
    apk = tmp_path / "jwt.apk"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("assets/t.txt", FAKE_JWT.encode())
    rep = hunt_apk(str(apk))
    jwt = next(h for h in rep.hits if h.rule_id == "SECRET-021-embedded-jwt")
    assert jwt.occurrences == 1


def test_bearer_rule_does_not_match_across_lines():
    """Real-run lesson (TebVerse v33): "Bearer\\s+token" swallowed the
    newline and attributed the hit to the bare word "Bearer". The rule now
    uses [ \\t] and the matcher reports the exact span for any multi-line
    match, so the value can never be a truncated artifact."""
    from secret_hunt.matcher import Blob, match_blob
    from strings_scanner.rule_engine import load_rules_from_yaml
    rules = [r for r in load_all_rules([str(RULES / "secrets.yaml")])
             if r.rule_id.startswith("SECRET-029")]
    blob = Blob.build(["Bearer", "tokentokentokentokentoken",
                       "Bearer realtokenvalue1234567890"], [0, 7, 38])
    matches = match_blob(blob, "m.so", rules, {})
    assert len(matches) == 1
    assert "realtokenvalue" in matches[0].value


def test_multi_line_match_reports_full_span():
    """Matcher-level defense: a \\s-class pattern spanning lines reports the
    exact matched text, not just the first line."""
    from secret_hunt.matcher import Blob, match_blob
    from strings_scanner.rule_engine import StringRule
    from core.enums import FindingCategory, Severity
    rule = StringRule(
        rule_id="TEST-X-multiline", category=FindingCategory.SECRETS,
        description="synthetic", positive_patterns=[r"KEY=\s+[A-Za-z0-9]{8,}"],
        confidence=0.5, severity_hint=Severity.MEDIUM)
    blob = Blob.build(["KEY=", "abc1234567890extra"], [0, 5])
    matches = match_blob(blob, "m.so", [rule], {})
    assert len(matches) == 1
    assert "abc1234567890" in matches[0].value  # span includes the second line


# --- output safety: masking ---------------------------------------------------

def test_mask_value_hides_middle():
    m = mask_value(FAKE_SLACK_TOKEN, "SECRET-017-slack-token")
    assert "xoxb-" + "123456789012" + "-ABCDEFGHIJKLMNOPQRST" not in m
    assert m.startswith("xoxb")
    assert "len=" in m


def test_mask_value_urlish_keeps_host_hides_credentials():
    m = mask_value(FAKE_BASIC_AUTH_URL, "SECRET-022-basic-auth-in-url")
    assert "backend.internal-mento.net" in m
    assert "Sup3rS3cret" not in m
    assert "admin" not in m
    m2 = mask_value(FAKE_MONGO_URL, "SECRET-023-db-connection-string-with-credentials")
    assert "cluster0.abc123.mongodb.net" in m2
    assert "v3ryS3cretPW" not in m2


def test_markdown_summary_is_masked(tmp_path, report):
    md_path = write_markdown_summary(report, str(tmp_path / "summary.md"))
    text = open(md_path, encoding="utf-8").read()
    for secret in (FAKE_AWS_KEY, FAKE_SLACK_TOKEN, FAKE_JWT, FAKE_SENDGRID,
                   FAKE_MONGO_URL, FAKE_BASIC_AUTH_URL, "MyK3yStorePass1"):
        assert secret not in text, f"unmasked {secret[:12]}… leaked into markdown"
    assert "قيم مخفية" in text


def test_json_report_carries_full_values_with_warning(tmp_path, report):
    json_path = write_json_report(report, str(tmp_path / "report.json"))
    data = json.loads(open(json_path, encoding="utf-8").read())
    values = [h["value"] for h in data["hits"]]
    assert FAKE_AWS_KEY in values
    assert any("rotate" in n.lower() or "Do not" in n for n in data["notes"])
