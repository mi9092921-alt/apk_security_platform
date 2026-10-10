"""اختبارات أدوات الحملة الجديدة (tools/00_run_campaign, 06, 07, find_licensecheck).

الأدوات تُحمَّل من مساراتها مباشرة (ليست حزمًا) — الاختبارات تغطي المنطق النقي:
الكشف من الـ zip، ترقيع dev-mode، ثوابت التوقيع base64، ومسح dex.
"""
from __future__ import annotations

import base64
import importlib.util
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"


def _load(stem: str):
    spec = importlib.util.spec_from_file_location(stem, TOOLS / f"{stem}.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


campaign = _load("00_run_campaign")
devmode = _load("07_devmode_bypass")
sigwl = _load("06_signature_whitelist")
flc = _load("find_licensecheck")


def _make_apk(tmp_path: Path, name: str, *, flutter: bool, pairip: bool) -> Path:
    apk = tmp_path / name
    dex = b"classes-content\x00"
    if pairip:
        dex += b"com/pairip/licensecheck/LicenseClient\x00"
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("AndroidManifest.xml", b"<manifest/>")
        z.writestr("classes.dex", dex)
        if flutter:
            z.writestr("lib/arm64-v8a/libflutter.so", b"ELF")
            z.writestr("lib/arm64-v8a/libapp.so", b"DART")
    return apk


class TestDetectZip:
    def test_flutter_and_pairip(self, tmp_path):
        det = campaign.detect_zip(_make_apk(tmp_path, "a.apk", flutter=True, pairip=True))
        assert det == {"flutter": True, "pairip": True}

    def test_plain_native_app(self, tmp_path):
        det = campaign.detect_zip(_make_apk(tmp_path, "b.apk", flutter=False, pairip=False))
        assert det == {"flutter": False, "pairip": False}

    def test_flutter_without_pairip(self, tmp_path):
        det = campaign.detect_zip(_make_apk(tmp_path, "c.apk", flutter=True, pairip=False))
        assert det["flutter"] is True and det["pairip"] is False


DEVMODE_SMALI = """\
.method public checkDev()I
    const-string v1, "development_settings_enabled"

    invoke-static {v1}, Landroid/provider/Settings$Global;->getInt(Landroid/content/ContentResolver;Ljava/lang/String;I)I

    move-result v2
    return v2
.end method
"""


class TestDevmodePatcher:
    def test_forces_zero(self):
        new, patched = devmode.patch_smali_text(DEVMODE_SMALI, devmode.DEFAULT_KEYS)
        assert len(patched) == 1
        assert "const/4 v2, 0x0" in new
        assert "move-result v2" not in new

    def test_idempotent(self):
        once, _ = devmode.patch_smali_text(DEVMODE_SMALI, devmode.DEFAULT_KEYS)
        twice, patched2 = devmode.patch_smali_text(once, devmode.DEFAULT_KEYS)
        assert patched2 == []
        assert twice == once

    def test_unrelated_settings_untouched(self):
        smali = DEVMODE_SMALI.replace("development_settings_enabled", "airplane_mode_on")
        _, patched = devmode.patch_smali_text(smali, devmode.DEFAULT_KEYS)
        assert patched == []

    def test_secure_variant_also_patched(self):
        smali = DEVMODE_SMALI.replace("Settings$Global", "Settings$Secure")
        new, patched = devmode.patch_smali_text(smali, devmode.DEFAULT_KEYS)
        assert len(patched) == 1


KNOWN_HEX = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
KNOWN_B64 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="  # SHA-256 لنص فارغ


class TestSignatureWhitelist:
    def test_known_vector(self):
        assert sigwl.sha256_hex_to_b64(KNOWN_HEX) == KNOWN_B64

    def test_candidates_in_signature_class(self):
        smali = (
            ".class public Lj3;\n"
            "invoke-virtual {p0}, Landroid/content/pm/PackageManager;->getPackageInfo\n"
            f'const-string v0, "{KNOWN_B64}"\n'
        )
        assert sigwl.find_candidates(smali) == [KNOWN_B64]

    def test_short_b64_ignored(self):
        # بصمة SHA-1 بصيغة base64 (28 حرفًا) ليست مرشحة — الأداة للـ SHA-256 فقط
        smali = (
            "getPackageInfo\n"
            'const-string v0, "abcdefghijkmnopqrstuvwx234567ABCDEFGH"\n'
        )
        assert sigwl.find_candidates(smali) == []

    def test_patch_replaces_foreign_keeps_ours(self):
        foreign = "A" * 43 + "="
        new, changed = sigwl.patch_file_text(f'const-string v0, "{foreign}"\n', KNOWN_B64)
        assert changed == [foreign]
        assert KNOWN_B64 in new

    def test_patch_idempotent(self):
        new, changed = sigwl.patch_file_text(f'const-string v0, "{KNOWN_B64}"\n', KNOWN_B64)
        assert changed == []
        assert new == f'const-string v0, "{KNOWN_B64}"\n'


class TestFindLicensecheck:
    def test_pairip_detection(self, capsys):
        flc.scan_dex("classes.dex", b"\x00Lcom/pairip/licensecheck/LicenseClient\x00")
        out = capsys.readouterr().out
        assert "pairip_classes" in out
        assert "LicenseClient" in out

    def test_clean_dex_silent(self, capsys):
        flc.scan_dex("classes.dex", b"\x00Lcom/example/plain/Activity\x00")
        assert capsys.readouterr().out == ""
