#!/usr/bin/env python3
"""02_disable_licensecheck.py — تعطيل فحص ترخيص PAIRIP (الخطوة 2).

يحذف نداء LicenseClient->checkLicense من غلاف Application الذي حقنه PAIRIP،
بما يطابق ما وثّقناه في docs/reports/01_mento_licensecheck_disable.md (سطر واحد).

الاستخدام:
    python tools/02_disable_licensecheck.py [--dir work/mento/mento_decoded]
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIR = ROOT / "work" / "mento" / "mento_decoded"

CHECK_LICENSE_RE = re.compile(
    r"^\s*invoke-static \{[^}]*\}, "
    r"Lcom/pairip/licensecheck/LicenseClient;->checkLicense\(Landroid/content/Context;\)V\s*$"
)


def find_wrapper_app(decoded: Path) -> Path | None:
    """يبحث عن غلاف pairip Application في كل مجلدات smali."""
    for smali_dir in sorted(decoded.glob("smali*")):
        candidate = smali_dir / "com" / "pairip" / "application" / "Application.smali"
        if candidate.is_file():
            return candidate
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description="تعطيل PAIRIP LicenseCheck")
    ap.add_argument("--dir", default=str(DEFAULT_DIR), help="مجلد المفكوك")
    args = ap.parse_args()

    decoded = Path(args.dir)
    if not decoded.is_dir():
        print(f"[!] مجلد المفكوك غير موجود: {decoded} — شغّل 01_decode_apk.py أولًا")
        return 2

    wrapper = find_wrapper_app(decoded)
    if wrapper is None:
        print("[*] لا يوجد غلاف com.pairip.application.Application — "
              "على الأرجح هذا البناء لا يحتوي PAIRIP. لا شيء لعمله.")
        return 0

    lines = wrapper.read_text(encoding="utf-8").splitlines(keepends=True)
    if not any(CHECK_LICENSE_RE.search(l) for l in lines):
        print("[+] الفحص معطل مسبقًا — لا يوجد نداء checkLicense. لا تغييرات.")
        return 0

    new_lines = [l for l in lines if not CHECK_LICENSE_RE.search(l)]
    wrapper.write_text("".join(new_lines), encoding="utf-8")
    print(f"[+] حُذف نداء checkLicense من {wrapper.relative_to(decoded)}")
    print("[+] LicenseCheck معطل الآن — التطبيق لن يتحقق من التثبيت عبر Play")

    # تحقق نهائي
    remaining = wrapper.read_text(encoding="utf-8")
    if "checkLicense" in remaining:
        print("[!] تحذير: ما زالت إشارات checkLicense موجودة — راجع يدويًا")
        return 1
    print()
    print("الخطوة التالية:")
    print("  python tools/03_setup_traffic_interception.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
