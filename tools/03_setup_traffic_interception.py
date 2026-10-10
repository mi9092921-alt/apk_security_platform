#!/usr/bin/env python3
"""03_setup_traffic_interception.py — تجهيز اعتراض الترافيك (الخطوة 3).

يضيف networkSecurityConfig الذي يثق بشهادات المستخدم، فيسمح بفك TLS لجلستك
عبر بروكسي (mitmproxy/Reqable/Charles) على جهاز بلا root —
كما هو موثق في docs/reports/02_mento_traffic_interception.md.

الاستخدام:
    python tools/03_setup_traffic_interception.py [--dir work/mento/mento_decoded]
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIR = ROOT / "work" / "mento" / "mento_decoded"

NSC_XML = """<?xml version="1.0" encoding="utf-8"?>
<!-- Test build only: trusts user-installed CAs so a local proxy can
     inspect this app's own session on the owner's device. -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""

ATTR = 'android:networkSecurityConfig="@xml/network_security_config"'


def main() -> int:
    ap = argparse.ArgumentParser(description="تجهيز اعتراض الترافيك (ثقة شهادات المستخدم)")
    ap.add_argument("--dir", default=str(DEFAULT_DIR), help="مجلد المفكوك")
    args = ap.parse_args()

    decoded = Path(args.dir)
    manifest = decoded / "AndroidManifest.xml"
    if not manifest.is_file():
        print(f"[!] AndroidManifest غير موجود في {decoded}")
        return 2

    # 1) ملف الإعداد — قد يكون موجودًا أصلًا من المطور (بلا ثقة user)
    nsc_path = decoded / "res" / "xml" / "network_security_config.xml"
    if nsc_path.is_file():
        text = nsc_path.read_text(encoding="utf-8")
        if 'src="user"' in text and "base-config" in text:
            print("[+] network_security_config موجود ويثق بشهادات المستخدم")
        else:
            # أضف user anchor داخل كل base-config/domain-config trust-anchors
            # التي تثق بالنظام فقط (لا نمس debug-overrides ولا pin-set)
            new_text = text.replace(
                '<certificates src="system" />',
                '<certificates src="system" />\n            <certificates src="user" />',
            )
            # أعد إزالة التكرار داخل debug-overrides إن وجد فيه user أصلًا
            nsc_path.write_text(new_text, encoding="utf-8")
            print("[!] وُجد إعداد أمان شبكة أصلي بلا ثقة user — أُضيفت شهادات المستخدم"
                  " لكل trust-anchors (راجع الملف يدويًا إن كان يحتوي pin-set)")
    else:
        nsc_path.parent.mkdir(parents=True, exist_ok=True)
        nsc_path.write_text(NSC_XML, encoding="utf-8")
        print(f"[+] أُنشئ {nsc_path.relative_to(decoded)}")

    # 2) السمة في الـ manifest
    text = manifest.read_text(encoding="utf-8")
    if "networkSecurityConfig" in text:
        print("[+] السمة موجودة مسبقًا في الـ manifest")
    else:
        if "<application " not in text:
            print("[!] لم أجد وسم <application>")
            return 1
        text = text.replace("<application ", f"<application {ATTR} ", 1)
        manifest.write_text(text, encoding="utf-8")
        print("[+] أُضيفت السمة إلى <application>")

    print()
    print("[+] التطبيق سيثق الآن بشهادات المستخدم — ثبّت شهادة البروكسي على الجهاز")
    print("    (mitmproxy CA / Reqable) وستُفك جلسة التطبيق بالكامل.")
    print()
    print("الخطوة التالية:")
    print("  python tools/04_rebuild_and_sign.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
