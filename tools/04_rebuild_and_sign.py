#!/usr/bin/env python3
"""04_rebuild_and_sign.py — إعادة تجميع وتوقيع الـ APK (الخطوة 4).

apktool build → zipalign → apksigner sign (بمفتاح debug — يُنشأ تلقائيًا).

الاستخدام:
    python tools/04_rebuild_and_sign.py [--dir work/mento/mento_decoded] \
        -o builds/mento/Mento_test_signed.apk
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIR = ROOT / "work" / "mento" / "mento_decoded"
DEFAULT_OUT = ROOT / "builds" / "mento" / "Mento_test_signed.apk"
APKTOOL_JAR = ROOT / "work" / "apktool.jar"
SDK = Path(os.environ.get("ANDROID_HOME", r"C:\Users\Mosta\AppData\Local\Android\Sdk"))
KEYSTORE = Path.home() / ".android" / "debug.keystore"


def find_build_tools() -> Path:
    bt_dir = SDK / "build-tools"
    if not bt_dir.is_dir():
        print(f"[!] لم أجد build-tools في {bt_dir} — اضبط ANDROID_HOME")
        sys.exit(2)
    versions = sorted((d.name for d in bt_dir.iterdir() if d.is_dir()), reverse=True)
    for v in versions:
        if (bt_dir / v / "apksigner.bat").is_file():
            return bt_dir / v
    print("[!] لا يوجد apksigner في أي إصدار build-tools")
    sys.exit(2)


def ensure_keystore() -> Path:
    if KEYSTORE.is_file():
        return KEYSTORE
    print("[*] أنشئ debug keystore جديد ...")
    KEYSTORE.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["keytool", "-genkeypair", "-keystore", str(KEYSTORE),
         "-storepass", "android", "-keypass", "android",
         "-alias", "androiddebugkey",
         "-dname", "CN=Android Debug,O=Android,C=US",
         "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000"],
        check=True, capture_output=True,
    )
    print(f"[+] keystore في {KEYSTORE}")
    return KEYSTORE


def run(cmd: list[str], **kw) -> None:
    print("[*]", " ".join(cmd[:4]), "...")
    subprocess.run(cmd, check=True, **kw)


def main() -> int:
    ap = argparse.ArgumentParser(description="تجميع وتوقيع الـ APK المعدل")
    ap.add_argument("--dir", default=str(DEFAULT_DIR), help="مجلد المفكوك المعدل")
    ap.add_argument("-o", "--out", default=str(DEFAULT_OUT), help="الـ APK الموقع الناتج")
    args = ap.parse_args()

    decoded, out = Path(args.dir), Path(args.out)
    if not decoded.is_dir():
        print(f"[!] مجلد المفكوك غير موجود: {decoded}")
        return 2
    if not APKTOOL_JAR.is_file():
        print(f"[!] apktool.jar غير موجود: {APKTOOL_JAR}")
        return 2

    bt = find_build_tools()
    ks = ensure_keystore()
    unsigned = out.with_name(out.stem + "_unsigned.apk")
    aligned = out.with_name(out.stem + "_aligned.apk")
    out.parent.mkdir(parents=True, exist_ok=True)

    run(["java", "-jar", str(APKTOOL_JAR), "b", str(decoded), "-o", str(unsigned)])
    run([str(bt / "zipalign.exe"), "-f", "-p", "4", str(unsigned), str(aligned)])
    run([str(bt / "apksigner.bat"), "sign",
         "--ks", str(ks), "--ks-pass", "pass:android", "--key-pass", "pass:android",
         "--out", str(out), str(aligned)])
    run([str(bt / "apksigner.bat"), "verify", "--print-certs", str(out)],
        capture_output=True, text=True)

    # إظهار بصمة SHA-1 (هي ما يظهر لاحقًا كـ X-Android-Cert في الترافيك)
    verify = subprocess.run(
        [str(bt / "apksigner.bat"), "verify", "--print-certs", str(out)],
        capture_output=True, text=True)
    for line in verify.stdout.splitlines():
        if "SHA-1" in line:
            print("[+]", line.strip())

    unsigned.unlink(missing_ok=True)
    aligned.unlink(missing_ok=True)
    print(f"[+] النسخة الموقعة: {out}")
    print()
    print("تثبيت على جهاز متصل:  adb install -r", out.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
