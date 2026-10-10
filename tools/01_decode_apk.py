#!/usr/bin/env python3
"""01_decode_apk.py — فك الـ APK عبر apktool (الخطوة 1 من خط أنابيب الاختبار).

الاستخدام:
    python tools/01_decode_apk.py [APK_PATH] [--out DIR]

افتراضيًا: يفك my_app/Mento_v23.apk إلى work/mento/mento_decoded
يتخطى apktool.jar تلقائيًا إن لم يكن موجودًا (ينزّله من GitHub).
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_APK = ROOT / "my_app" / "Mento_v23.apk"
DEFAULT_OUT = ROOT / "work" / "mento" / "mento_decoded"
APKTOOL_JAR = ROOT / "work" / "apktool.jar"
APKTOOL_URL = "https://github.com/iBotPeaches/Apktool/releases/download/v2.11.1/apktool_2.11.1.jar"


def ensure_apktool() -> Path:
    if APKTOOL_JAR.is_file():
        return APKTOOL_JAR
    print(f"[*] apktool.jar غير موجود — جاري التنزيل من {APKTOOL_URL}")
    APKTOOL_JAR.parent.mkdir(parents=True, exist_ok=True)
    urllib.request.urlretrieve(APKTOOL_URL, APKTOOL_JAR)
    print(f"[+] حُمّل إلى {APKTOOL_JAR}")
    return APKTOOL_JAR


def main() -> int:
    ap = argparse.ArgumentParser(description="فك الـ APK إلى smali/موارد")
    ap.add_argument("apk", nargs="?", default=str(DEFAULT_APK), help="مسار الـ APK")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="مجلد الإخراج")
    ap.add_argument("-f", "--force", action="store_true", help="استبدال مجلد الإخراج إن وجد")
    args = ap.parse_args()

    apk, out = Path(args.apk), Path(args.out)
    if not apk.is_file():
        print(f"[!] الـ APK غير موجود: {apk}")
        return 2
    if out.exists() and not args.force:
        print(f"[!] مجلد الإخراج موجود: {out}\n    أضف --force للاستبدال")
        return 2

    jar = ensure_apktool()
    print(f"[*] فك {apk.name} ...")
    r = subprocess.run(
        ["java", "-jar", str(jar), "d", "-f", "-o", str(out), str(apk)],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        print(r.stdout[-2000:])
        print(r.stderr[-2000:])
        print("[!] فشل الفك")
        return 1
    print(f"[+] تم الفك إلى {out}")
    print()
    print("الخطوة التالية:")
    print("  python tools/02_disable_licensecheck.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
