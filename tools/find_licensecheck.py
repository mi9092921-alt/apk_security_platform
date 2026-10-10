#!/usr/bin/env python3
"""بحث سريع عن فئات LicenseCheck/PAIRIP داخل dex — لأي APK أندرويد.

يعمل على: ملف APK مباشرة (يقرأ classes*.dex من الأرشيف)، أو مجلد يحوي
classes*.dex (شجرة الفك، مجلد extracted للمنصة...)، أو ملفات .dex مفردة.

الاستخدام:
    python tools/find_licensecheck.py my_app/TARGET.apk
    python tools/find_licensecheck.py work/TARGET/TARGET_decoded
    python tools/find_licensecheck.py a.dex b.dex

الأصل: سكربت جولة Mento (كان ثابتًا على .work/mento_v23_scan) — عُمم لأي تطبيق.
"""
from __future__ import annotations

import argparse
import re
import zipfile
from pathlib import Path

PATS = {
    "full_class": rb"[A-Za-z0-9/$_-]{4,120}LicenseCheck[A-Za-z0-9/$_-]{0,80}",
    "license_activity": rb"[A-Za-z0-9/$_-]{4,120}LicenseActivity[A-Za-z0-9/$_-]{0,80}",
    "license_server": rb"[A-Za-z0-9/$_-]{4,120}LicenseServer[A-Za-z0-9/$_-]{0,80}",
    "pairip_classes": rb"Lcom/pairip/[A-Za-z0-9/$_-]+",
}


def scan_dex(name: str, data: bytes) -> None:
    any_hit = False
    for label, pat in PATS.items():
        found = sorted(set(x.decode("ascii", "replace") for x in re.findall(pat, data)))
        if found:
            any_hit = True
            print(f"== {name} — {label}")
            for h in found[:12]:
                print("   ", h)
            if len(found) > 12:
                print(f"    … (+{len(found) - 12})")
    if any_hit:
        print()


def main() -> None:
    ap = argparse.ArgumentParser(description="بحث LicenseCheck/PAIRIP في dex")
    ap.add_argument("paths", nargs="+", type=Path, help="APK أو مجلدات أو ملفات dex")
    args = ap.parse_args()

    scanned = 0
    for path in args.paths:
        if path.suffix.lower() == ".apk":
            with zipfile.ZipFile(path) as z:
                for n in sorted(x for x in z.namelist() if x.endswith(".dex")):
                    scan_dex(n, z.read(n))
                    scanned += 1
        elif path.is_dir():
            for d in sorted(path.rglob("classes*.dex")):
                scan_dex(str(d.relative_to(path)), d.read_bytes())
                scanned += 1
        elif path.is_file():
            scan_dex(path.name, path.read_bytes())
            scanned += 1
        else:
            print(f"[!] مسار غير موجود: {path}")

    if scanned == 0:
        print("[i] لم يُفحص أي ملف dex")
    else:
        print(f"[i] فُحص {scanned} ملف dex — راجع المخرجات أعلاه "
              "(لا مخرجات = لا أثر لـ LicenseCheck/PAIRIP)")


if __name__ == "__main__":
    main()
