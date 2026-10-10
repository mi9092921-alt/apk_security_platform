#!/usr/bin/env python3
"""أداة الحملة الموحدة — الخط الكامل لأي APK أندرويد بأمر واحد.

يكشف بنفسه: هل التطبيق Flutter؟ هل فيه PAIRIP LicenseCheck؟ — ثم يشغّل
الخطوات المناسبة فقط بالترتيب المتسق من حملة أكتوبر 2026
(المرجع: docs/campaign-overview.md):

    01 فك → 02 تعطيل PAIRIP (إن وُجد) → 03 NSC → 05 ترقيع Flutter TLS (إن كان Flutter) → 04 بناء وتوقيع

المخرجات:
    work/<name>/<name>_decoded              شجرة الفك (تعديلات خاصة بالتطبيق تُطبق عليها بعدها)
    builds/<name>/<name>_test_signed.apk    النسخة الموقعة

الأمثلة:
    python tools/00_run_campaign.py my_app/TARGET.apk --dry-run          # معاينة الخطة فقط
    python tools/00_run_campaign.py my_app/TARGET.apk                    # تنفيذ كامل
    python tools/00_run_campaign.py my_app/TARGET.apk --skip-flutter-tls # بدون ترقيع Flutter

⚠️ للاستخدام المصرّح به فقط (تطبيقات المالك). النسخ الناتجة محلية ولا توزَّع أبدًا.
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"


def detect_zip(apk: Path) -> dict[str, bool]:
    """كشف بنفسه من داخل الـ APK: Flutter / PAIRIP (قراءة فقط، لا تعديل)."""
    out = {"flutter": False, "pairip": False}
    with zipfile.ZipFile(apk) as z:
        names = z.namelist()
        out["flutter"] = any(
            n.endswith("libflutter.so") or n.endswith("libapp.so") for n in names
        )
        for n in sorted(x for x in names if x.endswith(".dex")):
            data = z.read(n)
            if b"com/pairip/licensecheck" in data or b"Lcom/pairip/" in data:
                out["pairip"] = True
                break
    return out


def run_step(title: str, script: str, cmd_args: list[str], dry: bool) -> None:
    cmd = [sys.executable, str(TOOLS / script), *cmd_args]
    print(f"\n=== {title} ===")
    print("  $ " + " ".join(str(c) for c in cmd))
    if dry:
        print("  (dry-run — لم يُنفذ)")
        return
    proc = subprocess.run(cmd)
    if proc.returncode != 0:
        raise SystemExit(
            f"[!] فشلت خطوة: {title} (exit {proc.returncode}) — أصلح السبب ثم أعد "
            f"التشغيل (كل الخطوات idempotent ولا تكرر التعديل)"
        )


def main() -> None:
    ap = argparse.ArgumentParser(description="الخط الكامل لأي APK أندرويد بأمر واحد")
    ap.add_argument("apk", type=Path, help="مسار الـ APK")
    ap.add_argument("--name", help="اسم التطبيق في work/ و builds/ (افتراضيًا اسم الملف)")
    ap.add_argument("--skip-flutter-tls", action="store_true", help="تخطي أداة 05")
    ap.add_argument("--skip-pairip", action="store_true", help="تخطي أداة 02 حتى لو كُشف PAIRIP")
    ap.add_argument("--dry-run", action="store_true", help="اعرض الخطة والكشوفات دون تنفيذ")
    args = ap.parse_args()

    apk = args.apk if args.apk.is_absolute() else (Path.cwd() / args.apk)
    if not apk.is_file():
        raise SystemExit(f"[!] لا يوجد APK: {apk}")
    name = args.name or apk.stem
    decoded = ROOT / "work" / name / f"{name}_decoded"
    out_apk = ROOT / "builds" / name / f"{name}_test_signed.apk"

    det = detect_zip(apk)
    print(f"[i] APK: {apk}")
    print(f"[i] Flutter: {'نعم' if det['flutter'] else 'لا'} | PAIRIP LicenseCheck: {'موجود' if det['pairip'] else 'غير موجود'}")
    print(f"[i] شجرة الفك: {decoded}")
    print(f"[i] الناتج: {out_apk}")

    run_step("1/5 فك الـ APK (أداة 01)", "01_decode_apk.py",
             [str(apk), "--out", str(decoded), "-f"], args.dry_run)
    if det["pairip"] and not args.skip_pairip:
        run_step("2/5 تعطيل PAIRIP LicenseCheck (أداة 02)", "02_disable_licensecheck.py",
                 ["--dir", str(decoded)], args.dry_run)
    else:
        print("\n=== 2/5 تعطيل PAIRIP — مُتخطى (غير موجود أو --skip-pairip) ===")
    run_step("3/5 NSC لاعتراض مكدس Java (أداة 03)", "03_setup_traffic_interception.py",
             ["--dir", str(decoded)], args.dry_run)
    if det["flutter"] and not args.skip_flutter_tls:
        run_step("4/5 ترقيع Flutter TLS (أداة 05)", "05_patch_flutter_tls.py",
                 ["--dir", str(decoded)], args.dry_run)
    else:
        print("\n=== 4/5 ترقيع Flutter TLS — مُتخطى (ليس Flutter أو --skip-flutter-tls) ===")
    run_step("5/5 بناء + محاذاة + توقيع (أداة 04)", "04_rebuild_and_sign.py",
             ["--dir", str(decoded), "-o", str(out_apk)], args.dry_run)

    if not args.dry_run:
        print(
            f"""
[i] اكتمل الخط الآلي. خطوات ما بعد البناء (التفاصيل في التوثيق):
    1) فحوص الحماية الذاتية الخاصة بالتطبيق (Developer Mode/توقيع/RASP…):
       python tools/07_devmode_bypass.py --dir {decoded}
       python tools/06_signature_whitelist.py --dir {decoded}
       الأنماط الأعمق: docs/methodology/self-protection-bypass-patterns.md
    2) فحص ثابت بالمنصة: python cli.py scan {apk} --work-dir work/{name}/scan
    3) بحث LicenseCheck/PAIRIP: python tools/find_licensecheck.py {apk}
    4) adb uninstall <package> ثم: adb install -r {out_apk}
    5) اعتراض Reqable (VPN شفاف) + تحديث فلتر Application لكل هدف جديد —
       docs/methodology/traffic-interception-playbook.md
    6) وثّق في docs/reports/ (قالب: docs/reports/00_template.md)
    7) عند الانتهاء: التنظيف وفق work/INDEX.md — النسخ المعدلة لا توزَّع أبدًا
"""
        )


if __name__ == "__main__":
    main()
