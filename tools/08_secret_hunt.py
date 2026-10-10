#!/usr/bin/env python3
"""أداة 08 — صيد المفاتيح ونقاط الاتصال بالسيرفرات (المرحلة الجديدة).

يفحص **كل** أعضاء الـ APK — classes*.dex و assets/ (حزمة JS وملفات JSON
و.env) و res/ و resources.arsc (UTF-16LE) و lib/*.so (نصوص Dart في Flutter)
— لا المكتبات الأصلية فقط كما يفعل خط `cli.py scan` الأساسي — ويصطاد:

    1. مفاتيح API وأسرار الاتصال بالسيرفرات (32 قاعدة: Google/Firebase،
       AWS، Stripe، SendGrid، Slack، OpenAI، JWT، روابط تحمل بيانات دخول،
       سلاسل اتصال قواعد بيانات، كلمات مرور keystore...)
    2. جرد كامل لنقاط الاتصال (HTTPS/WSS/IP) مع وسوم: cleartext / api-hint /
       localhost / private-ip
    3. ملفات حساسة داخل الـ APK (keystore، .env، google-services.json...)

المخرجات (لكل APK):
    work/<اسم>/secret_hunt/secret_hunt_report.json   ← القيم الكاملة — محلي فقط
    work/<اسم>/secret_hunt/secret_hunt_summary.md    ← قيم مخفية، آمن للتوثيق

الأمثلة:
    python tools/08_secret_hunt.py my_app/TebVerse_v33.apk
    python tools/08_secret_hunt.py my_app/*.apk --min-confidence 0.5

⚠️ للاستخدام المصرّح به فقط (تطبيقات المالك). تقرير JSON يحوي أسرارًا حقيقية
   محتملة — لا يُرفع لأي مستودع ولا يُشارك.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from secret_hunt.hunt import hunt_apk  # noqa: E402
from secret_hunt.report import print_console_summary, write_json_report, write_markdown_summary  # noqa: E402

SEVERITY_EXIT_ORDER = {"none": [], "low": ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
                       "medium": ["CRITICAL", "HIGH", "MEDIUM"],
                       "high": ["CRITICAL", "HIGH"], "critical": ["CRITICAL"]}


def main() -> int:
    ap = argparse.ArgumentParser(description="صيد المفاتيح ونقاط الاتصال بالسيرفرات في APK")
    ap.add_argument("apk", type=Path, nargs="+", help="مسار أو مسارات الـ APK")
    ap.add_argument("--out-root", type=Path, default=ROOT / "work",
                    help="جذر المخرجات (افتراضيًا work/ — التقرير يوضع في <out-root>/<اسم>/secret_hunt/)")
    ap.add_argument("--min-confidence", type=float, default=0.3,
                    help="حد أدنى لثقة القاعدة (افتراضي 0.3 — حد ضجيج المنصة)")
    ap.add_argument("--fail-on", choices=sorted(SEVERITY_EXIT_ORDER), default="none",
                    help="اعمِد رمز خروج 1 إذا وُجد إصابة بهذه الخطورة أو أعلى (للاستخدام في CI)")
    args = ap.parse_args()

    apks = [p if p.is_absolute() else Path.cwd() / p for p in args.apk]
    missing = [p for p in apks if not p.is_file()]
    if missing:
        for p in missing:
            print(f"[!] لا يوجد APK: {p}", file=sys.stderr)
        return 2

    failing_severities = set(SEVERITY_EXIT_ORDER[args.fail_on])
    any_fail = False

    for apk in apks:
        report = hunt_apk(str(apk), min_confidence=args.min_confidence)
        out_dir = args.out_root / apk.stem / "secret_hunt"
        json_path = write_json_report(report, str(out_dir / "secret_hunt_report.json"))
        md_path = write_markdown_summary(report, str(out_dir / "secret_hunt_summary.md"))
        print_console_summary(report)
        print(f"  JSON (قيم كاملة — محلي فقط): {json_path}")
        print(f"  ملخص مخفي:            {md_path}")
        if failing_severities & set(report.severity_counts):
            any_fail = True

    return 1 if any_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
