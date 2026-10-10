#!/usr/bin/env python3
"""
cli.py
========
The actual single-command entry point (§0: "تشغيل كامل بضغطة زر واحدة").
Usage:

    python3 cli.py scan <path-to-apk> [--work-dir DIR] [--json]

Exit codes map directly to RunManifest.status so this is scriptable in CI:
  0 = SUCCESS, 1 = PARTIAL, 2 = FAILED, 3 = unexpected/unhandled error
"""

from __future__ import annotations

import argparse
import sys
import tempfile

from core.enums import StageStatus
from orchestrator.orchestrator import run_pipeline

_EXIT_CODE_BY_STATUS = {
    StageStatus.SUCCESS: 0,
    StageStatus.PARTIAL: 1,
    StageStatus.FAILED: 2,
}


def _print_human_summary(result) -> None:
    m = result.manifest
    print(f"run_id: {m.run_id}")
    print(f"status: {m.status.value}")
    print(f"apk_sha256: {m.apk_sha256}")
    if m.analysis_fingerprint:
        print(f"analysis_fingerprint: {m.analysis_fingerprint}")
    print(f"findings: {m.findings_count}")
    print()
    print("stages:")
    for s in m.stages:
        line = f"  [{s.status.value:20s}] {s.name}"
        if s.reason:
            line += f" — {s.reason}"
        print(line)
    if result.findings:
        print()
        print("findings by category:")
        from collections import Counter
        counts = Counter(f.category.value for f in result.findings)
        for cat, n in sorted(counts.items()):
            print(f"  {cat}: {n}")
    if result.report_path:
        print()
        print(f"full report: {result.report_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cli.py",
        description="Automated APK Security & Native Analysis Platform",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan_parser = subparsers.add_parser("scan", help="Run the full analysis pipeline on an APK")
    scan_parser.add_argument("apk_path", help="Path to the APK file to analyze")
    scan_parser.add_argument(
        "--work-dir", default=None,
        help="Working directory for extraction/cache/report output "
             "(default: a fresh temp directory)",
    )
    scan_parser.add_argument(
        "--json", action="store_true",
        help="Print the raw report.json path only (for scripting), skip the human summary",
    )

    args = parser.parse_args(argv)

    if args.command == "scan":
        work_dir = args.work_dir or tempfile.mkdtemp(prefix="apk_security_platform_")
        try:
            result = run_pipeline(args.apk_path, work_dir)
        except Exception as e:  # unexpected, not a pipeline-modeled failure
            print(f"UNEXPECTED ERROR: {e}", file=sys.stderr)
            return 3

        if args.json:
            print(result.report_path or "")
        else:
            _print_human_summary(result)

        return _EXIT_CODE_BY_STATUS.get(result.manifest.status, 3)

    return 3


if __name__ == "__main__":
    sys.exit(main())
