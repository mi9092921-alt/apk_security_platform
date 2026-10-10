#!/usr/bin/env python3
"""أداة 06 — استبدال قائمة التواقيع المقبولة في فحص التوقيع الذاتي.

النمط (موثق من TebVerse — j3.smali — docs/methodology/self-protection-bypass-patterns.md §2):
التطبيق يقارن SHA-256 لتوقيعه الحالي (عبر PackageManager.getPackageInfo)
مع ثوابت base64 مخزنة في smali. نحسب بصمة debug keystore ونستبدل بها
كل الثوابت المرشحة — فيقبل الفحص نسختنا الموقعة.

المرشح: const-string قيمتها 44 حرفًا base64 (SHA-256 = 32 بايت دائمًا)
داخل ملف smali يستخدم PackageManager/getPackageInfo/signatures.

الاستخدام:
    python tools/06_signature_whitelist.py --dir work/TARGET/TARGET_decoded
    python tools/06_signature_whitelist.py --dir ... --sha256 <hex>   # بدون keytool

قواعد سكربتات الحملة: يفشل بصوت عالٍ إن لم يجد مرشحين، idempotent
(يثبت ثابتنا ولا يستبدله)، ويحفظ .orig عند أول تعديل.
"""
from __future__ import annotations

import argparse
import base64
import re
import subprocess
from pathlib import Path

B64_RE = re.compile(r'"([A-Za-z0-9+/]{43}=)"')
SIG_HINTS = ("getPackageInfo", "GET_SIGNATURES", "signingInfo", "signatures")
SHA_LINE = re.compile(r"SHA-?256:\s*([0-9A-Fa-f:]{95})")  # 32 بايت بصيغة AA:BB:…


def keystore_sha256_hex(keystore: Path, store_pass: str, alias: str) -> str:
    """بصمة SHA-256 لشهادة المخزن عبر keytool (Java مطلوب لأدوات الحملة أصلًا)."""
    out = subprocess.run(
        ["keytool", "-list", "-v", "-keystore", str(keystore),
         "-storepass", store_pass, "-alias", alias],
        capture_output=True, text=True,
    )
    if out.returncode != 0:
        raise SystemExit(f"[!] keytool فشل: {(out.stderr or out.stdout).strip()[:300]}")
    m = SHA_LINE.search(out.stdout)
    if not m:
        raise SystemExit("[!] لم أجد سطر SHA256 في مخرجات keytool — راجع إصدار keytool")
    return m.group(1).replace(":", "")


def sha256_hex_to_b64(hex_str: str) -> str:
    raw = bytes.fromhex(hex_str)
    if len(raw) != 32:
        raise SystemExit(f"[!] البصمة ليست 32 بايت: {len(raw)}")
    return base64.b64encode(raw).decode("ascii")


def find_candidates(text: str) -> list[str]:
    """كل ثوابت 44-char base64 في الملف (قبل فلتر ملف التوقيع)."""
    return sorted(set(B64_RE.findall(text)))


def patch_file_text(text: str, our_b64: str) -> tuple[str, list[str]]:
    """يستبدل كل مرشح ≠ بصمتنا؛ يعيد (النص، القيم المُستبدلة)."""
    changed: list[str] = []

    def _sub(m: re.Match) -> str:
        val = m.group(1)
        if val == our_b64:
            return m.group(0)
        changed.append(val)
        return f'"{our_b64}"'

    return B64_RE.sub(_sub, text), changed


def main() -> None:
    ap = argparse.ArgumentParser(description="استبدال قائمة تواقيع فحص التوقيع الذاتي")
    ap.add_argument("--dir", required=True, type=Path, help="شجرة الفك المفكوكة")
    ap.add_argument("--keystore", type=Path, default=Path.home() / ".android" / "debug.keystore")
    ap.add_argument("--ks-pass", default="android", help="كلمة سر المخزن (افتراضي debug)")
    ap.add_argument("--ks-alias", default="androiddebugkey", help="الاسم المستعار (افتراضي debug)")
    ap.add_argument("--sha256", help="بصمة SHA-256 hex مباشرة (بدل keytool)")
    args = ap.parse_args()

    base = args.dir if args.dir.is_absolute() else Path.cwd() / args.dir
    smali_files = sorted(base.glob("smali*/**/*.smali"))
    if not smali_files:
        raise SystemExit(f"[!] لا توجد ملفات smali تحت {base}")

    if args.sha256:
        hex_sig = args.sha256.replace(":", "").lower()
    else:
        if not args.keystore.is_file():
            raise SystemExit(f"[!] لا يوجد مخزن: {args.keystore} — مرر --sha256 بدلًا منه")
        hex_sig = keystore_sha256_hex(args.keystore, args.ks_pass, args.ks_alias)
    our_b64 = sha256_hex_to_b64(hex_sig)
    print(f"[i] بصمة التوقيع المقبول الجديدة: {our_b64}")

    files_changed = 0
    already = 0
    for path in smali_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        if not any(h in text for h in SIG_HINTS):
            continue
        candidates = find_candidates(text)
        if not candidates:
            continue
        rel = path.relative_to(base)
        if all(c == our_b64 for c in candidates):
            already += 1
            print(f"[=] {rel}: بصمتنا موجودة — مرقّع مسبقًا")
            continue
        new_text, changed = patch_file_text(text, our_b64)
        if not changed:
            continue
        orig = path.with_suffix(path.suffix + ".orig")
        if not orig.exists():
            orig.write_text(text, encoding="utf-8")
        path.write_text(new_text, encoding="utf-8")
        files_changed += 1
        for c in changed:
            print(f"[+] {rel}: {c} → {our_b64}")

    if files_changed == 0 and already == 0:
        raise SystemExit(
            "[!] لم أجد أي ثوابت توقيع مرشحة (44-char base64 داخل ملف يستخدم PackageManager) — "
            "الفحص قد يستخدم نمطًا آخر (SHA-1؟ تشفير؟ فحص عن بعد؟) — راجع يدويًا وفق "
            "docs/methodology/self-protection-bypass-patterns.md §2"
        )
    print(
        f"[+] انتهى: {files_changed} ملفًا عُدّل، {already} مرقّع مسبقًا — "
        "فحص التوقيع الذاتي يقبل بصمة debug keystore الآن (أعد البناء بأداة 04)"
    )


if __name__ == "__main__":
    main()
