#!/usr/bin/env python3
"""أداة 07 — تعطيل عام لفحوص Developer Mode في أي شجرة smali مفكوكة.

النمط العام (موثق من TebVerse وMIDEO — docs/methodology/self-protection-bypass-patterns.md):
التطبيق يقرأ إعدادات التطوير عبر Settings$Secure/$Global.getInt بعد
const-string لأحد المفاتيح، ثم يفحص move-result. نستبدل move-result بـ
const/4 0x0 — فيقرأ التطبيق "كل إعدادات التطوير مغلقة" دائمًا.

المفاتيح الافتراضية: development_settings_enabled / adb_enabled /
wireless_debugging_enabled — تُوسّع بـ --keys.

الاستخدام:
    python tools/07_devmode_bypass.py --dir work/TARGET/TARGET_decoded

قواعد سكربتات الحملة: يفشل بصوت عالٍ عند بنية غير متوقعة، idempotent،
ولا يلمس الملفات التي لا تطابق النمط.
"""
from __future__ import annotations

import argparse
from pathlib import Path

DEFAULT_KEYS = (
    "development_settings_enabled",
    "adb_enabled",
    "wireless_debugging_enabled",
)
INT_INVOKE = (
    "Landroid/provider/Settings$Secure;->getInt",
    "Landroid/provider/Settings$Global;->getInt",
)


def patch_smali_text(text: str, keys: tuple[str, ...]) -> tuple[str, list[str]]:
    """يرقّع كل مواضع (const-string مفتاح → getInt → move-result) في نص smali.

    يعيد (النص الجديد، وصف كل ترقيع). idempotent: بعد الترقيع يزول
    move-result فلا يجد الأداة شيئًا في التشغيل التالي.
    """
    lines = text.splitlines(keepends=True)
    patched: list[str] = []
    for i, line in enumerate(lines):
        if "const-string" not in line:
            continue
        key = next((k for k in keys if k in line), None)
        if key is None:
            continue
        # ابحث عن getInt خلال الأسطر التالية للثابت
        for j in range(i + 1, min(i + 10, len(lines))):
            if not any(sig in lines[j] for sig in INT_INVOKE):
                continue
            # ابحث عن move-result خلال الأسطر التالية للنداء
            for k in range(j + 1, min(j + 6, len(lines))):
                stripped = lines[k].strip()
                if stripped.startswith("move-result"):
                    parts = stripped.split()
                    if len(parts) == 2:
                        reg = parts[1]
                        lines[k] = f"    const/4 {reg}, 0x0\n"
                        patched.append(f"line {i + 1} ({key}): move-result {reg} → const/4 0x0")
                    break
            break
    return "".join(lines), patched


def main() -> None:
    ap = argparse.ArgumentParser(description="تعطيل عام لفحوص Developer Mode")
    ap.add_argument("--dir", required=True, type=Path, help="شجرة الفك المفكوكة")
    ap.add_argument("--keys", nargs="*", default=list(DEFAULT_KEYS),
                    help="مفاتيح إعدادات إضافية (افتراضيًا: المفاتيح الثلاثة القياسية)")
    args = ap.parse_args()

    base = args.dir if args.dir.is_absolute() else Path.cwd() / args.dir
    smali_files = sorted(base.glob("smali*/**/*.smali"))
    if not smali_files:
        raise SystemExit(f"[!] لا توجد ملفات smali تحت {base}")
    keys = tuple(args.keys)

    total = 0
    manual_review: list[str] = []
    for path in smali_files:
        text = path.read_text(encoding="utf-8", errors="replace")
        if not any(k in text for k in keys):
            continue
        new_text, patched = patch_smali_text(text, keys)
        rel = path.relative_to(base)
        if patched:
            path.write_text(new_text, encoding="utf-8")
            total += len(patched)
            for p in patched:
                print(f"[+] {rel}: {p}")
        elif any(sig in text for sig in INT_INVOKE):
            print(f"[=] {rel}: مفاتيح موجودة بلا move-result — مرقّع مسبقًا على الأرجح")
        else:
            print(f"[!] {rel}: مفاتيح إعدادات التطوير دون getInt — بنية غير متوقعة (getString؟) راجع يدويًا")
            manual_review.append(str(rel))

    if manual_review:
        raise SystemExit(f"[!] ملفات تحتاج مراجعة يدوية: {manual_review}")
    if total == 0:
        print("[=] لا يوجد ما يُرقّع — لا فحوص Developer Mode بهذه المفاتيح (أو مرقّعة مسبقًا)")
    else:
        print(f"[+] إجمالي الترقيعات: {total} — التطبيق سيقرأ كل إعدادات التطوير = 0 دائمًا")


if __name__ == "__main__":
    main()
