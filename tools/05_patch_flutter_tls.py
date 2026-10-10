#!/usr/bin/env python3
"""05_patch_flutter_tls.py — ترقيع TLS في محرك Flutter/Dart (الخطوة 5).

لماذا هذه الأداة: تطبيقات Flutter لا تقرأ networkSecurityConfig ولا شهادات
المستخدم — مكدس Dart (dart:io/BoringSSL داخل libflutter.so) يثق بمخزن النظام
فقط. النتيجة: على جهاز بلا root يفشل الاعتراض عند المصافحة ("Connection has
been shut down") رغم NSC معدل — كما وُثق في docs/reports/03_tebverse_test_report.md §10.2.

الحل: تعطيل دالة التحقق من سلسلة الشهادات في BoringSSL داخل المحرك نفسه:
`bssl::ssl_crypto_x509_session_verify_cert_chain` — تُستبدل بدايتها بـ
"return 1" فيقبل أي شهادة (بما فيها شهادة البروكسي).

كيف تجد الدالة والرموز مُقشَّرة (stripped):
  1. تستخرج revision محرك Flutter المدمج في libflutter.so (سلسلة 40-hex)
     وتتحقق منها بخوادم Google الرسمية.
  2. تنزّل symbols.zip غير المقشّرة لنفس الـ revision من
     flutter_infra_release (نفس البناء قبل التجريد — البايتات متطابقة).
  3. تجد الدالة برمزها في النسخة الرمزية، تستخرج بصمة بايتات من بدايتها،
     ثم تبحث عن البصمة في النسخة المقشّرة (يجب أن تظهر مرة واحدة بالضبط).

⚠️ للنسخ التجريبية المحلية فقط — النسخة الناتجة تقبل أي شهادة TLS في مكدس
Dart، فلا تُوزَّع إطلاقًا.

الاستخدام:
    python tools/05_patch_flutter_tls.py [--dir work/tebverse/tebverse_decoded]
        [--engine-rev <40-hex>]   # تجاوز الاستخراج التلقائي
    python tools/04_rebuild_and_sign.py --dir work/tebverse/tebverse_decoded \
        -o builds/tebverse/TebVerse_test_v4_signed.apk
"""
from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DIR = ROOT / "work" / "tebverse" / "tebverse_decoded"
CACHE_DIR = ROOT / "work" / "flutter_engine"

SYMBOL = "_ZN4bsslL41ssl_crypto_x509_session_verify_cert_chainEP14ssl_session_stPNS_13SSL_HANDSHAKEEPh"

# مقدمة الدالة المستبدلة: قيمة إرجاع true دون لمس أي شيء آخر
STUBS = {
    "arm64": bytes.fromhex("20008052") + bytes.fromhex("c0035fd6"),  # MOV W0,#1 ; RET
    "arm32": bytes.fromhex("0120") + bytes.fromhex("7047"),          # MOVS R0,#1 ; BX LR (thumb)
}

ARTIFACT_URL = ("https://storage.googleapis.com/flutter_infra_release/flutter/"
                "{rev}/android-{abi}-release/symbols.zip")


def vaddr_to_offset(data: bytes, elf_path: Path, vaddr: int) -> int:
    """تحويل عنوان افتراضي إلى إزاحة ملف عبر رؤوس PT_LOAD."""
    # e_phoff/e_phnum من الرأس (32/64 بت)
    is64 = data[4] == 2
    if is64:
        phoff = struct.unpack_from("<Q", data, 0x20)[0]
        phentsize = struct.unpack_from("<H", data, 0x36)[0]
        phnum = struct.unpack_from("<H", data, 0x38)[0]
    else:
        phoff = struct.unpack_from("<I", data, 0x1C)[0]
        phentsize = struct.unpack_from("<H", data, 0x2A)[0]
        phnum = struct.unpack_from("<H", data, 0x2C)[0]
    for i in range(phnum):
        off = phoff + i * phentsize
        p_type = struct.unpack_from("<I", data, off)[0]
        if p_type != 1:  # PT_LOAD
            continue
        if is64:
            p_flags = struct.unpack_from("<I", data, off + 4)[0]
            p_offset = struct.unpack_from("<Q", data, off + 8)[0]
            p_vaddr = struct.unpack_from("<Q", data, off + 16)[0]
            p_filesz = struct.unpack_from("<Q", data, off + 32)[0]
        else:
            p_offset = struct.unpack_from("<I", data, off + 4)[0]
            p_vaddr = struct.unpack_from("<I", data, off + 8)[0]
            p_filesz = struct.unpack_from("<I", data, off + 16)[0]
            p_flags = struct.unpack_from("<I", data, off + 24)[0]
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr), p_flags
    raise RuntimeError(f"{elf_path.name}: العنوان 0x{vaddr:x} خارج أي PT_LOAD")


def offset_in_exec_segment(data: bytes, off: int) -> bool:
    """هل إزاحة الملف داخل مقطع PT_LOAD تنفيذي؟"""
    is64 = data[4] == 2
    phoff = struct.unpack_from("<Q" if is64 else "<I", data, 0x20 if is64 else 0x1C)[0]
    phentsize = struct.unpack_from("<H", data, 0x36 if is64 else 0x2A)[0]
    phnum = struct.unpack_from("<H", data, 0x38 if is64 else 0x2C)[0]
    for i in range(phnum):
        p = phoff + i * phentsize
        if struct.unpack_from("<I", data, p)[0] != 1:  # PT_LOAD
            continue
        if is64:
            p_flags = struct.unpack_from("<I", data, p + 4)[0]
            p_offset = struct.unpack_from("<Q", data, p + 8)[0]
            p_filesz = struct.unpack_from("<Q", data, p + 32)[0]
        else:
            p_offset = struct.unpack_from("<I", data, p + 4)[0]
            p_filesz = struct.unpack_from("<I", data, p + 16)[0]
            p_flags = struct.unpack_from("<I", data, p + 24)[0]
        if p_offset <= off < p_offset + p_filesz:
            return bool(p_flags & 1)  # PF_X
    return False


def find_symbol_file_offset(so_bytes: bytes, symtab) -> int:
    """إزاحة الملف لبداية الدالة في النسخة الرمزية (تُعالج bit الـ thumb لـ arm32)."""
    for sym in symtab.iter_symbols():
        if sym.name != SYMBOL or sym["st_info"]["type"] != "STT_FUNC":
            continue
        vaddr = sym["st_value"] & ~1  # thumb bit
        off, _ = vaddr_to_offset(so_bytes, Path("unstripped"), vaddr)
        return off
    raise RuntimeError("الرمز غير موجود في النسخة الرمزية")


def extract_pattern(stripped: bytes, unstripped: bytes, sym_off: int, maxlen: int) -> tuple[bytes, int]:
    """بصمة بايتات من بداية الدالة تُطابق النسخة المقشّرة مرة واحدة بالضبط."""
    for length in (maxlen, 24, 16, 12):
        pat = unstripped[sym_off:sym_off + length]
        hits = [m.start() for m in re.finditer(re.escape(pat), stripped)]
        if len(hits) == 1:
            return pat, hits[0]
        if len(hits) > 1:
            print(f"[!] البصمة ({length}B) ظهرت {len(hits)} مرة — أقصرها وأعد المحاولة")
    raise RuntimeError("لا توجد بصمة فريدة — المحرك غير مطابق للنسخة الرمزية")


def get_unstripped(rev: str, abi: str) -> Path:
    """تنزيل (أو استخدام من الذاكرة المؤقتة) نسخة المحرك غير المقشّرة.

    ⚠️ اسم ملف التخزين المؤقت يتضمن الـ revision — نسخ مختلفة من المحرك لها
    بصمات بايتات مختلفة تمامًا (درس Sabora: إعادة استخدام نسخة TebVerse
    المخزّنة أعطت بصمة لا تطابق أبدًا).
    """
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    zpath = CACHE_DIR / f"symbols_{rev}_{abi}.zip"
    sopath = CACHE_DIR / f"unstripped_{rev}_{abi}.so"
    if not sopath.is_file():
        if not zpath.is_file():
            url = ARTIFACT_URL.format(rev=rev, abi=abi)
            print(f"[*] تنزيل نسخة المحرك الرمزية ({abi}) ...")
            urllib.request.urlretrieve(url, zpath)
        with zipfile.ZipFile(zpath) as zf:
            with zf.open("libflutter.so") as src, open(sopath, "wb") as dst:
                while chunk := src.read(1 << 20):
                    dst.write(chunk)
    return sopath


def detect_engine_rev(stripped: bytes) -> str:
    """revision المحرك = أول سلسلة 40-hex يقبلها خادم flutter_infra_release."""
    candidates = list(dict.fromkeys(
        m.group(0).decode() for m in re.finditer(rb"[0-9a-f]{40}", stripped)))
    print(f"[*] مرشحو revision: {len(candidates)} — التحقق من خوادم Google ...")
    for cand in candidates:
        url = ARTIFACT_URL.format(rev=cand, abi="arm64").replace("symbols.zip", "artifacts.zip")
        req = urllib.request.Request(url, method="HEAD")
        try:
            with urllib.request.urlopen(req, timeout=15):
                print(f"[+] revision المحرك: {cand}")
                return cand
        except Exception:
            continue
    raise RuntimeError("لم يُعرف revision المحرك — مرره يدويًا بـ --engine-rev")


def write_evidence(lib_path: Path, abi: str, rev: str, pattern: bytes,
                   hit: int, original_size: int) -> None:
    """سجل أدلة JSON لكل ABI."""
    try:
        lib_ref = str(lib_path.resolve().relative_to(ROOT))
    except ValueError:
        lib_ref = str(lib_path)
    evidence = {
        "lib": lib_ref,
        "abi": abi,
        "engine_rev": rev,
        "symbol": SYMBOL,
        "pattern_hex": pattern.hex(),
        "pattern_len": len(pattern),
        "patch_offset_hex": hex(hit),
        "stub_hex": STUBS[abi].hex(),
        "original_size": original_size,
    }
    ev_path = CACHE_DIR / f"patch_evidence_{abi}.json"
    ev_path.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    print(f"[+] سجل الأدلة: {ev_path}")


def patch_lib(lib_path: Path, abi: str, rev: str, pattern_len: int) -> None:
    stripped_path = lib_path
    orig_path = lib_path.with_suffix(".so.orig")
    if orig_path.is_file():
        print(f"[*] يوجد أصل محفوظ — القراءة من {orig_path.name} (تشغيل مكرر آمن)")
        stripped_path = orig_path
    stripped = stripped_path.read_bytes()
    current = lib_path.read_bytes()

    unstripped_path = get_unstripped(rev, abi)
    unstripped = unstripped_path.read_bytes()
    from elftools.elf.elffile import ELFFile
    import io
    elf = ELFFile(io.BytesIO(unstripped))
    symtab = elf.get_section_by_name(".symtab")
    if symtab is None:
        raise RuntimeError("النسخة الرمزية بلا .symtab — ملف خاطئ؟")
    sym_off = find_symbol_file_offset(unstripped, symtab)
    print(f"[*] {abi}: الدالة في النسخة الرمزية عند إزاحة الملف 0x{sym_off:x}")

    pattern, hit = extract_pattern(stripped, unstripped, sym_off, pattern_len)
    print(f"[+] {abi}: بصمة فريدة ({len(pattern)}B) عند إزاحة 0x{hit:x} في النسخة المقشّرة")

    # كشف مسبق دقيق: هل القالب مثبّت فعلًا عند نفس الإزاحة في الملف الحالي؟
    if current[hit:hit + len(STUBS[abi])] == STUBS[abi]:
        print(f"[=] {lib_path.name}: مُرقَّعة مسبقًا عند نفس الإزاحة — لا تغيير")
        write_evidence(lib_path, abi, rev, pattern, hit, len(stripped))
        return

    # تحقق منطقة: داخل مقطع تنفيذي
    if not offset_in_exec_segment(stripped, hit):
        raise RuntimeError(f"الإزاحة 0x{hit:x} ليست في مقطع تنفيذي")

    before = stripped[hit:hit + 16]
    patched = bytearray(stripped)
    patched[hit:hit + len(STUBS[abi])] = STUBS[abi]
    after = bytes(patched[hit:hit + 16])

    if not orig_path.is_file():
        orig_path.write_bytes(stripped)
    lib_path.write_bytes(bytes(patched))

    print(f"    قبل: {before.hex(' ')}")
    print(f"    بعد: {after.hex(' ')}")

    write_evidence(lib_path, abi, rev, pattern, hit, len(stripped))
    print(f"[+] الأصل محفوظ: {orig_path.name}")


def main() -> int:
    ap = argparse.ArgumentParser(description="تعطيل التحقق من الشهادات في محرك Flutter (Dart TLS)")
    ap.add_argument("--dir", default=str(DEFAULT_DIR), help="مجلد المفكوك")
    ap.add_argument("--engine-rev", help="revision المحرك يدويًا (40-hex) لتجاوز الكشف التلقائي")
    args = ap.parse_args()

    decoded = Path(args.dir)
    libs = sorted(decoded.glob("lib/*/libflutter.so"))
    if not libs:
        print(f"[!] لا libflutter.so في {decoded}")
        return 2

    stripped_arm64 = next((p for p in libs if p.parent.name == "arm64-v8a"), libs[0])
    rev = args.engine_rev or detect_engine_rev(stripped_arm64.read_bytes())

    rc = 0
    for lib in libs:
        abi = "arm64" if lib.parent.name == "arm64-v8a" else "arm32"
        print()
        print(f"=== {lib.relative_to(decoded)} ({abi}) ===")
        try:
            patch_lib(lib, abi, rev, pattern_len=32)
        except Exception as exc:
            print(f"[!] فشل {lib.name}: {exc}")
            rc = 1

    print()
    if rc == 0:
        print("[+] مكدس Dart سيثق بأي شهادة الآن (بما فيها شهادة البروكسي على جهاز بلا root)")
        print("    الخطوة التالية:")
        print("      python tools/04_rebuild_and_sign.py --dir", decoded.name,
              "-o builds/tebverse/TebVerse_test_v4_signed.apk")
    return rc


if __name__ == "__main__":
    sys.exit(main())
