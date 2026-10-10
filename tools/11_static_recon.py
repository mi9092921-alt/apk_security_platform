#!/usr/bin/env python3
"""أداة 11 — فحص ثابت: تسلسل الإقلاع + جرد الحمايات من الكود (بلا جهاز، بلا تشغيل).

يقرأ شجرة الفك (apktool) والسلاسل المستخرجة من libapp.so ويجيب سؤالين من
الكود نفسه — كل نتيجة بموضعها file:line:

  1. **ماذا يحدث عند الإقلاع؟** — يسير سلسلة التشغيل الثابتة: ContentProviders
     (تُستدعى قبل Application.onCreate سلوكًا من المنصة) → كلاس Application
     (attachBaseContext/onCreate بأمر استدعاءاته كما وردت في smali) →
     appComponentFactory (نقطة اعتراض PAIRIP) → Activity الابتدائي →
     قنوات MethodChannel المسجلة في Java → قنوات Dart المكتشفة في libapp.so.
     كل استدعاء تهيئة يُعلَّم تلقائيًا (PAIRIP/Talsec/Sentry/Firebase/RootBeer/…).

  2. **ما هي الحمايات؟** — يمسح كل ملفات smali على 20 عائلة حماية (PAIRIP،
     فحص التوقيع، Developer Mode، ملفات الجذر، RootBeer، المحاكي، Frida/hooks،
     Xposed، بروكسي/VPN، FLAG_SECURE، Play Integrity، Talsec، PiracyChecker،
     Sentry، Debugger، فحص المتجر…) + <queries> في الـ manifest + NSC وpinning
     (مع تحذير انتهاء صلاحية الـ pins) + حمايات Dart من سلاسل libapp.so + مكتبات
     native الحماية. ثم يبني **خريطة «من يقتل التطبيق»**: كل موضع
     killProcess/System.exit مع الكلاس والدالة والنصوص المجاورة (رسالة الحوار).

الاستخدام:
    python tools/11_static_recon.py --dir work/_archive/2026-10-campaign/decoded_trees/sabora_decoded
    python tools/11_static_recon.py --dir work/$NAME/${NAME}_decoded --name MIDEO

المخرجات: work/<NAME>/static_recon/{report.md, protections.json}
القراءة فقط — لا يعدّل شيئًا في شجرة الفك. (إن لم يوجد سلاسل libapp.so يستخرجها
لأول مرة إلى work/<NAME>/ ويعيد استخدامها لاحقًا.)
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from datetime import date, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# ----------------------------------------------------------- عائلات الحماية
# (المعرف، الاسم بالعربي، نمط regex على نص smali، آلية الفحص، مستوى الثقة)

FAMILIES = [
    ("pairip", "PAIRIP LicenseCheck / Integrity",
     r"com/pairip/|LicenseCheck|pairipcore|doLicenseCheck",
     "استدعاء checkLicense/verifyIntegrity من كلاس الدخول", "عالية"),
    ("signature", "فحص التوقيع الذاتي",
     r"getPackageInfo|Landroid/content/pm/Signature;->toByteArray|signingInfo|GET_SIGNATURES|GET_SIGNING_CERTIFICATES",
     "قراءة شهادات APK الحالية ومقارنة هاشها بمتوقع", "متوسطة*"),
    ("signature_hash", "حساب هاش التوقيع",
     r"Landroid/content/pm/Signature;->toByteArray|Ljava/security/MessageDigest;->digest",
     "toByteArray على التوقيع + MessageDigest = تحقق توقيع شبه مؤكد", "عالية"),
    ("devmode", "فحص Developer Mode / ADB",
     r"development_settings_enabled|adb_enabled|wireless_debugging_enabled",
     "Settings.Secure/Global.getInt على مفاتيح إعدادات التطوير", "عالية"),
    ("root_paths", "ملفات/أوامر الجذر",
     r"/system/(xbin|bin)/su|/sbin/su|magisk|busybox|supersu|Superuser\.apk|/system/app/Superuser|daemonsu",
     "File.exists/exec على مسارات ثنائيات su/magisk", "عالية"),
    ("rootbeer", "RootBeer (مكتبة كشف الجذر)",
     r"com/scottyab/rootbeer|RootBeer;",
     "مكتبة جاهزة: ثنائيات + properties + native check", "عالية"),
    ("emulator_strong", "كشف المحاكي (إشارات قوية)",
     r"goldfish|ranchu|qemu|vbox86|generic_x86|nox|bluestacks|MEmu|ldbl|genymotion",
     "Build fields/props ضد بصمات المحاكيات المعروفة", "عالية"),
    ("device_props", "قراءة خصائص الجهاز",
     r"Landroid/os/Build;->(FINGERPRINT|MODEL|MANUFACTURER|HARDWARE|PRODUCT|BRAND)",
     "قراءة Build.* — شائعة أيضًا للتحليلات؛ القوة بالسياق", "منخفضة"),
    ("frida_hooks", "كشف Frida / الخطافات",
     r"27042|27043|frida|gum-js-loop|linjector|memfd|TracerPid|/proc/self/maps|/proc/net/tcp|Substrate|cydia",
     "منافذ frida + فحوص /proc/maps|tcp + TracerPid", "عالية"),
    ("xposed", "كشف Xposed/LSPosed",
     r"de\.robv|XposedBridge|lsposed|xposed",
     "بحث عن إطارات Xposed في الكلاسات/الخرائط", "عالية"),
    ("proxy_vpn", "كشف بروكسي/VPN",
     r"getNetworkInterfaces|http\.proxyHost|https\.proxyHost|tun0|/proc/net/route|/etc/hosts|systemHttpProxy",
     "واجهات الشبكة (tun) + خصائص البروكسي + جدول التوجيه", "متوسطة"),
    ("flag_secure", "حجب لقطات الشاشة",
     r"FLAG_SECURE|setSecure",
     "LayoutParams.FLAG_SECURE أو SurfaceView.setSecure(true)", "عالية"),
    ("integrity", "Play Integrity / App Check",
     r"play/core/integrity|IntegrityManagerFactory|integrityToken|play/core/appcheck",
     "طلب توكن نزاهة من Play / App Check attestation", "عالية"),
    ("talsec", "Talsec freeRASP",
     r"aheaditec|talsec|freeRASP",
     "RASP تجاري: جذر/هوك/محاكي/إعادة تعبئة", "عالية"),
    ("piracy", "PiracyChecker / store_checker",
     r"javiersantos|piracychecker|PiracyChecker|getInstallerPackageName",
     "تحقق من مصدر التثبيت/التوقيع مقابل Play", "عالية"),
    ("sentry", "Sentry (مراقبة أعطال)",
     r"io/sentry|enable-root-check|sentry\.dsn|Sentry\.init",
     "تهيئة Sentry — قد يتضمن فحص جذر", "متوسطة"),
    ("debugger", "كشف Debugger",
     r"isDebuggerConnected|Landroid/os/Debug;->isDebuggerConnected|ptrace",
     "Debug.isDebuggerConnected / ptrace على ذاته", "عالية"),
    ("emulator_props", "خصائص المحاكي عبر getprop",
     r"ro\.kernel\.qemu|ro\.build\.fingerprint|init\.svc",
     "قراءة خصائص نظام بنمط getprop", "متوسطة"),
    ("shell_exec", "تنفيذ أوامر shell",
     r"Ljava/lang/Runtime;->exec|Ljava/lang/ProcessBuilder;->start",
     "exec (which su / pm list packages / getprop…)", "متوسطة"),
    ("exit_calls", "مخارج العملية",
     r"Landroid/os/Process;->killProcess|Ljava/lang/System;->exit",
     "killProcess/System.exit — رد الفعل عند الكشف", "عالية"),
]

# ترجمة الأنماط مرة واحدة (العنصر الثالث في كل عائلة)
FAMILIES = [(fid, fname, re.compile(rx), how, conf)
            for fid, fname, rx, how, conf in FAMILIES]

# كلمات تعليق تلقائي لنداءات التهيئة في سلسلة الإقلاع
INIT_TAGS = [
    ("PAIRIP", r"pairip|LicenseCheck"), ("Talsec", r"aheaditec|talsec"),
    ("Sentry", r"sentry"), ("Firebase", r"firebase|FirebaseApp|Firestor"),
    ("RootBeer", r"rootbeer|scottyab"), ("Integrity", r"integrity"),
    ("Flutter", r"flutter|FlutterEngine"), ("Fortress/Protector", r"fortress|protector|threat"),
    ("PiracyChecker", r"piracy"), ("Play Core", r"play/core"),
]

SECURITY_TEXT = re.compile(
    r"(?i)security alert|invalid app signature|app (may have been )?modified|developer ?mode"
    r"|emulator detected|root(ed)? detected|frida|hooking|proxy|vpn|tamper"
    r"|محاكي|أمان|اختراق|تطوير|هكر|وسيط|جذر|معدل")

TOOLISH_QUERIES = re.compile(
    r"(?i)httpcanary|reqable|pcapdroid|httptoolkit|charles|fiddler|proxy|magisk|topjohnwu"
    r"|xposed|lsposed|substrate|frida|supersu|superuser|root|emulator|bluestacks|nox|ldbl|memu")


# ------------------------------------------------------------------ manifest

def version_from_yml(tree: Path) -> tuple[str, str]:
    """apktool يكتب الإصدار في apktool.yml لا في الـ manifest."""
    y = tree / "apktool.yml"
    if y.exists():
        t = y.read_text(encoding="utf-8", errors="replace")
        vn = re.search(r'versionName:\s*"?([^"\n]+)"?', t)
        vc = re.search(r'versionCode:\s*"?([^"\n]+)"?', t)
        return (vn.group(1).strip() if vn else "?", vc.group(1).strip() if vc else "?")
    return "?", "?"


def parse_manifest(tree: Path):
    mf = tree / "AndroidManifest.xml"
    if not mf.exists():
        sys.exit(f"[!] لا يوجد AndroidManifest.xml في {tree} — فكّ الـ APK أولًا (أداة 01)")
    root = ET.parse(mf).getroot()
    vn, vc = version_from_yml(tree)
    app = root.find("application")
    out = {
        "package": root.get("package") or "?",
        "versionName": root.get(ANDROID_NS + "versionName") or root.get("versionName") or vn,
        "versionCode": root.get(ANDROID_NS + "versionCode") or root.get("versionCode") or vc,
        "app_class": app.get(ANDROID_NS + "name") if app is not None else None,
        "appComponentFactory": app.get(ANDROID_NS + "appComponentFactory") if app is not None else None,
        "permissions": [p.get(ANDROID_NS + "name") for p in root.iter("uses-permission")],
        "providers": [
            {"name": p.get(ANDROID_NS + "name"),
             "authorities": p.get(ANDROID_NS + "authorities")}
            for p in app.iter("provider")] if app is not None else [],
        "meta_data": [
            {"name": m.get(ANDROID_NS + "name"), "value": (m.get(ANDROID_NS + "value") or m.get(ANDROID_NS + "resource") or "")[:120]}
            for m in app.iter("meta-data")] if app is not None else [],
        "queries": [q.get(ANDROID_NS + "package") for q in root.iter("queries") for q in q.iter("package")],
        "launcher": None, "exported_count": 0,
    }
    for act in app.iter("activity") if app is not None else []:
        for f in act.iter("intent-filter"):
            actions = {a.get(ANDROID_NS + "name") for a in f.iter("action")}
            cats = {c.get(ANDROID_NS + "name") for c in f.iter("category")}
            if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in cats:
                out["launcher"] = act.get(ANDROID_NS + "name")
    out["exported_count"] = sum(
        1 for tag in ("activity", "service", "receiver", "provider")
        for e in (app.iter(tag) if app is not None else [])
        if e.get(ANDROID_NS + "exported") == "true")
    return out


# ----------------------------------------------------------- قراءة smali

def smali_dirs(tree: Path) -> list[Path]:
    return [d for d in tree.iterdir() if d.name.startswith("smali") and d.is_dir()]


def find_class_smali(tree: Path, cls: str | None) -> Path | None:
    if not cls:
        return None
    rel = cls.replace(".", "/") + ".smali"
    for d in smali_dirs(tree):
        p = d / rel
        if p.exists():
            return p
    return None


def class_from_path(p: Path) -> str:
    parts = p.with_suffix("").parts
    i = parts.index("smali") if "smali" in parts else 0
    # smali_classesN يبدأ أيضًا بـ 'smali'
    start = next(k for k, seg in enumerate(parts) if seg == "smali" or seg.startswith("smali_classes"))
    return ".".join(parts[start + 1:])


METHOD_RX = re.compile(r"^\.method\s+.*?([\w$<>]+)\(")
CONST_RX = re.compile(r"const-string\s+[vp]\d+,\s+\"(.*)\"")
INVOKE_RX = re.compile(r"invoke-[\w/]+\s+\{[^}]*\},\s+(L[\w/$]+;)->([\w$<>]+)")


def method_calls(smali_text: str, method_name: str) -> list[str]:
    """أمر استدعاءات/ثوابت داخل دالة محددة (بالترتيب)."""
    calls, cur = [], None
    for line in smali_text.splitlines():
        m = METHOD_RX.match(line)
        if m:
            cur = m.group(1)
            continue
        if cur != method_name:
            continue
        if (c := CONST_RX.search(line)):
            calls.append(f'"{c.group(1)}"')
        elif (iv := INVOKE_RX.search(line)):
            cls, meth = iv.group(1), iv.group(2)
            calls.append(f"{cls.replace('/', '.').strip('L;')}.{meth}()")
    return calls


def tag_calls(calls: list[str]) -> list[tuple[str, str]]:
    out = []
    for c in calls:
        tag = next((t for t, rx in [(n, re.compile(p)) for n, p in INIT_TAGS] if rx.search(c)), "")
        out.append((tag, c))
    return out


# ------------------------------------------------- المسح الشامل للعائلات

def scan_smali(tree: Path):
    any_rx = re.compile("|".join(f"({f[2].pattern})" for f in FAMILIES))
    hits: dict[str, list[dict]] = defaultdict(list)
    files_scanned = 0
    for d in smali_dirs(tree):
        for p in d.rglob("*.smali"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            files_scanned += 1
            if not any_rx.search(text):
                continue
            rel = str(p.relative_to(tree))
            cls = class_from_path(p)
            cur_method = "?"
            lines = text.splitlines()
            for i, line in enumerate(lines):
                m = METHOD_RX.match(line)
                if m:
                    cur_method = m.group(1)
                for fid, fname, rx, _how, _conf in FAMILIES:
                    if rx.search(line):
                        ctx = [c.group(1) for c in
                               (CONST_RX.search(l) for l in lines[max(0, i - 5):i + 6])
                               if c]
                        hits[fid].append({
                            "file": rel, "line": i + 1, "class": cls,
                            "method": cur_method, "code": line.strip()[:180],
                            "context_strings": ctx[:6]})
    return hits, files_scanned


def kill_map(hits) -> list[dict]:
    """من يستدعي الخروج: كلاس/دالة + النصوص المجاورة (رسالة الحوار غالبًا)."""
    out = []
    seen = set()
    for h in hits.get("exit_calls", []):
        key = (h["class"], h["method"])
        if key in seen:
            continue
        seen.add(key)
        out.append({"class": h["class"], "method": h["method"],
                    "file": h["file"], "line": h["line"],
                    "nearby_strings": h["context_strings"]})
    return out


# ------------------------------------------------------- Dart + native + NSC

def ensure_strings_dump(tree: Path, name: str, override: str | None) -> Path | None:
    if override:
        p = Path(override)
        return p if p.exists() else sys.exit(f"[!] ملف السلاسل غير موجود: {p}")
    lib = tree / "lib/arm64-v8a/libapp.so"
    if not lib.exists():
        return None
    out_dir = ROOT / "work" / name
    out_dir.mkdir(parents=True, exist_ok=True)
    dump = out_dir / f"{name.lower()}_libapp_strings.txt"
    if dump.exists() and dump.stat().st_size > 10_000:
        return dump
    print(f"[*] استخراج سلاسل libapp.so → {dump}")
    data = lib.read_bytes()
    strings = re.findall(rb"[\x20-\x7e]{8,}", data)
    dump.write_text(b"\n".join(strings).decode("ascii", "replace"), encoding="utf-8")
    return dump


DART_FAMILIES = [
    ("dart_endpoint", "مسارات API الأمنية/التحكم عن بُعد",
     r"/api/(securityCheck|app_security_settings|version)"),
    ("dart_frida", "Frida/خطافات (Dart)", r"frida|27042|gum-js-loop|memfd|linjector"),
    ("dart_root", "الجذر (Dart)", r"rooted|jailbreak|magisk|RootBeer|isRooted|RootedDevice"),
    ("dart_emulator", "المحاكي (Dart)", r"[Ee]mulator|goldfish|qemu"),
    ("dart_hook", "الخطافات (Dart)", r"[Hh]ook|Substrate|Cydia"),
    ("dart_proxy", "بروكسي/MITM/VPN (Dart)", r"[Pp]roxy|[Vv]pn|tun0|[Mm][Ii][Tt][Mm]"),
    ("dart_devmode", "Developer Mode (Dart)", r"[Dd]eveloper ?[Mm]ode|[Dd]eveloper [Oo]ptions"),
    ("dart_sig", "التوقيع/التلاعب (Dart)", r"[Ss]ignature|tamper|Tamper"),
    ("dart_integrity", "النزاهة (Dart)", r"[Ii]ntegrity|attestation"),
    ("dart_secure", "حجب الشاشة (Dart)", r"FLAG_SECURE|[Ss]etSecure|ScreenCapture|secure flag"),
    ("dart_win", "وحدات محرك حماية داخلي (win*)", r"\bwin[A-Z][A-Za-z]{4,}\b"),
    ("dart_channel", "قنوات Dart→Java", r"encrypter|fortress|talsec|_channel"),
]

DART_FAMILIES = [(fid, fname, re.compile(rx)) for fid, fname, rx in DART_FAMILIES]


def scan_dart(dump: Path | None):
    hits: dict[str, list[dict]] = defaultdict(list)
    if not dump:
        return hits
    lines = dump.read_text(encoding="utf-8", errors="replace").splitlines()
    for i, line in enumerate(lines):
        for fid, _name, rx in DART_FAMILIES:
            if rx.search(line):
                hits[fid].append({"line": i + 1, "text": line.strip()[:200]})
    return hits


NATIVE_MAP = {
    "libts.so": "Talsec RASP native", "libapp_fortress_native.so": "Fortress JNI (كواشف native)",
    "libtoolChecker.so": "RootBeer", "libapp.so": "منطق Flutter (Dart AOT)",
    "libflutter.so": "محرك Flutter", "libsentry-android.so": "Sentry",
    "libpairipcore.so": "PAIRIP VM", "libsecure-preferences.so": "تشفير Preferences",
}

NATIVE_SCAN = re.compile(rb"frida|27042|/proc/self/maps|/proc/net/tcp|magisk|supersu|TracerPid|qemu|goldfish|memfd")


def scan_native(tree: Path):
    out, libdir = [], tree / "lib/arm64-v8a"
    if not libdir.exists():
        return out
    for so in sorted(libdir.glob("*.so")):
        role = NATIVE_MAP.get(so.name, "")
        found = []
        try:
            if so.stat().st_size < 45_000_000:
                data = so.read_bytes()
                for pat in {p.decode() for p in NATIVE_SCAN.findall(data)}:
                    found.append(pat)
        except OSError:
            pass
        out.append({"lib": so.name, "size_mb": round(so.stat().st_size / 1e6, 1),
                    "role": role, "security_strings": sorted(found)[:10]})
    return out


def parse_nsc(tree: Path):
    for p in (tree / "res/xml").glob("network_security_config*.xml"):
        txt = p.read_text(encoding="utf-8", errors="replace")
        domains = re.findall(r"<domain[^>]*>([^<]+)<", txt)
        pins = re.findall(r"<pin[^>]*>", txt)
        exp = re.findall(r'expiration="([\d-]+)"', txt)
        certs = re.findall(r'<certificates[^>]*src="([^"]+)"', txt)
        return {"file": str(p.relative_to(tree)), "domains": domains,
                "pin_count": len(pins), "expirations": exp, "cert_sources": certs}
    return None


# ------------------------------------------------------------------ التقرير

def build_report(tree: Path, name: str, mf: dict, boot: dict, hits, files_scanned: int,
                 dart_hits, native, nsc, kills) -> str:
    R = [f"# فحص ثابت — تسلسل الإقلاع + جرد الحمايات: {mf['package']}", "",
         f"- الشجرة: `{tree}` | الإصدار: v{mf['versionName']} ({mf['versionCode']})",
         f"- التاريخ: {datetime.now():%Y-%m-%d %H:%M} | ملفات smali المفحوصة: {files_scanned:,}",
         f"- المنهجية: كل نتيجة **مثبت** (بموضع file:line) — الترتيب بين الخطوات الجزئية استنتاج من الكود", "",]

    # 1) تسلسل الإقلاع
    R += ["## 1. تسلسل الإقلاع الثابت", "", "| الترتيب | المكوّن | الدليل/الاستدعاءات |", "|---|---|---|"]
    R.append(f"| 0 | ContentProviders (تنطلق قبل Application.onCreate — سلوك المنصة) | " +
             ("; ".join(f"`{p['name']}` ({p['authorities']})" for p in mf["providers"]) or "—") + " |")
    R.append(f"| 1 | appComponentFactory (نقطة اعتراض تحميل المكونات) | `{mf['appComponentFactory'] or '—'}` |")
    ac = boot["app_smali"]
    if ac:
        R.append(f"| 2 | Application: `{boot['app_class']}` (`{boot['app_smali']}`) | |")
        for meth in ("attachBaseContext", "onCreate"):
            calls = boot["application_calls"].get(meth, [])
            if calls:
                R.append(f"| 2a | `{meth}()` | " + " → ".join(
                    (f"**[{t}]** `{c}`" if t else f"`{c}`") for t, c in calls[:18]) + " |")
    else:
        R.append(f"| 2 | Application: `{boot['app_class']}` — **smali غير موجود** | |")
    if boot["main_activity_calls"]:
        R.append(f"| 3 | Activity الابتدائي `{mf['launcher']}` onCreate | " + " → ".join(
            (f"**[{t}]** `{c}`" if t else f"`{c}`") for t, c in boot["main_activity_tagged"][:14]) + " |")
    R.append(f"| 4 | MethodChannel المسجلة في Java | " +
             ("; ".join(f"`{c}`" for c in boot["channels"]) or "—") + " |")
    R.append(f"| 5 | الأذونات: {len(mf['permissions'])} | مكونات مصدّرة: {mf['exported_count']} |")
    R += ["", "> قراءة الجدول: `[PAIRIP]` يعني أن النداء يخص PAIRIP — هذا هو **سلاسل تهيئة الحماية** عند الإقلاع."]

    # 2) جرد الحمايات
    R += ["", "## 2. جرد الحمايات (حسب العائلة)", "",
          "| العائلة | المواضع | أهم الملفات | آلية الفحص | الثقة |", "|---|---|---|---|---|"]
    for fid, fname, _rx, how, conf in FAMILIES:
        hs = hits.get(fid, [])
        if not hs:
            continue
        top_files = list(dict.fromkeys(h["file"] for h in hs))[:3]
        R.append(f"| **{fname}** | {len(hs)} | " + "; ".join(f"`{f}`" for f in top_files) +
                 f" | {how} | {conf} |")
    R.append("")
    for fid, fname, _rx, _how, _conf in FAMILIES:
        hs = hits.get(fid, [])
        if not hs:
            continue
        R += [f"### {fname} — الأدلة", ""]
        for h in hs[:10]:
            R.append(f"- `{h['file']}:{h['line']}` في `{h['method']}()`: `{h['code'][:130]}`")
            for s in h["context_strings"][:3]:
                R.append(f"  - نص مجاور: `\"{s[:100]}\"`")
        if len(hs) > 10:
            R.append(f"- … و{len(hs) - 10} موضعًا آخر (الكل في protections.json)")
        R.append("")

    # 3) من يقتل التطبيق
    R += ["## 3. خريطة «من يقتل التطبيق» (killProcess/System.exit)", ""]
    if kills:
        for k in kills:
            R.append(f"- **`{k['class']}.{k['method']}()`** (`{k['file']}:{k['line']}`)")
            for s in k["nearby_strings"][:4]:
                R.append(f"  - نص مجاور: `\"{s[:120]}\"`")
    else:
        R.append("- لا استدعاءات خروج في smali — القرار يُتخذ في Dart أو عبر مكتبة خارجية")

    # 4) نصوص أمنية
    sec_texts = hits.get("security_texts", [])
    R += ["", "## 4. نصوص الحوارات/الرسائل الأمنية ومصدرها", ""]
    if sec_texts:
        for h in sec_texts[:12]:
            R.append(f"- `{h['file']}:{h['line']}`: `\"{h['text']}\"`")
    else:
        R.append("- لا نصوص أمنية ظاهرة في smali (قد تكون في resources أو Dart)")

    # 5) Dart
    R += ["", "## 5. حمايات Dart (من سلاسل libapp.so)", ""]
    if dart_hits:
        for fid, fname, _rx in DART_FAMILIES:
            hs = dart_hits.get(fid, [])
            if not hs:
                continue
            uniq = list({h["text"] for h in hs})
            R.append(f"- **{fname}** ×{len(hs)}: " +
                     "; ".join(f"`{u[:70]}`" for u in uniq[:8]) + (f" (+{len(uniq)-8})" if len(uniq) > 8 else ""))
    else:
        R.append("- لا سلاسل libapp.so متاحة (التطبيق ليس Flutter؟)")

    # 6) native
    R += ["", "## 6. المكتبات الأصلية (native)", "",
          "| المكتبة | MB | الدور | سلاسل أمنية |", "|---|---|---|---|"]
    for n in native:
        R.append(f"| `{n['lib']}` | {n['size_mb']} | {n['role'] or '—'} | " +
                 (", ".join(f"`{s}`" for s in n["security_strings"][:6]) or "—") + " |")

    # 7) NSC
    R += ["", "## 7. Network Security Config وpinning", ""]
    if nsc:
        R.append(f"- الملف: `{nsc['file']}` | دومينات: {nsc['domains']} | عدد pins: {nsc['pin_count']}")
        R.append(f"- مصادر الثقة: {nsc['cert_sources']}")
        for e in nsc["expirations"]:
            try:
                days = (date.fromisoformat(e) - date.today()).days
                R.append(f"- ⚠️ pin-set ينتهي **{e}** (باقي {days} يومًا — انتهاؤه يكسر pinning)" +
                         (" — **قريب جدًا!**" if days < 60 else ""))
            except ValueError:
                pass
    else:
        R.append("- لا NSC — التطبيق يثق بمخزن النظام الافتراضي")

    # 8) queries
    tools_q = [q for q in mf["queries"] if q and TOOLISH_QUERIES.search(q)]
    R += ["", "## 8. فحص تعداد الحزم (<queries>)", "",
          f"- إجمالي الحزم المفحوصة: **{len(mf['queries'])}** — منها مرشحة كأدوات اختراق/فحص: **{len(tools_q)}**"]
    if tools_q:
        R += [f"  - `{q}`" for q in tools_q[:30]]

    R += ["", "---", "## منهجية الإثبات",
          "- كل نتيجة أعلاه **مثبت**: مشاهدة حرفيًا في سطر كود بموضعه file:line.",
          "- «الترتيب» في تسلسل الإقلاع: الملاحظة أن providers تُستدعى قبل Application.onCreate سلوك موثق من المنصة؛ تسلسل الاستدعاءات داخل كل دالة كما وردت في smali.",
          "- عائلة `device_props`/`shell_exec` قد تحمل إيجابيات كاذبة (قراءات Build/exec عادية) — الأدلة معروضة لتحكيمك.",
          "- حمايات Dart مستخرجة من سلاسل libapp.so: النص موجود فعلًا، ودوره الدقيق (منطق فحص فعلي مقابل مجرد نص) استنتاج.",
          "- JSON الكامل: `protections.json`."]
    return "\n".join(R)


# --------------------------------------------------------------------- main

def main() -> None:
    ap = argparse.ArgumentParser(description="فحص ثابت: تسلسل الإقلاع + جرد الحمايات (أداة 11)")
    ap.add_argument("--dir", required=True, help="شجرة الفك (apktool) للتطبيق")
    ap.add_argument("--name", help="اسم مجلد العمل (افتراضيًا آخر جزء من مسار --dir)")
    ap.add_argument("--strings", help="مسار ملف سلاسل libapp.so جاهز (اختياري)")
    ap.add_argument("--out", help="مجلد الإخراج (افتراضيًا work/<name>/static_recon)")
    args = ap.parse_args()

    tree = Path(args.dir).resolve()
    if not tree.exists():
        sys.exit(f"[!] المجلد غير موجود: {tree}")
    name = args.name or tree.name.replace("_decoded", "")
    out = Path(args.out) if args.out else ROOT / "work" / name / "static_recon"
    out.mkdir(parents=True, exist_ok=True)

    print(f"[*] الـ manifest…")
    mf = parse_manifest(tree)
    print(f"[*] سلسلة الإقلاع: {mf['app_class']} → {mf['launcher']}")
    app_smali = find_class_smali(tree, mf["app_class"])
    main_smali = find_class_smali(tree, mf["launcher"])
    boot = {
        "app_class": mf["app_class"], "app_smali": str(app_smali) if app_smali else None,
        "application_calls": {}, "main_activity_calls": [], "main_activity_tagged": [],
        "channels": [],
    }
    if app_smali:
        text = app_smali.read_text(encoding="utf-8", errors="replace")
        for meth in ("attachBaseContext", "onCreate"):
            boot["application_calls"][meth] = tag_calls(method_calls(text, meth))
    if main_smali:
        mcalls = method_calls(main_smali.read_text(encoding="utf-8", errors="replace"), "onCreate")
        boot["main_activity_calls"] = mcalls
        boot["main_activity_tagged"] = tag_calls(mcalls)
    # قنوات MethodChannel في كل smali
    ch_rx = re.compile(r"Lio/flutter/plugin/common/MethodChannel;-><init>")
    const_rx2 = re.compile(r'const-string\s+[vp]\d+,\s+"([\w./-]+)"')
    seen_ch = set()
    for d in smali_dirs(tree):
        for p in d.rglob("*.smali"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if "MethodChannel;-><init>" not in text:
                continue
            lines = text.splitlines()
            for i, line in enumerate(lines):
                if ch_rx.search(line):
                    for l in reversed(lines[max(0, i - 6):i]):
                        c = const_rx2.search(l)
                        if c and ("/" in c.group(1) or len(c.group(1)) > 6):
                            if c.group(1) not in seen_ch:
                                seen_ch.add(c.group(1))
                                boot["channels"].append(c.group(1))
                            break
    print(f"[*] المسح الشامل لـ {len(smali_dirs(tree))} مجلدات smali (قد يدوم دقيقة على الأشجار الكبيرة)…")
    hits, files_scanned = scan_smali(tree)
    # نصوص أمنية من smali
    sec = []
    for d in smali_dirs(tree):
        for p in d.rglob("*.smali"):
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not SECURITY_TEXT.search(text):
                continue
            for i, line in enumerate(text.splitlines()):
                c = CONST_RX.search(line)
                if c and SECURITY_TEXT.search(c.group(1)):
                    sec.append({"file": str(p.relative_to(tree)), "line": i + 1,
                                "text": c.group(1)[:200]})
    hits["security_texts"] = sec

    print("[*] سلاسل Dart…")
    dump = ensure_strings_dump(tree, name, args.strings)
    dart_hits = scan_dart(dump)
    print("[*] native + NSC…")
    native = scan_native(tree)
    nsc = parse_nsc(tree)
    kills = kill_map(hits)

    print("[*] كتابة التقرير…")
    rep = build_report(tree, name, mf, boot, hits, files_scanned, dart_hits, native, nsc, kills)
    (out / "report.md").write_text(rep, encoding="utf-8")
    (out / "protections.json").write_text(json.dumps({
        "manifest": mf, "boot": {k: v for k, v in boot.items()},
        "families": {k: v for k, v in hits.items()}, "dart": dict(dart_hits),
        "native": native, "nsc": nsc, "kills": kills,
    }, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"[✓] التقرير: {out / 'report.md'}")
    print(f"[✓] JSON:     {out / 'protections.json'}")


if __name__ == "__main__":
    main()
