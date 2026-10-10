#!/usr/bin/env python3
"""أداة 09 — مراقب الإقلاع الحي: ماذا يحدث لحظة تشغيل التطبيق وأي الحمايات تشتعل؟

بدون Frida وبدون أي أثر مرئي على التطبيق — يعمل على النسخة الأصلية والنسخة
المعدلة على حد سواء. يراقب ثلاث قنوات متزامنة ويبني منها خط زمني موحد:

  1. logcat مباشر (مفلتر على PID التطبيق) مصنّف آليًا: PAIRIP/Talsec/Fortress/
     RootBeer/Play Integrity/الحوارات الأمنية/الأعطال/أول الدومينات الملاموسة.
  2. لقطات واجهة دورية (uiautomator dump) تلتقط حوارات الحماية نصيًا — حتى
     الحوارات المرسومة من Dart عبر MethodChannel (أسلوب TebVerse) تُرى هنا.
  3. نبض العملية: لحظة بدء التشغيل البارد (am start -W) ولحظة موت العملية.

الاستخدام:
    python tools/09_boot_monitor.py --package com.plebits.saboratv
    python tools/09_boot_monitor.py --package com.teb.learners --duration 120
    python tools/09_boot_monitor.py --package com.ahmedmancy.MentoApp --activity .MainActivity

المخرجات (work/<NAME>/boot_monitor/):
    boot_log.txt   — سجل logcat الخام كاملًا
    events.jsonl   — الخط الزمني المصنّف (ثانية واحدة دقة)
    report.md      — تقرير مقروء: خلاصة الحمايات + الحوارات + الخط الزمني
    shot_*.png     — لقطات شاشة عند اكتشاف حوار حماية

قواعد سكربتات الحملة: يفشل بصوت عالٍ عند غياب جهاز/تطبيق، ولا يكتب خارج مجلد مخرجاته.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# ---------------------------------------------------------------- أدوات adb

def find_adb() -> str:
    """مسار adb: من PATH أو موضع SDK القياسي على ويندوز."""
    import shutil
    p = shutil.which("adb")
    if p:
        return p
    for cand in (
        Path.home() / "AppData/Local/Android/Sdk/platform-tools/adb.exe",
        Path("C:/Android/Sdk/platform-tools/adb.exe"),
    ):
        if cand.exists():
            return str(cand)
    sys.exit("[!] لم يُعثر على adb — أضفه إلى PATH أو ثبّت Android platform-tools")


class Adb:
    def __init__(self, serial: str | None):
        self.adb = find_adb()
        self.serial = serial
        if not serial:
            devs = self._devices()
            if not devs:
                sys.exit("[!] لا يوجد جهاز متصل — وصّل الهاتف (USB debugging) أو شغّل المحاكي")
            if len(devs) > 1:
                sys.exit(f"[!] أكثر من جهاز متصل — حدّد واحدًا بـ --serial من: {devs}")
            self.serial = devs[0]

    def _devices(self) -> list[str]:
        out = self._run(["devices"])
        return [l.split()[0] for l in out.splitlines()[1:] if l.strip() and "offline" not in l]

    def _run(self, args: list[str], timeout: int = 15) -> str:
        cmd = [self.adb, *args]
        if self.serial:
            cmd = [self.adb, "-s", self.serial, *args]
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return r.stdout.decode("utf-8", "replace") + r.stderr.decode("utf-8", "replace")

    def shell(self, cmd: str, timeout: int = 25) -> str:
        return self._run(["shell", cmd], timeout=timeout)

    def exec_out_bytes(self, cmd: str, timeout: int = 25) -> bytes:
        r = subprocess.run([self.adb, "-s", self.serial, "exec-out", cmd],
                           capture_output=True, timeout=timeout)
        return r.stdout

    def check_app(self, pkg: str) -> None:
        out = self.shell(f"pm path {pkg}")
        if "package:" not in out:
            sys.exit(f"[!] التطبيق {pkg} غير مثبت على {self.serial} — ثبّت الأصل أو النسخة المعدلة أولًا")

    def pid_of(self, pkg: str) -> int | None:
        out = self.shell(f"pidof {pkg}").strip()
        try:
            return int(out.split()[0])
        except (ValueError, IndexError):
            return None

    def launcher_activity(self, pkg: str) -> str:
        out = self.shell(f"cmd package resolve-activity --brief -c android.intent.category.LAUNCHER {pkg}")
        lines = [l.strip() for l in out.splitlines() if l.strip()]
        for l in lines:
            if "/" in l and not l.startswith(("priority", "PreferenceKey")):
                return l.split()[-1]
        sys.exit(f"[!] لم أعثر على activity الإطلاق لـ {pkg} — مرّر --activity يدويًا")

    def screenshot(self, path: Path) -> bool:
        try:
            data = self.exec_out_bytes("screencap -p", timeout=30)
            if len(data) > 1000:
                path.write_bytes(data)
                return True
        except subprocess.TimeoutExpired:
            pass
        return False


# ------------------------------------------------------- تصنيف سطور logcat

CATEGORIES: list[tuple[str, re.Pattern]] = [
    ("pairip",        re.compile(r"(?i)pairip|licenscheck|license ?check|licensing verif")),
    ("integrity",     re.compile(r"(?i)integrity|play\.core\.integrity|PlayIntegrity")),
    ("talsec",        re.compile(r"(?i)talsec|aheaditec|free.?rasp")),
    ("fortress",      re.compile(r"(?i)fortress|threatcent(er|re)|flutter_protector|app_fortress")),
    ("rootbeer",      re.compile(r"(?i)rootbeer|scottyab|RootBeer")),
    ("piracy",        re.compile(r"(?i)piracycheck(er)?|store_checker|signature_checker")),
    ("signature",     re.compile(r"(?i)signature|signing ?cert|invalid app signature|tamper")),
    ("security_msg",  re.compile(r"(?i)security alert|developer ?mode|app may have been modified|"
                                 r"emulator|frida|proxy detect|vpn detect|hooking|"
                                 r"محاكي|أمان|اختراق|تطوير|هكر|وسيط")),
    ("crash",         re.compile(r"FATAL EXCEPTION|has died|ANR in |SIGSEGV|SIGABRT|tombstone|"
                                 r"Force finishing activity|Force removing activity")),
    ("flutter",       re.compile(r"E/Flutter|FlutterJNI|MethodChannel|FlutterActivity|"
                                 r"Error getting version|Attempt to invoke")),
    ("firebase",      re.compile(r"(?i)firebase|FCM|Firestor(e|y)|Crashlytics|identitytoolkit")),
    ("sentry",        re.compile(r"(?i)sentry")),
    ("net",           re.compile(r"https?://[^\s\"'<>]+")),
    ("exit",          re.compile(r"(?i)System\.exit|killProcess|Process .* exited|exiting")),
]

# كلمات حوارات الحماية في لقطات الواجهة (عربي + إنجليزي)
DIALOG_WORDS = re.compile(
    r"(?i)security|developer|modified|tamper|root|emulator|frida|proxy|vpn|"
    r"license|integrity|blocked|blocked|محاكي|أمان|اختراق|تطوير|هكر|وسيط|حماية|معدل")


def classify(line: str) -> tuple[str, str] | None:
    """يعيد (الفئة، الجزء المطابق) لأول فئة تطابق السطر."""
    m = CATEGORIES[0]
    for cat, rx in CATEGORIES:
        m = rx.search(line)
        if m:
            return cat, m.group(0)
    return None


def logcat_pid(line: str) -> int | None:
    """استخراج PID من سطر threadtime: MM-DD HH:MM:SS.mmm PID TID LEVEL TAG: msg"""
    parts = line.split(maxsplit=6)
    if len(parts) >= 6 and parts[2].isdigit():
        return int(parts[2])
    return None


# ------------------------------------------------------------------ المراقب

class BootMonitor:
    def __init__(self, args):
        self.args = args
        self.adb = Adb(args.serial)
        self.pkg = args.package
        self.out: Path = args.out or (ROOT / "work" / args.name / "boot_monitor")
        self.out.mkdir(parents=True, exist_ok=True)
        self.t0 = time.monotonic()
        self.events: list[dict] = []
        self.lock = threading.Lock()
        self.pid: int | None = None
        self.death_at: float | None = None
        self.log_f = open(self.out / "boot_log.txt", "w", encoding="utf-8")
        self.evt_f = open(self.out / "events.jsonl", "w", encoding="utf-8")
        self.last_dialog_text = ""
        self.cat_counts: Counter = Counter()
        self.hosts: list[str] = []

    def t(self) -> float:
        return round(time.monotonic() - self.t0, 2)

    def event(self, source: str, cat: str, text: str, force: bool = False) -> None:
        with self.lock:
            if not force and self.cat_counts[cat] > 400:   # حصانة ضد الفيضان
                return
            self.cat_counts[cat] += 1
            e = {"t": self.t(), "source": source, "cat": cat, "text": text[:400]}
            self.events.append(e)
            self.evt_f.write(json.dumps(e, ensure_ascii=False) + "\n")
            if cat == "net":
                for u in re.findall(r"https?://[^\s\"'<>]+", text):
                    host = u.split("/")[2]
                    if host not in self.hosts:
                        self.hosts.append(host)
            print(f"[{e['t']:>7.2f}s][{source}:{cat}] {text[:140]}")

    # -- القناة 1: logcat -------------------------------------------------
    def logcat_thread(self) -> None:
        p = subprocess.Popen([self.adb.adb, "-s", self.adb.serial, "logcat",
                              "-v", "threadtime", "-T", "1"],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        assert p.stdout is not None
        for raw in p.stdout:
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            self.log_f.write(line + "\n")
            if self.pid is not None and logcat_pid(line) not in (self.pid, None):
                continue
            if self.pkg in line:
                pass  # سطر يحمل اسم الحزمة يُقبل حتى لو لم يصل PID بعد
            elif self.pid is None:
                continue
            hit = classify(line)
            if hit:
                self.event("logcat", hit[0], line.strip())
            if self.death_at and time.monotonic() - self.t0 - self.death_at > 3:
                p.kill()
                return
        # اكتمل التيار = ماتت العملية أو انقطع logcat

    # -- القناة 2: لقطات الواجهة -------------------------------------------
    def ui_thread(self) -> None:
        while True:
            now = self.t()
            if now > self.args.duration:
                return
            time.sleep(self.args.ui_interval)
            try:
                xml_s = self.adb.shell("uiautomator dump /sdcard/bm_ui.xml && cat /sdcard/bm_ui.xml",
                                       timeout=20)
                if "<hierarchy" not in xml_s:
                    continue
                texts = re.findall(r'text="([^"]{2,})"', xml_s)
                blob = " | ".join(t for t in texts if t.strip())
                if blob and DIALOG_WORDS.search(blob) and blob != self.last_dialog_text:
                    self.last_dialog_text = blob
                    self.event("ui", "dialog", blob, force=True)
                    shot = self.out / f"shot_{int(now):04d}.png"
                    self.adb.screenshot(shot)
            except (subprocess.TimeoutExpired, OSError):
                continue  # dump يفشل أحيانًا أثناء الرسوم المتحركة — عادي

    # -- القناة 3: نبض العملية ---------------------------------------------
    def pulse_thread(self) -> None:
        while self.t() < self.args.duration:
            time.sleep(1.5)
            pid = self.adb.pid_of(self.pkg)
            if self.pid is None and pid:
                self.pid = pid
                self.event("proc", "proc", f"PID={pid}", force=True)
            elif self.pid and pid is None and self.death_at is None:
                self.death_at = self.t()
                self.event("proc", "proc", f"العملية ماتت عند t={self.death_at}s — "
                                           f"إما خروج ذاتي (حماية) أو crash", force=True)
            if self.death_at and self.t() - self.death_at > 3:
                return

    # -- التشغيل -------------------------------------------------------------
    def run(self) -> None:
        self.adb.check_app(self.pkg)
        activity = self.args.activity or self.adb.launcher_activity(self.pkg)
        print(f"[*] الجهاز: {self.adb.serial} | الحزمة: {self.pkg} | activity: {activity}")

        # إقلاع بارد دائمًا
        self.adb.shell(f"am force-stop {self.pkg}")
        time.sleep(1)
        self.log_f = open(self.out / "boot_log.txt", "w", encoding="utf-8")
        self.evt_f = open(self.out / "events.jsonl", "w", encoding="utf-8")

        lc = threading.Thread(target=self.logcat_thread, daemon=True)
        ui = threading.Thread(target=self.ui_thread, daemon=True)
        pl = threading.Thread(target=self.pulse_thread, daemon=True)
        for th in (lc, ui, pl):
            th.start()

        start_out = self.adb.shell(f"am start -W -n {activity}", timeout=40)
        self.t0 = time.monotonic()   # صفر الخط الزمني = لحظة الإطلاق الفعلية
        self.event("proc", "start", start_out.replace("\n", " ; "), force=True)

        for th in (lc, ui, pl):
            th.join(timeout=self.args.duration + 10)
        self.finish(activity)

    def finish(self, activity: str) -> None:
        self.log_f.close(); self.evt_f.close()
        top = Counter({k: v for k, v in self.cat_counts.items()})
        by_cat: dict[str, list[dict]] = {}
        for e in self.events:
            by_cat.setdefault(e["cat"], []).append(e)

        rep = [f"# تقرير مراقبة الإقلاع — {self.pkg}", "",
               f"- الجهاز: `{self.adb.serial}` | التاريخ: {datetime.now():%Y-%m-%d %H:%M}",
               f"- الإطلاق: `{activity}`",
               f"- مدة المراقبة: {self.args.duration}s | الأحداث: {len(self.events)}", "",
               "## أرقام الإقلاع", "```", start_out.strip(), "```", "",
               "## الحمايات التي اشتعلت (حسب الفئة)", ""]
        if top:
            for cat, n in top.most_common():
                first = next(e for e in self.events if e["cat"] == cat)
                rep.append(f"- **{cat}** ×{n} — أول ظهور t={first['t']}s: `{first['text'][:120]}`")
        else:
            rep.append("- لا شيء — لم تُلتقط أحداث حماية (توقّع: نسخة معدلة معطّلة الحمايات، أو حماية صامتة)")
        rep += ["", "## حوارات الحماية المرصودة على الواجهة", ""]
        dlg = [e for e in self.events if e["cat"] == "dialog"]
        if dlg:
            for e in dlg:
                rep.append(f"- **t={e['t']}s**: {e['text']}")
        else:
            rep.append("- لا حوارات ظاهرة خلال المراقبة")
        rep += ["", "## أول الاتصالات الشبكية في السجل", ""]
        rep += [f"- `{h}`" for h in self.hosts[:25]] or ["- لا شيء في logcat (الترافيك الحقيقي عبر mitmproxy — أداة 03/حزمة التقاط)"]
        if self.death_at:
            rep += ["", f"## ⚠️ العملية ماتت عند t={self.death_at}s",
                    "راجع آخر أسطر `boot_log.txt` وحدث `crash`/`exit` — مرشح قوي لحماية قتلت التشغيل."]
        rep += ["", "## الخط الزمني الكامل", "", "| t (s) | المصدر | الفئة | الحدث |", "|---|---|---|---|"]
        for e in self.events:
            rep.append(f"| {e['t']} | {e['source']} | {e['cat']} | {e['text'][:160]} |")
        rp = self.out / "report.md"
        rp.write_text("\n".join(rep), encoding="utf-8")
        print(f"\n[✓] التقرير: {rp}")


def main() -> None:
    ap = argparse.ArgumentParser(description="مراقبة إقلاع التطبيق وحماياته بلا Frida (أداة 09)")
    ap.add_argument("--package", required=True, help="اسم الحزمة، مثل com.plebits.saboratv")
    ap.add_argument("--name", help="اسم مجلد العمل (افتراضيًا آخر جزء من الحزمة)")
    ap.add_argument("--serial", help="سيريال الجهاز إن تعددت الأجهزة")
    ap.add_argument("--activity", help="الـ activity الابتدائي صراحة (افتراضيًا يُستنتج)")
    ap.add_argument("--duration", type=int, default=90, help="مدة المراقبة بالثواني (90)")
    ap.add_argument("--ui-interval", type=float, default=4.0, help="فاصل لقطات الواجهة (4s)")
    ap.add_argument("--out", help="مجلد الإخراج (افتراضيًا work/<name>/boot_monitor)")
    args = ap.parse_args()
    args.name = args.name or args.package.split(".")[-1]
    BootMonitor(args).run()


if __name__ == "__main__":
    main()
