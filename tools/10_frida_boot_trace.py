#!/usr/bin/env python3
"""أداة 10 — تتبع إقلاع عميق بـ Frida: من يفحص ماذا، وبأي نتيجة، لحظة بدء التشغيل.

يركّب خطافات على كل السطوح التي تشتغل بها الحمايات الذاتية (موثقة من Mento/
TebVerse/MIDEO/Sabora — docs/app_logic/) ويطبع خطًا زمنيًا حيًا:

  - مخارج العملية: System.exit / Runtime.exit / killProcess — مع **مكفّ تتبع
    الدالة المستدعية** (من أي كلاس حماية جاء القرار) — وباختيارك يمنعها فيستمر
    التطبيق رغم كل الفحوص (وضع الاستكشاف).
  - الحوارات: AlertDialog/BottomSheet (title+message) — حوارات الأمان.
  - إعدادات التطوير: Settings.Secure/Global.getInt (development_settings_enabled…).
  - التوقيع: getPackageInfo بأعلام GET_SIGNATURES/GET_SIGNING_CERTIFICATES —
    يطبع SHA-256 لكل شهادة يقرأها التطبيق (يبدو من يقارن بالبصمة المتوقعة).
  - فحوص الملفات: File.exists/canRead على مسارات su/magisk/xposed/frida/proc.
  - الأوامر: Runtime.exec / ProcessBuilder (pm list packages, getprop…).
  - تحميل المكتبات: System.loadLibrary + dlopen الأصلي (ترتيب إقلاع natives).
  - الشبكة والبروكسي: NetworkInterface (tun0=VPN)، http.proxyHost، مقابض
    connect() (أول وجهات TCP فعلية)، بناء طلبات okhttp3.
  - جسور Flutter: StandardMethodCodec.decodeMethodCall — كل نداء Dart→Java
    (فحوص Fortress/devmode/file_encrypter…) باسم الدالة ووسائطها.
  - RootBeer وPAIRIP مباشرة عند وجودهما.
  - جرد الكلاسات والمكتبات المحمّلة فعليًا بعد N ثانية — أي حزم الحماية عاشت.

الاستخدام:
    # على نسخة معدلة (builds/) — كل الحمايات معطلة وFrida يتحرك بحرية:
    python tools/10_frida_boot_trace.py --package com.plebits.saboratv

    # على النسخة الأصلية — يظهر لك *أي* حماية تقتل العملية ولماذا:
    python tools/10_frida_boot_trace.py --package com.teb.learners --observe-exit

المتطلبات: frida-server 17.x يعمل على الجهاز (السكربت يطبع أوامر التجهيز إن غاب).
المخرجات: work/<NAME>/frida_trace/{events.jsonl, report.md}

قواعد سكربتات الحملة: يفشل بصوت عالٍ عند غياب جهاز/سيرفر، ولا يكتب خارج مجلد مخرجاته.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

JS = r"""
'use strict';
var counts = {};
function evt(cat, detail) {
  counts[cat] = (counts[cat] || 0) + 1;
  if (counts[cat] > 600) return;
  send({type: 'evt', cat: cat, detail: String(detail).substring(0, 600)});
}
function stack(maxLines) {
  try {
    var s = Java.use('android.util.Log').getStackTraceString(
        Java.use('java.lang.Exception').$new());
    var lines = s.split('\n').slice(0, (maxLines || 6) + 1).join(' | ');
    return lines;
  } catch (e) { return ''; }
}
function tryHook(name, fn) {
  try { fn(); } catch (e) { evt('hook_error', name + ': ' + e); }
}
var INTERESTING_KEYS = ['development_settings_enabled','adb_enabled',
  'wireless_debugging_enabled','verify_apps','package_verifier_enable',
  'install_non_market_apps'];
var SUSPICIOUS_PATH = /su\b|magisk|xposed|lsposed|frida|busybox|superuser|supersu|\/data\/local\/tmp|\/proc\/(self|version|cpuinfo)/i;
var dialogSeen = {};

function hookJava() {
  Java.perform(function () {
    // 1) مخارج العملية -----------------------------------------------------
    tryHook('System.exit', function () {
      var Sys = Java.use('java.lang.System');
      Sys.exit.implementation = function (code) {
        evt(BLOCK_EXIT ? 'exit_blocked' : 'exit', 'System.exit(' + code + ') ← ' + stack(8));
        if (!BLOCK_EXIT) return this.exit(code);
      };
    });
    tryHook('Runtime.exit', function () {
      var Rt = Java.use('java.lang.Runtime');
      Rt.exit.implementation = function (code) {
        evt(BLOCK_EXIT ? 'exit_blocked' : 'exit', 'Runtime.exit(' + code + ') ← ' + stack(8));
        if (!BLOCK_EXIT) return this.exit(code);
      };
      Rt.halt.implementation = function (code) {
        evt(BLOCK_EXIT ? 'exit_blocked' : 'exit', 'Runtime.halt(' + code + ') ← ' + stack(8));
        if (!BLOCK_EXIT) return this.halt(code);
      };
    });
    tryHook('killProcess', function () {
      var Pk = Java.use('android.os.Process');
      Pk.killProcess.overload('int').implementation = function (pid) {
        evt(BLOCK_EXIT ? 'exit_blocked' : 'exit', 'killProcess(' + pid + ') ← ' + stack(8));
        if (!BLOCK_EXIT) return this.killProcess(pid);
      };
    });

    // 2) الحوارات ----------------------------------------------------------
    tryHook('AlertDialog.Builder', function () {
      var B = Java.use('android.app.AlertDialog$Builder');
      B.setTitle.overload('java.lang.CharSequence').implementation = function (t) {
        this._bmTitle = t; return this.setTitle(t);
      };
      B.setMessage.overload('java.lang.CharSequence').implementation = function (m) {
        var key = '' + this._bmTitle + '|' + m;
        if (!dialogSeen[key]) {
          dialogSeen[key] = 1;
          evt('dialog', 'AlertDialog: ' + this._bmTitle + ' — ' + m);
        }
        return this.setMessage(m);
      };
    });
    tryHook('BottomSheetDialog', function () {
      var D = Java.use('com.google.android.material.bottomsheet.BottomSheetDialog');
      D.show.implementation = function () {
        evt('dialog', 'BottomSheetDialog.show ← ' + stack(5));
        return this.show();
      };
    });

    // 3) إعدادات التطوير -----------------------------------------------------
    tryHook('Settings.getInt', function () {
      ['android.provider.Settings$Secure', 'android.provider.Settings$Global']
      .forEach(function (cls) {
        var S = Java.use(cls);
        S.getInt.overload('android.content.ContentResolver', 'java.lang.String', 'int')
        .implementation = function (cr, key, def) {
          var v = this.getInt(cr, key, def);
          var tag = INTERESTING_KEYS.indexOf(key) >= 0 ? 'devmode' : 'settings_probe';
          evt(tag, cls.split('$')[1] + '.getInt("' + key + '") = ' + v);
          return v;
        };
      });
    });

    // 4) قراءة التوقيع -------------------------------------------------------
    tryHook('getPackageInfo', function () {
      var PM = Java.use('android.app.ApplicationPackageManager');
      PM.getPackageInfo.overload('java.lang.String', 'int').implementation = function (pkg, flags) {
        var res = this.getPackageInfo(pkg, flags);
        var GET_SIG = 64, GET_SIG_CERT = 0x08000000;
        if ((flags & GET_SIG) !== 0 || (flags & GET_SIG_CERT) !== 0) {
          try {
            var MD = Java.use('java.security.MessageDigest');
            var infos = (flags & GET_SIG_CERT) !== 0 && res.signingInfo
              ? res.signingInfo.getApkContentsSigners() : res.signatures;
            if (infos) {
              for (var i = 0; i < infos.length; i++) {
                var bytes = infos[i].toByteArray();
                var md = MD.getInstance('SHA-256');
                var d = md.digest(bytes);
                var hex = '';
                for (var j = 0; j < d.length; j++) hex += ('0' + (d[j] & 0xff).toString(16)).slice(-2);
                evt('signature_read', 'getPackageInfo(' + pkg + ') → SHA-256[' + i + ']=' + hex
                    + ' ← ' + stack(6));
              }
            }
          } catch (e) { evt('signature_read', 'قراءة التوقيع فشلت: ' + e); }
        }
        return res;
      };
    });

    // 5) فحوص الملفات --------------------------------------------------------
    tryHook('File.exists', function () {
      var F = Java.use('java.io.File');
      F.exists.implementation = function () {
        var p = this.getAbsolutePath();
        var r = this.exists();
        if (SUSPICIOUS_PATH.test(p)) evt('file_probe', 'exists(' + p + ') = ' + r);
        return r;
      };
      F.canRead.implementation = function () {
        var p = this.getAbsolutePath();
        var r = this.canRead();
        if (SUSPICIOUS_PATH.test(p)) evt('file_probe', 'canRead(' + p + ') = ' + r);
        return r;
      };
    });

    // 6) الأوامر ---------------------------------------------------------------
    tryHook('exec', function () {
      var Rt = Java.use('java.lang.Runtime');
      Rt.exec.overload('java.lang.String').implementation = function (cmd) {
        evt('exec', 'Runtime.exec: ' + cmd);
        return this.exec(cmd);
      };
      var PB = Java.use('java.lang.ProcessBuilder');
      PB.start.implementation = function () {
        evt('exec', 'ProcessBuilder: ' + this.command().toString());
        return this.start();
      };
    });

    // 7) تحميل مكتبات أصيلة -----------------------------------------------------
    tryHook('loadLibrary', function () {
      var Sys = Java.use('java.lang.System');
      Sys.loadLibrary.implementation = function (name) {
        evt('native_load', 'System.loadLibrary(' + name + ') ← ' + stack(4));
        return this.loadLibrary(name);
      };
    });

    // 8) الشبكة/البروكسي/VPN ------------------------------------------------------
    tryHook('NetworkInterface', function () {
      var NI = Java.use('java.net.NetworkInterface');
      NI.getNetworkInterfaces.implementation = function () {
        var en = this.getNetworkInterfaces();
        try {
          var names = [];
          var it = en;
          while (it.hasMoreElements()) {
            var n = it.nextElement().getName();
            names.push(n);
            if (/^tun|^ppp|^tap/i.test(n)) evt('vpn', 'واجهة VPN ظاهرة: ' + n);
          }
          evt('net_probe', 'NetworkInterfaces: ' + names.join(','));
        } catch (e) {}
        return en;
      };
    });
    tryHook('proxyProps', function () {
      var Sys = Java.use('java.lang.System');
      Sys.getProperty.overload('java.lang.String').implementation = function (k) {
        var v = this.getProperty(k);
        if (/proxy/i.test(k)) evt('proxy', 'getProperty("' + k + '") = ' + v);
        return v;
      };
    });
    tryHook('okhttp', function () {
      var RB = Java.use('okhttp3.Request$Builder');
      RB.url.overload('java.lang.String').implementation = function (u) {
        evt('http_build', 'okhttp → ' + u);
        return this.url(u);
      };
    });

    // 9) جسور Flutter (Dart → Java) -------------------------------------------------
    tryHook('MethodCodec', function () {
      var C = Java.use('io.flutter.plugin.common.StandardMethodCodec');
      C.decodeMethodCall.overload('java.nio.ByteBuffer').implementation = function (buf) {
        var call = this.decodeMethodCall(buf);
        try {
          evt('flutter_channel', 'Dart→Java: ' + call.method + ' args=' + call.arguments);
        } catch (e) {}
        return call;
      };
    });

    // 10) RootBeer / PAIRIP مباشرة -----------------------------------------------------
    tryHook('RootBeer', function () {
      var R = Java.use('com.scottyab.rootbeer.RootBeer');
      ['isRooted', 'isRootedWithoutBusyBoxes', 'isNativeLibraryLoaded']
      .forEach(function (m) {
        R[m].implementation = function () {
          var v = this[m]();
          evt('rootbeer', 'RootBeer.' + m + '() = ' + v);
          return v;
        };
      });
    });
    tryHook('PAIRIP', function () {
      var A = Java.use('com.pairip.application.Application');
      A.onCreate.implementation = function () {
        evt('pairip', 'com.pairip.application.Application.onCreate ← ' + stack(4));
        return this.onCreate();
      };
      var L = Java.use('com.pairip.LicenseCheck');
      L.checkLicense.implementation = function () {
        evt('pairip', 'LicenseCheck.checkLicense ← ' + stack(6));
        return this.checkLicense();
      };
    });

    // 11) جرد الكلاسات والمكتبات المحمّلة -------------------------------------------------
    setTimeout(function () {
      Java.perform(function () {
        try {
          var RX = /pairip|talsec|aheaditec|rootbeer|scottyab|piracy|fortress|protector|threat|integrity|sabora|bardi|learners|medking|plebits|wefaq|newmideo|mento/i;
          var hits = [];
          Java.enumerateLoadedClassesSync().forEach(function (c) {
            if (RX.test(c) && hits.length < 300) hits.push(c);
          });
          evt('inventory_java', hits.join('\n'));
        } catch (e) { evt('hook_error', 'inventory_java: ' + e); }
        try {
          var mods = Process.enumerateModules()
            .filter(function (m) { return /\.so$/.test(m.name); })
            .map(function (m) { return m.name; });
          evt('inventory_native', mods.join('\n'));
        } catch (e) {}
      });
    }, INVENTORY_DELAY * 1000);
  });
}

function hookNative() {
  ['dlopen', 'android_dlopen_ext'].forEach(function (fn) {
    var addr = Module.findExportByName(null, fn);
    if (!addr) return;
    Interceptor.attach(addr, {
      onEnter: function (args) {
        try { this.path = Memory.readUtf8String(args[0]); } catch (e) { this.path = '?'; }
      },
      onLeave: function () {
        if (this.path && this.path.indexOf('/') >= 0)
          evt('dlopen', fn + ': ' + this.path.split('/').pop());
      }
    });
  });
  var connectAddr = Module.findExportByName(null, 'connect');
  if (connectAddr) {
    var seenDst = {};
    Interceptor.attach(connectAddr, {
      onEnter: function (args) {
        try {
          var sa = args[1];
          var family = sa.readU16();
          if (family === 2) { // AF_INET
            var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
            var ip = [4, 5, 6, 7].map(function (o) { return sa.add(o).readU8(); }).join('.');
            var k = ip + ':' + port;
            if (!seenDst[k]) { seenDst[k] = 1; evt('connect', 'TCP → ' + k); }
          }
        } catch (e) {}
      }
    });
  }
}

var BLOCK_EXIT = false, INVENTORY_DELAY = 12;
setImmediate(function () {
  hookNative();
  hookJava();
  evt('trace', 'أداة 10 مثبتة — block_exit=' + BLOCK_EXIT + ' inventory=' + INVENTORY_DELAY + 's');
});
"""


def write_js(args) -> str:
    """يحقن إعدادات التشغيل داخل نص JS (ثوابت بسيطة)."""
    js = JS.replace("var BLOCK_EXIT = false", f"var BLOCK_EXIT = {not args.observe_exit}")
    js = js.replace("var INVENTORY_DELAY = 12", f"var INVENTORY_DELAY = {args.inventory_delay}")
    return js


def pick_device(serial: str | None):
    import frida
    try:
        if serial:
            return frida.get_device(serial, timeout=10)
        return frida.get_usb_device(timeout=10)
    except Exception as e:  # رسالة تجهيز واضحة — قاعدة "يفشل بصوت عالٍ"
        sys.exit(
            "[!] لا يوجد جهاز/سيرفر Frida متاح.\n"
            "    تجهيز سريع على هاتف مروّت (root):\n"
            "      1) نزّل frida-server-17.x-android-arm64 من إصدار 17.9.11 المثبت لديك\n"
            "      2) adb push frida-server /data/local/tmp/ && adb shell su -c "
            "'chmod 755 /data/local/tmp/frida-server && /data/local/tmp/frida-server &'\n"
            f"    الخطأ الأصلي: {e}")


class Tracer:
    def __init__(self, args):
        self.args = args
        self.name = args.name or args.package.split(".")[-1]
        self.out = args.out or (ROOT / "work" / self.name / "frida_trace")
        self.out.mkdir(parents=True, exist_ok=True)
        self.evt_f = open(self.out / "events.jsonl", "w", encoding="utf-8")
        self.events: list[dict] = []
        self.t0 = time.monotonic()
        self.counts: Counter = Counter()

    def t(self) -> float:
        return round(time.monotonic() - self.t0, 2)

    def on_message(self, message, _data):
        if message.get("type") == "send":
            p = message["payload"]
            if p.get("type") == "evt":
                e = {"t": self.t(), "cat": p["cat"], "text": p["detail"][:600]}
                self.events.append(e)
                self.counts[p["cat"]] += 1
                self.evt_f.write(json.dumps(e, ensure_ascii=False) + "\n")
                icon = {"exit_blocked": "⛔", "exit": "⛔", "dialog": "🛡",
                        "devmode": "🔧", "signature_read": "✍", "rootbeer": "🌱",
                        "pairip": "license", "flutter_channel": "🦋", "connect": "🌐"}.get(p["cat"], "•")
                print(f"[{e['t']:>7.2f}s][{p['cat']}] {icon} {e['text'][:150]}")
        elif message.get("type") == "error":
            print(f"[frida-error] {message.get('description')}", file=sys.stderr)

    def run(self):
        import frida
        d = pick_device(self.args.serial)
        print(f"[*] جهاز Frida: {d}")
        if self.args.mode == "spawn":
            pid = d.spawn([self.args.package])
            session = d.attach(pid)
            print(f"[*] spawn pid={pid} — استئناف بعد تحميل الخطافات مباشرة")
        else:
            session = d.attach(self.args.package if not self.args.pid else self.args.pid)
            pid = None
        script = session.create_script(write_js(self.args))
        script.on("message", self.on_message)
        script.load()
        if pid is not None:
            d.resume(pid)
        print(f"[*] المراقبة حية — {self.args.duration}s ثم يكتب التقرير (Ctrl+C للإيقاف المبكر)\n")
        try:
            time.sleep(self.args.duration if self.args.duration > 0 else 10**9)
        except KeyboardInterrupt:
            print("\n[*] إيقاف يدوي — يكتب التقرير…")
        self.finish()

    def finish(self):
        self.evt_f.close()
        rep = [f"# تقرير تتبع الإقلاع (Frida) — {self.args.package}", "",
               f"- التاريخ: {datetime.now():%Y-%m-%d %H:%M} | الأحداث: {len(self.events)}",
               f"- الوضع: spawn={self.args.mode == 'spawn'} | "
               f"منع الخروج: {not self.args.observe_exit}", "",
               "## الفئات الملاحظة", ""]
        if self.counts:
            for cat, n in self.counts.most_common():
                first = next(e for e in self.events if e["cat"] == cat)
                rep.append(f"- **{cat}** ×{n} — أول ظهور t={first['t']}s: `{first['text'][:110]}`")
        else:
            rep.append("- لا أحداث — راجع frida-server والوضع (spawn ضد attach)")
        for cat, title in (("exit_blocked", "مخارج تم منعها (التطبيق أراد الموت)"),
                           ("exit", "مخارج ملاحَظة"),
                           ("dialog", "الحوارات"),
                           ("devmode", "قراءات إعدادات التطوير"),
                           ("signature_read", "قراءات التوقيع (SHA-256)"),
                           ("flutter_channel", "نداءات Dart→Java (أول 60)"),
                           ("connect", "أول وجهات TCP"),
                           ("dlopen", "ترتيب تحميل المكتبات"),
                           ("inventory_native", "المكتبات المحمّلة عند الجرد"),
                           ("inventory_java", "كلاسات الحماية الحية عند الجرد")):
            items = [e for e in self.events if e["cat"] == cat]
            if not items:
                continue
            rep += ["", f"## {title}", ""]
            for e in items[:60]:
                for line in e["text"].split("\n")[:8]:
                    rep.append(f"- `t={e['t']}s` {line}" if cat not in
                               ("inventory_native", "inventory_java") else f"- {line}")
        rep += ["", "## الخط الزمني الكامل", "",
                "| t (s) | الفئة | الحدث |", "|---|---|---|"]
        for e in self.events:
            rep.append(f"| {e['t']} | {e['cat']} | {e['text'][:150]} |")
        rp = self.out / "report.md"
        rp.write_text("\n".join(rep), encoding="utf-8")
        print(f"\n[✓] التقرير: {rp}")


def main() -> None:
    ap = argparse.ArgumentParser(description="تتبع إقلاع التطبيق وحماياته بـ Frida (أداة 10)")
    ap.add_argument("--package", required=True)
    ap.add_argument("--name", help="اسم مجلد العمل (افتراضيًا آخر جزء من الحزمة)")
    ap.add_argument("--mode", choices=("spawn", "attach"), default="spawn",
                    help="spawn = إقلاع كامل مُراقَب من الصفر (افتراضي)")
    ap.add_argument("--pid", type=int, help="attach إلى PID محدد")
    ap.add_argument("--serial", help="سيريال الجهاز")
    ap.add_argument("--duration", type=int, default=120,
                    help="مدة التتبع بالثواني (120، و0 = حتى Ctrl+C)")
    ap.add_argument("--observe-exit", action="store_true",
                    help="لا تمنع System.exit/killProcess — راقب فقط (لاختبار أي حماية تقتل)")
    ap.add_argument("--inventory-delay", type=int, default=12,
                    help="بعد كم ثانية يجرَ جرد الكلاسات/المكتبات (12)")
    ap.add_argument("--out", help="مجلد الإخراج (افتراضيًا work/<name>/frida_trace)")
    args = ap.parse_args()
    Tracer(args).run()


if __name__ == "__main__":
    main()
