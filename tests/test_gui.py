"""Offscreen GUI, profile and translation tests. No privileged call is made."""
import ast, os, re, subprocess, sys, tempfile, time, unittest
from unittest import mock
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["HOME"] = tempfile.mkdtemp(prefix="hawkopsec-home-")
from common import REPO, HELPER, load_helper
from PyQt6.QtCore import QEventLoop, QTimer
from PyQt6.QtWidgets import QApplication
from hawkopsec import audit, backend, i18n, main as M, panels

NICS = [{"name": n, "mac": "02:00:00:00:00:01", "state": "up", "spoofed": False} for n in ("wlan0", "eth0")]

SENT = []
backend.run_priv = lambda verb, *a: (SENT.append((verb, *a)) or 0, "[00:00:00] ok")
backend.run_setup = lambda launcher: (1, "test")
backend.system_integrated = lambda: True
OUTDATED = backend.helper_outdated
backend.helper_outdated = lambda: False
backend.ip_check = lambda *a, **k: {"ip": "192.0.2.1", "is_tor": False}
app = QApplication([])
TR = i18n.TR


def wait(ms):
    loop = QEventLoop(); QTimer.singleShot(ms, loop.quit); loop.exec()


def literals(path, funcs):
    """First string argument(s) handed to the given functions."""
    for n in ast.walk(ast.parse(open(path, encoding="utf-8").read())):
        if isinstance(n, ast.Call):
            name = getattr(n.func, "id", getattr(n.func, "attr", ""))
            if name in funcs:
                for a in n.args[:funcs[name]]:
                    if isinstance(a, ast.Constant) and isinstance(a.value, str): yield a.value


class Profiles(unittest.TestCase):
    def test_boot_profiles_match_the_gui(self):
        h = load_helper(); backend.interfaces = lambda: []; M._has_resolved = lambda: True
        exists = os.path.isdir; M.os.path.isdir = lambda p: p == "/etc/NetworkManager" or exists(p)
        try:
            for name, steps in h.PROFILES.items():
                self.assertEqual([tuple(s[1:]) for s in M.mode_sequence(name)], steps, name)
        finally: M.os.path.isdir = exists

    def test_mac_changes_before_tor(self):
        backend.interfaces = lambda: NICS
        verbs = [s[1] for s in M.mode_sequence("PARANOID")]
        self.assertEqual(verbs[-1], "tor-on"); self.assertEqual(verbs.count("mac-random"), 2)

    def test_every_gui_verb_exists_in_the_helper(self):
        verbs = load_helper().VERBS
        src = open(os.path.join(REPO, "hawkopsec", "panels.py")).read() + open(os.path.join(REPO, "hawkopsec", "main.py")).read()
        for v in ("tor-newnym", "bridge-set", "bridge-off", "app-tor-on", "app-tor-off", "boot-profile", "panic-clear"):
            self.assertIn(f'"{v}"', src); self.assertIn(v, verbs)


class Window(unittest.TestCase):
    def test_both_languages_and_a_full_profile(self):
        errors = []; sys.excepthook = lambda *e: errors.append(repr(e[1]))
        backend.interfaces = lambda: NICS; w = M.MainWindow(); done = []
        for _ in range(200): w._dispatch("x", lambda: (0, "ok"), on_done=lambda rc, o: done.append(1), quiet=True)
        for _ in range(100):
            wait(100)
            if len(done) == 200: break
        self.assertEqual(len(done), 200)
        for code in ("tr", "en"):
            w._relang(code); app.processEvents()
            SENT.clear(); w.apply_mode("PARANOID", confirm=False)
            for _ in range(100):
                wait(100)
                if not w._seq_running: break
            self.assertFalse(w._seq_running); self.assertEqual(SENT[-1], ("set-mode", "PARANOID"))
            d = panels.BridgeDialog(w); d.edit.setPlainText("1.2.3.4:443\n\n5.6.7.8:9001\n"); d._save(); wait(300)
            self.assertIn(("bridge-set", "1.2.3.4:443", "5.6.7.8:9001"), SENT)
        self.assertEqual(errors, []); w.close()


    def test_language_switch_during_a_leak_test(self):
        errors = []; sys.excepthook = lambda *e: errors.append(repr(e[1])); real = audit.run_all
        audit.run_all = lambda: time.sleep(0.5) or {"checks": [], "verdict": "READY", "passed": 0, "total": 0,
                                                    "fails": 0, "warns": 0, "ts": "x"}
        try:
            w = M.MainWindow(); w.panels[M.AUDIT_IDX].run(); wait(100); w._relang("tr"); wait(1000)
            w._relang("en"); w.close()
        finally: audit.run_all = real
        self.assertEqual(errors, [])

    def test_panic_stops_the_rest_of_a_profile(self):
        w = M.MainWindow(); SENT.clear(); w.apply_mode("PARANOID", confirm=False); w.cancel_sequence()
        wait(800); self.assertEqual([s[0] for s in SENT], ["reset-all"]); self.assertFalse(w._seq_running); w.close()


class Backend(unittest.TestCase):
    def test_helper_version(self):
        import hawkopsec
        self.assertEqual(load_helper().VERSION, hawkopsec.__version__)
        d = tempfile.mkdtemp(); old, new = d + "/old", d + "/new"
        with open(old, "w") as f: f.write("no version\n")
        with open(new, "w") as f: f.write('VERSION = "99.0.0"\n')
        with mock.patch.object(backend, "SYSTEM_HELPER", old): self.assertTrue(OUTDATED())
        with mock.patch.object(backend, "SYSTEM_HELPER", new): self.assertFalse(OUTDATED())   # never downgrade
        with mock.patch.object(backend, "SYSTEM_HELPER", HELPER): self.assertFalse(OUTDATED())

    def test_throwaway_profile_disappears_without_the_gui(self):
        prof = tempfile.mkdtemp(prefix="it's a ")
        subprocess.run(backend._SELF_CLEAN + [prof, "test", "-d", prof], check=True)
        self.assertFalse(os.path.exists(prof))

    def test_tor_mode_alone_is_not_an_inbound_firewall(self):
        self.assertEqual(audit.check_firewall({"tor": True})["status"], "warn")
        self.assertEqual(audit.check_firewall({"firewall": True})["status"], "pass")


class LeakTexts(unittest.TestCase):
    def test_many_ipv6_addresses_become_one_entry(self):
        out = "\n".join(f"2: wlan0 inet6 2a02:db8::{n}/64 scope global" for n in range(1, 38))
        with mock.patch.object(audit, "_run", lambda *a, **k: (0, out)):
            c = audit.check_public_iface()
        self.assertEqual(c["params"]["ips"], "2a02:db8::1 (wlan0, +36)")

    def test_ipv6_text_matches_the_situation(self):
        with mock.patch.object(backend, "ipv6_ifaces", lambda: ["wlan0"]), \
             mock.patch.object(backend, "http_get", lambda *a: b"2a02:db8::1"), \
             mock.patch.object(audit.os, "listdir", lambda p: ["lo", "wlan0"]):
            c = audit.check_ipv6_leak({}); self.assertEqual(c["status"], "warn"); self.assertNotIn("Tor", c["detail"])
            c = audit.check_ipv6_leak({"tor": True}); self.assertEqual(c["status"], "fail"); self.assertIn("Tor", c["detail"])

    def test_ipv6_switch_alone_is_not_trusted(self):
        """NetworkManager re-enables IPv6 per interface while 'all' still says off."""
        with mock.patch.object(backend, "ipv6_ifaces", lambda: ["wlan0"]):
            with mock.patch.object(backend, "read_state", lambda: {}): self.assertFalse(backend.ipv6_disabled())
            with mock.patch.object(backend, "read_state", lambda: {"ipv6_off": True}): self.assertTrue(backend.ipv6_disabled())

    def test_every_leak_text_is_translated(self):
        path = os.path.join(REPO, "hawkopsec", "audit.py"); missing = []
        for n in ast.walk(ast.parse(open(path).read())):
            if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "_c":
                missing += [a.value for a in n.args[2:] if isinstance(a, ast.Constant) and a.value and a.value not in TR]
        self.assertEqual([m for m in missing if m not in ("WebRTC (STUN)", "WebRTC (Firefox)", "Tor Browser", "Swap", "VPN")], [])


class Turkish(unittest.TestCase):
    maxDiff = None

    def test_placeholders_match(self):
        f = lambda s: sorted(re.findall(r"\{(\w+)\}", s))
        for k, v in TR.items():
            if isinstance(v, str): self.assertEqual(f(k), f(v), k)

    def test_interface_texts_are_translated(self):
        same = {"HawkOpsec", "", "GitHub", "Tor", "IPv6", "DNS"}
        missing = set()
        for mod, funcs in (("panels.py", {"SettingRow": 2, "_btn": 1, "tr": 1, "StatusCell": 1}),
                           ("main.py", {"tr": 1}), ("widgets.py", {"tr": 1}), ("leaktest.py", {"tr": 1})):
            for s in literals(os.path.join(REPO, "hawkopsec", mod), funcs):
                if s not in TR and s not in same: missing.add(f"{mod}: {s}")
        self.assertEqual(sorted(missing), [])

    def test_result_messages_are_translated(self):
        """Everything that can end up as the last line of an action."""
        skip = ("boot:", "=== RESET: ", "unknown ", "bad arguments", "reset step", "usage", "not found",
                "could not link", "could not start", "ERROR: helper must", "nft error", "could not set up")
        found = {s for s in literals(HELPER, {"log": 1})}
        for n in ast.walk(ast.parse(open(os.path.join(REPO, "hawkopsec", "backend.py")).read())):
            if isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple) and len(n.value.elts) == 2:
                c = n.value.elts[1]
                if isinstance(c, ast.Constant) and isinstance(c.value, str) and " " in c.value: found.add(c.value)
        self.assertGreater(len(found), 50)
        self.assertEqual(sorted(s for s in found if s not in TR and not s.startswith(skip)), [])

    def test_messages_with_values(self):
        old = i18n._lang; i18n._lang = "tr"
        try:
            for en, tr in (("mode -> GHOST", "mod -> Hayalet"), ("hostname -> wks-1", "makine adı -> wks-1"),
                           ("metadata stripped from 1/3 file(s)", "3 dosyanın 1 tanesinden üst veri silindi"),
                           ("close these browsers first: chrome", "önce şu tarayıcıları kapat: chrome"),
                           ("something new", "something new")): self.assertEqual(i18n.tr_msg(en), tr)
        finally: i18n._lang = old


if __name__ == "__main__": unittest.main()
