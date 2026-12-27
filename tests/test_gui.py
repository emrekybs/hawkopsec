"""Offscreen GUI, profile and translation tests. No privileged call is made."""
import ast, os, re, sys, tempfile, unittest
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ["HOME"] = tempfile.mkdtemp(prefix="hawkopsec-home-")
from common import REPO, HELPER, load_helper
from PyQt6.QtCore import QEventLoop, QTimer
from PyQt6.QtWidgets import QApplication
from hawkopsec import backend, i18n, main as M, panels

NICS = [{"name": n, "mac": "02:00:00:00:00:01", "state": "up", "spoofed": False} for n in ("wlan0", "eth0")]

SENT = []
backend.run_priv = lambda verb, *a: (SENT.append((verb, *a)) or 0, "[00:00:00] ok")
backend.run_setup = lambda launcher: (1, "test")
backend.system_integrated = lambda: True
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

    def test_new_helper_messages_are_translated(self):
        text = {s for s in literals(HELPER, {"log": 1})}
        for s in ("New Tor circuit requested.", "Per-app Tor is ready.", "Tor bridges removed."):
            self.assertIn(s, open(HELPER).read()); self.assertIn(s, TR)
        for s in text:
            if s.startswith(("Per-app", "Tor routing", "Invalid bridge", "obfs4proxy", "Only caches")): self.assertIn(s, TR)


if __name__ == "__main__": unittest.main()
