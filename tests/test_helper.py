import os, unittest
from unittest import mock
from common import load_helper, put, get


class Reset(unittest.TestCase):
    def test_busy_webcam_leaves_no_block_file(self):
        m = load_helper()
        m.run = lambda c, input_text=None: (1, "Module uvcvideo is in use.") if c[0] == "modprobe" else (0, "")
        with mock.patch.object(m.glob, "glob", lambda p: ["/dev/video0"]):
            self.assertEqual(m.webcam_off(), 1)
        self.assertFalse(os.path.exists(m.WEBCAM_CONF))

    def test_failed_step_keeps_the_originals(self):
        m = load_helper(); put(m.MACHINE_ID, "ORIGINAL\n"); m.machineid_random()
        real = m.restore_file
        def boom(p): raise PermissionError("simulated")
        m.restore_file = boom
        self.assertEqual(m.reset_all(), 1)
        self.assertNotEqual(get(m.MACHINE_ID), "ORIGINAL\n")
        m.restore_file = real
        self.assertEqual(m.reset_all(), 0)
        self.assertEqual(get(m.MACHINE_ID), "ORIGINAL\n")

    def test_everything_on_then_reset_restores_files(self):
        m = load_helper()
        files = {m.MACHINE_ID: "ID\n", m.RESOLV: "nameserver 192.168.1.1\n", m.TORRC: "# my torrc\n",
                 m.STUB: "nameserver 127.0.0.53\n"}
        for p, t in files.items(): put(p, t)
        m.tor_wait = lambda: True; m.have = lambda b: True
        with mock.patch.object(m.glob, "glob", lambda p: []):
            for verb, *a in m.PROFILES["PARANOID"]: m.VERBS[verb](*a)
            self.assertEqual(get(m.RESOLV).splitlines()[-1], "nameserver 127.0.0.1")
            self.assertEqual(m.reset_all(), 0)
        for p, t in files.items(): self.assertEqual(get(p).strip(), t.strip(), p)
        self.assertFalse(os.path.islink(m.RESOLV))
        for p in (m.SYSCTL_FILE, m.IPV6_FILE, m.WEBCAM_CONF, m.JRN_DROPIN, m.RAMWIPE_SVC, m.DNS_DROPIN):
            self.assertFalse(os.path.exists(p), p)
        self.assertEqual(set(m.load_state()), {"mode", "boot_id"})


    def test_kernel_values_return_but_foreign_changes_stay(self):
        m = load_helper(); live = {"net.ipv4.ip_forward": "1", "kernel.yama.ptrace_scope": "1"}
        body = dict(ln.split("=") for ln in m.SYSCTL_BODY.splitlines() if "=" in ln)

        def run(c, input_text=None):
            if c[:2] == ["sysctl", "-n"]: return (0, live[c[2]]) if c[2] in live else (1, "")
            if c[:2] == ["sysctl", "--system"] and os.path.exists(m.SYSCTL_FILE):
                live.update({k: body[k] for k in live})
            if c[:2] == ["sysctl", "-w"]: live.update([c[2].split("=")])
            return 0, ""
        m.run = run; m.harden_sysctl()
        self.assertEqual(live, {"net.ipv4.ip_forward": "0", "kernel.yama.ptrace_scope": "2"})
        live["net.ipv4.ip_forward"] = "7"                  # somebody else changed it
        m.unharden_sysctl()
        self.assertEqual(live, {"net.ipv4.ip_forward": "7", "kernel.yama.ptrace_scope": "1"})

    def test_ipv6_that_was_off_before_stays_off(self):
        for before, reenabled in (("1", False), ("0", True)):
            m = load_helper(); real = m.run
            m.run = lambda c, input_text=None: (0, before) if c[:2] == ["sysctl", "-n"] else real(c, input_text)
            m.ipv6_off(); m.calls.clear(); m.reset_all()
            self.assertEqual(any("disable_ipv6=0" in c for c in m.calls), reenabled)

    def test_failed_swapoff_is_not_reported_as_done(self):
        m = load_helper(); m.run = lambda c, input_text=None: (int(c[0] == "swapoff"), "")
        self.assertEqual(m.swap_off(), 1); self.assertFalse(m.load_state().get("swap_off"))


class Panic(unittest.TestCase):
    def test_does_not_wait_for_a_running_action(self):
        import fcntl, sys, time
        m = load_helper(); held = open(m.STATE_DIR + "/.lock", "w"); fcntl.flock(held, fcntl.LOCK_EX)
        cut = []; real = m.run

        def run(c, input_text=None):
            if input_text and "hawkopsec_panic" in input_text: cut.append(time.time())
            return real(c, input_text)
        m.run = run; m.sync_units = lambda: None; start = time.time()
        with mock.patch.object(sys, "argv", ["helper", "panic"]), mock.patch.object(m.os, "geteuid", lambda: 0):
            self.assertEqual(m.main(), 0)
        self.assertLess(cut[0] - start, 0.5); self.assertLess(time.time() - start, 5)
        self.assertTrue(m.load_state()["panic"]); held.close(); m._lock_file.close()

    def test_survives_a_reset_that_was_already_running(self):
        m = load_helper(); m.save_state({"sysctl": True})
        m.unharden_sysctl = lambda: m.flag("panic", True)       # pressed in the middle of the reset
        m.reset_all(); self.assertTrue(m.load_state().get("panic"))
        m.reset_all(); self.assertFalse(m.load_state().get("panic"))

    def test_kills_firefox_under_its_real_process_name(self):
        m = load_helper(); m.panic(); self.assertIn("pkill -9 -x firefox-bin", m.calls)


class Tor(unittest.TestCase):
    def on(self):
        m = load_helper(); put(m.RESOLV, "nameserver 192.168.1.1\n"); put(m.TORRC, "Log notice syslog\n")
        m.tor_wait = lambda: True; m.have = lambda b: True
        self.assertEqual(m.tor_on(), 0); return m

    def test_on_off(self):
        m = self.on()
        self.assertIn("DNSPort 127.0.0.1:9053", get(m.TORRC))
        m.tor_off()
        self.assertEqual(get(m.RESOLV), "nameserver 192.168.1.1\n")
        self.assertEqual(get(m.TORRC), "Log notice syslog\n")

    def test_torrc_comes_back_exactly_but_edits_survive(self):
        for edit in ("", "\nExitNodes {de}\n"):
            m = load_helper(); m.tor_wait = lambda: True; m.have = lambda b: True
            original = "## header\n\nLog notice syslog\n\n\n"
            put(m.TORRC, original); put(m.RESOLV, "x\n"); m.tor_on()
            if edit: put(m.TORRC, get(m.TORRC) + edit)
            m.tor_off()
            if edit: self.assertIn("ExitNodes {de}", get(m.TORRC)); self.assertNotIn(m.TOR_A, get(m.TORRC))
            else: self.assertEqual(get(m.TORRC), original)
            self.assertNotIn(m.TORRC, m.load_state()["_backups"])

    def test_dns_verbs_cannot_break_tor_mode(self):
        m = self.on(); before = get(m.RESOLV)
        self.assertEqual(m.VERBS["dns-restore"](), 1)
        self.assertEqual(m.VERBS["dns-set"]("quad9"), 1)
        self.assertEqual(get(m.RESOLV), before)

    def test_off_without_record_leaves_the_users_tor_alone(self):
        m = load_helper(); m.tor_off()
        self.assertFalse([c for c in m.calls if "disable" in c])

    def test_one_mode_off_keeps_tor_for_the_other(self):
        m = self.on(); st = m.load_state(); st["app_tor"] = True; m.save_state(st); m.calls.clear()
        m.tor_off()
        self.assertFalse([c for c in m.calls if "disable" in c])
        self.assertIn(m.TOR_A, get(m.TORRC))

    def test_failed_start_rolls_back(self):
        m = load_helper(); put(m.RESOLV, "nameserver 192.168.1.1\n"); put(m.TORRC, "x\n")
        m.tor_wait = lambda: False; m.have = lambda b: True
        self.assertEqual(m.tor_on(), 1)
        self.assertEqual(get(m.RESOLV), "nameserver 192.168.1.1\n"); self.assertEqual(get(m.TORRC), "x\n")

    def test_bridges(self):
        m = load_helper(); m.obfs4_binary = lambda: "/usr/bin/obfs4proxy"
        good = "obfs4 192.0.2.10:443 " + "A" * 40 + " cert=" + "b" * 70 + " iat-mode=0"
        for bad in ("obfs4 1.2.3.4:443\nExitNodes evil", "1.2.3.4:443 #x", "snowflake 1.2.3.4:1", "x", "1.2.3.4:1 `id`"):
            if "\n" in bad: continue
            self.assertEqual(m.bridge_set(bad), 1, bad)
        self.assertNotIn("\n", m.BRIDGE_RE.pattern)
        self.assertIsNone(m.BRIDGE_RE.fullmatch("1.2.3.4:443\nExitNodes evil"))
        self.assertEqual(m.bridge_set("Bridge " + good, "192.0.2.11:9001"), 0)
        self.assertEqual(os.stat(m.BRIDGE_FILE).st_mode & 0o777, 0o600)
        block = m.torrc_block()
        self.assertIn("\nBridge " + good + "\n", block); self.assertIn("UseBridges 1", block)
        self.assertIn("ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy", block)
        m.bridge_off(); self.assertNotIn("Bridge", m.torrc_block())

    def test_per_app_refuses_nss_resolve(self):
        m = load_helper(); m._caller = lambda: "root"; m.nss_bypasses_dns = lambda: True
        self.assertEqual(m.app_tor_on(), 1); self.assertFalse(m.load_state().get("app_tor"))


class Mac(unittest.TestCase):
    def test_hardware_address_returns_even_if_networkmanager_randomized_first(self):
        m = load_helper(); hw, now = "88:f4:da:00:00:01", {"mac": "be:32:8c:00:00:02"}

        def run(c, input_text=None):
            if c[:4] == ["ip", "-o", "link", "show"]: return 0, f"2: lo: <UP> link/ether {now['mac']} permaddr {hw}"
            if "address" in c: now["mac"] = c[-1]
            return 0, ""
        m.run = run; m.mac_random("lo"); self.assertNotEqual(now["mac"], hw)
        m.mac_restore("lo"); self.assertEqual(now["mac"], hw)

    def test_networkmanager_toggle_returns_the_hardware_address(self):
        m = load_helper(); hw = "88:f4:da:00:00:01"; now = {"mac": hw}
        m.net_ifaces = lambda: ["wlan0"]; m._ethernet = lambda i: True; m._current_mac = lambda i: now["mac"]
        m.hardware_mac = lambda i: hw; m.set_mac = lambda i, a: now.update(mac=a) or (0, "")
        with mock.patch.object(m.os.path, "isdir", lambda p: True): m.nm_mac_on()
        now["mac"] = "be:32:8c:00:00:02"; m.nm_mac_off(); self.assertEqual(now["mac"], hw)


class Boot(unittest.TestCase):
    def reboot(self, m):
        m.boot_id = lambda: "after-reboot"; m.calls.clear(); m.inputs.clear()

    def test_active_protection_is_reapplied(self):
        m = load_helper()
        m.save_state({"tor": True, "firewall": True, "swap_off": True, "ipv6_off": True, "usb_lock": True, "mode": "GHOST"})
        m.sync_units(); self.assertTrue(os.path.exists(m.BOOT_UNIT)); self.reboot(m)
        self.assertEqual(m.boot_apply(), 0)
        rules = "".join(m.inputs)
        self.assertIn("hawkopsec_torfw", rules); self.assertIn("hawkopsec_fw", rules)
        self.assertIn("hawkopsec_v6", rules)
        self.assertIn("swapoff -a", m.calls)
        self.assertFalse(m.load_state()["usb_lock"])

    def test_stale_flags_expire_without_boot_unit(self):
        m = load_helper(); m.save_state({"tor": True, "firewall": True, "sysctl": True}); self.reboot(m)
        m.expire_after_reboot(); st = m.load_state()
        self.assertFalse(st["tor"]); self.assertFalse(st["firewall"]); self.assertTrue(st["sysctl"])

    def test_profile_at_boot(self):
        m = load_helper(); done = []
        for v in list(m.VERBS):
            if v in m.STEP_FLAG: m.VERBS[v] = lambda *a, v=v: done.append(v) or 0
        m.save_state({"mode": "BASELINE"}); self.assertEqual(m.boot_profile("GHOST"), 0)
        self.reboot(m); self.assertEqual(m.boot_run(), 0)
        self.assertNotIn("usb-lock", done); self.assertEqual(done[-1], "tor-on")
        self.assertEqual(m.load_state()["mode"], "GHOST"); self.assertEqual(m.load_state()["boot_profile"], "GHOST")
        self.assertEqual(m.boot_profile("nonsense"), 1)

    def test_units_disappear_when_nothing_is_active(self):
        m = load_helper(); m.save_state({"boot_profile": "SECURE"}); m.sync_units()
        self.assertTrue(os.path.exists(m.PROFILE_UNIT))
        m.save_state({"mode": "BASELINE"}); m.sync_units()
        self.assertFalse(os.path.exists(m.PROFILE_UNIT)); self.assertFalse(os.path.exists(m.BOOT_UNIT))


if __name__ == "__main__": unittest.main()
