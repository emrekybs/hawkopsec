"""Real nftables rules, tested in throw-away network namespaces (needs root).

  client namespace  --veth--  "internet" namespace that answers for every address

A fake Tor listens on the client's TransPort/DNSPort. Whatever answers
"outside" got past Tor: that is a leak."""
import os, shutil, socket, subprocess, sys, threading, time, unittest
from common import load_helper

GID = 64999


def serve_tcp(addr, reply):
    s = socket.socket(socket.AF_INET6 if ":" in addr[0] else socket.AF_INET); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(addr); s.listen(16)

    def conn(c):
        with c:
            try:
                while c.recv(999): c.sendall(reply)
            except OSError: pass
    while True: threading.Thread(target=conn, args=(s.accept()[0],), daemon=True).start()


def serve_udp(addr, reply):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(addr)
    while True: s.sendto(reply, s.recvfrom(999)[1])


def bg(f, *a): threading.Thread(target=f, args=a, daemon=True).start()


def ask(kind, ip, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM) as s:
        s.settimeout(1.5)
        try:
            if kind == "tcp": s.connect((ip, port)); s.sendall(b"x")
            else: s.sendto(b"x", (ip, port))      # unconnected: accept a reply from any address
            return s.recv(99).decode()
        except OSError: return "blocked"


def ask_as_app(kind, ip, port):
    return subprocess.run([sys.executable, __file__, "ask", kind, ip, str(port)], group=GID, extra_groups=[],
                          capture_output=True, text=True).stdout.strip()


def nft(rules): subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)
def sh(c): subprocess.run(c, shell=True, check=True)


@unittest.skipUnless(os.geteuid() == 0 and shutil.which("nft"), "needs root and nftables")
class Rules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if os.environ.get("HAWK_NETNS") != "1": raise unittest.SkipTest("run through: python tests/test_network.py")
        cls.peer = subprocess.Popen(["unshare", "-n", sys.executable, __file__, "internet"], stdout=subprocess.PIPE)
        cls.peer.stdout.readline(); n = f"nsenter -t {cls.peer.pid} -n"
        sh(f"ip link add c0 type veth peer name r0 && ip link set r0 netns {cls.peer.pid} && ip link set lo up && "
           f"ip addr add 192.168.1.50/24 dev c0 && ip link set c0 up && {n} ip link set lo up && "
           f"{n} ip addr add 192.168.1.1/24 dev r0 && {n} ip link set r0 up && "
           f"{n} ip route add local 0.0.0.0/0 dev lo && ip route add default via 192.168.1.1")
        bg(serve_tcp, ("127.0.0.1", 9040), b"via-tor"); bg(serve_udp, ("127.0.0.1", 9053), b"via-tor")
        # conntrack must already be active, or old connections are not recognised
        nft("table inet warm {\n chain o {\n type filter hook output priority 0\n ct state established accept\n }\n}\n")
        time.sleep(1); cls.h = load_helper(sandbox=False)

    @classmethod
    def tearDownClass(cls): cls.peer.kill(); cls.peer.wait(); cls.peer.stdout.close()

    def tearDown(self):
        for t in ("ip hawkopsec_tor", "ip hawkopsec_torfw", "ip6 hawkopsec_tor6", "ip hawkopsec_app", "inet hawkopsec_appfw"):
            subprocess.run(f"nft delete table {t}", shell=True, capture_output=True)

    def test_without_rules_the_test_net_answers(self):
        self.assertEqual(ask("tcp", "1.2.3.4", 80), "outside"); self.assertEqual(ask("udp", "8.8.8.8", 53), "outside")

    def test_system_wide(self):
        old = socket.create_connection(("1.2.3.4", 80), 2); old.sendall(b"x"); self.assertEqual(old.recv(9), b"outside")
        nft(self.h.tor_nft()); nft(self.h.tor_nft())            # loading twice must be harmless
        for what, got, want in (
                ("website", ask("tcp", "1.2.3.4", 80), "via-tor"),
                ("public DNS", ask("udp", "8.8.8.8", 53), "via-tor"),
                ("router DNS", ask("udp", "192.168.1.1", 53), "via-tor"),
                (".onion", ask("tcp", "10.192.0.5", 80), "via-tor"),
                ("other UDP", ask("udp", "1.2.3.4", 123), "blocked"),
                ("LAN device", ask("tcp", "192.168.1.1", 80), "outside")):
            with self.subTest(what): self.assertEqual(got, want)
        with self.subTest("connection opened before Tor"):
            try: old.sendall(b"x"); r = old.recv(9)
            except OSError: r = b""
            self.assertNotEqual(r, b"outside")
        old.close()

    def test_ipv6_stays_blocked_when_an_interface_enables_it_again(self):
        sh(f"sysctl -qw net.ipv6.conf.c0.disable_ipv6=0 && ip -6 addr add fd00::50/64 dev c0 nodad && "
           f"nsenter -t {self.peer.pid} -n ip -6 addr add fd00::1/64 dev r0 nodad")

        def v6():
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
                s.settimeout(1.5); start = time.time()
                try: s.connect(("fd00::1", 81)); s.sendall(b"x"); return s.recv(9).decode(), 0
                except OSError: return "blocked", time.time() - start
        time.sleep(0.5); self.assertEqual(v6()[0], "outside")
        nft(self.h.IPV6_NFT); nft(self.h.IPV6_NFT)
        result, took = v6(); subprocess.run("nft delete table ip6 hawkopsec_v6", shell=True)
        self.assertEqual(result, "blocked"); self.assertLess(took, 0.5)      # rejected, not timed out

    def test_per_app(self):
        nft(self.h.app_nft(GID))
        for what, got, want in (
                ("app website", ask_as_app("tcp", "1.2.3.4", 80), "via-tor"),
                ("app DNS", ask_as_app("udp", "192.168.1.1", 53), "via-tor"),
                ("app local resolver", ask_as_app("udp", "127.0.0.53", 53), "via-tor"),
                ("app other UDP", ask_as_app("udp", "1.2.3.4", 123), "blocked"),
                ("other programs", ask("tcp", "1.2.3.4", 80), "outside"),
                ("other programs DNS", ask("udp", "8.8.8.8", 53), "outside")):
            with self.subTest(what): self.assertEqual(got, want)


if __name__ == "__main__":
    if sys.argv[1:2] == ["ask"]: print(ask(sys.argv[2], sys.argv[3], int(sys.argv[4]))); sys.exit()
    if sys.argv[1:2] == ["internet"]:
        bg(serve_tcp, ("0.0.0.0", 80), b"outside"); bg(serve_tcp, ("::", 81), b"outside")
        for p in (53, 123): bg(serve_udp, ("0.0.0.0", p), b"outside")
        print("ready", flush=True); time.sleep(120); sys.exit()
    if os.geteuid() == 0 and os.environ.get("HAWK_NETNS") != "1":
        sys.exit(subprocess.run(["unshare", "-n", sys.executable, os.path.abspath(__file__)] + sys.argv[1:],
                                env={**os.environ, "HAWK_NETNS": "1"}).returncode)
    unittest.main()
