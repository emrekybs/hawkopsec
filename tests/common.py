"""Loads the root helper as a module with every system path moved to a temp dir."""
import importlib.machinery, importlib.util, os, sys, tempfile

sys.dont_write_bytecode = True
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELPER = os.path.join(REPO, "hawkopsec", "hawkopsec-helper")
sys.path.insert(0, REPO)


def load_helper(sandbox=True):
    loader = importlib.machinery.SourceFileLoader("hawkopsec_helper", HELPER)
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("hawkopsec_helper", loader))
    loader.exec_module(m)
    if not sandbox: return m
    d = tempfile.mkdtemp(prefix="hawkopsec-test-")
    m.STATE_DIR = d + "/state"; m.BACKUP_DIR = d + "/state/backup"
    m.STATE_FILE = d + "/state/state.json"; m.LOG_FILE = d + "/state/log"
    m.BRIDGE_FILE = d + "/state/bridges"
    for n in ("TORRC", "RESOLV", "DNS_DROPIN", "STUB", "MACHINE_ID", "DBUS_ID", "SYSCTL_FILE",
              "IPV6_FILE", "COREDUMP_DROPIN", "WEBCAM_CONF", "NM_MAC_CONF", "RAMWIPE_SVC",
              "JRN_DROPIN", "BOOT_UNIT", "PROFILE_UNIT"):
        setattr(m, n, d + getattr(m, n))
    m.calls, m.inputs, m.lines = [], [], []

    def run(cmd, input_text=None):
        m.calls.append(" ".join(cmd)); m.inputs.append(input_text or "")
        return 0, ""
    m.run = run; m.log = m.lines.append
    m.net_ifaces = lambda: []

    # safety net for paths written inline (e.g. /etc/default/apport on Ubuntu)
    def boxed(fn): return lambda p, *a: fn(p if p.startswith(d) else d + p, *a)
    for n in ("write_file", "backup_file", "restore_file"): setattr(m, n, boxed(getattr(m, n)))
    m.ensure_dirs()
    return m


def put(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f: f.write(text)


def get(path):
    with open(path) as f: return f.read()
