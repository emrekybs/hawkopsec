"""
HawkOpsec — GUI-side backend.

Bridges the unprivileged GUI to the root helper via pkexec, reads the
world-readable state file for module flags, and performs cheap read-only status
checks that don't need root (MAC, IPv6, hostname, resolvers, Tor/IP).
"""
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

STATE_FILE = "/var/lib/hawkopsec/state.json"

# Installed (root-owned) location; the copy shipped inside the package is only
# used when it is root-owned and not writable by anyone else (e.g. a system-wide
# source install). A pip --user copy is user-writable — running it as root would
# let any process of this user escalate, so it is refused.
SYSTEM_HELPER = "/usr/local/lib/hawkopsec/hawkopsec-helper"
_LOCAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hawkopsec-helper")
HELPER_CANDIDATES = [SYSTEM_HELPER, _LOCAL]


def _root_owned(p: str) -> bool:
    try:
        st = os.stat(p)
        return st.st_uid == 0 and not (st.st_mode & 0o022)
    except OSError:
        return False


def helper_path() -> str:
    for p in HELPER_CANDIDATES:
        if os.path.exists(p) and _root_owned(p):
            return p
    return ""


def system_integrated() -> bool:
    return bool(helper_path())


def _helper_version(path) -> tuple:
    with open(path, encoding="utf-8") as f:
        m = re.search(r'^VERSION = "([\d.]+)"', f.read(4000), re.M)
    return tuple(int(x) for x in m.group(1).split(".")) if m else (0,)


def helper_outdated() -> bool:
    """pip/pipx upgrades only replace this package; the root-owned helper in
    /usr/local stays old until the setup step runs again. A newer helper (from
    a second, newer install) is fine and must not be downgraded."""
    try:
        return _helper_version(SYSTEM_HELPER) < _helper_version(_LOCAL)
    except (OSError, UnicodeDecodeError):
        return False          # not installed, or a compiled build without the script


def run_priv(verb: str, *args) -> tuple[int, str]:
    """Run a privileged verb through pkexec. Blocking — call from a worker."""
    h = helper_path()
    if not h:
        return 1, ("system helper not installed — run: hawkopsec-setup "
                   "(or accept the setup prompt at start-up)")
    cmd = ["pkexec", h, verb, *[str(a) for a in args]]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, "pkexec not found — install polkit (policykit-1)."


def run_setup(launcher: str) -> tuple[int, str]:
    """First-run: install root helper/polkit/menu entry via pkexec."""
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "setup_system.py")
    cmd = ["pkexec", sys.executable, script, "--src",
           os.path.dirname(os.path.abspath(__file__))]
    if launcher:
        cmd += ["--exec", launcher]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, "pkexec not found — run: hawkopsec-setup"


# --------------------------------------------------------------------------- #
#  state + read-only status
# --------------------------------------------------------------------------- #
def run_pkexec(path) -> tuple[int, str]:
    """Run an arbitrary script as root via pkexec (used by the in-app uninstaller)."""
    try:
        p = subprocess.run(["pkexec", path], capture_output=True, text=True)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, "pkexec not found"


def _boot_id() -> str:
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()
    except OSError:
        return ""


def read_state() -> dict:
    try:
        with open(STATE_FILE) as f:
            st = json.load(f)
    except (OSError, json.JSONDecodeError):
        return {}
    if st.get("boot_id") not in (None, _boot_id()):
        # written before the last reboot and not re-applied since: these live in
        # the kernel only, so never show them as active
        for k in ("tor", "app_tor", "firewall", "swap_off", "usb_lock", "panic", "mac_spoofed"):
            st.pop(k, None)
    return st


_VIRT = ("lo", "docker", "veth", "br-", "virbr", "vmnet", "vboxnet", "tun", "tap",
         "wg", "tailscale", "zt", "ifb", "dummy", "sit", "gre", "bond", "kube",
         "cni", "flannel")


def _real_iface(name: str) -> bool:
    return not any(name == p or name.startswith(p) for p in _VIRT)


def interfaces() -> list[dict]:
    """Each: {name, mac, spoofed}. Virtual/bridge interfaces are excluded."""
    st = read_state()
    spoofed = st.get("mac_spoofed", {})
    out = []
    base = "/sys/class/net"
    if not os.path.isdir(base):
        return out
    for name in sorted(os.listdir(base)):
        if not _real_iface(name):
            continue
        try:
            if open(f"{base}/{name}/type").read().strip() != "1":
                continue                # modem / raw IP link: no MAC to change
            mac = open(f"{base}/{name}/address").read().strip()
        except OSError:
            mac = "??"
        out.append({"name": name, "mac": mac, "spoofed": name in spoofed})
    return out


def ipv6_ifaces() -> list[str]:
    """Interfaces that hold a global IPv6 address right now."""
    try:
        with open("/proc/net/if_inet6") as f:
            rows = [ln.split() for ln in f]
    except OSError:
        return []
    return [p[5] for p in rows if len(p) >= 6 and p[3] == "00" and p[5] != "lo"]


def ipv6_disabled() -> bool:
    """The kernel switch alone proves nothing: NetworkManager turns IPv6 on again
    per interface. Trust our firewall block, else look for real addresses."""
    if read_state().get("ipv6_off"):
        return True
    try:
        with open("/proc/sys/net/ipv6/conf/all/disable_ipv6") as f:
            return f.read().strip() == "1" and not ipv6_ifaces()
    except OSError:
        return not ipv6_ifaces()


def hostname() -> str:
    try:
        return open("/etc/hostname").read().strip()
    except OSError:
        return os.uname().nodename


def resolvers() -> list[str]:
    out = []
    try:
        for line in open("/etc/resolv.conf"):
            if line.strip().startswith("nameserver"):
                out.append(line.split()[1])
    except OSError:
        pass
    return out


# --------------------------------------------------------------------------- #
#  exit-IP check (multi-endpoint, retries, readable errors)
# --------------------------------------------------------------------------- #
UA = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0"


def explain_error(e) -> str:
    """Turn urllib/socket exceptions into a short human-readable reason.

    The old code printed f"URLError: {e}" — str(URLError) is "<urlopen error …>",
    which the HTML console swallowed as a tag, so users only saw "URLError: ".
    """
    r = getattr(e, "reason", e)
    if isinstance(e, urllib.error.HTTPError):
        return f"HTTP {e.code}"
    if isinstance(r, socket.gaierror):
        return "DNS resolution failed (network or resolver not ready)"
    if isinstance(r, (socket.timeout, TimeoutError)):
        return "timed out"
    if isinstance(r, ConnectionRefusedError):
        return "connection refused (Tor/firewall blocking?)"
    if isinstance(r, ConnectionResetError):
        return "connection reset (endpoint blocked or Tor circuit dropped)"
    if isinstance(r, ssl.SSLError):
        return f"TLS error: {getattr(r, 'reason', None) or r}"
    if isinstance(r, OSError) and getattr(r, "strerror", None):
        return r.strerror
    msg = str(r).strip()
    return msg or type(e).__name__


def http_get(url: str, timeout: float = 8.0) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def http_json(url: str, timeout: float = 8.0):
    return json.loads(http_get(url, timeout).decode("utf-8", "replace"))


def wait_for_network(timeout: float = 20.0, host: str = "check.torproject.org") -> bool:
    """After a mode change (NetworkManager/resolved/Tor restarts) DNS is briefly
    down. Poll name resolution until it works or we give up."""
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
            return True
        except OSError:
            time.sleep(1.0)
    return False


# (url, parser) — parser returns {"ip", "is_tor"?, "country"?, "org"?}
def _p_torproject(d): return {"ip": d.get("IP"), "is_tor": bool(d.get("IsTor"))}
def _p_ipinfo(d):     return {"ip": d.get("ip"), "country": d.get("country"), "org": d.get("org")}
def _p_ifconfig(d):   return {"ip": d.get("ip"), "country": d.get("country_iso"),
                              "org": d.get("asn_org")}
def _p_ipify(d):      return {"ip": d.get("ip")}


IP_ENDPOINTS = [
    ("https://check.torproject.org/api/ip", _p_torproject),
    ("https://ipinfo.io/json",              _p_ipinfo),
    ("https://ifconfig.co/json",            _p_ifconfig),
    ("https://api.ipify.org?format=json",   _p_ipify),
]

_exit_list_cache = {"t": 0.0, "ips": set()}


def tor_exit_list() -> set:
    """Tor Project bulk exit list (cached 30 min) — used to verify is_tor when
    check.torproject.org itself is unreachable."""
    if time.time() - _exit_list_cache["t"] < 1800 and _exit_list_cache["ips"]:
        return _exit_list_cache["ips"]
    try:
        txt = http_get("https://check.torproject.org/torbulkexitlist", 12).decode()
        ips = {l.strip() for l in txt.splitlines() if l.strip() and not l.startswith("#")}
        _exit_list_cache.update(t=time.time(), ips=ips)
    except Exception:
        pass
    return _exit_list_cache["ips"]


def ip_check(retries: int = 3, timeout: float = 10.0, wait: bool = True) -> dict:
    """Return {ip, is_tor (True/False/None), country, org, source} or
    {error, tried}. Tries several endpoints, retries transient failures."""
    if wait:
        wait_for_network(20.0)
    errors = []
    res = None
    for attempt in range(retries):
        for url, parse in IP_ENDPOINTS:
            try:
                r = parse(http_json(url, timeout))
                if r.get("ip"):
                    r["source"] = url.split("/")[2]
                    res = r
                    break
            except Exception as e:
                errors.append((url.split('/')[2].split('?')[0], explain_error(e)))
        if res:
            break
        time.sleep(2.0 * (attempt + 1))
    if not res:
        uniq = list(dict.fromkeys(errors))
        return {"error": uniq[-1][1] if uniq else "no network",
                "tried": [f"{h}: {r}" for h, r in uniq]}
    # enrich: geo/org when the primary (torproject) answered, Tor status otherwise
    if "org" not in res:
        try:
            g = _p_ipinfo(http_json("https://ipinfo.io/json", 8))
            if g.get("ip") == res["ip"]:
                res["country"], res["org"] = g.get("country"), g.get("org")
        except Exception:
            pass
    if "is_tor" not in res:
        ex = tor_exit_list()
        res["is_tor"] = (res["ip"] in ex) if ex else None
    return res


def tor_check(timeout: float = 10.0) -> dict:
    """Backwards-compatible wrapper."""
    return ip_check(timeout=timeout)


# --------------------------------------------------------------------------- #
#  user-space trace cleaning (no root)
# --------------------------------------------------------------------------- #
def clean_user_traces() -> list[str]:
    home = os.path.expanduser("~")
    cleaned = []

    def rm(path, label):
        try:
            if os.path.isdir(path):
                for f in os.listdir(path):
                    fp = os.path.join(path, f)
                    shutil.rmtree(fp, ignore_errors=True) if os.path.isdir(fp) \
                        else os.remove(fp)
                cleaned.append(label)
            elif os.path.exists(path):
                open(path, "w").close()
                cleaned.append(label)
        except OSError:
            pass

    rm(os.path.join(home, ".bash_history"), "bash history")
    rm(os.path.join(home, ".zsh_history"), "zsh history")
    rm(os.path.join(home, ".python_history"), "python history")
    rm(os.path.join(home, ".local/share/recently-used.xbel"), "recent files")
    rm(os.path.join(home, ".cache/thumbnails"), "thumbnails")
    rm(os.path.join(home, ".local/share/Trash/files"), "trash")
    rm(os.path.join(home, ".local/share/Trash/info"), "trash metadata")
    return cleaned


# --------------------------------------------------------------------------- #
#  anonymous browser / browser hardening / metadata / secure delete / log
# --------------------------------------------------------------------------- #
def launch_anon_browser() -> tuple[int, str]:
    """Launch Tor Browser if present, else a firejail-sandboxed Firefox.

    When HawkOpsec's system-wide Tor routing is active, Tor Browser is told to
    use the system Tor SOCKS port instead of starting its own Tor — otherwise
    its traffic would go Tor-over-Tor (slower, and not recommended)."""
    env = dict(os.environ)
    system_tor = bool(read_state().get("tor"))
    if system_tor:
        env.update(TOR_SKIP_LAUNCH="1", TOR_PROVIDER="none", TOR_SKIP_CONTROLPORT="1",
                   TOR_SOCKS_HOST="127.0.0.1", TOR_SOCKS_PORT="9050")
    for c in (["torbrowser-launcher"], ["tor-browser"], ["torbrowser"]):
        if shutil.which(c[0]):
            subprocess.Popen(c, start_new_session=True, env=env)
            return 0, f"launched {c[0]}" + (" (using system Tor on :9050)" if system_tor else "")
    if shutil.which("firejail") and shutil.which("firefox"):
        subprocess.Popen(["firejail", "--private", "firefox", "--no-remote"],
                         start_new_session=True)
        return 0, ("launched firejail firefox — traffic goes through system Tor"
                   if system_tor else
                   "launched firejail firefox — NOT anonymous: enable Tor or install Tor Browser")
    if shutil.which("firefox"):
        subprocess.Popen(["firefox", "--private-window"], start_new_session=True)
        return 0, "launched firefox — install Tor Browser for real anonymity"
    return 1, "no browser found; install torbrowser-launcher"


FF_MARK = "// >>> HAWKOPSEC >>>"
FF_PREFS = """// >>> HAWKOPSEC >>>
user_pref("privacy.resistFingerprinting", true);
user_pref("privacy.trackingprotection.enabled", true);
user_pref("media.peerconnection.enabled", false);
user_pref("media.peerconnection.ice.default_address_only", true);
user_pref("webgl.disabled", true);
user_pref("geo.enabled", false);
user_pref("dom.battery.enabled", false);
user_pref("beacon.enabled", false);
user_pref("network.dns.disablePrefetch", true);
user_pref("network.predictor.enabled", false);
user_pref("privacy.firstparty.isolate", true);
// <<< HAWKOPSEC <<<
"""


def harden_firefox() -> tuple[int, str]:
    """Write a hardening user.js (WebRTC off, resistFingerprinting) into every
    Firefox profile found. Best-effort; Tor Browser is still recommended."""
    done = 0
    for prof in _ff_profiles():
        uj = os.path.join(prof, "user.js")
        try:
            existing = open(uj).read() if os.path.exists(uj) else ""
            if FF_MARK not in existing:
                with open(uj, "a") as f:
                    f.write(("\n" if existing else "") + FF_PREFS)
            done += 1
        except OSError:
            pass
    if done:
        return 0, f"hardened {done} Firefox profile(s) — restart the browser"
    return 1, "no Firefox profile found (open Firefox once first)"


# --------------------------------------------------------------------------- #
#  browser traces: RAM-only browser, wipe-on-close, cleaning, clipboard
# --------------------------------------------------------------------------- #
FF_WIPE_MARK = "// >>> HAWKOPSEC-WIPE >>>"
FF_WIPE = """// >>> HAWKOPSEC-WIPE >>>
user_pref("privacy.sanitize.sanitizeOnShutdown", true);
user_pref("privacy.clearOnShutdown.cache", true);
user_pref("privacy.clearOnShutdown.cookies", true);
user_pref("privacy.clearOnShutdown.downloads", true);
user_pref("privacy.clearOnShutdown.formdata", true);
user_pref("privacy.clearOnShutdown.history", true);
user_pref("privacy.clearOnShutdown.offlineApps", true);
user_pref("privacy.clearOnShutdown.sessions", true);
user_pref("privacy.clearOnShutdown_v2.cache", true);
user_pref("privacy.clearOnShutdown_v2.cookiesAndStorage", true);
user_pref("privacy.clearOnShutdown_v2.historyFormDataAndDownloads", true);
user_pref("browser.cache.disk.enable", false);
user_pref("browser.sessionstore.privacy_level", 2);
user_pref("browser.formfill.enable", false);
user_pref("signon.rememberSignons", false);
user_pref("browser.download.manager.addToRecentDocs", false);
// <<< HAWKOPSEC-WIPE <<<
"""

# Runs a command and removes its throw-away profile even if HawkOpsec was closed.
_SELF_CLEAN = ["sh", "-c", '"$@"; rm -rf -- "$0"']

AMNESIC_PREFS = FF_PREFS + FF_WIPE + """
user_pref("browser.privatebrowsing.autostart", true);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.aboutwelcome.enabled", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("datareporting.policy.dataSubmissionEnabled", false);
user_pref("toolkit.telemetry.enabled", false);
user_pref("app.normandy.enabled", false);
user_pref("extensions.pocket.enabled", false);
user_pref("browser.newtabpage.activity-stream.feeds.telemetry", false);
user_pref("geo.provider.network.url", "");
user_pref("network.http.referer.XOriginPolicy", 2);
user_pref("media.navigator.enabled", false);
"""

FF_ROOTS = ("~/.mozilla/firefox/*", "~/.config/mozilla/firefox/*", "~/.librewolf/*",
            "~/snap/firefox/common/.mozilla/firefox/*",
            "~/.var/app/org.mozilla.firefox/.mozilla/firefox/*")
CHROMIUM_ROOTS = ("~/snap/chromium/common/chromium", "~/.config/chromium", "~/.config/google-chrome", "~/.config/BraveSoftware/Brave-Browser",
                  "~/.config/vivaldi", "~/.config/microsoft-edge", "~/.config/opera")
BROWSER_PROCS = {"firefox", "firefox-esr", "firefox-bin", "librewolf", "chromium",
                 "chrome", "brave", "vivaldi-bin", "msedge", "opera"}


def _ff_profiles():
    import glob
    out = []
    for g in FF_ROOTS:
        out += [p for p in glob.glob(os.path.expanduser(g))
                if os.path.isfile(os.path.join(p, "prefs.js"))]
    return out


def running_browsers() -> list[str]:
    import glob
    found = set()
    for c in glob.glob("/proc/[0-9]*/comm"):
        try:
            n = open(c).read().strip()
        except OSError:
            continue
        if n in BROWSER_PROCS:
            found.add(n)
    return sorted(found)


FF_CANDIDATES = ["firefox", "firefox-esr", "librewolf", "firefox-bin", "waterfox"]
FF_PATHS = ["/snap/bin/firefox", "/usr/lib/firefox/firefox", "/usr/lib/firefox-esr/firefox-esr",
            "/usr/lib64/firefox/firefox", "/opt/firefox/firefox", "/usr/local/bin/firefox",
            "/var/lib/flatpak/exports/bin/org.mozilla.firefox",
            os.path.expanduser("~/.local/share/flatpak/exports/bin/org.mozilla.firefox")]


def find_firefox():
    """Return (argv_prefix, kind) — kind is 'native', 'snap' or 'flatpak'.
    Menu-launched apps often lack /snap/bin in PATH, so known paths are tried too."""
    cands = [shutil.which(n) for n in FF_CANDIDATES] + FF_PATHS
    for c in cands:
        if not c or not os.path.exists(c):
            continue
        real = os.path.realpath(c)
        if "/snap/" in c or real.endswith("/usr/bin/snap"):
            return [c], "snap"
        if "flatpak" in c:
            return ["flatpak", "run", "org.mozilla.firefox"], "flatpak"
        return [c], "native"
    if shutil.which("flatpak"):
        r = subprocess.run(["flatpak", "info", "org.mozilla.firefox"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode == 0:
            return ["flatpak", "run", "org.mozilla.firefox"], "flatpak"
    return None, None


def launch_amnesic_browser() -> tuple[int, str]:
    """Firefox with a throw-away profile in RAM (/dev/shm): no history, cache,
    cookies or session ever touch the disk; the profile is deleted on exit.
    Snap / Flatpak Firefox can't read /dev/shm, so they get a profile inside
    their own sandbox directory instead (still deleted on close)."""
    cmd, kind = find_firefox()
    if not cmd:
        return 1, "Firefox not found (checked PATH, /snap, /usr/lib, Flatpak) — install firefox"
    if kind == "snap":
        base = os.path.expanduser("~/snap/firefox/common")
    elif kind == "flatpak":
        base = os.path.expanduser("~/.var/app/org.mozilla.firefox/cache")
    else:
        base = "/dev/shm" if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK) else None
    if base:
        os.makedirs(base, exist_ok=True)
    prof = tempfile.mkdtemp(prefix="hawkopsec-ram-", dir=base)
    os.chmod(prof, 0o700)
    with open(os.path.join(prof, "user.js"), "w") as f:
        f.write(AMNESIC_PREFS)
    env = dict(os.environ, MOZ_CRASHREPORTER_DISABLE="1")
    if kind == "flatpak":
        cmd = cmd[:2] + [f"--filesystem={prof}"] + cmd[2:]
    cmd = cmd + ["--no-remote", "--new-instance", "--profile", prof, "--private-window"]
    try:
        proc = subprocess.Popen(_SELF_CLEAN + [prof] + cmd, start_new_session=True, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        shutil.rmtree(prof, ignore_errors=True)
        return 1, f"could not start Firefox: {e}"

    def _reap():
        proc.wait()
        shutil.rmtree(prof, ignore_errors=True)
    threading.Thread(target=_reap, daemon=True).start()
    where = "RAM (/dev/shm)" if prof.startswith("/dev/shm") else f"a temp folder ({kind} Firefox)"
    via = " — traffic goes through system Tor" if read_state().get("tor") else ""
    return 0, f"RAM-only browser started; profile lives in {where} and is deleted on close{via}"


def firefox_wipe_on_close() -> tuple[int, str]:
    done = 0
    for prof in _ff_profiles():
        uj = os.path.join(prof, "user.js")
        try:
            existing = open(uj).read() if os.path.exists(uj) else ""
            if FF_WIPE_MARK not in existing:
                with open(uj, "a") as f:
                    f.write(("\n" if existing else "") + FF_WIPE)
            done += 1
        except OSError:
            pass
    if done:
        return 0, f"{done} Firefox profile(s) now wipe history/cookies/cache on close — restart the browser"
    return 1, "no Firefox profile found (open Firefox once first)"


def _rm(path):
    try:
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.lexists(path):
            os.remove(path)
        else:
            return False
        return True
    except OSError:
        return False


def _ff_clear_history(prof):
    """Delete visit history but KEEP bookmarks (places.sqlite holds both)."""
    import sqlite3
    db = os.path.join(prof, "places.sqlite")
    if not os.path.exists(db):
        return False
    try:
        con = sqlite3.connect(db, timeout=2)
        cur = con.cursor()
        cur.execute("DELETE FROM moz_historyvisits")
        cur.execute("DELETE FROM moz_inputhistory")
        cur.execute("DELETE FROM moz_annos")   # download history lives here
        cur.execute("DELETE FROM moz_places WHERE id NOT IN "
                    "(SELECT fk FROM moz_bookmarks WHERE fk IS NOT NULL)")
        con.commit(); cur.execute("VACUUM"); con.close()
        return True
    except sqlite3.Error:
        return False


def clean_browser_traces() -> tuple[int, str]:
    """History, cookies, cache, sessions, site storage and form data of every
    Firefox / Chromium-family profile. Bookmarks and saved passwords are kept."""
    import glob
    run = running_browsers()
    if run:
        return 1, "close these browsers first: " + ", ".join(run)
    n_ff = n_ch = 0
    for prof in _ff_profiles():
        for f in ("cookies.sqlite", "cookies.sqlite-wal", "formhistory.sqlite",
                  "webappsstore.sqlite", "sessionstore.jsonlz4", "sessionstore-backups",
                  "storage/default", "storage/temporary", "cache2", "thumbnails",
                  "favicons.sqlite", "favicons.sqlite-wal",
                  "SiteSecurityServiceState.bin", "content-prefs.sqlite",
                  "datareporting", "crashes", "minidumps", "downloads.json"):
            _rm(os.path.join(prof, f))
        _ff_clear_history(prof)
        _rm(os.path.join(os.path.expanduser("~/.cache/mozilla/firefox"),
                         os.path.basename(prof)))
        n_ff += 1
    for root in CHROMIUM_ROOTS:
        root = os.path.expanduser(root)
        if not os.path.isdir(root):
            continue
        profs = [p for p in glob.glob(os.path.join(root, "*"))
                 if os.path.basename(p) == "Default" or os.path.basename(p).startswith("Profile ")]
        for prof in profs:
            for f in ("History", "History-journal", "Cookies", "Cookies-journal",
                      "Network/Cookies", "Network/Cookies-journal", "Web Data",
                      "Web Data-journal", "Visited Links", "Top Sites", "Top Sites-journal",
                      "Shortcuts", "Shortcuts-journal", "Favicons", "Favicons-journal",
                      "Sessions", "Current Session", "Current Tabs", "Last Session",
                      "Last Tabs", "Local Storage", "Session Storage", "IndexedDB",
                      "Service Worker", "Cache", "Code Cache", "GPUCache",
                      "Network Action Predictor", "Network Action Predictor-journal"):
                _rm(os.path.join(prof, f))
            n_ch += 1
        cache = root.replace("/.config/", "/.cache/")
        _rm(cache)
    _rm(os.path.expanduser("~/.cache/mozilla"))
    if not (n_ff or n_ch):
        return 0, "no browser profiles found"
    return 0, f"cleaned {n_ff} Firefox and {n_ch} Chromium-family profile(s); bookmarks & passwords kept"


def clear_clipboard() -> tuple[int, str]:
    done = []

    def q(cmd):
        # DEVNULL + timeout: xclip forks and keeps a captured pipe open forever
        try:
            subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if os.environ.get("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        q(["wl-copy", "--clear"]); q(["wl-copy", "--primary", "--clear"])
        done.append("wayland")
    if os.environ.get("DISPLAY"):
        if shutil.which("xsel"):
            q(["xsel", "-bc"]); q(["xsel", "-pc"]); done.append("x11")
        elif shutil.which("xclip"):
            for sel in ("clipboard", "primary"):
                q(["xclip", "-selection", sel, "-loops", "1", "-i", "/dev/null"])
            done.append("x11")
    # the GUI additionally clears Qt's clipboard on the main thread
    return 0, "clipboard cleared" + (f" ({', '.join(done)})" if done else "")


# --------------------------------------------------------------------------- #
#  per-app Tor
# --------------------------------------------------------------------------- #
APP_GROUP = "hawkopsec-tor"
_NO_APP_TOR = {"gnome-terminal", "hawkopsec", "pkexec", "sudo", "sh", "bash", "env"}
_CHROMIUMS = ("chrome", "chromium", "brave", "vivaldi", "msedge", "opera")


def list_apps() -> list[tuple[str, list[str]]]:
    """(name, argv) of installed desktop apps that can be started through Tor."""
    import configparser, glob, shlex
    out = {}
    for d in ("/usr/share/applications", os.path.expanduser("~/.local/share/applications")):
        for f in glob.glob(os.path.join(d, "*.desktop")):
            cp = configparser.RawConfigParser(strict=False, interpolation=None)
            try:
                cp.read(f, encoding="utf-8")
                e = cp["Desktop Entry"]
                argv = [a for a in shlex.split(e.get("Exec", "")) if not a.startswith("%")]
            except (configparser.Error, KeyError, ValueError, OSError):
                continue
            if not argv or e.get("NoDisplay", "") == "true" or e.get("Hidden", "") == "true" or e.get("Terminal", "") == "true":
                continue
            exe = shutil.which(argv[0])
            # snaps switch groups on their own, so the rules could not hold them
            if not exe or os.path.basename(argv[0]) in _NO_APP_TOR or "/snap" in os.path.realpath(exe):
                continue
            cats = e.get("Categories", "").split(";")
            if "flatpak" in os.path.basename(argv[0]) or "Settings" in cats:
                continue
            out[e.get("Name", argv[0])] = ("Network" not in cats, argv)
    # internet apps first, then the rest alphabetically
    return [(n, v[1]) for n, v in sorted(out.items(), key=lambda x: (x[1][0], x[0].lower()))]


def _is_running(names) -> bool:
    import glob
    for c in glob.glob("/proc/[0-9]*/comm"):
        try:
            if open(c).read().strip() in names:
                return True
        except OSError:
            pass
    return False


def _group_pids(gid) -> set:
    r = subprocess.run(["pgrep", "-G", str(gid)], capture_output=True, text=True)
    return set(r.stdout.split())


def launch_app_tor(argv) -> tuple[int, str]:
    """Start one program inside the Tor-only group. The nft rules, not the
    program, decide where its traffic goes: Tor or nowhere."""
    import grp, shlex
    if not read_state().get("app_tor"):
        return 1, "Turn on per-app Tor first."
    try:
        gid = grp.getgrnam(APP_GROUP).gr_gid
    except KeyError:
        return 1, "Turn on per-app Tor first."
    argv, base = list(argv), os.path.basename(argv[0])
    prof = None
    if "firefox" in base or "librewolf" in base:
        prof = tempfile.mkdtemp(prefix="hawkopsec-tor-")
        with open(os.path.join(prof, "user.js"), "w") as f:
            f.write(FF_PREFS)
        argv += ["--no-remote", "--new-instance", "--profile", prof]
    elif any(c in base for c in _CHROMIUMS):
        prof = tempfile.mkdtemp(prefix="hawkopsec-tor-")
        argv += [f"--user-data-dir={prof}", "--no-first-run"]
    elif _is_running({base[:15], os.path.basename(os.path.realpath(shutil.which(argv[0]) or base))[:15]}):
        # a second start would just hand over to the instance outside the group
        return 1, "This app is already running — close it first."
    run = shlex.join(argv)
    run = f"{run}; rm -rf -- {shlex.quote(prof)}" if prof else "exec " + run
    before = _group_pids(gid)
    try:
        proc = subprocess.Popen(["sg", APP_GROUP, "-c", run],
                                start_new_session=True, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as e:
        return 1, f"could not start: {e}"

    def _reap():
        proc.wait()
        if prof: shutil.rmtree(prof, ignore_errors=True)
    threading.Thread(target=_reap, daemon=True).start()
    time.sleep(2)
    if not _group_pids(gid) - before:
        return 1, "The app did not stay in the Tor group — it is NOT protected."
    return 0, f"{base} -> Tor"


# --------------------------------------------------------------------------- #
#  leak watchdog (systemd user service, runs without the GUI)
# --------------------------------------------------------------------------- #
WATCH_UNIT = os.path.expanduser("~/.config/systemd/user/hawkopsec-watch.service")


def watch_enabled() -> bool:
    return os.path.exists(WATCH_UNIT)


def watch_set(on: bool) -> tuple[int, str]:
    sc = ["systemctl", "--user"]
    name = os.path.basename(WATCH_UNIT)
    if not on:
        subprocess.run(sc + ["disable", "--now", name], capture_output=True)
        if os.path.exists(WATCH_UNIT): os.remove(WATCH_UNIT)
        subprocess.run(sc + ["daemon-reload"], capture_output=True)
        return 0, "Leak watchdog is off."
    if "python" not in os.path.basename(sys.executable or ""):
        return 1, "The watchdog needs the pipx or source install."
    os.makedirs(os.path.dirname(WATCH_UNIT), exist_ok=True)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(WATCH_UNIT, "w") as f:
        f.write("[Unit]\nDescription=HawkOpsec leak watchdog\n\n[Service]\n"
                f'Environment="PYTHONPATH={root}"\n'
                f'ExecStart="{sys.executable}" -m hawkopsec.leaktest --watch\n'
                "Restart=on-failure\nRestartSec=30\n\n[Install]\nWantedBy=default.target\n")
    subprocess.run(sc + ["daemon-reload"], capture_output=True)
    r = subprocess.run(sc + ["enable", "--now", name], capture_output=True, text=True)
    if r.returncode != 0:
        os.remove(WATCH_UNIT)
        return 1, (r.stderr or "").strip() or "systemctl --user failed"
    return 0, "Leak watchdog is on."


def notify(title: str, text: str):
    if shutil.which("notify-send"):
        subprocess.run(["notify-send", "-u", "critical", "-a", "HawkOpsec", "-i", "hawkopsec",
                        title, text], capture_output=True)


def strip_metadata(paths) -> tuple[int, str]:
    tool = None
    if shutil.which("mat2"):
        tool = lambda p: ["mat2", "--inplace", p]
    elif shutil.which("exiftool"):
        tool = lambda p: ["exiftool", "-all=", "-overwrite_original", p]
    if not tool:
        return 1, "install 'mat2' (recommended) or 'perl-image-exiftool'"
    n = 0
    for p in paths:
        r = subprocess.run(tool(p), capture_output=True, text=True)
        if r.returncode == 0:
            n += 1
    return int(n < len(paths)), f"metadata stripped from {n}/{len(paths)} file(s)"


def secure_delete(paths) -> tuple[int, str]:
    n = 0
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p, topdown=False):
                for f in files:
                    subprocess.run(["shred", "-u", "-z", "-n", "3", os.path.join(root, f)],
                                   capture_output=True)
            try:
                shutil.rmtree(p, ignore_errors=True); n += 1
            except OSError:
                pass
        elif os.path.exists(p):
            r = subprocess.run(["shred", "-u", "-z", "-n", "3", p], capture_output=True)
            if r.returncode == 0:
                n += 1
    return int(n < len(paths)), f"securely deleted {n}/{len(paths)} item(s)"


def read_log(lines: int = 400) -> str:
    for p in ("/var/lib/hawkopsec/helper.log",):
        try:
            data = open(p).read().splitlines()
            return "\n".join(data[-lines:])
        except OSError:
            continue
    return ""
