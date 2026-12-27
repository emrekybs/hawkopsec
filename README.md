<p align="center">
  <img src="https://raw.githubusercontent.com/emrekybs/hawkopsec/main/hawkopsec/assets/hawkopsec_mark.png" alt="HawkOpsec" width="380">
</p>

<h1 align="center">HawkOpsec</h1>

<p align="center"><b>One-tap Linux OPSEC hardening & anonymity toolkit</b></p>

<p align="center">
  <img alt="pypi" src="https://img.shields.io/pypi/v/hawkopsec?color=0b0d10">
  <img alt="platform" src="https://img.shields.io/badge/platform-Linux-0b0d10">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-blue">
</p>

<p align="center"><a href="README.tr.md">Türkçe</a></p>

Pick a profile and HawkOpsec starts Tor, encrypts DNS, spoofs your identity, hardens the kernel
and checks for DNS / IP leaks — **Reset system** rolls everything back.

<p align="center"><img src="https://raw.githubusercontent.com/emrekybs/hawkopsec/main/docs/dashboard.png" alt="HawkOpsec" width="850"></p>

## Architecture

<p align="center"><img src="https://raw.githubusercontent.com/emrekybs/hawkopsec/main/docs/arch.png" alt="Architecture" width="850"></p>

## Install

**With pipx**

```bash
# Debian / Ubuntu / Kali / Mint
sudo apt install -y pipx tor nftables policykit-1 iproute2 rfkill
# Arch
sudo pacman -S --needed python-pipx tor nftables polkit iproute2 rfkill

pipx install hawkopsec
hawkopsec
```

Run HawkOpsec as your normal user, never with `sudo`. On the first start it offers to install its
small root helper; after that only the actions that change the system ask for your password.

**From GitHub (one command)**

```bash
# Debian / Ubuntu / Kali / Mint
sudo apt install -y git python3-pyqt6 tor nftables policykit-1 iproute2 rfkill && git clone https://github.com/emrekybs/hawkopsec.git && cd hawkopsec && sudo ./packaging/install.sh && hawkopsec
# Arch
sudo pacman -S --needed git python-pyqt6 tor nftables polkit iproute2 rfkill && git clone https://github.com/emrekybs/hawkopsec.git && cd hawkopsec && sudo ./packaging/install.sh && hawkopsec
```

Optional packages: `systemd-resolved` for DNS-over-TLS (Debian and Kali do not install it by
default), `obfs4proxy` for Tor bridges, `secure-delete` to really wipe RAM at shutdown.

## Profiles

Each profile contains the one before it. Switching profiles resets the system first.

| Profile | Adds | Use it when |
|---|---|---|
| **Baseline** | nothing, everything is restored | you are done, or something does not work |
| **Secure** | kernel hardening, inbound firewall, encrypted DNS, IPv6 / crash reports off, logs in RAM | every day, at home or at work |
| **Public** | random MAC address, Bluetooth off | café, hotel, airport or school Wi-Fi |
| **Hardened** | random hostname and machine-id, swap off, new USB devices blocked | the device may be tracked or touched by others |
| **Ghost** | all traffic through Tor with a kill-switch, UTC clock, webcam off | your IP address must stay hidden |
| **Paranoid** | memory wipe at shutdown | someone may get hold of the powered-off machine |

Ghost and Paranoid are slower, and video calls, games and most UDP apps do not work in them.
Tor hides your IP address, not who you are: accounts you log in to still know you.

## Tools

<p align="center"><img src="https://raw.githubusercontent.com/emrekybs/hawkopsec/main/docs/network.png" alt="Network page" width="850"></p>

- **New circuit**: a new exit IP without turning Tor off.
- **Tor bridges**: connect where Tor is blocked (obfs4 and plain bridges).
- **Per-app Tor**: only the apps you pick use Tor; if Tor drops they lose the connection.
- **Profile at boot**: applies the active profile on every start (USB lockdown is left out).
- **Leak watchdog**: checks every minute in Tor mode and sends a notification on a leak.
- **Panic**: cuts the network and closes browsers and messengers. Press again to end it.

Leak test from the terminal (DNS, IP, IPv6, WebRTC/STUN, kill-switch):

```bash
hawkopsec-leaktest            # add --all for the dark-web checklist, --json for scripts
```

## Remove

```bash
hawkopsec-setup --remove && pipx uninstall hawkopsec
```

## Tests

```bash
python tests/test_helper.py
python tests/test_gui.py
sudo python3 tests/test_network.py    # real firewall rules in isolated network namespaces
```

## License

MIT — see [LICENSE](LICENSE).
