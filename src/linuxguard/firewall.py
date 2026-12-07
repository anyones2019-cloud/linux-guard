# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Firewall hardening with firewalld (included in Fedora Kinoite).

harden : creates a zone "linux-guard" that DROPS all unsolicited incoming connections
         (replies to connections your computer makes - web, Steam, games - are still allowed),
         keeps DHCPv6 + mDNS (printer/device discovery), KDE Connect if you use it and,
         optionally, Steam Remote Play; answers ping at most 2 per second; logs dropped
         packets; applies a few standard kernel network settings (SYN cookies, ignore
         redirects / broadcast pings / source routing). Makes it the default zone.
undo   : puts back the previous default zone, connection zones, log setting and kernel values.
Honest limit: a large (volumetric) DDoS fills your internet line before it reaches this laptop;
only your internet provider can stop that. This makes the laptop invisible to port scans and
stops it from being overloaded by junk traffic that does reach it.
"""
import os, shutil, socket, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path

from .common import HOME, load_config, log_action, read_state, write_state, run

ZONE = "linux-guard"
SYSCTLS = {
    "net.ipv4.tcp_syncookies": "1",
    "net.ipv4.icmp_echo_ignore_broadcasts": "1",
    "net.ipv4.icmp_ignore_bogus_error_responses": "1",
    "net.ipv4.conf.all.accept_redirects": "0",
    "net.ipv4.conf.default.accept_redirects": "0",
    "net.ipv4.conf.all.secure_redirects": "0",
    "net.ipv4.conf.all.send_redirects": "0",
    "net.ipv4.conf.all.accept_source_route": "0",
    "net.ipv6.conf.all.accept_redirects": "0",
    "net.ipv6.conf.default.accept_redirects": "0",
    "net.ipv6.conf.all.accept_source_route": "0",
}
SYSCTL_FILE = "/etc/sysctl.d/90-linux-guard.conf"
ICMPV6_KEEP = ("neighbour-solicitation", "neighbour-advertisement", "router-advertisement", "packet-too-big")
CHECK_URLS = [("Steam", "https://store.steampowered.com/"),
              ("Star Citizen (RSI)", "https://robertsspaceindustries.com/"),
              ("Fedora updates", "https://mirrors.fedoraproject.org/")]


def available():
    return shutil.which("firewall-cmd") is not None


def fw(*args):
    r = run(["firewall-cmd", *args], timeout=30)
    return r.stdout.strip() if r.returncode == 0 else None


def read_sysctl(key):
    try:
        return Path("/proc/sys/" + key.replace(".", "/")).read_text().strip()
    except OSError:
        return None


def uses_kdeconnect():
    return (HOME / ".config/kdeconnect").is_dir() or (HOME / ".var/app/org.kde.kdeconnect/config/kdeconnect").is_dir()


def nm_connection_zones():
    """Active NetworkManager connections that have an explicit firewall zone."""
    out = []
    if not shutil.which("nmcli"):
        return out
    r = run(["nmcli", "-t", "-f", "UUID,DEVICE,NAME", "connection", "show", "--active"], timeout=15)
    for ln in r.stdout.splitlines():
        parts = ln.split(":")
        if len(parts) < 3 or parts[1] in ("lo", ""):
            continue
        uuid, dev, name = parts[0], parts[1], ":".join(parts[2:])
        z = run(["nmcli", "-g", "connection.zone", "connection", "show", uuid], timeout=15).stdout.strip()
        out.append({"uuid": uuid, "device": dev, "name": name, "zone": z})
    return out


def status():
    st = {"available": available(), "running": False, "default_zone": None, "hardened": False,
          "active": {}, "log_denied": None, "open": "", "state": read_state("firewall.json")}
    if not st["available"]:
        return st
    st["running"] = fw("--state") == "running"
    if not st["running"]:
        return st
    st["default_zone"] = fw("--get-default-zone")
    st["log_denied"] = fw("--get-log-denied")
    act = fw("--get-active-zones") or ""
    cur = None
    for ln in act.splitlines():
        if not ln.startswith(" "):
            cur = ln.split()[0]
            st["active"][cur] = []
        elif cur and "interfaces:" in ln:
            st["active"][cur] = ln.split(":", 1)[1].split()
    z = st["default_zone"]
    st["services"] = fw("--zone=" + z, "--list-services") if z else ""
    st["ports"] = fw("--zone=" + z, "--list-ports") if z else ""
    others = [k for k, v in st["active"].items() if k != ZONE and v and k not in ("docker", "libvirt", "trusted")]
    st["hardened"] = z == ZONE and not others
    st["other_zones"] = others
    return st


def status_text(st=None):
    st = st or status()
    if not st["available"]:
        return ["Firewall: firewalld is not installed on this system."]
    if not st["running"]:
        return ["Firewall: firewalld is NOT running (nothing is filtered!). Run: firewall harden"]
    lines = [f"Firewall: {'HARDENED' if st['hardened'] else 'standard (not hardened)'}  - default zone '{st['default_zone']}'"]
    if st["services"] is not None:
        lines.append(f"  allowed in : services [{st['services'] or 'none'}]  ports [{st['ports'] or 'none'}]")
    for z, ifs in st["active"].items():
        lines.append(f"  zone {z:<18}: {' '.join(ifs) or '(no interfaces)'}")
    if st.get("other_zones"):
        lines.append("  note: some network connections use another zone: " + ", ".join(st["other_zones"]))
    if st["ports"] and "1025-65535" in st["ports"]:
        lines.append("  note: ports 1025-65535 are open to incoming connections (Fedora's default)")
    lines.append(f"  dropped-packet logging: {st['log_denied']}")
    sc = read_sysctl("net.ipv4.tcp_syncookies")
    lines.append(f"  SYN-flood protection (syncookies): {'on' if sc == '1' else 'off' if sc == '0' else 'unknown'}")
    return lines


# --------------------------------------------------------------- scripts run as root
def harden_script(prev_zone, prev_log, nm, kdeconnect, steam_lan, prev_sysctl):
    q = lambda s: "'" + str(s).replace("'", "'\\''") + "'"
    L = ["#!/bin/bash", "# Linux Guard firewall harden - generated, runs once as root", "set -u", "Z=" + ZONE, "ERR=0",
         'fc() { echo "  firewall-cmd $*"; firewall-cmd "$@" >/dev/null || { echo "  ^ FAILED"; ERR=1; }; }',
         "command -v firewall-cmd >/dev/null || { echo 'firewalld is not installed'; exit 3; }",
         "systemctl is-active --quiet firewalld || { echo 'starting firewalld'; systemctl enable --now firewalld || exit 4; }",
         'firewall-cmd --permanent --get-zones | tr " " "\\n" | grep -qx "$Z" || fc --permanent --new-zone="$Z"',
         'fc --permanent --zone="$Z" --set-short="Linux Guard"',
         'fc --permanent --zone="$Z" --set-description="Hardened desktop zone: drops unsolicited incoming traffic. Made by Linux Guard."',
         'fc --permanent --zone="$Z" --set-target=DROP']
    services = ["dhcpv6-client", "mdns"] + (["kdeconnect"] if kdeconnect else []) + (["steam-streaming"] if steam_lan else [])
    for s in services:
        L.append(f'fc --permanent --zone="$Z" --add-service={s}')
    for s in ("kdeconnect", "steam-streaming"):
        if s not in services:
            L.append(f'firewall-cmd --permanent --zone="$Z" --remove-service={s} >/dev/null 2>&1')
    L.append('fc --permanent --zone="$Z" --add-rich-rule=\'rule icmp-type name="echo-request" accept limit value="2/s" burst="5"\'')
    for t in ICMPV6_KEEP:
        L.append(f'fc --permanent --zone="$Z" --add-rich-rule=\'rule family="ipv6" icmp-type name="{t}" accept\'')
    L += ['fc --reload', 'fc --set-default-zone="$Z"', 'fc --set-log-denied=unicast']
    for c in nm:
        if c["zone"] and c["zone"] != ZONE:
            safe = "".join(ch for ch in c["name"] if ch.isalnum() or ch in " ._-")
            L.append(f'echo "  connection {safe}: zone {c["zone"]} -> $Z"')
            L.append(f'nmcli connection modify {q(c["uuid"])} connection.zone "$Z" || ERR=1')
        if c["device"]:
            L.append(f'firewall-cmd --zone="$Z" --change-interface={q(c["device"])} >/dev/null 2>&1')
    L.append(f"cat > {SYSCTL_FILE} <<'EOT'")
    L.append("# Linux Guard network hardening (remove with: linux-guard firewall undo)")
    L += [f"{k} = {v}" for k, v in SYSCTLS.items()]
    L.append("EOT")
    L.append(f"sysctl -q -p {SYSCTL_FILE} || true")
    L += ['echo', 'echo "Default zone now: $(firewall-cmd --get-default-zone)"', 'exit $ERR']
    return "\n".join(L) + "\n"


def undo_script(state):
    q = lambda s: "'" + str(s).replace("'", "'\\''") + "'"
    prev = state.get("prev_zone")
    if not prev or prev == ZONE:        # never recorded (older install) or recorded wrongly: use the distro default
        prev = "FedoraWorkstation"
    L = ["#!/bin/bash", "# Linux Guard firewall undo - generated, runs once as root", "set -u", "Z=" + ZONE, "ERR=0",
         'fc() { echo "  firewall-cmd $*"; firewall-cmd "$@" >/dev/null || { echo "  ^ FAILED"; ERR=1; }; }',
         f'ZONES=$(firewall-cmd --get-zones)',
         f'TARGET=""; for c in {q(prev)} FedoraWorkstation public; do echo " $ZONES " | grep -q " $c " && {{ TARGET=$c; break; }}; done',
         '[ "$(firewall-cmd --get-default-zone)" = "$Z" ] && [ -n "$TARGET" ] && fc --set-default-zone="$TARGET"',
         f'TARGET=${{TARGET:-{q(prev)}}}']
    for c in state.get("nm", []):
        if c.get("zone") and c["zone"] != ZONE:
            L.append(f'nmcli connection modify {q(c["uuid"])} connection.zone {q(c["zone"])} || true')
            if c.get("device"):
                L.append(f'firewall-cmd --zone={q(c["zone"])} --change-interface={q(c["device"])} >/dev/null 2>&1')
        elif c.get("device"):
            L.append(f'firewall-cmd --zone="$TARGET" --change-interface={q(c["device"])} >/dev/null 2>&1')
    L.append(f'fc --set-log-denied={q(state.get("prev_log") or "off")}')
    L.append(f"rm -f {SYSCTL_FILE}")
    for k, v in (state.get("prev_sysctl") or {}).items():
        if v is not None:
            L.append(f"sysctl -q -w {k}={q(v)} || true")
    L += ['firewall-cmd --permanent --get-zones | tr " " "\\n" | grep -qx "$Z" && fc --permanent --delete-zone="$Z"',
          'fc --reload', 'echo', 'echo "Default zone now: $(firewall-cmd --get-default-zone)"', 'exit $ERR']
    return "\n".join(L) + "\n"


def run_as_root(script, gui=False):
    """Run a generated script as root via pkexec (password window) or sudo (terminal)."""
    rd = os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir()
    fd, path = tempfile.mkstemp(prefix="linux-guard-fw-", suffix=".sh", dir=rd)
    with os.fdopen(fd, "w") as f:
        f.write(script)
    os.chmod(path, 0o600)
    try:
        use_sudo = not gui and sys.stdin.isatty() and shutil.which("sudo")
        if not use_sudo and not shutil.which("pkexec"):
            if shutil.which("sudo") and sys.stdin.isatty():
                use_sudo = True
            else:
                return 127, "Neither pkexec nor sudo is available to ask for your password."
        cmd = ["sudo", "/bin/bash", path] if use_sudo else ["pkexec", "/bin/bash", path]
        if use_sudo:
            r = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        else:
            r = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        return r.returncode, r.stdout
    finally:
        os.unlink(path)


def harden(gui=False, steam_lan=None, out=print):
    if not available():
        return False, "firewalld is not installed"
    cfg = load_config()
    if steam_lan is None:
        steam_lan = cfg.get("steam_lan", False)
    st = status()
    prev = read_state("firewall.json") or {}
    if st["default_zone"] == ZONE and prev.get("prev_zone") and prev.get("prev_zone") != ZONE:
        # already (partly) hardened by us: keep what we remembered the first time
        prev_zone, prev_log, prev_sys = prev.get("prev_zone"), prev.get("prev_log"), prev.get("prev_sysctl")
    else:
        prev_zone, prev_log = st["default_zone"] or "FedoraWorkstation", st["log_denied"] or "off"
        prev_sys = {k: read_sysctl(k) for k in SYSCTLS}
    if prev_zone == ZONE:           # state file lost while hardened: fall back to Fedora's usual zone
        prev_zone = "FedoraWorkstation"
    nm = nm_connection_zones()
    if prev.get("nm"):  # keep the original zones from the first harden
        old = {c["uuid"]: c["zone"] for c in prev["nm"]}
        for c in nm:
            if c["uuid"] in old:
                c["zone"] = old[c["uuid"]]
    kde = uses_kdeconnect()
    script = harden_script(prev_zone, prev_log, nm, kde, steam_lan, prev_sys)
    out("Asking for your password to change the firewall...")
    rc, text = run_as_root(script, gui)
    for ln in text.splitlines():
        out(ln)
    if rc in (126, 127) and "firewall-cmd" not in text:
        log_action("firewall-harden", detail="cancelled (password not given)")
        return False, "cancelled - the password was not entered"
    state = {"hardened": rc == 0, "time": time.time(), "prev_zone": prev_zone, "prev_log": prev_log,
             "prev_sysctl": prev_sys, "nm": nm, "kdeconnect": kde, "steam_lan": steam_lan}
    write_state("firewall.json", state)
    extra = (" KDE Connect kept working." if kde else "") + (" Steam Remote Play allowed." if steam_lan else "")
    log_action("firewall-harden", detail=("done" if rc == 0 else f"finished with errors (code {rc})") + extra)
    return rc == 0, ("Firewall hardened." + extra) if rc == 0 else f"Some firewall steps failed (code {rc}); see above."


def zone_exists():
    """True if our zone is configured (even when it is no longer the default)."""
    if not available():
        return False
    for perm in ((), ("--permanent",)):
        z = fw(*perm, "--get-zones")
        if z and ZONE in z.split():
            return True
    return False


def manual_undo_commands(state=None):
    """The same undo, as plain commands the user can paste (used when no password prompt is possible)."""
    state = state or read_state("firewall.json") or {}
    prev = state.get("prev_zone")
    if not prev or prev == ZONE:
        prev = "FedoraWorkstation"
    return [f"sudo firewall-cmd --set-default-zone={prev}   # use 'public' if that zone does not exist",
            f"sudo firewall-cmd --permanent --delete-zone={ZONE}",
            f"sudo rm -f {SYSCTL_FILE}",
            "sudo firewall-cmd --reload"]


def undo(gui=False, out=print):
    state = read_state("firewall.json")
    if not state:                         # hardened by 1.0.0/1.0.1 without a record, or the record was lost
        state = {"prev_zone": None, "prev_log": "off", "nm": [], "prev_sysctl": {}}
    out("Asking for your password to put the firewall back...")
    rc, text = run_as_root(undo_script(state), gui)
    for ln in text.splitlines():
        out(ln)
    if rc in (126, 127) and "firewall-cmd" not in text:
        return False, "cancelled - the password was not entered"
    if rc == 0:
        state["hardened"] = False
        state["undone"] = time.time()
        write_state("firewall.json", state)
    log_action("firewall-undo", detail="done" if rc == 0 else f"errors (code {rc})")
    return rc == 0, "Firewall put back to how it was." if rc == 0 else f"Some undo steps failed (code {rc})."


def check_outbound(out=print):
    """Confirm games/stores are still reachable (outgoing traffic is never blocked)."""
    ok_all = True
    for name, url in CHECK_URLS:
        try:
            req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "linux-guard"})
            import ssl
            ctx = ssl.create_default_context()
            for ca in ("/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt"):
                if os.path.exists(ca):
                    ctx = ssl.create_default_context(cafile=ca)
                    break
            with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
                code = r.status
            out(f"  OK   {name} is reachable")
        except urllib.error.HTTPError as e:
            out(f"  OK   {name} is reachable (server answered {e.code})")
        except Exception as e:
            ok_all = False
            out(f"  FAIL {name}: {getattr(e, 'reason', e)}")
    return ok_all
