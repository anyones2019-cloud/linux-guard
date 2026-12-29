# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Firewall hardening with firewalld (Fedora, openSUSE...) or ufw (Ubuntu, Debian, Arch, CachyOS...).

Reading the status never asks for a password: firewalld is asked through unprivileged firewall-cmd
queries only after polkit has said, quietly, that no password is needed; ufw's state is read from
/etc/ufw/ufw.conf, /etc/default/ufw and systemd. A password (one pkexec window) is asked only when
you press Harden or Undo.

ufw harden: default deny incoming, default allow outgoing, enable (Undo puts back what was there).
firewalld:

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


def available():
    """True if a firewall program Linux Guard can manage (firewalld or ufw) is installed."""
    return firewalld_installed() or ufw_installed()


def firewalld_installed():
    return shutil.which("firewall-cmd") is not None


UFW_PATHS = ("/usr/sbin/ufw", "/sbin/ufw", "/usr/bin/ufw")
UFW_CONF = "/etc/ufw/ufw.conf"
UFW_DEFAULTS = "/etc/default/ufw"


def ufw_bin():
    return shutil.which("ufw") or next((p for p in UFW_PATHS if os.path.exists(p)), None)


def ufw_installed():
    return ufw_bin() is not None


def unit_active(unit):
    """'active' / 'inactive' / ... from systemctl (never asks for a password), None if systemctl can't tell."""
    r = run(["systemctl", "is-active", unit], timeout=10)
    s = (r.stdout or "").strip()
    if r.returncode in (124, 126, 127) or not s or "System has not been booted" in (r.stderr or ""):
        return None
    return s


AUTH_MARKERS = ("Authorization failed", "NotAuthorized", "not authorized", "polkit agent", "AccessDenied",
                "Not authorized")
_auth = {"denied_until": 0.0}
PK_INFO = ("org.fedoraproject.FirewallD1.info", "org.fedoraproject.FirewallD1.config.info")


def _pkcheck(action):
    """Ask polkit, WITHOUT any password window, whether this process may do `action`.
    True = allowed, False = would need a password (or is refused), None = can't tell."""
    if not shutil.which("pkcheck"):
        return None
    r = run(["pkcheck", "--action-id", action, "--process", str(os.getpid())], timeout=10)
    if r.returncode == 0:
        return True
    if r.returncode in (1, 2, 3):
        return False
    return None


def firewalld_read_access():
    """Which firewalld details we may read without a password: (runtime_ok, config_ok).
    firewall-cmd talks to firewalld over D-Bus and firewalld asks polkit, which shows a password
    window if the desktop has a polkit agent. Reading the status must never do that, so polkit is
    asked first, quietly (pkcheck without --allow-user-interaction)."""
    if os.geteuid() == 0:
        return True, True
    if time.time() < _auth["denied_until"]:
        return False, False
    a, b = (_pkcheck(x) for x in PK_INFO)
    return a is not False, (b is not False and a is not False)


def fw(*args):
    """Run an unprivileged firewall-cmd query. None on failure; an authorization failure is remembered
    for 10 minutes so the status refresh never asks again and again."""
    r = run(["firewall-cmd", *args], timeout=30)
    if r.returncode == 0:
        return r.stdout.strip()
    if any(m in (r.stderr or "") + (r.stdout or "") for m in AUTH_MARKERS):
        _auth["denied_until"] = time.time() + 600
    return None


def read_kv(path):
    """KEY=value lines of a shell-style config file (quotes removed). {} if unreadable."""
    out = {}
    try:
        txt = Path(path).read_text(errors="replace")
    except OSError:
        return out
    for ln in txt.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        out[k.strip()] = v.split("#", 1)[0].strip().strip('"').strip("'")
    return out


UFW_WORD = {"DROP": "deny", "REJECT": "reject", "ACCEPT": "allow"}


def ufw_status(conf=None, defaults=None, active=None):
    """ufw's state read from its (world-readable) files and systemd: no sudo, no polkit.
    The same facts `sudo ufw status verbose` shows: Status and Default: ... (incoming), ... (outgoing), ... (routed)."""
    c, d = read_kv(conf or UFW_CONF), read_kv(defaults or UFW_DEFAULTS)
    enabled = c.get("ENABLED", "").lower() == "yes"
    if active is None:
        active = unit_active("ufw")
    running = enabled and active in (None, "active")
    inp = (d.get("DEFAULT_INPUT_POLICY") or "DROP").upper()
    outp = (d.get("DEFAULT_OUTPUT_POLICY") or "ACCEPT").upper()
    fwd = (d.get("DEFAULT_FORWARD_POLICY") or "DROP").upper()
    routed = "disabled" if read_sysctl("net.ipv4.ip_forward") in (None, "0") else UFW_WORD.get(fwd, fwd.lower())
    return {"enabled": enabled, "running": running, "input": inp, "output": outp, "forward": fwd,
            "defaults": f"{UFW_WORD.get(inp, inp.lower())} (incoming), {UFW_WORD.get(outp, outp.lower())} (outgoing), "
                        f"{routed} (routed)",
            "hardened": running and inp in ("DROP", "REJECT")}


def backend():
    """Which firewall to read and change: a running firewalld, else an active ufw, else whichever is installed."""
    fd, uf = firewalld_installed(), ufw_installed()
    if fd and unit_active("firewalld") == "active":
        return "firewalld"
    if uf and ufw_status()["running"]:
        return "ufw"
    if fd:
        return "firewalld"
    return "ufw" if uf else None


def install_hint(os_release="/etc/os-release"):
    """The command that installs a firewall on this distribution."""
    ids = " ".join(read_kv(os_release).get(k, "") for k in ("ID", "ID_LIKE")).lower().split()
    if any(x in ids for x in ("debian", "ubuntu", "linuxmint", "pop")):
        return "sudo apt install ufw"
    if any(x in ids for x in ("fedora", "rhel", "centos")):
        return "sudo dnf install firewalld"
    if any(x in ids for x in ("arch", "endeavouros", "manjaro", "cachyos")):
        return "sudo pacman -S ufw"
    if any(x in ids for x in ("opensuse", "suse", "opensuse-tumbleweed")):
        return "sudo zypper install firewalld"
    return "install firewalld or ufw with your package manager"


def status():
    st = {"available": available(), "backend": None, "running": False, "default_zone": None, "hardened": False,
          "active": {}, "log_denied": None, "open": "", "need_admin": False, "services": None, "ports": None,
          "state": read_state("firewall.json")}
    if not st["available"]:
        st["install_hint"] = install_hint()
        return st
    be = st["backend"] = backend()
    if be == "ufw":
        u = ufw_status()
        st.update(running=u["running"], hardened=u["hardened"], ufw=u)
        return st
    runtime_ok, config_ok = firewalld_read_access()
    act = unit_active("firewalld")
    if act is not None:
        st["running"] = act == "active"
    elif runtime_ok:                           # no systemd to ask: firewall-cmd's own answer
        st["running"] = fw("--state") == "running"
    if not st["running"]:
        return st
    if not runtime_ok:
        st["need_admin"] = True
        rec = st["state"] or {}                # Linux Guard's own record of a harden it did
        st["hardened"] = bool(rec.get("hardened") and rec.get("backend", "firewalld") == "firewalld")
        return st
    st["default_zone"] = fw("--get-default-zone")
    if st["default_zone"] is None:             # firewall-cmd was refused after all
        st["need_admin"] = time.time() < _auth["denied_until"]
        return st
    if config_ok:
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
    if config_ok:
        st["services"] = fw("--zone=" + z, "--list-services") if z else ""
        st["ports"] = fw("--zone=" + z, "--list-ports") if z else ""
    others = [k for k, v in st["active"].items() if k != ZONE and v and k not in ("docker", "libvirt", "trusted")]
    st["hardened"] = z == ZONE and not others
    st["other_zones"] = others
    return st


def summary(st):
    """One short line for the status overview (CLI `status`, check-up)."""
    if not st.get("available"):
        return f"not installed (install one: {st.get('install_hint') or install_hint()})"
    if st.get("backend") == "ufw":
        u = st.get("ufw") or {}
        if not st.get("running"):
            return "ufw is installed but switched off"
        return ("ufw active and hardened" if st.get("hardened") else "ufw active, not hardened") + \
            f" - {u.get('defaults', '')}"
    if not st.get("running"):
        return "firewalld not running!"
    if st.get("need_admin"):
        return ("HARDENED by Linux Guard - " if st.get("hardened") else "") + "firewalld running (details need admin)"
    if st.get("hardened"):
        return "HARDENED (firewalld)"
    return f"standard (firewalld zone {st.get('default_zone')})"


def status_text(st=None):
    st = st or status()
    if not st["available"]:
        return ["Firewall: no firewall program is installed (neither firewalld nor ufw).",
                "  Install one: " + (st.get("install_hint") or install_hint())]
    if st.get("backend") == "ufw":
        u = st.get("ufw") or {}
        if not st["running"]:
            return ["Firewall: ufw is installed but NOT active (nothing is filtered!). Run: firewall harden"]
        lines = [f"Firewall: ufw active - {'HARDENED' if st['hardened'] else 'not hardened'}",
                 f"  Default: {u.get('defaults')}"]
    else:
        if not st["running"]:
            return ["Firewall: firewalld is NOT running (nothing is filtered!). Run: firewall harden"]
        if st.get("need_admin"):
            return ["Firewall: firewalld running (details need admin)",
                    "  This desktop only shows firewalld's settings after a password; Linux Guard does not ask",
                    "  for one just to read them. `sudo firewall-cmd --list-all` shows them."]
        lines = [f"Firewall: {'HARDENED' if st['hardened'] else 'standard (not hardened)'}  - firewalld, default zone '{st['default_zone']}'"]
        if st.get("services") is not None:
            lines.append(f"  allowed in : services [{st['services'] or 'none'}]  ports [{st['ports'] or 'none'}]")
        for z, ifs in st["active"].items():
            lines.append(f"  zone {z:<18}: {' '.join(ifs) or '(no interfaces)'}")
        if st.get("other_zones"):
            lines.append("  note: some network connections use another zone: " + ", ".join(st["other_zones"]))
        if st.get("ports") and "1025-65535" in st["ports"]:
            lines.append("  note: ports 1025-65535 are open to incoming connections (Fedora's default)")
        if st.get("log_denied") is not None:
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
         'echo "LG_PREV_ZONE=$(firewall-cmd --get-default-zone 2>/dev/null)"',
         'echo "LG_PREV_LOG=$(firewall-cmd --get-log-denied 2>/dev/null)"',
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


def ufw_harden_script():
    """One root script: default deny incoming, allow outgoing, switch ufw on. The state before is printed
    first (LG_PREV_...) so Undo can put it back even if the files could not be read beforehand."""
    return "\n".join([
        "#!/bin/bash", "# Linux Guard firewall harden (ufw) - generated, runs once as root", "set -u", "ERR=0",
        f'U=$(command -v ufw || ls {" ".join(UFW_PATHS)} 2>/dev/null | head -n1)',
        '[ -n "$U" ] || { echo "ufw is not installed"; exit 3; }',
        f'. {UFW_DEFAULTS} 2>/dev/null; . {UFW_CONF} 2>/dev/null',
        'echo "LG_PREV_ENABLED=${ENABLED:-no}"; echo "LG_PREV_INPUT=${DEFAULT_INPUT_POLICY:-DROP}"',
        'echo "LG_PREV_OUTPUT=${DEFAULT_OUTPUT_POLICY:-ACCEPT}"',
        'u() { echo "  ufw $*"; "$U" "$@" >/dev/null || { echo "  ^ FAILED"; ERR=1; }; }',
        "u default deny incoming", "u default allow outgoing", "u --force enable",
        'echo; "$U" status verbose | grep -E "^(Status|Default):"', "exit $ERR"]) + "\n"


def ufw_undo_script(state):
    w = lambda p, d: {"DROP": "deny", "REJECT": "reject", "ACCEPT": "allow"}.get(str(p or d).upper(), "deny" if d == "DROP" else "allow")
    L = ["#!/bin/bash", "# Linux Guard firewall undo (ufw) - generated, runs once as root", "set -u", "ERR=0",
         f'U=$(command -v ufw || ls {" ".join(UFW_PATHS)} 2>/dev/null | head -n1)',
         '[ -n "$U" ] || { echo "ufw is not installed"; exit 3; }',
         'u() { echo "  ufw $*"; "$U" "$@" >/dev/null || { echo "  ^ FAILED"; ERR=1; }; }',
         f"u default {w(state.get('prev_input'), 'DROP')} incoming",
         f"u default {w(state.get('prev_output'), 'ACCEPT')} outgoing"]
    if str(state.get("prev_enabled", "yes")).lower() != "yes":
        L.append("u disable")
    L += ['echo; "$U" status verbose | grep -E "^(Status|Default):"', "exit $ERR"]
    return "\n".join(L) + "\n"


NO_AGENT_MARKERS = ("No authentication agent", "no authentication agent", "polkit agent")


def terminal_command(action):
    """How to run a firewall action in a terminal (sudo there needs no password window)."""
    if (HOME / ".local/bin/linux-guard").exists() or shutil.which("linux-guard"):
        exe = "linux-guard"
    else:
        from .common import appimage_path
        p = appimage_path()
        exe = "'" + str(p).replace("'", "'\\''") + "'" if p else "linux-guard"
    return f"{exe} firewall {action}"


def run_as_root(script, gui=False, prompt=None):
    """Run a generated script as root via pkexec (one password window for all steps) or sudo (terminal).
    Returns (code, output); code 125 means no password window can be shown (no polkit agent)."""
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
        sudo = ["sudo", "-p", prompt + ": "] if prompt else ["sudo"]
        cmd = sudo + ["/bin/bash", path] if use_sudo else ["pkexec", "/bin/bash", path]
        if use_sudo:
            r = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        else:
            r = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
            if r.returncode in (126, 127) and any(m in r.stdout for m in NO_AGENT_MARKERS):
                return 125, r.stdout
        return r.returncode, r.stdout
    finally:
        os.unlink(path)


def _no_agent_msg(action):
    return ("No password window could be shown: no polkit authentication agent is running on this desktop. "
            f"Open a terminal and run:  {terminal_command(action)}")


def _prev_from_output(text):
    """LG_PREV_KEY=value lines printed by a root script -> ({key: value}, output without those lines)."""
    vals, keep = {}, []
    for ln in text.splitlines():
        if ln.startswith("LG_PREV_") and "=" in ln:
            k, v = ln[8:].split("=", 1)
            vals[k.lower()] = v.strip()
        else:
            keep.append(ln)
    return vals, keep


def _cancelled(rc, text, tool):
    return rc in (126, 127) and tool not in text


def harden_ufw(gui=False, out=print):
    u = ufw_status()
    prev = read_state("firewall.json") or {}
    if prev.get("backend") == "ufw" and prev.get("hardened"):
        before = {k: prev.get(k) for k in ("prev_enabled", "prev_input", "prev_output")}   # keep the first record
    else:
        before = {"prev_enabled": "yes" if u["enabled"] else "no", "prev_input": u["input"], "prev_output": u["output"]}
    out("Asking for your password once to harden the firewall (ufw)...")
    rc, text = run_as_root(ufw_harden_script(), gui)
    if rc == 125:
        log_action("firewall-harden", detail="no password window (no polkit agent)")
        return False, _no_agent_msg("harden")
    vals, lines = _prev_from_output(text)
    for ln in lines:
        out(ln)
    if _cancelled(rc, text, "ufw"):
        log_action("firewall-harden", detail="cancelled (password not given)")
        return False, "cancelled - the password was not entered"
    if not (prev.get("backend") == "ufw" and prev.get("hardened")) and vals:
        before = {"prev_enabled": vals.get("enabled", before["prev_enabled"]),
                  "prev_input": vals.get("input", before["prev_input"]),
                  "prev_output": vals.get("output", before["prev_output"])}
    state = {"backend": "ufw", "hardened": rc == 0, "time": time.time(), **before}
    write_state("firewall.json", state)
    log_action("firewall-harden", detail=("done (ufw)" if rc == 0 else f"ufw finished with errors (code {rc})"))
    return rc == 0, ("Firewall hardened: ufw denies uninvited incoming connections, outgoing is allowed."
                     if rc == 0 else f"Some ufw steps failed (code {rc}); see above.")


def undo_ufw(state, gui=False, out=print):
    out("Asking for your password once to put the firewall (ufw) back...")
    rc, text = run_as_root(ufw_undo_script(state), gui)
    if rc == 125:
        return False, _no_agent_msg("undo")
    for ln in _prev_from_output(text)[1]:
        out(ln)
    if _cancelled(rc, text, "ufw"):
        return False, "cancelled - the password was not entered"
    if rc == 0:
        state["hardened"] = False
        state["undone"] = time.time()
        write_state("firewall.json", state)
    log_action("firewall-undo", detail="done (ufw)" if rc == 0 else f"ufw errors (code {rc})")
    return rc == 0, "Firewall (ufw) put back to how it was." if rc == 0 else f"Some undo steps failed (code {rc})."


def harden(gui=False, steam_lan=None, out=print):
    be = backend()
    if be is None:
        return False, f"No firewall program is installed. Install one first: {install_hint()}"
    if be == "ufw":
        return harden_ufw(gui, out)
    cfg = load_config()
    if steam_lan is None:
        steam_lan = cfg.get("steam_lan", False)
    st = status()
    prev = read_state("firewall.json") or {}
    if prev.get("backend") == "ufw":
        prev = {}
    if prev.get("prev_zone") and prev.get("prev_zone") != ZONE and (
            st["default_zone"] == ZONE or (st["default_zone"] is None and prev.get("hardened"))):
        # already (partly) hardened by us, or the zone can't be read without a password: keep the first record
        prev_zone, prev_log, prev_sys = prev.get("prev_zone"), prev.get("prev_log"), prev.get("prev_sysctl")
    else:
        prev_zone, prev_log = st["default_zone"], st["log_denied"]
        prev_sys = {k: read_sysctl(k) for k in SYSCTLS}
    nm = nm_connection_zones()
    if prev.get("nm"):  # keep the original zones from the first harden
        old = {c["uuid"]: c["zone"] for c in prev["nm"]}
        for c in nm:
            if c["uuid"] in old:
                c["zone"] = old[c["uuid"]]
    kde = uses_kdeconnect()
    script = harden_script(prev_zone or "", prev_log or "", nm, kde, steam_lan, prev_sys)
    out("Asking for your password once to harden the firewall...")
    rc, text = run_as_root(script, gui)
    if rc == 125:
        log_action("firewall-harden", detail="no password window (no polkit agent)")
        return False, _no_agent_msg("harden")
    vals, lines = _prev_from_output(text)
    for ln in lines:
        out(ln)
    if _cancelled(rc, text, "firewall-cmd"):
        log_action("firewall-harden", detail="cancelled (password not given)")
        return False, "cancelled - the password was not entered"
    if not prev_zone or prev_zone == ZONE:          # read by the root script (needs no extra password)
        prev_zone = vals.get("zone") if vals.get("zone") and vals.get("zone") != ZONE else (prev_zone or None)
    if not prev_log:
        prev_log = vals.get("log") or "off"
    if not prev_zone or prev_zone == ZONE:           # state file lost while hardened: Fedora's usual zone
        prev_zone = "FedoraWorkstation"
    state = {"backend": "firewalld", "hardened": rc == 0, "time": time.time(), "prev_zone": prev_zone,
             "prev_log": prev_log, "prev_sysctl": prev_sys, "nm": nm, "kdeconnect": kde, "steam_lan": steam_lan}
    write_state("firewall.json", state)
    extra = (" KDE Connect kept working." if kde else "") + (" Steam Remote Play allowed." if steam_lan else "")
    log_action("firewall-harden", detail=("done" if rc == 0 else f"finished with errors (code {rc})") + extra)
    return rc == 0, ("Firewall hardened." + extra) if rc == 0 else f"Some firewall steps failed (code {rc}); see above."


def zone_exists():
    """True if our zone is configured (even when it is no longer the default). Never asks for a password:
    if firewalld's settings can't be read quietly, the saved record decides."""
    if not firewalld_installed():
        return False
    runtime_ok, config_ok = firewalld_read_access()
    if not runtime_ok:
        rec = read_state("firewall.json") or {}
        return bool(rec.get("hardened") and rec.get("backend", "firewalld") == "firewalld")
    for perm in ((), ("--permanent",)):
        if perm and not config_ok:
            continue
        z = fw(*perm, "--get-zones")
        if z and ZONE in z.split():
            return True
    return False


def manual_undo_commands(state=None):
    """The same undo, as plain commands the user can paste (used when no password prompt is possible)."""
    state = state or read_state("firewall.json") or {}
    if state.get("backend") == "ufw":
        w = {"DROP": "deny", "REJECT": "reject", "ACCEPT": "allow"}
        L = [f"sudo ufw default {w.get(str(state.get('prev_input')).upper(), 'deny')} incoming",
             f"sudo ufw default {w.get(str(state.get('prev_output')).upper(), 'allow')} outgoing"]
        if str(state.get("prev_enabled", "yes")).lower() != "yes":
            L.append("sudo ufw disable")
        return L
    prev = state.get("prev_zone")
    if not prev or prev == ZONE:
        prev = "FedoraWorkstation"
    return [f"sudo firewall-cmd --set-default-zone={prev}   # use 'public' if that zone does not exist",
            f"sudo firewall-cmd --permanent --delete-zone={ZONE}",
            f"sudo rm -f {SYSCTL_FILE}",
            "sudo firewall-cmd --reload"]


def undo(gui=False, out=print):
    state = read_state("firewall.json")
    if state and state.get("backend") == "ufw":
        return undo_ufw(state, gui, out)
    if not state:                         # hardened by 1.0.0/1.0.1 without a record, or the record was lost
        state = {"prev_zone": None, "prev_log": "off", "nm": [], "prev_sysctl": {}}
    out("Asking for your password once to put the firewall back...")
    rc, text = run_as_root(undo_script(state), gui)
    if rc == 125:
        return False, _no_agent_msg("undo")
    for ln in _prev_from_output(text)[1]:
        out(ln)
    if _cancelled(rc, text, "firewall-cmd"):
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


def undo_possible(st):
    """True if Linux Guard hardened this firewall and can put it back (ufw hardened by you is left alone)."""
    if not st.get("hardened"):
        return False
    rec = st.get("state") or {}
    if st.get("backend") == "ufw":
        return rec.get("backend") == "ufw" and bool(rec.get("hardened"))
    return True
