# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Name outgoing connections whose process has already closed, or that belong to a system service.

Without root, Linux Guard uses the socket owner it saw a moment ago, and the cgroup
that ss reports for the socket. The root helper can also remember the owning process
while the connection is still open. Hints are labelled as hints."""
import json, os, re, shutil, subprocess, time
from pathlib import Path

MEMORY_SECONDS = 180
IDENTIFY_DIR = Path("/run/linux-guard-identify")

FRIENDLY = {
    "NetworkManager": ("Network Manager", "Connects this computer to Wi-Fi and wired networks. It also checks whether the internet is reachable."),
    "NetworkManager.service": ("Network Manager", "Connects this computer to Wi-Fi and wired networks. It also checks whether the internet is reachable."),
    "flatpak-system-helper": ("Flatpak system helper", "The system service Flatpak uses to install and update apps."),
    "flatpak-system-helper.service": ("Flatpak system helper", "The system service Flatpak uses to install and update apps."),
    "rpm-ostree": ("rpm-ostree", "Updates the system image on Fedora Atomic desktops such as Bazzite and Kinoite."),
    "rpm-ostreed": ("rpm-ostree", "Updates the system image on Fedora Atomic desktops such as Bazzite and Kinoite."),
    "rpm-ostreed.service": ("rpm-ostree", "Updates the system image on Fedora Atomic desktops such as Bazzite and Kinoite."),
    "systemd-resolved": ("Network name service", "Looks up the addresses of websites and other computers (DNS)."),
    "systemd-resolved.service": ("Network name service", "Looks up the addresses of websites and other computers (DNS)."),
    "chronyd": ("Time synchronisation", "Keeps this computer's clock correct."),
    "chronyd.service": ("Time synchronisation", "Keeps this computer's clock correct."),
    "chrony": ("Time synchronisation", "Keeps this computer's clock correct."),
}

_memory = {}


def socket_key(s):
    return "|".join(str(s.get(k, "")) for k in
                    ("proto", "local_ip", "local_port", "remote_ip", "remote_port"))


def remember(s, info, pid=0, now=None):
    now = time.time() if now is None else now
    if not info or info.get("id") == "app:(unknown program)":
        return
    _memory[socket_key(s)] = {"time": now, "info": dict(info), "pid": pid, "uid": s.get("uid")}
    ino = str(s.get("inode") or "0")
    if ino != "0":
        _memory["ino:" + ino] = {"time": now, "info": dict(info), "pid": pid, "uid": s.get("uid")}


def recall(s, now=None):
    now = time.time() if now is None else now
    for key in (("ino:" + str(s.get("inode"))) if str(s.get("inode") or "0") != "0" else None, socket_key(s)):
        if not key:
            continue
        hit = _memory.get(key)
        if hit and now - hit["time"] <= MEMORY_SECONDS:
            return hit
    return None


def save_memory(path):
    try:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(_memory))
        os.replace(tmp, path)
    except OSError:
        pass


def load_memory(path):
    try:
        data = json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return
    if isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, dict) and "info" in v:
                old = _memory.get(k)
                if not old or v.get("time", 0) >= old.get("time", 0):
                    _memory[k] = v


def _split_endpoint(text):
    text = text.strip()
    if text.startswith("["):
        host, _, port = text[1:].partition("]:")
        return host, int(port) if port.isdigit() else 0
    host, _, port = text.rpartition(":")
    return host, int(port) if port.isdigit() else 0


def parse_ss_cgroups(text):
    """Parse 'ss -H -tanep --cgroup' (and udp) into socket dicts with cgroup and uid."""
    rows = []
    for ln in text.splitlines():
        parts = ln.split()
        if len(parts) < 5:
            continue
        # ss -H: State Recv-Q Send-Q Local Peer ...
        if parts[0] in ("State",):
            continue
        state = parts[0]
        local, peer = parts[3], parts[4]
        try:
            lip, lp = _split_endpoint(local)
            rip, rp = _split_endpoint(peer)
        except ValueError:
            continue
        cg = ""
        m = re.search(r"cgroup:(\S+)", ln)
        if m:
            cg = m.group(1)
        uid = None
        m = re.search(r"\buid:(\d+)", ln)
        if m:
            uid = int(m.group(1))
        ino = ""
        m = re.search(r"\bino:(\d+)", ln)
        if m:
            ino = m.group(1)
        rows.append({"state": state, "local_ip": lip, "local_port": lp, "remote_ip": rip,
                     "remote_port": rp, "cgroup": cg, "uid": uid, "inode": ino})
    return rows


def read_ss_cgroups():
    ss = shutil.which("ss")
    if not ss:
        return []
    rows = []
    for args in (["-H", "-tanep", "--cgroup"], ["-H", "-uanep", "--cgroup"]):
        try:
            r = subprocess.run([ss] + args, text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if r.returncode == 0:
            rows += parse_ss_cgroups(r.stdout)
    return rows


def cgroup_unit(cg):
    parts = [p for p in (cg or "").split("/") if p]
    for p in reversed(parts):
        if p.startswith("user@") and p.endswith(".service"):
            continue
        if p.endswith((".service", ".scope")):
            return p
    return parts[-1] if parts else ""


def name_from_cgroup(cg):
    unit = cgroup_unit(cg)
    if not unit:
        return None
    if unit in FRIENDLY:
        name, desc = FRIENDLY[unit]
        return _named(unit, name, desc, cg)
    base = unit
    for suffix in (".service", ".scope"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    if base in FRIENDLY:
        name, desc = FRIENDLY[base]
        return _named(base, name, desc, cg)
    m = re.match(r"app-(?:flatpak-)?(.+?)-\d+$", base)
    if m:
        app = m.group(1).replace("_", "-")
        pretty = app.split(".")[-1] if "." in app else app
        if "brave" in app.lower():
            pretty = "Brave"
        return _named(app, pretty, f"App started from the desktop ({unit}).", cg)
    if unit.endswith(".service"):
        return _named(base, base, f"Background service ({unit}).", cg)
    if unit.endswith(".scope"):
        return _named(base, base, f"Program group ({unit}).", cg)
    return None


def _named(key, name, desc, detail=""):
    return {"id": "named:" + key, "name": name, "category": "System & background",
            "description": desc, "detail": detail, "icon": "", "identified_by": "cgroup"}


def hint_unknown(uid, remote_ip="", reverse=""):
    if int(uid) == 0:
        name = "System service (root)"
        desc = "A connection owned by the system (root). The program had already closed, or Linux Guard could not see its name."
    else:
        name = "Program already closed"
        desc = "The program could not be identified. It may have closed before Linux Guard could see its name."
    hint = destination_hint(remote_ip, reverse)
    if hint:
        desc += " " + hint
    return {"id": "app:(unknown program)", "name": name, "category": "Unknown",
            "description": desc, "detail": hint, "icon": "", "hint": True}


def destination_hint(remote_ip, reverse=""):
    rev = (reverse or "").lower()
    ip = str(remote_ip or "")
    if "fastly" in rev or ip.startswith("151.101."):
        return "Destination hint: possibly a shared Fastly address, used by several sites such as Flathub. This is not certain."
    if "cloudfront" in rev:
        return "Destination hint: possibly Amazon CloudFront, a shared delivery network. This is not certain."
    if rev:
        return f"Destination hint: possibly {reverse}. This is not certain."
    return ""


def identify_file(uid):
    return IDENTIFY_DIR / f"{int(uid)}.json"


def helper_owners(uid):
    """Ask the running Outbound Control helper, then the identify-only file."""
    found = []
    try:
        from . import outbound_control
        r = outbound_control.request({"op": "owners"}, timeout=1.5)
        if isinstance(r, dict) and r.get("ok") and isinstance(r.get("owners"), list):
            found += r["owners"]
    except Exception:
        pass
    try:
        data = json.loads(identify_file(uid).read_text())
        if isinstance(data, dict) and isinstance(data.get("owners"), list):
            found += data["owners"]
    except (OSError, ValueError):
        pass
    return found


def match_helper(s, owners, now=None):
    now = time.time() if now is None else now
    key = socket_key(s)
    best = None
    for o in owners:
        if not isinstance(o, dict):
            continue
        if now - float(o.get("time") or 0) > MEMORY_SECONDS:
            continue
        if o.get("key") == key or (str(s.get("inode") or "0") != "0" and str(o.get("inode") or "") == str(s.get("inode"))):
            best = o
    return best


def scan_owners(proc="/proc"):
    """Root-side snapshot: socket tuple -> owning process. Minimum fields only."""
    proc = Path(proc)
    inode_owner = {}
    try:
        pids = [n for n in os.listdir(proc) if n.isdigit()]
    except OSError:
        return []
    for n in pids:
        pdir = proc / n
        try:
            fds = os.listdir(pdir / "fd")
        except OSError:
            continue
        comm = ""
        try:
            comm = (pdir / "comm").read_text(errors="replace").strip()
        except OSError:
            pass
        exe = ""
        try:
            exe = os.readlink(pdir / "exe")
        except OSError:
            pass
        cg = ""
        try:
            for ln in (pdir / "cgroup").read_text(errors="replace").splitlines():
                cg = ln.split(":")[-1]
        except OSError:
            pass
        uid = None
        try:
            for ln in (pdir / "status").read_text(errors="replace").splitlines():
                if ln.startswith("Uid:"):
                    uid = int(ln.split()[1])
                    break
        except (OSError, ValueError, IndexError):
            pass
        for fd in fds:
            try:
                t = os.readlink(pdir / "fd" / fd)
            except OSError:
                continue
            if t.startswith("socket:[") and t.endswith("]"):
                inode_owner.setdefault(t[8:-1], {"pid": int(n), "comm": comm, "exe": os.path.basename(exe),
                                                 "cgroup": cg, "uid": uid})
    return inode_owner


def snapshot_sockets(proc="/proc"):
    """Read sockets without importing the GUI modules, so the root helper can do it under python -I."""
    import socket as pysock
    import struct
    proc = Path(proc)
    out = []
    def decode(text):
        addr, port = text.split(":")
        raw = b"".join(struct.pack("=I", int(addr[i:i+8], 16)) for i in range(0, len(addr), 8))
        ip = pysock.inet_ntop(pysock.AF_INET if len(raw) == 4 else pysock.AF_INET6, raw)
        return ip, int(port, 16)
    for proto, fn in (("tcp", "tcp"), ("tcp", "tcp6"), ("udp", "udp"), ("udp", "udp6")):
        try:
            lines = (proc / "net" / fn).read_text(errors="replace").splitlines()[1:]
        except OSError:
            continue
        for ln in lines:
            f = ln.split()
            if len(f) < 10:
                continue
            try:
                lip, lp = decode(f[1])
                rip, rp = decode(f[2])
                out.append({"proto": proto, "local_ip": lip, "local_port": lp,
                            "remote_ip": rip, "remote_port": rp, "state": f[3].upper(),
                            "uid": int(f[7]), "inode": f[9]})
            except (ValueError, OSError, struct.error):
                continue
    return out


class OwnerLog:
    def __init__(self):
        self.items = {}

    def sample(self, proc="/proc"):
        owners = scan_owners(proc)
        now = time.time()
        for s in snapshot_sockets(proc):
            ino = str(s.get("inode") or "0")
            own = owners.get(ino)
            if not own:
                continue
            rec = {"key": socket_key(s), "inode": ino, "time": now,
                   "comm": own.get("comm", ""), "exe": own.get("exe", ""),
                   "cgroup": own.get("cgroup", ""), "uid": own.get("uid"),
                   "socket_uid": s.get("uid"), "pid": own.get("pid"),
                   "remote_ip": s.get("remote_ip"), "remote_port": s.get("remote_port"),
                   "proto": s.get("proto")}
            self.items[rec["key"]] = rec
        cutoff = now - MEMORY_SECONDS
        self.items = {k: v for k, v in self.items.items() if v.get("time", 0) >= cutoff}

    def for_user(self, uid):
        uid = int(uid)
        out = []
        for v in self.items.values():
            su = v.get("socket_uid")
            if su in (uid, 0):
                out.append({k: v.get(k) for k in
                            ("key", "inode", "time", "comm", "exe", "cgroup", "uid", "socket_uid",
                             "remote_ip", "remote_port", "proto")})
        return out


def info_from_owner(o):
    comm = o.get("comm") or o.get("exe") or ""
    cg = o.get("cgroup") or ""
    named = name_from_cgroup(cg)
    if comm in FRIENDLY:
        name, desc = FRIENDLY[comm]
        return _named(comm, name, desc, cg)
    if named and (not comm or named["name"] in (comm, cgroup_unit(cg))):
        return named
    if named and comm:
        # Prefer the process name when we have it, but keep the service label for known services.
        unit = cgroup_unit(cg)
        if unit in FRIENDLY or unit[:-8] in FRIENDLY:
            return named
    if not comm:
        return named
    label = comm
    if int(o.get("uid") or o.get("socket_uid") or -1) == 0 and named:
        label = named["name"]
    return {"id": "app:" + comm, "name": label, "category": "System & background" if int(o.get("socket_uid") or 1) == 0 else "Programs",
            "description": "Identified while the connection was open.", "detail": cg, "icon": "",
            "identified_by": "helper"}


def memory_path():
    from . import common
    return common.STATE_DIR / "outbound-socket-names.json"


def resolve_missing(s, viewer_uid):
    """Best name for a socket with no visible owning process."""
    load_memory(memory_path())
    hit = recall(s)
    if hit:
        info = dict(hit["info"])
        info["identified_by"] = info.get("identified_by") or "remembered"
        return info
    owners = helper_owners(viewer_uid)
    found = match_helper(s, owners)
    if found and (found.get("comm") or found.get("exe") or found.get("cgroup")):
        info = info_from_owner(found)
        if info:
            remember(s, info, found.get("pid") or 0)
            return info
    cg = s.get("cgroup") or ""
    if not cg:
        for row in _ss_cache():
            if (row.get("local_port") == s.get("local_port") and row.get("remote_port") == s.get("remote_port")
                    and row.get("remote_ip") == s.get("remote_ip")):
                cg = row.get("cgroup") or ""
                break
    named = name_from_cgroup(cg) if cg else None
    if named:
        remember(s, named)
        return named
    reverse = ""
    try:
        from . import outbound_explain as ex
        cache = ex.read_cache() or {}
        reverse = (cache.get(str(s.get("remote_ip"))) or {}).get("reverse_dns") or ""
    except Exception:
        reverse = ""
    return hint_unknown(s.get("uid", viewer_uid), s.get("remote_ip", ""), reverse)


_ss = {"time": 0.0, "rows": []}


def _ss_cache():
    now = time.monotonic()
    if now - _ss["time"] > 2:
        _ss["rows"] = read_ss_cgroups()
        _ss["time"] = now
    return _ss["rows"]


def identify_running(uid):
    pidfile = IDENTIFY_DIR / f"{int(uid)}.pid"
    try:
        pid = int(pidfile.read_text().strip())
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def start_identify_script(uid, helper_path):
    import shlex
    uid = int(uid)
    helper = shlex.quote(str(helper_path))
    folder = shlex.quote(str(IDENTIFY_DIR))
    return f"""#!/bin/bash
set -u
mkdir -p {folder}
chmod 755 {folder}
if [ -f {folder}/{uid}.pid ] && kill -0 "$(cat {folder}/{uid}.pid)" 2>/dev/null; then
  exit 0
fi
nohup /usr/bin/python3 -I {helper} --identify-only --uid {uid} --home / >/tmp/linux-guard-identify.log 2>&1 &
exit 0
"""


def enable_identify(gui=False):
    """Start the identify-only sampler. Does not turn blocking on."""
    from . import firewall, outbound_control
    uid = os.getuid()
    if outbound_control.status().get("enabled") or identify_running(uid):
        return True, "The helper is already able to identify connections."
    helper = Path(__file__).resolve().parent / "outbound_helper.py"
    rc, out = firewall.run_as_root(start_identify_script(uid, helper), gui=gui)
    if rc != 0:
        return False, (out or "").strip() or "Could not start connection identification."
    return True, "Linux Guard can now remember which program opened a connection, including system services. Blocking was not turned on."
