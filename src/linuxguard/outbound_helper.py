# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Linux Guard Outbound Control - small root helper, installed by 'linux-guard outbound control on'.

It owns one nftables table, inet linux_guard_outbound, and nothing else. Default policy is accept.
Every blocking set entry expires after LEASE seconds unless this helper renews it, so a crashed or
frozen helper lets traffic flow again. The authorised user can change their own policy over a local
socket; that user can also switch control off completely."""
import argparse, hashlib, hmac, ipaddress, json, os, re, secrets, shutil, signal, socket, stat, struct, subprocess, sys, threading, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import outbound_games as games
except ImportError:                         # running from the source package in tests
    from linuxguard import outbound_games as games
try:
    import outbound_apps as apps
except ImportError:
    from linuxguard import outbound_apps as apps

TABLE = "linux_guard_outbound"
UNIT = "linux-guard-outbound-control.service"
INSTALL = Path("/usr/local/libexec/linux-guard-outbound")
STATE = Path("/var/lib/linux-guard-outbound")
RUN = Path("/run/linux-guard-outbound")
SOCK = RUN / "control.sock"
UNIT_FILE = Path("/etc/systemd/system") / UNIT
LEASE = 15
INTERVAL = 1.0
REFRESH = 4.0
MAX_MSG = 8 * 1024 * 1024
MODES = ("granted", "blocked", "watch")
SAFE_CG = re.compile(r"^[A-Za-z0-9_@.:/+\-]+$")


SYSTEM_PYTHON = "/usr/bin/python3"

# Self-contained, so root cleanup and rule viewing do not depend on the AppImage or on leftover helper files.
NFT_ROOT_CODE = r"""
import json, os, subprocess, sys
TABLE = "linux_guard_outbound"

def binary():
    for p in ("/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"):
        if os.path.exists(p):
            return p
    return None

def bindings():
    try:
        import nftables
        return nftables.Nftables()
    except (ImportError, OSError, AttributeError):
        return None

def main():
    op = sys.argv[1]
    if op == "probe":
        return 0 if bindings() is not None else 1
    n = None
    force_lib = op.startswith("lib-")
    if force_lib:
        op = op[4:]
    nft = None if force_lib else binary()
    capture = op == "capture"
    if capture:
        op = "list"
    if op == "list":
        n = bindings()
        if n is None and not nft:
            print("Neither the nft command nor the Python nftables bindings were found.", file=sys.stderr)
            return 1
    elif not nft:
        n = bindings()
        if n is None:
            print("Neither the nft command nor the Python nftables bindings were found.", file=sys.stderr)
            return 1

    def run(text):
        if n is not None:
            return n.cmd(text)
        r = subprocess.run([nft, "-f", "-"], input=text, capture_output=True, text=True, timeout=10)
        return r.returncode, r.stdout, r.stderr

    if op == "apply":
        rc, out, err = run(sys.stdin.read())
        if rc:
            print((err or out or "nftables failed").strip(), file=sys.stderr)
            return 1
        return 0

    if n is not None:
        rc, data, err = n.json_cmd({"nftables": [{"list": {"tables": None}}]})
        if rc:
            print((err or "could not list nftables tables").strip(), file=sys.stderr)
            return 1
        found = isinstance(data, dict) and any(
            isinstance(x, dict) and x.get("table", {}).get("family") == "inet" and
            x.get("table", {}).get("name") == TABLE for x in data.get("nftables", []))
    else:
        rc, data, err = run("list tables\n")
        if rc:
            print((err or "could not list nftables tables").strip(), file=sys.stderr)
            return 1
        found = ("table inet " + TABLE) in [x.strip() for x in data.splitlines()]

    if not found:
        if op == "list":
            print("The table inet " + TABLE + " does not exist. Outbound Control has no firewall rules active.")
        return 0
    if op == "delete":
        rc, out, err = run("delete table inet " + TABLE + "\n")
    elif op == "list" and capture:
        rc, data, err = n.json_cmd({"nftables": [{"list": {"table": {"family": "inet", "name": TABLE}}}]})
        out = json.dumps(data)
    elif op == "list":
        rc, out, err = run("list table inet " + TABLE + "\n")
    else:
        print("unknown operation", file=sys.stderr)
        return 2
    if rc:
        print((err or out or "nftables failed").strip(), file=sys.stderr)
        return 1
    if op == "list":
        sys.stdout.write(out)
    return 0

sys.exit(main())
"""


def nft_lib_args(op):
    env = "/usr/bin/env" if os.path.exists("/usr/bin/env") else "/bin/env"
    return [env, "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", SYSTEM_PYTHON, "-I", "-c", NFT_ROOT_CODE, op]


def run_nft_lib(op, script=None):
    code_args = nft_lib_args(op)
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}
    return subprocess.run(code_args, input=script if script is not None else "", capture_output=True,
                          text=True, timeout=10, env=env)


def nft_lib_available():
    if not os.path.exists(SYSTEM_PYTHON):
        return False
    try:
        return run_nft_lib("probe").returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def nft_available():
    return bool(nft_bin()) or nft_lib_available()


def nft_bin():
    for p in ("/usr/sbin/nft", "/usr/bin/nft", "/sbin/nft", "/bin/nft"):
        if os.path.exists(p):
            return p
    return shutil.which("nft")


def validate_policy(p):
    if not isinstance(p, dict) or not isinstance(p.get("programs", {}), dict):
        raise ValueError("invalid policy")
    progs = p.get("programs", {})
    if len(progs) > 5000:
        raise ValueError("too many programs")
    clean = {}
    for k, v in progs.items():
        if not isinstance(k, str) or not k or len(k) > 400 or any(not ch.isprintable() for ch in k):
            raise ValueError("invalid program id")
        if v not in MODES:
            raise ValueError(f"unsupported mode for {k}: {v}")
        if v == "blocked" and apps.own_program(k):
            v = "granted"                # Linux Guard and its update tools are always allowed
        clean[k] = v
    return {"default": "watch", "programs": clean}


def validate_catalog(items):
    if not isinstance(items, list) or len(items) > 10000:
        raise ValueError("invalid games list")
    out = []
    for g in items:
        if not isinstance(g, dict):
            raise ValueError("invalid game")
        e = {}
        for k in ("id", "name", "source", "store", "kind", "prefix", "launcher", "started_by"):
            v = g.get(k, "")
            if not isinstance(v, str) or len(v) > 4096:
                raise ValueError("invalid game field")
            e[k] = v
        if not e["id"]:
            raise ValueError("game has no id")
        for k in ("paths", "files"):
            v = g.get(k, [])
            if not isinstance(v, list) or len(v) > 500 or any(
                    not isinstance(x, str) or not x.startswith("/") or len(x) > 4096 for x in v):
                raise ValueError("invalid game paths")
            e[k] = list(v)
        e["vr"] = bool(g.get("vr", False))
        out.append(e)
    return out


def _addr(text):
    addr, port = text.split(":")
    raw = b"".join(struct.pack("=I", int(addr[i:i + 8], 16)) for i in range(0, len(addr), 8))
    ip = ipaddress.ip_address(socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw))
    return str(ip), int(port, 16)


def read_sockets(proc="/proc"):
    out = []
    for proto in ("tcp", "udp"):
        for suffix in ("", "6"):
            try:
                lines = (Path(proc) / "net" / (proto + suffix)).read_text(errors="replace").splitlines()
            except OSError:
                continue
            for ln in lines[1:]:
                f = ln.split()
                if len(f) < 10:
                    continue
                try:
                    _ip, port = _addr(f[1])
                    out.append({"proto": proto, "port": port, "uid": int(f[7]), "inode": f[9], "state": f[3]})
                except (ValueError, OSError, struct.error):
                    continue
    return out


def process_uid(pdir):
    """Real user id from status (the owner of /proc/<pid> changes for non-dumpable processes)."""
    for ln in games.read_text(Path(pdir) / "status", 65536).splitlines():
        if ln.startswith("Uid:"):
            try:
                return int(ln.split()[1])
            except (IndexError, ValueError):
                break
    return None


def program_mode(policy, key, name="", process=""):
    if apps.own_program(key):
        return "granted"
    progs = policy.get("programs", {})
    for k in (key, name, process, ("app:" + process) if process else ""):
        if k and k in progs:
            return progs[k]
    return "watch"


class Planner:
    """Works out what to block. Reads processes and sockets; changes nothing itself."""

    def __init__(self, uid, home, proc="/proc", cache=True):
        self.uid, self.proc = int(uid), Path(proc)
        self.policy = {"default": "watch", "programs": {}}
        self.catalog = games.Catalog(home, system=False, entries=[])
        self.cache = {}
        self.apps = apps.AppIndex(home, system=False)

    def set_catalog(self, items):
        self.catalog = games.Catalog(self.catalog.home, system=False, entries=items)
        self.cache.clear()

    def identify(self, pid):
        pdir = self.proc / str(pid)
        st = games.read_text(pdir / "stat", 8192)
        # start time (field 22) + executable distinguish a reused PID and a program that ran exec()
        try:
            rest = st[st.rindex(")") + 2:].split()
            started = rest[19]
        except (ValueError, IndexError):
            started = ""
        try:
            exe = os.readlink(pdir / "exe")
        except OSError:
            exe = ""
        sig = (started, exe, games.read_text(pdir / "cmdline", 4096), games.read_text(pdir / "comm", 256),
               games.cgroup_of(pdir))
        old = self.cache.get(pid)
        if old and old[0] == sig:
            return old[1]
        p = apps.read_process(self.catalog, pid, self.proc)
        g = apps.classify_process(p, self.catalog, self.apps)
        parent = 0
        try:
            parent = int(st[st.rindex(")") + 2:].split()[1])
        except (ValueError, IndexError):
            pass
        info = {"id": g["id"], "name": g["name"], "process": p["comm"], "cgroup": p["cgroup"],
                "own": apps.own_process(p), "parent": parent, "exe": games.base(exe)}
        self.cache[pid] = (sig, info)
        return info

    def plan(self):
        wanted = {k for k, v in self.policy["programs"].items() if v == "blocked"}
        if not wanted:
            self.cache.clear()
            return {"cgroups": [], "tcp": [], "udp": [], "processes": []}
        procs = {}
        cgroups = {}
        try:
            pids = [int(n) for n in os.listdir(self.proc) if n.isdigit()]
        except OSError:
            pids = []
        for pid in pids:
            pdir = self.proc / str(pid)
            cg = games.cgroup_of(pdir)
            uid = process_uid(pdir)
            if uid != self.uid:
                if cg:
                    cgroups.setdefault(cg, []).append(False)
                continue
            info = self.identify(pid)
            blocked = program_mode(self.policy, info["id"], info["name"], info["process"]) == "blocked"
            procs[pid] = (info, blocked)

        # Update tools launched by Linux Guard inherit its protection. Browsers and other apps
        # that the user opens from Linux Guard do not.
        tools = {"freshclam", "clamscan", "clamd", "curl", "wget", "gpg", "gpgv", "sha256sum"}
        for pid, (info, blocked) in list(procs.items()):
            own = bool(info.get("own") or apps.own_program(info["id"]))
            if not own and (info.get("process") in tools or info.get("exe") in tools):
                parent, visited = info.get("parent"), set()
                while parent in procs and parent not in visited:
                    visited.add(parent)
                    pi = procs[parent][0]
                    if pi.get("own"):
                        own = True
                        break
                    if pi.get("process") not in tools and pi.get("exe") not in tools:
                        break
                    parent = pi.get("parent")
            if own:
                info = dict(info, own=True)
                blocked = False
                procs[pid] = (info, False)
            if info["cgroup"]:
                cgroups.setdefault(info["cgroup"], []).append(blocked)
        for pid in list(self.cache):
            if pid not in procs:
                del self.cache[pid]

        blocked_pids = {pid for pid, (_i, b) in procs.items() if b}
        # A whole control group can be blocked only when every process in it belongs to a blocked program.
        # This also stops the first packet of a new connection. Mixed groups use individual socket ports.
        whole = []
        for cg, flags in sorted(cgroups.items()):
            if not flags or not all(flags):
                continue
            parts = [x for x in cg.split("/") if x]
            if len(parts) < 3 or not SAFE_CG.fullmatch(cg) or any(x in (".", "..") for x in parts):
                continue
            if parts[-1] in ("init.scope",) or re.fullmatch(r"session-.*\.scope", parts[-1]):
                continue
            protected = [i["cgroup"] for i, _b in procs.values() if i.get("own") and i.get("cgroup")]
            if any(p == cg or p.startswith(cg + "/") for p in protected):
                continue
            whole.append(cg)

        blocked_inodes, other_inodes = set(), set()
        own_inodes, inode_owner = set(), {}
        for pid in procs:
            pdir = self.proc / str(pid)
            try:
                fds = os.listdir(pdir / "fd")
            except OSError:
                continue
            target = blocked_inodes if pid in blocked_pids else other_inodes
            for fd in fds:
                try:
                    t = os.readlink(pdir / "fd" / fd)
                except OSError:
                    continue
                if t.startswith("socket:[") and t.endswith("]"):
                    target.add(t[8:-1])
                    if pid in blocked_pids:
                        inode_owner[t[8:-1]] = pid
                    if procs[pid][0].get("own"):
                        own_inodes.add(t[8:-1])

        ports = {"tcp": set(), "udp": set()}
        groups = {}

        def group_for(info):
            return groups.setdefault(info["id"], {"id": info["id"], "name": info["name"],
                                                  "cgroups": [], "tcp": set(), "udp": set()})

        for pid in sorted(blocked_pids):
            group_for(procs[pid][0])
        for cg in whole:
            for pid in sorted(blocked_pids):
                if procs[pid][0]["cgroup"] == cg:
                    group_for(procs[pid][0])["cgroups"].append(cg)

        if blocked_inodes:
            # Read this user's sockets too (a blocked process may use a separate network namespace).
            socks = read_sockets(self.proc)
            own_ports = {(s["proto"], s["port"]) for s in socks if s["inode"] in own_inodes}
            for s in socks:
                if s["port"] and s["uid"] == self.uid and s["inode"] in blocked_inodes:
                    if s["proto"] == "tcp" and s["state"] == "0A":
                        continue
                    if (s["proto"], s["port"]) in own_ports:
                        continue
                    ports[s["proto"]].add(s["port"])
                    owner = inode_owner.get(s["inode"])
                    if owner in procs:
                        group_for(procs[owner][0])[s["proto"]].add(s["port"])

        return {"cgroups": whole, "tcp": sorted(ports["tcp"]), "udp": sorted(ports["udp"]),
                "processes": sorted(blocked_pids),
                "groups": [dict(g, cgroups=list(dict.fromkeys(g["cgroups"])), tcp=sorted(g["tcp"]), udp=sorted(g["udp"]))
                           for _, g in sorted(groups.items())]}


def _reject_lines():
    return ["  meta l4proto tcp counter reject with tcp reset",
            "  meta nfproto ipv4 counter reject with icmp type admin-prohibited",
            "  meta nfproto ipv6 counter reject with icmpv6 type admin-prohibited"]


def ruleset(uid, plan):
    """One atomic nft transaction replacing our table. No other table is touched."""
    uid = int(uid)
    lines = [f"add table inet {TABLE}", f"delete table inet {TABLE}", f"table inet {TABLE} {{"]

    def addset(name, typ, values):
        elem = ""
        if values:
            elem = " elements = { " + ", ".join(f"{v} timeout {LEASE}s" for v in values) + " }"
        lines.append(f" set {name} {{ type {typ}; flags timeout; timeout {LEASE}s;{elem} }}")

    def matches(data, prefix):
        out = []
        levels = {}
        for cg in data.get("cgroups", []):
            parts = [x for x in cg.split("/") if x]
            if parts and SAFE_CG.fullmatch(cg):
                levels.setdefault(len(parts), []).append('"' + "/".join(parts) + '"')
        for level, vals in sorted(levels.items()):
            name = f"{prefix}cg{level}"
            addset(name, "cgroupsv2", vals)
            out.append(f"meta skuid {uid} socket cgroupv2 level {level} @{name}")
        for proto in ("tcp", "udp"):
            name = f"{prefix}{proto}_ports"
            addset(name, "inet_service", [str(int(p)) for p in data.get(proto, [])])
            out.append(f"meta skuid {uid} meta l4proto {proto} {proto} sport @{name}")
        return out

    output = [" chain output {", "  type filter hook output priority filter - 10; policy accept;",
              '  oifname "lo" return']
    groups = plan.get("groups") or []
    if groups:
        # Record rejected destinations per program so the watcher can explain even very short attempts.
        for i, g in enumerate(groups):
            ms = matches({k: g.get(k, []) for k in ("cgroups", "tcp", "udp")}, f"a{i}_")
            for family, typ in ((4, "ipv4_addr"), (6, "ipv6_addr")):
                lines.append(f" set seen{i}_{family} {{ type {typ}; flags dynamic,timeout; timeout 30s; size 512; }}")
            lines += [f" chain reject{i} {{",
                      f"  meta nfproto ipv4 add @seen{i}_4 {{ ip daddr timeout 30s }}",
                      f"  meta nfproto ipv6 add @seen{i}_6 {{ ip6 daddr timeout 30s }}"]
            lines += _reject_lines() + [" }"]
            output += [f"  {m} jump reject{i}" for m in ms]
    else:
        lines += [" chain reject_other {"] + _reject_lines() + [" }"]
        for m in matches(plan, ""):
            output.append(f"  {m} jump reject_other")
    if groups:
        # Still reject if a recording set is full.
        lines += [" chain reject_other {"] + _reject_lines() + [" }"]
        for m in matches(plan, ""):
            output.append(f"  {m} jump reject_other")
    lines += output + [" }", "}"]
    return "\n".join(lines) + "\n"


def _listing(op):
    nft = nft_bin()
    if not nft:
        r = run_nft_lib("lib-" + op)
    else:
        cmd = [nft, "-j", "list", "table", "inet", TABLE] if op == "capture" else [nft, "list", "table", "inet", TABLE]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    if r.returncode:
        raise RuntimeError((r.stderr or r.stdout or "could not read firewall rules").strip())
    return r.stdout


def run_nft(script=None, delete=False):
    nft = nft_bin()
    if not nft:
        r = run_nft_lib("lib-delete" if delete else "lib-apply", None if delete else script)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or r.stdout or "nftables failed").strip())
        return
    if delete:
        r = subprocess.run([nft, "list", "table", "inet", TABLE], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            return
        script = f"delete table inet {TABLE}\n"
    r = subprocess.run([nft, "-f", "-"], input=script, capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        raise RuntimeError((r.stderr or r.stdout or "nft failed").strip())


def save_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def recv_msg(conn):
    buf = bytearray()
    while True:
        i = buf.find(b"\n")
        if i >= 0:
            return json.loads(bytes(buf[:i]).decode("utf-8"))
        chunk = conn.recv(65536)
        if not chunk:
            raise ValueError("connection closed")
        buf += chunk
        if len(buf) > MAX_MSG:
            raise ValueError("message too large")


def remove_installation(run=subprocess.run):
    """Remove the rules, the boot-time service and the helper files. Returns errors."""
    errors = []
    try:
        run_nft(delete=True)
    except Exception as e:
        errors.append(str(e))
    try:
        r = run(["/usr/bin/systemctl", "disable", UNIT] if os.path.exists("/usr/bin/systemctl") else
                ["systemctl", "disable", UNIT], capture_output=True, text=True, timeout=20)
        if r.returncode != 0 and UNIT_FILE.exists():
            errors.append((r.stderr or r.stdout or "could not disable the service").strip())
    except (OSError, subprocess.SubprocessError) as e:
        errors.append(str(e))
    for p in (UNIT_FILE,):
        try:
            p.unlink(missing_ok=True)
        except OSError as e:
            errors.append(str(e))
    for d in (STATE, INSTALL):
        shutil.rmtree(d, ignore_errors=True)
        if d.exists():
            errors.append(f"could not remove {d}")
    try:
        run(["systemctl", "daemon-reload"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        pass
    return errors


LOCK_ROOT = Path("/etc/linux-guard")


def check_master(uid, password):
    """None if the request may change Outbound Control, otherwise an explanation.
    Reads the same root-owned record that Linux Guard uses."""
    folder = LOCK_ROOT / str(int(uid))
    f = folder / "master-password.json"
    marker = folder / "master-password.enabled"

    def exists(p):
        try:
            p.lstat()
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return True

    if not exists(f):
        if exists(marker):
            return ("The protected master password record is missing. Outbound Control stays locked. "
                    "Enter your root password to reset the master password with: linux-guard lock reset")
        return None
    try:
        st = f.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise ValueError("unprotected file")
        d = json.loads(f.read_text())
        if not isinstance(password, str) or not password:
            return "Master password needed to change Outbound Control."
        kdf = d.get("kdf") or {"algo": "scrypt", "n": 2 ** 15, "r": 8, "p": 1}
        salt = bytes.fromhex(d["salt"])
        if kdf.get("algo") == "scrypt":
            got = hashlib.scrypt(password.encode(), salt=salt, n=int(kdf["n"]), r=int(kdf["r"]),
                                 p=int(kdf["p"]), maxmem=128 * 1024 * 1024, dklen=32)
        else:
            got = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, int(kdf["iterations"]), dklen=32)
        if hmac.compare_digest(got, bytes.fromhex(d["hash"])):
            return None
        return ("Wrong master password - nothing was changed." + chr(10) +
                "(Forgot it? Run: linux-guard lock reset — this asks for your root password)")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return ("The protected master password record is damaged. Outbound Control stays locked. "
                "Enter your root password to reset the master password with: linux-guard lock reset")


class Daemon:
    def __init__(self, uid, home):
        self.uid = uid
        self.planner = Planner(uid, home)
        self.lock = threading.RLock()
        self.stop = threading.Event()
        self.last = None
        self.applied = 0.0
        self.error = ""
        data = games.read_json(STATE / "state.json", {}) or {}
        self.planner.policy = validate_policy(data.get("policy", {}))
        self.planner.set_catalog(validate_catalog(data.get("catalog", [])))
        self.plan = {}
        self.boot = secrets.token_hex(8)
        self.blocked_events = []
        self.event_seq = 0
        self.captured = set()
        self.last_capture = 0.0

    def capture(self):
        """Collect destinations recorded by the kernel, before replacing or discarding the table."""
        groups = self.plan.get("groups") or []
        if not groups:
            return
        self.last_capture = time.monotonic()
        try:
            data = json.loads(_listing("capture"))
            current = set()
            for item in data.get("nftables", []):
                st = item.get("set") if isinstance(item, dict) else None
                if not isinstance(st, dict):
                    continue
                m = re.fullmatch(r"seen([0-9]+)_[46]", str(st.get("name", "")))
                if not m or int(m.group(1)) >= len(groups):
                    continue
                i = int(m.group(1))
                g = groups[i]
                for elem in st.get("elem") or []:
                    value = elem.get("elem", {}).get("val") if isinstance(elem, dict) else elem
                    try:
                        ip = str(ipaddress.ip_address(value))
                    except (ValueError, TypeError):
                        continue
                    key = (i, ip)
                    current.add(key)
                    if key not in self.captured:
                        self.event_seq += 1
                        self.blocked_events.append({"seq": self.event_seq, "time": time.time(),
                                                    "app_id": g["id"], "program": g["name"], "remote_ip": ip})
            self.captured = current
            self.blocked_events = self.blocked_events[-300:]
        except (OSError, ValueError, RuntimeError, AttributeError, TypeError, subprocess.SubprocessError):
            # Recording is optional; a failure here must not stop the firewall from refreshing.
            pass

    def tick(self, force=False):
        with self.lock:
            plan = self.planner.plan()
            sig = json.dumps([plan["cgroups"], plan["tcp"], plan["udp"], plan.get("groups", [])], sort_keys=True)
            now = time.monotonic()
            replace = force or sig != self.last or now - self.applied >= REFRESH
            if replace or now - self.last_capture >= 2:
                self.capture()
            if replace:
                run_nft(ruleset(self.uid, plan))
                self.last, self.applied = sig, now
                self.captured = set()
            self.plan = plan

    def authorize(self, req):
        with self.lock:
            now = time.monotonic()
            guard = getattr(self, "auth", None)
            if guard is None:
                guard = self.auth = {"fails": 0, "until": 0.0}
            if now < guard["until"]:
                raise PermissionError(f"Too many wrong passwords. Try again in {int(guard['until'] - now) + 1} s.")
            error = check_master(self.uid, req.get("master_password"))
            if error:
                if req.get("master_password"):
                    guard["fails"] += 1
                    if guard["fails"] >= 5:
                        guard.update(fails=0, until=now + 60)
                raise PermissionError(error)
            guard["fails"] = 0

    def handle(self, req):
        if not isinstance(req, dict):
            raise ValueError("invalid request")
        op = req.get("op")
        if op in ("apply", "disable"):
            try:
                self.authorize(req)
            except PermissionError as e:
                return {"ok": False, "error": str(e), "locked": True}
        if op == "catalog":
            # Background discovery may add newly found games, but cannot replace existing entries
            # or change the policy without the master password.
            catalog = validate_catalog(req.get("catalog"))
            with self.lock:
                current = {g["id"]: g for g in list(self.planner.catalog.games.values())}
                added = [g for g in catalog if g["id"] not in current]
                if not added:
                    return self.status()
                old = list(current.values())
                try:
                    combined = old + added
                    combined = validate_catalog(combined)
                    self.planner.set_catalog(combined)
                    self.tick(force=True)
                    save_json(STATE / "state.json", {"policy": self.planner.policy, "catalog": combined})
                except Exception:
                    self.planner.set_catalog(old)
                    self.tick(force=True)
                    raise
                return self.status()
        if op == "owners":
            log = getattr(self, "owner_log", None)
            if log is None:
                return {"ok": True, "owners": []}
            return {"ok": True, "owners": log.for_user(self.uid)}
        if op == "status":
            with self.lock:
                return self.status()
        if op == "blocked-events":
            with self.lock:
                return {"ok": True, "boot": self.boot, "events": list(self.blocked_events)}
        if op == "apply":
            policy = validate_policy(req.get("policy"))
            catalog = validate_catalog(req.get("catalog"))
            with self.lock:
                old_p = self.planner.policy
                old_c = list(self.planner.catalog.games.values())
                try:
                    self.planner.policy = policy
                    self.planner.set_catalog(catalog)
                    self.tick(force=True)
                    save_json(STATE / "state.json", {"policy": policy, "catalog": catalog})
                except Exception:
                    self.planner.policy = old_p
                    self.planner.set_catalog(old_c)
                    self.tick(force=True)
                    raise
                return self.status()
        if op == "disable":
            self.stop.set()
            with self.lock:
                errors = remove_installation()
            return {"ok": not errors, "errors": errors, "enabled": False}
        raise ValueError("unknown request")

    def status(self):
        return {"ok": True, "enabled": True, "uid": self.uid, "policy": self.planner.policy,
                "blocked_processes": self.plan.get("processes", []),
                "cgroups": len(self.plan.get("cgroups", [])),
                "ports": len(self.plan.get("tcp", [])) + len(self.plan.get("udp", [])),
                "lease_seconds": LEASE, "version": 1}

    def serve(self, server):
        while not self.stop.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(3)
                try:
                    _pid, uid, _gid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
                    if uid not in (self.uid, 0):
                        raise PermissionError("this Outbound Control helper belongs to another user")
                    result = self.handle(recv_msg(conn))
                except Exception as e:
                    result = {"ok": False, "error": str(e)}
                try:
                    conn.sendall((json.dumps(result) + "\n").encode())
                except OSError:
                    pass

    def run(self):
        RUN.mkdir(parents=True, exist_ok=True)
        os.chmod(RUN, 0o755)
        try:
            SOCK.unlink()
        except FileNotFoundError:
            pass
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.tick(force=True)
            server.bind(str(SOCK))
            os.chmod(SOCK, 0o666)             # every request is checked with SO_PEERCRED
            server.listen(8)
            server.settimeout(0.5)
            t = threading.Thread(target=self.serve, args=(server,), daemon=True)
            t.start()
            self.owner_log = None
            try:
                try:
                    from . import outbound_names
                except ImportError:
                    import outbound_names
                self.owner_log = outbound_names.OwnerLog()
            except Exception:
                outbound_names = None
            if self.owner_log is not None:
                def _sample():
                    while not self.stop.wait(0.4):
                        try:
                            self.owner_log.sample()
                        except Exception:
                            pass
                threading.Thread(target=_sample, daemon=True).start()
            while not self.stop.wait(INTERVAL):
                self.tick()
        finally:
            server.close()
            try:
                # If disable happened, the table is already gone. Never recreate rules while stopping.
                with self.lock:
                    run_nft(delete=True)
            except Exception as e:
                print(f"could not remove rules: {e}", file=sys.stderr, flush=True)
            try:
                SOCK.unlink()
            except OSError:
                pass



def identify_only(uid):
    """Remember connection owners without touching nftables or blocking."""
    try:
        from . import outbound_names
    except ImportError:
        import outbound_names
    uid = int(uid)
    folder = outbound_names.IDENTIFY_DIR
    folder.mkdir(parents=True, exist_ok=True)
    os.chmod(folder, 0o755)
    log = outbound_names.OwnerLog()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    path = outbound_names.identify_file(uid)
    pidfile = folder / f"{uid}.pid"
    pidfile.write_text(str(os.getpid()))
    try:
        while not stop.is_set():
            try:
                log.sample()
                data = json.dumps({"owners": log.for_user(uid)})
                tmp = path.with_suffix(".tmp")
                tmp.write_text(data)
                os.chown(tmp, uid, -1)
                os.chmod(tmp, 0o600)
                os.replace(tmp, path)
            except Exception:
                pass
            stop.wait(0.4)
    finally:
        try:
            pidfile.unlink()
        except OSError:
            pass
    return 0



def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--uid", type=int, required=True)
    ap.add_argument("--home", required=True)
    ap.add_argument("--identify-only", action="store_true")
    a = ap.parse_args()
    if os.geteuid() != 0:
        print("This helper must run as root.", file=sys.stderr)
        return 1
    if a.identify_only:
        return identify_only(a.uid)
    d = Daemon(a.uid, a.home)
    signal.signal(signal.SIGTERM, lambda *_: d.stop.set())
    signal.signal(signal.SIGINT, lambda *_: d.stop.set())
    try:
        d.run()
        return 0
    except Exception as e:
        print(f"Outbound Control stopped; traffic is allowed: {e}", file=sys.stderr, flush=True)
        try:
            run_nft(delete=True)
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())

