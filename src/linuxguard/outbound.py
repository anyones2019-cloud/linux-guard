# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Outbound Watch: which programs connect to other computers, and where to.
Reading and watching need no root. Blocking is a separate, optional part (outbound_control.py)."""
import contextlib, datetime as dt, fcntl, fnmatch, html, ipaddress, json, os, pwd, queue, re, shlex, \
    shutil, socket, struct, threading, time
from dataclasses import dataclass, field, asdict
from pathlib import Path

from . import common
from .outbound_games import Catalog, clean
from . import outbound_apps, outbound_names

UNKNOWN = "(unknown program)"
OUTBOUND_UNIT = "linux-guard-outbound.service"
DNS_TIMEOUT = 1.5
LOG_MAX = 2 * 1024 * 1024

DEFAULT_ALLOW = """# Linux Guard - Outbound Watch allow-list
# One pair per line:    program    destination
# Matching connections are recorded without a pop-up. This list does NOT override Outbound Control:
# a blocked game stays blocked.
# *.example.com matches names below example.com. IP addresses and networks (192.168.1.0/24) also work.
# Use a name such as steam, a game id such as steam:570, or flatpak:com.brave.Browser.
# Known telemetry destinations always warn, even if they are listed here.
# Add a pair with:  linux-guard outbound allow PROGRAM DESTINATION

# Steam
steam                   store.steampowered.com
steam                   api.steampowered.com
steam                   cm.steampowered.com
steam                   steamcommunity.com
launcher:steam          store.steampowered.com
launcher:steam          api.steampowered.com
launcher:steam          cm.steampowered.com
launcher:steam          steamcommunity.com

# Brave updates
brave                   go-updater.brave.com
brave                   brave-core-ext.s3.brave.com
brave                   updates.bravesoftware.com
brave                   componentupdater.brave.com
flatpak:com.brave.Browser   go-updater.brave.com
flatpak:com.brave.Browser   brave-core-ext.s3.brave.com
flatpak:com.brave.Browser   updates.bravesoftware.com

# Flatpak and Snap
flatpak                 dl.flathub.org
flatpak-system-helper   dl.flathub.org
snap                    api.snapcraft.io
snapd                   api.snapcraft.io

# Linux distribution updates
dnf                     dl.fedoraproject.org
dnf                     mirrormanager.fedoraproject.org
dnf5                    dl.fedoraproject.org
dnf5                    mirrormanager.fedoraproject.org
rpm-ostree              dl.fedoraproject.org
rpm-ostree              mirrormanager.fedoraproject.org
rpm-ostree              ostree.fedoraproject.org
packagekitd             dl.fedoraproject.org
packagekitd             deb.debian.org
packagekitd             archive.ubuntu.com
apt                     deb.debian.org
apt                     security.debian.org
apt                     archive.ubuntu.com
apt                     security.ubuntu.com
apt-get                 deb.debian.org
apt-get                 security.debian.org
apt-get                 archive.ubuntu.com
apt-get                 security.ubuntu.com
https                   deb.debian.org
http                    deb.debian.org
https                   security.debian.org
http                    security.debian.org
https                   archive.ubuntu.com
http                    archive.ubuntu.com
https                   security.ubuntu.com
http                    security.ubuntu.com
pacman                  geo.mirror.pkgbuild.com
zypper                  download.opensuse.org

# Linux Guard default entries: MEGA cloud storage (added in 1.2.0)
megasync                 mega.nz
megasync                 *.mega.nz
megasync                 mega.co.nz
megasync                 *.mega.co.nz
megasync                 mega.io
megasync                 *.mega.io
megasync.bin             mega.nz
megasync.bin             *.mega.nz
megasync.bin             mega.co.nz
megasync.bin             *.mega.co.nz
megasync.bin             mega.io
megasync.bin             *.mega.io
flatpak:nz.mega.MEGAsync mega.nz
flatpak:nz.mega.MEGAsync *.mega.nz
flatpak:nz.mega.MEGAsync mega.co.nz
flatpak:nz.mega.MEGAsync *.mega.co.nz
flatpak:nz.mega.MEGAsync mega.io
flatpak:nz.mega.MEGAsync *.mega.io
"MEGA cloud storage"     mega.nz
"MEGA cloud storage"     *.mega.nz
"MEGA cloud storage"     mega.co.nz
"MEGA cloud storage"     *.mega.co.nz
"MEGA cloud storage"     mega.io
"MEGA cloud storage"     *.mega.io
"""

MEGA_ALLOW_MARKER = '# Linux Guard default entries: MEGA cloud storage (added in 1.2.0)'

DEFAULT_TELEMETRY = """# Linux Guard - known telemetry destinations, documented by their operators.
# One host name or IP address per line. A warning is a reason to look, not proof of malware.

# https://firefox-source-docs.mozilla.org/toolkit/components/telemetry/data/install-ping.html
incoming.telemetry.mozilla.org    # Mozilla / Firefox telemetry
# https://github.com/brave/brave-browser/wiki/Network-requests-in-Brave
star-randsrv.bsg.brave.com        # Brave product analytics (STAR)
usage-ping.brave.com              # Brave usage pings
# Brave source code: components/p3a/brave_p3a_uploader.h
p3a-json.brave.com                # Brave product analytics (P3A)
# https://developers.google.com/analytics/devguides/collection/protocol/ga4/reference
www.google-analytics.com          # Google Analytics (websites opened in a browser use it too)
"""

TCP_STATES = {"01": "connected", "02": "connecting", "03": "incoming", "04": "closing", "05": "closing",
              "06": "closed", "07": "closed", "08": "closing", "09": "closing", "0A": "listening",
              "0B": "closing", "0C": "incoming"}
ACTIVE_TCP = {"01", "02", "04", "05", "08", "09", "0B"}


def allow_file():
    return common.CONF_DIR / "outbound-allow.txt"


def telemetry_file():
    return common.CONF_DIR / "outbound-telemetry.txt"


def log_file():
    return common.DATA / "outbound.jsonl"


def state_file():
    return common.STATE_DIR / "outbound-seen.json"


def manual_file():
    return common.CONF_DIR / "outbound-games.json"


def endpoint(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def norm_ip(ip):
    a = ipaddress.ip_address(ip)
    if isinstance(a, ipaddress.IPv6Address) and a.ipv4_mapped:
        return str(a.ipv4_mapped)
    return str(a)


def decode_proc_addr(text):
    """'0100007F:1F90' -> ('127.0.0.1', 8080); the kernel prints 32-bit words in host byte order."""
    addr, port = text.split(":")
    if len(addr) not in (8, 32):
        raise ValueError("bad address")
    raw = b"".join(struct.pack("=I", int(addr[i:i + 8], 16)) for i in range(0, len(addr), 8))
    return norm_ip(socket.inet_ntop(socket.AF_INET if len(raw) == 4 else socket.AF_INET6, raw)), int(port, 16)


def parse_proc_table(text, proto):
    out = []
    for ln in text.splitlines():
        f = ln.split()
        if len(f) < 10 or not f[0].endswith(":"):
            continue
        try:
            lip, lp = decode_proc_addr(f[1])
            rip, rp = decode_proc_addr(f[2])
            out.append({"proto": proto, "local_ip": lip, "local_port": lp, "remote_ip": rip, "remote_port": rp,
                        "state": f[3].upper(), "uid": int(f[7]), "inode": f[9]})
        except (ValueError, OSError, struct.error):
            continue
    return out


def read_sockets(proc="/proc"):
    socks, readable = [], 0
    for proto, fn in (("tcp", "tcp"), ("tcp", "tcp6"), ("udp", "udp"), ("udp", "udp6")):
        try:
            text = (Path(proc) / "net" / fn).read_text(errors="replace")
        except OSError:
            continue                         # for example IPv6 is switched off
        readable += 1
        socks += parse_proc_table(text, proto)
    if not readable:
        raise RuntimeError(f"cannot read the connection lists in {Path(proc) / 'net'}")
    return socks


def outgoing(socks, include_local=False):
    listeners = {}
    for s in socks:
        if s["proto"] == "tcp" and s["state"] == "0A":
            listeners.setdefault(s["local_port"], set()).add(s["local_ip"])
    out, seen = [], set()
    for s in socks:
        rip = ipaddress.ip_address(s["remote_ip"])
        if not s["remote_port"] or rip.is_unspecified:
            continue
        if s["proto"] == "tcp":
            if s["state"] not in ACTIVE_TCP:
                continue
            lsn = listeners.get(s["local_port"], set())
            if s["state"] != "02" and (s["local_ip"] in lsn or "0.0.0.0" in lsn or "::" in lsn):
                continue                     # another computer connected to this one
        if not include_local and rip.is_loopback:
            continue
        k = (s["proto"], s["local_ip"], s["local_port"], s["remote_ip"], s["remote_port"], s["inode"])
        if k not in seen:
            seen.add(k)
            out.append(s)
    return out


def socket_owners(proc, wanted, uid):
    owners = {}
    if not wanted:
        return owners
    proc = Path(proc)
    try:
        pids = sorted((n for n in os.listdir(proc) if n.isdigit()), key=int)
    except OSError as e:
        raise RuntimeError(f"cannot read {proc}: {e}")
    for n in pids:
        pdir = proc / n
        try:
            if uid != 0 and pdir.stat().st_uid != uid:
                continue
            fds = os.listdir(pdir / "fd")
        except OSError:
            continue
        for fd in fds:
            try:
                t = os.readlink(pdir / "fd" / fd)
            except OSError:
                continue
            if t.startswith("socket:[") and t.endswith("]"):
                ino = t[8:-1]
                if ino in wanted:
                    lst = owners.setdefault(ino, [])
                    if int(n) not in lst:
                        lst.append(int(n))
    return owners


_users = {}


def username(uid):
    if uid not in _users:
        try:
            _users[uid] = clean(pwd.getpwuid(uid).pw_name)
        except KeyError:
            _users[uid] = str(uid)
    return _users[uid]


@dataclass
class Connection:
    program: str
    pid: int
    user: str
    proto: str
    remote_ip: str
    remote_port: int
    state: str = "connected"
    hostname: str = ""
    known_hosts: list = field(default_factory=list)
    flatpak: str = ""
    app_id: str = ""
    process: str = ""
    level: str = "new"              # new | allowed | telemetry
    reason: str = ""
    mode: str = "watch"
    friendly: dict = field(default_factory=dict)
    never_seen: bool = False

    @property
    def remote(self):
        return endpoint(self.remote_ip, self.remote_port)

    @property
    def names(self):
        return list(dict.fromkeys(n for n in [self.hostname] + list(self.known_hosts) if n))

    @property
    def destination(self):
        if self.known_hosts:
            return self.known_hosts[0]
        return self.hostname or self.remote_ip


_catalog = {"time": 0.0, "obj": None, "sig": None}
_catalog_lock = threading.RLock()


def load_manual():
    data = common.read_state("outbound-games.json", None)
    try:
        data = json.loads(manual_file().read_text())
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        raise RuntimeError(f"cannot read {manual_file()}; fix or remove that file")
    return [g for g in data if isinstance(g, dict)] if isinstance(data, list) else []


def aliases_file():
    return common.CONF_DIR / "outbound-id-aliases.json"


def _save_aliases(cat):
    aliases = getattr(cat, "aliases", {}) or {}
    if not aliases:
        return
    try:
        pol = json.loads((common.CONF_DIR / "outbound-policy.json").read_text())
        programs = pol.get("programs", {}) if isinstance(pol, dict) else {}
        relevant = {k: v for k, v in aliases.items() if k in programs and k != v}
        if not relevant:
            return
        p = aliases_file()
        try:
            old = json.loads(p.read_text())
        except (OSError, ValueError):
            old = {}
        if not isinstance(old, dict):
            old = {}
        new = dict(old, **relevant)
        if new != old:
            private_write(p, json.dumps(new, indent=2))
    except (OSError, ValueError, TypeError):
        pass


def saved_aliases():
    try:
        d = json.loads(aliases_file().read_text())
        return {k: v for k, v in d.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def get_catalog(refresh=False):
    with _catalog_lock:
        try:
            sig = manual_file().stat().st_mtime_ns
        except OSError:
            sig = None
        c = _catalog
        if refresh or c["obj"] is None or c["sig"] != sig or time.monotonic() - c["time"] > 60:
            c["obj"] = Catalog(common.HOME, manual=load_manual())
            c["time"], c["sig"] = time.monotonic(), sig
            _save_aliases(c["obj"])
        return c["obj"]


def collect(include_local=False, proc="/proc", uid=None, catalog=None):
    """Outgoing TCP connections and UDP sockets with a fixed destination."""
    uid = os.geteuid() if uid is None else uid
    chosen = [s for s in outgoing(read_sockets(proc), include_local) if uid == 0 or s["uid"] in (uid, 0)]
    owners = socket_owners(proc, {s["inode"] for s in chosen if s["inode"] != "0"}, 0 if uid != 0 else uid)
    catalog = catalog if catalog is not None else get_catalog()
    cache = {}
    out = []
    apps = get_apps(catalog)
    seen = load_inventory()
    with _catalog_lock:
        for s in chosen:
            groups = {}
            for pid in owners.get(s["inode"], []):
                if pid not in cache:
                    p = outbound_apps.read_process(catalog, pid, proc)
                    info = outbound_apps.classify_process(p, catalog, apps)
                    cache[pid] = info, p
                info, p = cache[pid]
                groups.setdefault(info["id"], (pid, info, p))
            if groups:
                for _key, (pid, info, _p) in groups.items():
                    outbound_names.remember(s, info, pid)
            else:
                info = outbound_names.resolve_missing(s, uid)
                groups[info["id"]] = (0, info, {})
            items = list(groups.items())
            for key, (pid, info, p) in items:
                shown_uid = s["uid"]
                if pid == 0 and shown_uid == 0:
                    hit = outbound_names.recall(s)
                    if hit and hit.get("uid") not in (None, 0):
                        shown_uid = hit["uid"]
                out.append(Connection(clean(info["name"]), pid, username(shown_uid), s["proto"], s["remote_ip"],
                                      s["remote_port"],
                                      TCP_STATES.get(s["state"], s["state"]) if s["proto"] == "tcp" else "connected",
                                      flatpak=p.get("flatpak", ""), app_id=key, process=p.get("comm", ""),
                                      friendly=info, never_seen=key not in seen))
    outbound_names.save_memory(outbound_names.memory_path())
    return out


_apps_cache = {"catalog": None, "apps": None}


def get_apps(catalog):
    with _catalog_lock:
        if _apps_cache["catalog"] is not catalog or _apps_cache["apps"] is None:
            _apps_cache["apps"] = outbound_apps.AppIndex(catalog.home, system=catalog.system)
            _apps_cache["catalog"] = catalog
        return _apps_cache["apps"]


def inventory_file():
    return common.STATE_DIR / "outbound-programs.json"


def load_inventory():
    try:
        data = json.loads(inventory_file().read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def all_programs(conns, catalog=None):
    """Every program: current connections, remembered programs, and installed games and Flatpaks."""
    from . import outbound_control
    policy = outbound_control.load_policy()
    inv = load_inventory()
    rows = {}

    def add(info, active_install=False):
        key = info["id"]
        if key not in rows:
            rows[key] = dict(info, connections=[], remembered=key in inv,
                             never_seen=key not in inv,
                             mode=outbound_control.mode_for(policy, key, info.get("name", "")))
            if active_install and key not in inv:
                rows[key]["never_seen"] = False       # installed, but no connection seen yet
                rows[key]["not_connected_yet"] = True
        return rows[key]

    for c in conns:
        info = c.friendly or dict(outbound_apps.unknown(), id=c.app_id, name=c.program)
        r = add(info)
        r["connections"].append(c)
    for key, v in inv.items():
        if isinstance(v, dict) and key not in rows:
            rows[key] = dict(v, connections=[], remembered=True, never_seen=False,
                             mode=outbound_control.mode_for(policy, key, v.get("name", "")))
    if catalog is not None:
        for g in list(catalog.games.values()):
            if g["id"] in rows:
                continue
            if g.get("kind") == "app":
                fp = (g.get("flatpaks") or [""])[0]
                info = outbound_apps._result(g["id"], g["name"], outbound_apps.FLATPAK,
                                             "App installed as a Flatpak, in its own sandbox.", detail=fp)
                meta = get_apps(catalog).find(fp) or {}
                info["icon"] = meta.get("icon") or info["icon"]
            else:
                from . import outbound_games
                desc = outbound_games.game_description(g)
                info = outbound_apps._result(g["id"], g["name"], outbound_apps.game_category(g), desc,
                                             store=clean(g.get("store") or ""), kind=g.get("kind") or "game")
            add(info, active_install=True)
    from . import outbound_games
    if catalog is not None:
        aliases = getattr(catalog, "aliases", {}) or {}
        for old, new in aliases.items():
            if old in rows and old not in catalog.games and new in rows:
                target = rows[new]
                target["connections"].extend(rows[old]["connections"])
                rows.pop(old)
        for key, g in list(catalog.games.items()):
            r = rows.get(key)
            if r is not None and g.get("kind") != "app":
                r.update(name=clean(g["name"]), category=outbound_apps.game_category(g),
                         description=clean(outbound_games.game_description(g)),
                         kind=g.get("kind") or "game", store=clean(g.get("store") or ""),
                         launcher=g.get("launcher", ""), companion_for=g.get("companion_for", ""),
                         launcher_name=(catalog.games.get(g.get("launcher", "")) or {}).get("name", ""))
            elif r is not None and g.get("kind") == "app" and key.startswith("wine:"):
                pass
        # Old remembered Wine helpers are omitted from the list of games.
        for key in list(rows):
            r = rows[key]
            if key not in catalog.games and (key.startswith("wine:") or key.startswith("wine-exe:")) and outbound_games.is_helper(r.get("name", "")):
                rows.pop(key)
    for key, r in rows.items():
        if key.startswith("launcher:") and r.get("category") in (outbound_apps.GAMES, "", None):
            r["category"] = outbound_apps.LAUNCHERS
            r["kind"] = "launcher"
        outbound_apps.refresh_app_description(
            r, get_apps(catalog) if catalog is not None and r.get("category") in
            (outbound_apps.FLATPAK, outbound_apps.SNAP, outbound_apps.NATIVE, outbound_apps.APPIMAGE) else None)
        outbound_apps.apply_proton_ag(r)
        outbound_apps.apply_cloud(r)
    return sorted(rows.values(), key=lambda r: (
        outbound_apps.CATEGORIES.index(r["category"]) if r.get("category") in outbound_apps.CATEGORIES else 99,
        not r["connections"], r["name"].lower()))


def outbound_games_labels(g):
    from .outbound_games import labels
    return labels(g)


# ------------------------------------------------------------------ allow and telemetry lists
def split_rule(line):
    return shlex.split(re.sub(r"(^|\s)#.*$", "", line).strip())


def _list_text(path, default):
    try:
        return Path(path).read_text(errors="replace")
    except FileNotFoundError:
        return default
    except OSError as e:
        raise RuntimeError(f"cannot read {path}: {e}")


def _mega_additions():
    rows = []
    active = False
    for ln in DEFAULT_ALLOW.splitlines():
        if ln == MEGA_ALLOW_MARKER:
            active = True
            continue
        if active and ln.strip():
            parts = split_rule(ln)
            rows.append((parts[0], parts[1]))
    return rows


def _migrate_allow(path):
    """Add the new MEGA defaults once to an existing allow-list. Later removals by the user stay removed."""
    path = Path(path)
    try:
        if path.is_symlink():
            return
        old = path.read_text(errors="replace")
    except FileNotFoundError:
        return
    if MEGA_ALLOW_MARKER in old.splitlines():
        return
    existing = []
    for ln in old.splitlines():
        try:
            parts = split_rule(ln)
        except ValueError:
            continue
        if len(parts) == 2:
            existing.append((parts[0].lower(), parts[1].lower().rstrip(".")))
    add = [MEGA_ALLOW_MARKER]
    for prog, dest in _mega_additions():
        if (prog.lower(), dest.lower()) not in existing:
            add.append(f"{shlex.quote(prog)}  {dest}")
    private_write(path, old + ("\n" if old and not old.endswith("\n") else "") + "\n" + "\n".join(add) + "\n")


@contextlib.contextmanager
def _allow_migration_lock():
    common.CONF_DIR.mkdir(parents=True, exist_ok=True)
    path = common.CONF_DIR / ".outbound-allow-migration.lock"
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def load_lists():
    allow, tele, warnings = [], [], []
    try:
        if allow_file().is_file():
            text = allow_file().read_text(errors="replace")
            if MEGA_ALLOW_MARKER not in text.splitlines():
                try:
                    with _allow_migration_lock():
                        _migrate_allow(allow_file())
                except OSError:
                    pass
    except OSError:
        pass
    for path, default, kind in ((allow_file(), DEFAULT_ALLOW, "allow"),
                                (telemetry_file(), DEFAULT_TELEMETRY, "telemetry")):
        for n, ln in enumerate(_list_text(path, default).splitlines(), 1):
            try:
                parts = split_rule(ln)
            except ValueError:
                parts = ["?"]
            if not parts:
                continue
            if kind == "allow":
                if len(parts) == 2:
                    allow.append((parts[0], parts[1].lower().rstrip(".")))
                else:
                    warnings.append(f"{path}, line {n}: expected 'program destination' - ignored.")
            else:
                if len(parts) == 1:
                    m = re.search(r"(^|\s)#(.*)$", ln)
                    tele.append((parts[0].lower().rstrip("."), clean(m.group(2).strip()) if m else
                                 "known telemetry destination"))
                else:
                    warnings.append(f"{path}, line {n}: expected one destination - ignored.")
    return allow, tele, warnings


def dest_matches(pattern, name):
    if not name:
        return False
    pattern, name = pattern.lower().rstrip("."), name.lower().rstrip(".")
    if pattern == "*":
        return True
    if "/" in pattern:
        try:
            return ipaddress.ip_address(name) in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    if pattern.startswith("*."):
        return name.endswith(pattern[1:])
    return pattern == name


def program_matches(pattern, c):
    p = pattern.lower()
    if p.startswith("flatpak:"):
        return bool(c.flatpak) and fnmatch.fnmatchcase(c.flatpak.lower(), p[8:])
    return any(fnmatch.fnmatchcase(v.lower(), p) for v in (c.program, c.process, c.app_id) if v)


def classify(conns, lists=None):
    allow, tele, _w = lists if lists is not None else load_lists()
    from . import outbound_control
    policy = outbound_control.load_policy()
    for c in conns:
        c.mode = outbound_control.mode_for(policy, c.app_id, c.program, c.process)
        candidates = c.names + [c.remote_ip]
        c.level, c.reason = "new", "not on your allow-list"
        hit = next(((h, why) for h, why in tele if any(dest_matches(h, n) for n in candidates)), None)
        if hit:
            h, why = hit
            c.level, c.reason = "telemetry", f"known telemetry: {h} ({why})"
            c.known_hosts.sort(key=lambda n: not dest_matches(h, n))
            continue
        for prog, dest in allow:
            if program_matches(prog, c) and any(dest_matches(dest, n) for n in candidates):
                c.level, c.reason = "allowed", "on your allow-list"
                c.known_hosts.sort(key=lambda n: not dest_matches(dest, n))
                break
    return conns


# ------------------------------------------------------------------ DNS, always with a time limit
_dns_cache, _dns_pending = {}, set()
_dns_lock = threading.Lock()
_dns_workers = 0


def _reverse(ip):
    return clean(socket.gethostbyaddr(ip)[0]).lower().rstrip(".")


def _forward(host):
    return sorted({norm_ip(a[4][0]) for a in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


def lookups(keys, timeout=DNS_TIMEOUT):
    global _dns_workers
    keys = list(dict.fromkeys(keys))
    q = queue.Queue()
    now = time.monotonic()
    with _dns_lock:
        for k in keys:
            hit = _dns_cache.get(k)
            if (not hit or hit[0] <= now) and k not in _dns_pending:
                _dns_pending.add(k)
                q.put(k)
        start = min(q.qsize(), max(0, 24 - _dns_workers))
        _dns_workers += start

    def worker():
        global _dns_workers
        try:
            while True:
                try:
                    k = q.get_nowait()
                except queue.Empty:
                    return
                try:
                    val = _reverse(k[1]) if k[0] == "rev" else _forward(k[1])
                except Exception:
                    val = None
                with _dns_lock:
                    if len(_dns_cache) > 4096:
                        _dns_cache.clear()
                    _dns_cache[k] = (time.monotonic() + (3600 if val else 300), val)
                    _dns_pending.discard(k)
        finally:
            with _dns_lock:
                _dns_workers -= 1

    for _ in range(start):
        threading.Thread(target=worker, daemon=True).start()
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with _dns_lock:
            if not any(k in _dns_pending for k in keys):
                break
        time.sleep(0.02)
    while True:
        try:
            k = q.get_nowait()
        except queue.Empty:
            break
        with _dns_lock:
            _dns_pending.discard(k)
    with _dns_lock:
        return {k: _dns_cache[k][1] for k in keys if k in _dns_cache and
                (_dns_cache[k][0] > now)}


def exact_host(p):
    if not p or any(ch in p for ch in "*/?[]") or "." not in p:
        return False
    try:
        ipaddress.ip_address(p)
        return False
    except ValueError:
        return True


def resolve(conns, lists=None, timeout=DNS_TIMEOUT):
    """Reverse DNS, plus forward DNS for exact names on the two lists, because big services often have
    only a generic reverse name. Forward matches are shown separately: several sites can share an address."""
    if not conns:
        return conns
    allow, tele, _w = lists if lists is not None else load_lists()
    fwd = [h for h, _ in tele if exact_host(h)]
    fwd += [d for p, d in allow if exact_host(d) and any(program_matches(p, c) for c in conns)]
    fwd = list(dict.fromkeys(fwd))
    res = lookups([("rev", c.remote_ip) for c in conns] + [("fwd", h) for h in fwd], timeout)
    by_ip = {}
    for h in fwd:
        for ip in res.get(("fwd", h)) or []:
            by_ip.setdefault(ip, []).append(h)
    for c in conns:
        c.hostname = res.get(("rev", c.remote_ip)) or ""
        c.known_hosts = list(by_ip.get(c.remote_ip, []))
    return conns


def snapshot(include_local=False, dns=True, catalog=None):
    conns = collect(include_local=include_local, catalog=catalog)
    lists = load_lists()
    if dns:
        resolve(conns, lists)
    return classify(conns, lists), lists[2]


# ------------------------------------------------------------------ display
def group_key(c):
    return c.app_id or c.program, c.user


def grouped(conns):
    groups = {}
    for c in conns:
        groups.setdefault(group_key(c), []).append(c)
    return sorted(groups.values(), key=lambda g: (g[0].program == UNKNOWN, g[0].program.lower(), g[0].user))


MODE_TEXT = {"ask": "Always ask", "granted": "Granted", "blocked": "Blocked", "watch": "Auto / watch"}


def group_title(c, modes=None):
    from . import outbound_modes
    modes = modes or outbound_modes.Context()
    t = f"{c.program}  (user: {c.user})"
    if c.friendly:
        t += f"  [{c.friendly.get('category', '')}]"
    if c.flatpak:

        t += f"  [Flatpak: {c.flatpak}]"
    mode = modes.describe(outbound_modes.for_connection(c))["label"]
    t += f"  [mode: {mode}]"
    return t


UPDATE_SERVERS = {
    "dl.fedoraproject.org", "mirrormanager.fedoraproject.org", "mirrors.fedoraproject.org",
    "ostree.fedoraproject.org", "lvfs.fwupd.org", "dl.flathub.org", "ghcr.io",
    "deb.debian.org", "security.debian.org", "archive.ubuntu.com", "security.ubuntu.com",
    "geo.mirror.pkgbuild.com", "download.opensuse.org", "api.snapcraft.io",
}


def update_destination(c):
    """Label for a connection to a known update server. It changes no permission:
    a browser visiting an update server is not thereby allowed as a system updater."""
    for n in list(c.names):
        n = (n or "").lower().rstrip(".")
        # ghcr.io hosts many container images; only call it an update server for updater programs.
        if n == "ghcr.io" and not str(c.app_id).startswith("update:"):
            continue
        if n in UPDATE_SERVERS:
            return f"Linux system update/upgrade ({n})"
    return ""


def conn_line(c):
    pid = f"PID {c.pid}" if c.pid else "PID unknown"
    s = f"  {c.remote}  {c.proto.upper()}  {pid}"
    if c.hostname:
        s += f"  {c.hostname}"
    extra = [h for h in c.known_hosts if h != c.hostname]
    if extra:
        s += "  [same address as: " + ", ".join(extra) + "]"
    up = update_destination(c)
    if up:
        s += f"  [{up}]"
    if c.state != "connected":
        s += f"  ({c.state})"
    from . import outbound_grouping as og
    if c.level == "telemetry":
        s += "  ** WARNING: " + c.reason + " **"
    elif og.is_private(c.remote_ip):
        s += "  (" + og.PRIVATE_LABEL + ")"
    elif c.level == "allowed":
        s += "  (allowed)"
    return s


def list_lines(conns, warnings=()):
    lines = ["Outbound Watch - programs connecting to other computers (right now)"]
    if not conns:
        lines.append("No outgoing connections found right now.")
    groups = grouped(conns)

    from . import outbound_modes
    modes = outbound_modes.Context()

    def parent_of(g):
        info = g[0].friendly or {}
        if info.get("category") == outbound_apps.GAMES:
            return info.get("launcher", "")
        if info.get("category") == outbound_apps.VR_TOOLS:
            return info.get("launcher", "")
        return ""

    children = {}
    for g in groups:
        parent = parent_of(g)
        if parent and parent != g[0].app_id:
            children.setdefault(parent, []).append(g)

    def emit(g, indent=""):
        lines.extend(["", indent + group_title(g[0], modes)])
        for c in sorted(g, key=lambda x: (x.level != "telemetry", x.destination, x.remote_ip, x.remote_port, x.pid)):
            lines.append(indent + conn_line(c))

    emitted = set()

    def emit_children(parent):
        if parent in emitted:
            return
        emitted.add(parent)
        for child in children.get(parent, []):
            emit(child, "    ")

    shown_parents = {g[0].app_id for g in groups
                     if (g[0].friendly or {}).get("category") == outbound_apps.LAUNCHERS or
                     (g[0].friendly or {}).get("kind") == "vr"}
    for g in groups:
        parent = parent_of(g)
        if parent and parent != g[0].app_id:
            if parent not in shown_parents and parent not in emitted:
                info = g[0].friendly or {}
                name = info.get("launcher_name") or parent
                category = outbound_apps.VR_TOOLS if (info.get("category") == outbound_apps.VR_TOOLS) else \
                    outbound_apps.LAUNCHERS
                if category == outbound_apps.VR_TOOLS:
                    lines.extend(["", f"{clean(name)}  [Virtual reality]"])
                else:
                    lines.extend(["", f"{clean(name)}  [{category}]  (launcher itself: no outgoing connections now)"])
                emit_children(parent)
            continue
        emit(g)
        if g[0].app_id in shown_parents:
            emit_children(g[0].app_id)
    lines += ["", f"Result: {len(conns)} connection(s), "
              f"{sum(c.level == 'telemetry' for c in conns)} to known telemetry destinations."]
    lines += list(warnings)
    if os.geteuid() != 0:
        lines.append("Without administrator rights you see only your own programs.")
    return lines


def as_dicts(conns):
    return [dict(asdict(c), destination=c.destination) for c in conns]


# ------------------------------------------------------------------ private files
def _open(path, flags):
    fd = os.open(str(path), flags | os.O_NOFOLLOW, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


def private_write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        if tmp.exists() or tmp.is_symlink():
            tmp.unlink()
        with _open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as f:
            f.write(text)
        os.replace(tmp, path)
    finally:
        if tmp.exists() or tmp.is_symlink():
            tmp.unlink()


def ensure_lists():
    common.CONF_DIR.mkdir(parents=True, exist_ok=True)
    for p, text in ((allow_file(), DEFAULT_ALLOW), (telemetry_file(), DEFAULT_TELEMETRY)):
        try:
            with _open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL) as f:
                f.write(text)
        except FileExistsError:
            pass                             # keep the user's own edits
    with _allow_migration_lock():
        _migrate_allow(allow_file())


@contextlib.contextmanager
def locked():
    for d in (common.DATA, common.STATE_DIR):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(common.STATE_DIR / "outbound.lock"), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def add_allow(program, dest):
    program, dest = program.strip(), dest.strip().lower()
    if not program or not dest or any(not ch.isprintable() for ch in program + dest) or \
            any(ch.isspace() for ch in dest):
        raise RuntimeError("give one program name and one destination")
    if "/" in dest:
        try:
            ipaddress.ip_network(dest, strict=False)
        except ValueError:
            raise RuntimeError(f"'{dest}' is not a valid network address")
    else:
        try:
            dest = norm_ip(dest)
        except ValueError:
            b = dest[2:] if dest.startswith("*.") else dest
            if dest != "*" and not re.fullmatch(r"[a-z0-9_][a-z0-9_.-]*", b):
                raise RuntimeError(f"'{dest}' is not a host name, IP address or network")
    with locked():
        ensure_lists()
        if (program, dest) in load_lists()[0]:
            return False
        p = allow_file()
        old = _list_text(p, "")
        private_write(p, old + ("\n" if old and not old.endswith("\n") else "") +
                      f"{shlex.quote(program)}  {dest}\n")
    return True


def add_manual(path, name=None):
    from .outbound_games import manual_entry
    g = manual_entry(path, name)
    with locked():
        games = [x for x in load_manual() if x.get("id") != g["id"]]
        games.append(g)
        private_write(manual_file(), json.dumps(games, indent=2) + "\n")
    return g


def remove_manual(key):
    with locked():
        games = load_manual()
        keep = [x for x in games if x.get("id") != key]
        if len(keep) == len(games):
            raise RuntimeError(f"{key} is not a game you added yourself")
        private_write(manual_file(), json.dumps(keep, indent=2) + "\n")


# ------------------------------------------------------------------ recording new destinations
class Recorder:
    def __init__(self, notify_fn=None):
        self.notify_fn = notify_fn
        self.waiting = {}

    def record(self, conns, flush=False):
        from . import outbound_explain as ex, outbound_grouping as og
        events = []
        cache = ex.read_cache()
        ranges = og.Ranges(cache)
        conns = list(conns)

        def identity(c):
            return og.identify(c.remote_ip, c.hostname, c.destination, cache, ranges)

        if getattr(self, "defer_lookups", False) and getattr(self, "background_lookups", False) and ex.automatic_lookups():
            # Give unknown public addresses a short chance to report their owner before announcing them.
            now = time.monotonic()
            merged = {}

            def ck(c):
                return (c.app_id or c.program, c.user, c.remote_ip, c.hostname, c.level)

            for key, (_, c) in self.waiting.items():
                merged[key] = c
            for c in conns:
                merged[ck(c)] = c
            ready, ask = [], []
            for key, c in merged.items():
                info = identity(c)
                a = og.address(c.remote_ip)
                cached = cache.get(str(a), {}) if a is not None else {}
                if (not flush and c.level != "telemetry" and info["key"].startswith("ip:") and
                        a is not None and a.is_global and cached.get("status") not in ("failed", "ok")):
                    since = self.waiting.get(key, (now, c))[0]
                    if now - since < 15:
                        self.waiting[key] = (since, c)
                        ask.append(c.remote_ip)
                        continue
                self.waiting.pop(key, None)
                ready.append(c)
            if ask:
                ex.request_lookups(ask)
            conns = ready
            cache = ex.read_cache() or cache
            ranges = og.Ranges(cache)

        with locked():
            p = state_file()
            try:
                seen = json.loads(p.read_text())
                if not isinstance(seen, dict):
                    raise ValueError()
            except FileNotFoundError:
                seen = {}
            except ValueError:
                os.replace(p, p.with_name(p.name + ".damaged"))
                seen = {}
            seen = {k: v for k, v in seen.items() if isinstance(v, dict)}
            changed = False
            by_group = {}
            for other, v in seen.items():
                entry = {"key": other, "v": v, "ids": set(), "ips": set(v.get("ips") or [])}
                saved = v.get("identity")
                ips = list(v.get("ips") or [])
                dest = str(v.get("destination") or "")
                if saved:
                    entry["ids"].update(v.get("identities") or [saved])
                else:
                    host = dest if og.address(dest) is None else ""
                    entry["ids"].add(og.identify(ips[0] if ips else dest, host, host, cache, ranges)["key"])
                for ip in ips if not saved else ():
                    # Legacy records may have saved only an IP; use newer cached information too.
                    ident = og.identify(ip, "", "", cache, ranges)["key"]
                    entry["ids"].add(ident)
                by_group.setdefault(v.get("group"), []).append(entry)

            for c in conns:
                group = json.dumps([c.app_id or c.program, c.user])
                dest = c.destination
                info = identity(c)
                ident = info["key"]
                bucket = by_group.setdefault(group, [])
                matches = []
                for entry in bucket:
                    v = entry["v"]
                    same = ident in entry["ids"]
                    if not same and c.remote_ip in entry["ips"]:
                        # The same address may first appear before reverse DNS or owner data arrives.
                        same = (ident.startswith("ip:") or
                                any(x.startswith("ip:") for x in entry["ids"]))
                    if same:
                        matches.append(entry)

                if c.level == "telemetry":
                    tele_key = str(c.reason or dest)
                    tele_matches = [m for m in matches if tele_key in
                                    (m["v"].get("telemetry") or
                                     ([tele_key] if m["v"].get("level") == "telemetry" else []))]
                    if tele_matches:
                        matches = tele_matches
                        fresh = False
                    else:
                        fresh = True
                else:
                    fresh = not matches

                if not fresh:
                    entry = matches[0]
                    v = entry["v"]
                    if ident not in entry["ids"]:
                        entry["ids"].add(ident)
                        v["identity"] = v.get("identity") or ident
                        v["identities"] = sorted(entry["ids"])
                        changed = True
                    if c.remote_ip not in entry["ips"] and len(entry["ips"]) < 64:
                        entry["ips"].add(c.remote_ip)
                        v.setdefault("ips", []).append(c.remote_ip)
                        changed = True
                        # Save further addresses for reference, without announcing them.
                        quiet = self._record_data(c, info)
                        quiet["quiet"] = True
                        self._write(quiet)
                    continue

                rec = self._record_data(c, info)
                self._write(rec)
                k = json.dumps([c.app_id or c.program, c.user, dest])
                if k in seen:
                    k = json.dumps([c.app_id or c.program, c.user,
                                    f"{c.level}:{rec.get('reason') if c.level == 'telemetry' else ''}:{ident}"])
                    base, n = k, 1
                    while k in seen:
                        n += 1
                        k = json.dumps([c.app_id or c.program, c.user, f"{ident}:{n}"])
                v = {"group": group, "destination": dest, "level": c.level, "ips": [c.remote_ip],
                     "identity": ident, "identities": [ident]}
                if c.level == "telemetry":
                    v["telemetry"] = [str(c.reason or dest)]
                seen[k] = v
                bucket.append({"key": k, "v": v, "ids": {ident}, "ips": {c.remote_ip}})
                changed = True
                events.append(rec)
            if changed:
                private_write(p, json.dumps(seen))
            inv = load_inventory()
            added = False
            for c in conns:
                key = c.app_id or "app:" + c.program
                if key not in inv:
                    info = dict(c.friendly or outbound_apps.unknown())
                    info.update(id=key, name=c.program,
                                first_seen=dt.datetime.now().astimezone().isoformat(timespec="seconds"))
                    inv[key] = info
                    added = True
            if added:
                private_write(inventory_file(), json.dumps(inv))
        if events:
            if getattr(self, "background_lookups", False):
                ex.request_lookups([e["remote_ip"] for e in events if ex.needs_lookup(e)])
            self._notify(events)
        elif self._notification_file().exists():
            self._notify([])
        return events

    @staticmethod
    def _record_data(c, info):
        from . import outbound_grouping as og
        return {"time": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                "program": c.program, "app_id": c.app_id, "pid": c.pid, "user": c.user,
                "proto": c.proto, "remote_ip": c.remote_ip, "remote_port": c.remote_port,
                "destination": c.destination, "hostname": c.hostname, "known_hosts": list(c.known_hosts),
                "flatpak": c.flatpak, "level": c.level,
                "reason": og.PRIVATE_LABEL if info["private"] and c.level != "telemetry" else c.reason,
                "mode": c.mode,
                "app_info": {k: clean(str(c.friendly[k])) for k in
                             ("category", "description", "store", "source", "kind", "app_type")
                             if c.friendly and c.friendly.get(k)},
                "organisation": info["key"], "organisation_label": og.label(info, c.hostname)}

    @staticmethod
    def _write(rec):
        p = log_file()
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            if p.stat().st_size > LOG_MAX:
                os.replace(p, p.with_suffix(".jsonl.1"))
        except FileNotFoundError:
            pass
        with _open(p, os.O_WRONLY | os.O_CREAT | os.O_APPEND) as f:
            f.write(json.dumps(rec) + "\n")

    @staticmethod
    def _notification_file():
        return common.STATE_DIR / "outbound-notifications.json"

    @staticmethod
    def _notifiable(e):
        from . import outbound_grouping as og
        if og.is_private(e.get("remote_ip")):
            return False
        if e.get("level") == "telemetry":
            return True
        if e.get("level") != "new" or e.get("mode") == "granted":
            return False
        # Browsers use the Browser profile: record normally, notify only about telemetry.
        return not og.is_browser(e)

    def _notify(self, events):
        from . import outbound_explain as ex
        fn = self.notify_fn or (lambda t, b, u: common.notify(t, b, urgency=u))
        path = self._notification_file()
        eligible = [e for e in events if self._notifiable(e)]
        if not eligible and not path.exists():
            return
        send = []
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        lockpath = path.with_suffix(".lock")
        fd = os.open(str(lockpath), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                state = json.loads(path.read_text())
                if not isinstance(state, dict):
                    raise ValueError()
            except FileNotFoundError:
                state = {}
            except ValueError:
                state = {}
            state = {k: v for k, v in state.items() if isinstance(v, dict)}
            changed = bool(eligible)
            for e in eligible:
                key = json.dumps([e.get("app_id") or e.get("program"), e.get("user", "")])
                slot = state.setdefault(key, {"last": None, "pending": []})
                pending = slot.setdefault("pending", [])
                if len(pending) < 200:
                    # Telemetry warnings come first in a combined notification.
                    if e.get("level") == "telemetry":
                        pending.insert(0, e)
                    else:
                        pending.append(e)
                elif e.get("level") == "telemetry":
                    pending.insert(0, e)
                    pending.pop()
            now = time.time()
            for key in list(state):
                slot = state[key]
                last = slot.get("last")
                pending = [e for e in slot.get("pending", []) if isinstance(e, dict) and self._notifiable(e)]
                if len(pending) != len(slot.get("pending", [])):
                    slot["pending"] = pending
                    changed = True
                ready = not isinstance(last, (int, float)) or now - last >= 60 or now < last
                if pending and ready:
                    from . import outbound_control
                    try:
                        policy = outbound_control.load_policy()
                    except (RuntimeError, OSError, ValueError):
                        policy = None
                    if policy is not None:
                        pending = [e for e in pending if e.get("level") == "telemetry" or
                                   outbound_control.mode_for(policy, e.get("app_id") or "",
                                                             e.get("program") or "") != "granted"]
                    if pending:
                        send.append(pending)
                        slot["last"] = now
                    slot["pending"] = []
                    changed = True
                elif not pending and ready:
                    del state[key]
                    changed = True
            if changed:
                private_write(path, json.dumps(state))
        finally:
            os.close(fd)

        if not send:
            return
        send.sort(key=lambda items: not any(e.get("level") == "telemetry" for e in items))
        cache = ex.read_cache()
        inv = load_inventory()
        for items in send:
            telemetry = any(e.get("level") == "telemetry" for e in items)
            title = ("Linux Guard WARNING: telemetry destination" if telemetry else
                     "Linux Guard: new outgoing connection")
            urgency = "critical" if telemetry else "normal"
            if len(items) == 1:
                e = items[0]
                body = chr(10).join(html.escape(x) for x in ex.explain(e, cache=cache, inventory=inv, brief=True))
            else:
                normal = [x for x in items if x.get("level") != "telemetry"]
                warnings = [x for x in items if x.get("level") == "telemetry"]
                name = clean(str(items[0].get("program") or "A program"))
                summary = []
                if warnings:
                    summary.append(f"{name} contacted {len(warnings)} telemetry "
                                   f"{'destination' if len(warnings) == 1 else 'destinations'}")
                if normal:
                    phrase = f"{len(normal)} new {'company or domain' if len(normal) == 1 else 'companies or domains'}"
                    # All known organisations read naturally as companies.
                    if all(str(x.get("organisation", "")).startswith("org:") for x in normal):
                        phrase = f"{len(normal)} new {'company' if len(normal) == 1 else 'companies'}"
                    summary.append(("and " if warnings else name + " contacted ") + phrase)
                lines = [" ".join(summary)]
                for x in items[:5]:
                    lines.append(ex.destination(x, cache))
                if len(items) > 5:
                    lines.append(f"and {len(items) - 5} more. See: linux-guard outbound report")
                body = chr(10).join(html.escape(x) for x in lines)
                e = {"group_events": items}
                title = ("Linux Guard WARNING: telemetry destinations" if telemetry else
                         f"Linux Guard: {name} contacted {len(items)} new destinations")
            from . import outbound_modes
            try:
                mode_detail = outbound_modes.for_event(items[0])["detail"]
                body += chr(10) + html.escape(mode_detail)
            except (OSError, RuntimeError, ValueError):
                pass
            from . import outbound_alerts
            try:
                alert = outbound_alerts.add(title, body, urgency, items)
                e = dict(e, alert_id=alert["id"])
            except OSError:
                pass                     # still show the notification if saving history fails
            if self.notify_fn is None:
                ex.notify(title, body, urgency, e)
            else:
                fn(title, body, urgency)


def read_history():
    out = []
    p = log_file()
    for f in (p.with_suffix(".jsonl.1"), p):
        try:
            with open(f, encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    try:
                        r = json.loads(ln)
                    except ValueError:
                        continue
                    if isinstance(r, dict):
                        out.append(r)
        except FileNotFoundError:
            continue
    return out


def event_lines(e):
    mark = {"telemetry": "** WARNING **", "allowed": "(allowed)", "new": "NEW"}.get(e.get("level"), "")
    dest = clean(e.get("destination", ""))
    remote = endpoint(clean(e.get("remote_ip", "")), e.get("remote_port", ""))
    name = f"{dest} ({remote})" if dest != e.get("remote_ip") else remote
    if e.get("organisation_label"):
        friendly = clean(str(e["organisation_label"]))
        if friendly == e.get("remote_ip"):
            pass
        elif e.get("organisation") == "private":
            name = f"{friendly}: {remote}"
        else:
            name = friendly
    s = (f"{clean(e.get('time', ''))}  {mark}  {clean(e.get('program', ''))} "
         f"(PID {e.get('pid') or 'unknown'}, user {clean(e.get('user', ''))}) -> {name}  "
         f"{clean(e.get('proto', '')).upper()}")
    if e.get("level") == "telemetry":
        s += "  " + clean(e.get("reason", ""))
    return s


def report_lines():
    hist = [e for e in read_history() if not e.get("quiet")]
    if not hist:
        return ["Outbound Watch report: nothing recorded yet.",
                "Turn on the background watch with:  linux-guard outbound on",
                "Or watch in this terminal with:     linux-guard outbound watch"]
    lines = [f"Outbound Watch report - {len(hist)} recorded event(s) in {log_file()}"]
    from . import outbound_explain as ex
    cache, inv = ex.read_cache(), load_inventory()
    groups = {}
    for e in hist:
        groups.setdefault((str(e.get("program", "")), str(e.get("user", ""))), []).append(e)
    for (prog, user), items in sorted(groups.items(), key=lambda kv: kv[0][0].lower()):
        # Preserve one group per displayed program and user; different packaging can share a name.
        lines += ["", f"{clean(prog)}  (user: {clean(user)})"]
        previous = None
        for e in sorted(items, key=lambda x: x.get("level") != "telemetry"):
            dest = clean(e.get("destination", ""))
            remote = endpoint(clean(e.get("remote_ip", "")), e.get("remote_port", ""))
            name = f"{dest} ({remote})" if dest != e.get("remote_ip") else remote
            mark = ""
            if e.get("level") == "telemetry":
                mark = "  ** WARNING: " + clean(e.get("reason", "")) + " **"
            elif e.get("level") == "allowed":
                mark = "  (allowed)"
            lines.append(f"  {name}  first seen {clean(e.get('time', ''))}{mark}")
            plain = ex.explain(e, cache=cache, inventory=inv)
            if plain[:2] != previous:
                lines += ["    " + x for x in plain[:2]]
                previous = plain[:2]
            lines += ["    " + x for x in plain[2:]]
    lines += ["", f"Result: {sum(e.get('level') == 'telemetry' for e in hist)} warning(s) about known "
              "telemetry destinations."]
    return lines


def run_watch(out=print, interval=5.0, count=0, include_local=False, dns=True, background=False):
    ensure_lists()
    rec = Recorder()
    from . import outbound_explain as ex
    rec.background_lookups = bool(dns)
    rec.defer_lookups = bool(dns)
    from . import outbound_blocked
    blocked_notifier = outbound_blocked.Notifier()
    n, told = 0, []
    if not background:
        out(f"Watching outgoing connections every {interval:g} seconds. New destinations are saved in "
            f"{log_file()}. Press Ctrl+C to stop.")
    while True:
        try:
            conns, warnings = snapshot(include_local=include_local, dns=dns)
            for e in rec.record(conns):
                out(event_lines(e))
            try:
                blocked_items = blocked_notifier.poll(dns=dns)
            except Exception as err:
                import sys
                print(f"Linux Guard could not show a blocked-connection notification: {clean(str(err))}",
                      file=sys.stderr)
                blocked_items = []
            for items in blocked_items:
                first = items[0]
                names = ", ".join(clean(str(e.get("organisation_label") or e.get("remote_ip") or ""))
                                  for e in items[:5])
                if not background:
                    out(f"{clean(first['time'])}  BLOCKED  {clean(first['program'])} -> {names}")
            if warnings != told:
                for w in warnings:
                    out(w)
                told = warnings
            if background:
                from . import outbound_control
                outbound_control.refresh_catalog_if_changed()
        except (RuntimeError, OSError) as e:
            if not background:
                raise RuntimeError(str(e))
            out(f"Outbound Watch error: {e}")
        n += 1
        if count and n >= count:
            if rec.waiting:
                deadline = time.monotonic() + 3
                while rec.waiting and time.monotonic() < deadline:
                    time.sleep(0.1)
                    for e in rec.record([]):
                        out(event_lines(e))
                if rec.waiting:
                    for e in rec.record([], flush=True):
                        out(event_lines(e))
            return 0
        time.sleep(interval)


# ------------------------------------------------------------------ systemd user service
def unit_text(exe):
    from . import watch
    e = watch._unit_esc(exe)
    return f"""[Unit]
Description=Linux Guard - watch which programs connect to other computers
After=graphical-session.target
ConditionPathExists={e}

[Service]
Type=simple
ExecStart="{e}" outbound-run
Restart=on-failure
RestartSec=30
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=default.target
"""


def watch_choice_file():
    return common.CONF_DIR / "outbound-watch.json"


def save_watch_choice(enabled):
    private_write(watch_choice_file(), json.dumps({"enabled": bool(enabled)}) + chr(10))


def service_on(exe=None):
    from . import watch
    exe = exe or watch._need_exe()
    ensure_lists()
    common.UNIT_DIR.mkdir(parents=True, exist_ok=True)
    (common.UNIT_DIR / OUTBOUND_UNIT).write_text(unit_text(exe))
    watch.systemctl("daemon-reload")
    r = watch.systemctl("enable", "--now", OUTBOUND_UNIT)
    ok = r.returncode == 0
    if ok:
        save_watch_choice(True)
    common.log_action("outbound-on", detail="ok" if ok else "failed")
    return ok, (r.stderr or r.stdout or "").strip()


def service_off():
    from . import watch
    # Remember the user's choice even when the service has not been installed yet.
    save_watch_choice(False)
    if not (common.UNIT_DIR / OUTBOUND_UNIT).exists():
        common.log_action("outbound-off")
        return True, ""
    r = watch.systemctl("disable", "--now", OUTBOUND_UNIT)
    common.log_action("outbound-off")
    return r.returncode == 0, (r.stderr or r.stdout or "").strip()


def enable_default(exe=None):
    '''Turn the monitor-only background watch on once, unless the user already chose.
    Never installs or enables Outbound Control. Returns (enabled_now, message).'''
    from . import watch
    if os.geteuid() == 0:
        return False, "the background watch runs as your normal user"
    choice = watch_choice_file()
    if choice.exists():
        return False, ""                 # keep the existing choice, including OFF
    unit = common.UNIT_DIR / OUTBOUND_UNIT
    if unit.exists():
        # Set up by an earlier build of this feature before the default existed.
        active, enabled = watch.unit_state(OUTBOUND_UNIT)
        save_watch_choice(active == "active" or enabled == "enabled")
        return False, ""
    ok, msg = service_on(exe=exe)
    if ok:
        common.log_action("outbound-default", detail="background watch turned on by default")
    return ok, "" if ok else (msg or "could not turn on the background watch")


def service_summary(status=None):
    state, detail = status or service_status()
    if state == "ON":
        return "ON - checks every 5 seconds, records new destinations and notifies you (monitor only)"
    if detail == "service stopped, enabled" or detail.startswith(("service failed", "service inactive, enabled")):
        return f"OFF - not running ({detail}); turn it on with: linux-guard outbound on"
    return "OFF - background recording and notifications are stopped; turn it on with: linux-guard outbound on"


def service_status():
    from . import watch
    if not (common.UNIT_DIR / OUTBOUND_UNIT).exists():
        return "OFF", "not installed"
    a, e = watch.unit_state(OUTBOUND_UNIT)
    return ("ON" if a == "active" else "OFF"), f"service {a}, {e}"


def repoint(cur):
    """Point an existing service at the AppImage after that file was moved or renamed."""
    from . import watch
    p = common.UNIT_DIR / OUTBOUND_UNIT
    try:
        text = p.read_text()
    except OSError:
        return
    old = None
    for ln in text.splitlines():
        if ln.startswith("ExecStart="):
            parts = ln.split('"')
            if len(parts) > 1:
                old = parts[1].replace("%%", "%").replace("$$", "$")
    if old and not os.path.exists(old) and old != str(cur) and (
            watch.is_gearlever_managed(cur) or str(cur) == str(watch.INSTALL_PATH)):
        active = watch.unit_state(OUTBOUND_UNIT)[0] == "active"
        p.write_text(unit_text(cur))
        watch.systemctl("daemon-reload")
        if active:
            watch.systemctl("restart", OUTBOUND_UNIT)
        common.log_action("units-repointed", detail=f"{old} -> {cur}")


# ------------------------------------------------------------------ games list
def game_rows(conns, catalog=None, include_apps=False):
    from . import outbound_control
    cat = catalog if catalog is not None else get_catalog()
    policy = outbound_control.load_policy()
    by = {}
    for c in conns:
        by.setdefault(c.app_id, []).append(c)
    rows = []
    with _catalog_lock:
        games = list(cat.games.values())
    for g in games:
        if g.get("kind") == "app" and not include_apps:
            continue
        l = cat.games.get(g.get("launcher", ""))
        rows.append({"game": g, "mode": outbound_control.mode_for(policy, g["id"], g["name"]),
                     "launcher": l["name"] if l else "", "connections": by.get(g["id"], [])})
    order = {"game": 0, "launcher": 1, "vr": 2, "vr-tool": 3, "companion": 4, "tool": 5, "app": 6}
    rows.sort(key=lambda r: (order.get(r["game"].get("kind"), 4), r["game"]["name"].lower()))
    return rows
