# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Friendly names, icons and categories for every program that connects out.
Standard library only; the root helper uses a copy, so both sides give programs the same ids."""
import os, re
from pathlib import Path

try:
    from . import outbound_games as G
except ImportError:
    import outbound_games as G

UPDATES = "System updates"
GAMES = "Games"
FLATPAK = "Flatpak apps"
SNAP = "Snap apps"
APPIMAGE = "AppImages"
BROWSERS = "Browsers"
NATIVE = "Native apps"
SERVICES = "Background services"
CONTAINERS = "Containers"
WINE = "Wine/Proton programs"
UNKNOWN_CAT = "Unknown programs"
CATEGORIES = [UPDATES, GAMES, FLATPAK, SNAP, APPIMAGE, BROWSERS, NATIVE, SERVICES, CONTAINERS, WINE, UNKNOWN_CAT]

UPDATE_TITLE = "Linux system update/upgrade"
UPDATERS = {
    "rpm-ostree": "rpm-ostree", "rpm-ostreed": "rpm-ostree", "ostree": "rpm-ostree",
    "bootc": "bootc", "bootupd": "bootc",
    "dnf": "dnf", "dnf5": "dnf", "dnf-automatic": "dnf", "dnf5-automatic": "dnf", "yum": "dnf",
    "packagekitd": "packagekit", "pkcon": "packagekit", "packagekit": "packagekit",
    "ujust": "ujust", "topgrade": "topgrade", "fwupd": "fwupd", "fwupdmgr": "fwupd",
    "fwupdmgr-refresh": "fwupd", "fwupdtool": "fwupd",
    "flatpak": "flatpak", "flatpak-system-": "flatpak", "flatpak-system-helper": "flatpak",
    "flatpak-session": "flatpak", "flatpak-session-helper": "flatpak", "flatpak-portals": "flatpak",
    "apt": "apt", "apt-get": "apt", "apt.systemd.dai": "apt", "apt.systemd.daily": "apt",
    "unattended-upgr": "apt", "unattended-upgrade": "apt", "unattended-upgrades": "apt",
    "pacman": "pacman", "zypper": "zypper", "snapd": "snapd", "snap": "snapd",
    "plasma-discover": "discover", "discover": "discover", "discover-notif": "discover",
    "gnome-software": "gnome-software",
}
UPDATE_UNITS = {
    "rpm-ostreed.service": "rpm-ostree", "rpm-ostree-countme.service": "rpm-ostree",
    "bootc-fetch-apply-updates.service": "bootc", "dnf-automatic.service": "dnf",
    "dnf5-automatic.service": "dnf", "packagekit.service": "packagekit",
    "fwupd.service": "fwupd", "fwupd-refresh.service": "fwupd",
    "flatpak-system-helper.service": "flatpak", "flatpak-add-fedora-repos.service": "flatpak",
    "snapd.service": "snapd", "apt-daily.service": "apt", "apt-daily-upgrade.service": "apt",
}

CORE = {
    "systemd-resolved": ("Network name service", "Looks up the addresses of websites and other computers (DNS)."),
    "systemd-resolve": ("Network name service", "Looks up the addresses of websites and other computers (DNS)."),
    "systemd-networkd": ("System network service", "Sets up and maintains this computer's network connections."),
    "systemd-network": ("System network service", "Sets up and maintains this computer's network connections."),
    "systemd-timesyncd": ("Time synchronisation", "Keeps this computer's clock correct."),
    "systemd-timesyn": ("Time synchronisation", "Keeps this computer's clock correct."),
    "chronyd": ("Time synchronisation", "Keeps this computer's clock correct."),
    "chrony": ("Time synchronisation", "Keeps this computer's clock correct."),
    "NetworkManager": ("Network Manager", "Connects this computer to Wi-Fi and wired networks."),
    "nm-dispatcher": ("Network Manager", "Handles changes to the network connection."),
    "avahi-daemon": ("Local network discovery", "Finds printers and other devices on the local network."),
    "tailscaled": ("Tailscale", "Connects this computer to its Tailscale private network."),
}
CORE_ESSENTIAL = {"systemd-resolved", "systemd-resolve", "systemd-networkd", "systemd-network",
                  "systemd-timesyncd", "systemd-timesyn", "chronyd", "chrony", "NetworkManager"}

# canonical key -> (friendly name, description, icon)
BROWSERS_KNOWN = {
    "brave": ("Brave", "Web browser."),
    "firefox": ("Firefox", "Web browser."),
    "firefox-bin": ("Firefox", "Web browser."),
    "firefox-esr": ("Firefox", "Web browser."),
    "librewolf": ("LibreWolf", "Web browser."),
    "chrome": ("Google Chrome", "Web browser."),
    "google-chrome": ("Google Chrome", "Web browser."),
    "chromium": ("Chromium", "Web browser."),
    "chromium-browse": ("Chromium", "Web browser."),
    "chromium-browser": ("Chromium", "Web browser."),
    "msedge": ("Microsoft Edge", "Web browser."),
    "vivaldi-bin": ("Vivaldi", "Web browser."),
    "opera": ("Opera", "Web browser."),
    "zen": ("Zen Browser", "Web browser."),
    "zen-bin": ("Zen Browser", "Web browser."),
    "floorp": ("Floorp", "Web browser."),
    "epiphany": ("GNOME Web", "Web browser."),
    "thunderbird": ("Thunderbird", "Email program."),
}

COMMON = {
    "curl": ("curl", "Command-line tool that downloads files and sends web requests."),
    "wget": ("wget", "Command-line tool that downloads files."),
    "ssh": ("SSH", "Secure connection to another computer."),
    "sshd": ("SSH server", "Lets other computers connect to this one securely."),
    "git": ("Git", "Downloads and uploads code and project files."),
    "discord": ("Discord", "Chat and voice program."),
    "telegram-desktop": ("Telegram", "Messaging program."),
    "Telegram": ("Telegram", "Messaging program."),
    "spotify": ("Spotify", "Music streaming program."),
    "vlc": ("VLC", "Plays videos and music."),
    "qbittorrent": ("qBittorrent", "Downloads and shares torrent files."),
    "transmission-gtk": ("Transmission", "Downloads and shares torrent files."),
    "syncthing": ("Syncthing", "Keeps files in sync between your computers."),
    "dropbox": ("Dropbox", "Keeps files in sync with Dropbox."),
    "nextcloud": ("Nextcloud", "Keeps files in sync with Nextcloud."),
    "kdeconnectd": ("KDE Connect", "Connects this computer to your phone and other devices."),
    "konsole": ("Konsole", "KDE terminal program."),
    "code": ("Visual Studio Code", "Code editor."),
    "freshclam": ("ClamAV signature updates", "Downloads new virus signatures for Linux Guard."),
    "linux-guard": ("Linux Guard", "Linux Guard itself, for example checking for updates."),
}

FLATPAK_DESC = {
    "com.brave.Browser": ("Brave", "Web browser."),
    "org.mozilla.firefox": ("Firefox", "Web browser."),
    "com.google.Chrome": ("Google Chrome", "Web browser."),
    "org.chromium.Chromium": ("Chromium", "Web browser."),
    "org.telegram.desktop": ("Telegram", "Messaging program."),
    "com.discordapp.Discord": ("Discord", "Chat and voice program."),
}

CAT_ICON = {
    UPDATES: "system-software-update", GAMES: "applications-games", FLATPAK: "flatpak-discover",
    SNAP: "snap-store", APPIMAGE: "application-x-executable", BROWSERS: "web-browser",
    NATIVE: "applications-other", SERVICES: "preferences-system", CONTAINERS: "package-x-generic",
    WINE: "wine", UNKNOWN_CAT: "dialog-question",
}


def decode_unit(s):
    return re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)


def systemd_unit(cg):
    """(unit name, 'user' | 'system') for the innermost systemd service or scope."""
    parts = [p for p in (cg or "").split("/") if p]
    user = any(p.startswith("user@") and p.endswith(".service") for p in parts)
    for p in reversed(parts):
        if p.startswith("user@") and p.endswith(".service"):
            continue
        if p.endswith((".service", ".scope", ".mount")):
            return decode_unit(p), ("user" if user else "system")
    return "", ""


def is_core_or_update(app_id):
    return str(app_id).startswith(("update:", "core:"))


def default_mode(app_id, name="", process=""):
    return "granted" if is_core_or_update(app_id) else "watch"


class AppIndex:
    """Desktop, Flatpak and Snap metadata. Built once per catalogue."""

    def __init__(self, home=None, system=True, data=None):
        self.home = Path(home or os.environ.get("HOME") or Path.home())
        self.by_id, self.by_exe = {}, {}
        self.snaps = {}
        if data is not None:
            self.by_id = data.get("by_id", {})
            self.by_exe = data.get("by_exe", {})
            return
        dirs = [self.home / ".local/share/applications",
                self.home / ".local/share/flatpak/exports/share/applications"]
        if system:
            dirs += [Path("/var/lib/flatpak/exports/share/applications"), Path("/usr/local/share/applications"),
                     Path("/usr/share/applications"), Path("/var/lib/snapd/desktop/applications")]
        import shlex
        for d in dirs:
            for p in G.ls(d):
                if p.suffix != ".desktop":
                    continue
                cp = G.ini(p)
                if not cp.has_section("Desktop Entry"):
                    continue
                de = cp["Desktop Entry"]
                name = de.get("Name", "")
                if not name:
                    continue
                icon = de.get("Icon", "")
                if icon and not icon.startswith("/") and "/" in icon:
                    icon = ""
                meta = {"name": G.clean(name), "icon": icon[:500],
                        "description": G.clean(de.get("Comment") or de.get("GenericName") or "")}
                self.by_id.setdefault(p.stem, meta)
                if d.name == "applications" and "_" in p.stem and "/snapd/" in str(d):
                    self.by_id.setdefault("snap:" + p.stem.split("_", 1)[0], meta)
                try:
                    args = shlex.split(de.get("Exec", ""))
                except ValueError:
                    args = []
                while args and (args[0] == "env" or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", args[0])):
                    args.pop(0)
                if not args:
                    continue
                first = G.base(args[0])
                if first in ("flatpak", "snap", "sh", "bash", "env", "wine", "wine64", "python", "python3"):
                    continue
                if first.startswith("linux-guard"):
                    continue
                target = args[0]
                self.by_exe.setdefault(first, meta)
                if target.startswith("/"):
                    self.by_exe.setdefault(target, meta)
        if system:
            for p in G.ls("/snap"):
                if not p.name.endswith(".yaml"):
                    y = p / "current/meta/snap.yaml"
                    if G.exists(y):
                        fields = {}
                        for ln in G.read_text(y, 65536).splitlines():
                            m = re.match(r"^(name|title|summary):\s*(.+)$", ln)
                            if m:
                                fields[m.group(1)] = G.clean(m.group(2).strip("'\""))
                        self.by_id.setdefault("snap:" + p.name, {
                            "name": fields.get("title") or fields.get("name") or p.name,
                            "icon": str(p / "current/meta/gui/icon.png") if G.exists(p / "current/meta/gui/icon.png")
                            else "",
                            "description": fields.get("summary", "")})

    def find(self, *keys):
        for k in keys:
            if k and k in self.by_id:
                return self.by_id[k]
            if k and k in self.by_exe:
                return self.by_exe[k]
        return None

    def export(self):
        return {"by_id": self.by_id, "by_exe": self.by_exe}


def _result(key, name, category, description, icon="", mode=None, **extra):
    out = {"id": key, "name": G.clean(name), "category": category, "description": G.clean(description),
           "icon": icon or CAT_ICON.get(category, ""), "default_mode": mode or default_mode(key),
           "detail": ""}
    out.update(extra)
    return out


def updater_of(p):
    comm = p.get("comm", "")
    exe = G.base(p.get("exe", ""))
    args = p.get("args", [])
    candidates = [comm, exe, G.base(args[0]) if args else ""]
    # scripts such as /usr/bin/python3 /usr/bin/dnf or bash /usr/bin/ujust
    if re.match(r"^(python[0-9.]*|bash|sh|dash|just)$", exe):
        for a in args[1:3]:
            if not a.startswith("-"):
                candidates.append(G.base(a))
                if G.base(a) == "ujust" or a.endswith("/ujust"):
                    candidates.append("ujust")
                break
    for c in candidates:
        c = c.lower()
        if c in UPDATERS:
            return UPDATERS[c]
    # APT runs helper programs called /usr/lib/apt/methods/http(s)
    if "/apt/methods/" in p.get("exe", ""):
        return "apt"
    unit, _kind = systemd_unit(p.get("cgroup", ""))
    if unit in UPDATE_UNITS:
        return UPDATE_UNITS[unit]
    return ""


def container_of(p):
    cg = p.get("cgroup", "")
    parts = [x for x in cg.split("/") if x]
    marker = ""
    for part in parts:
        m = (re.search(r"(?:^|-)libpod-(?:payload-)?([0-9a-f]{12,64})", part) or
             re.search(r"(?:docker|crio|containerd|kubepods)[-_/]?([0-9a-f]{12,64})", part))
        if m:
            marker = m.group(1)
            break
        if re.fullmatch(r"[0-9a-f]{64}", part):
            marker = part
            break
    envinfo = p.get("container", {}) or {}
    if envinfo.get("name") or envinfo.get("id"):
        marker = envinfo.get("id") or marker or envinfo.get("name")
    if not marker:
        return None
    name = envinfo.get("name") or ("container " + marker[:12])
    engine = envinfo.get("engine") or ("docker" if "docker" in cg else "podman")
    low = name.lower()
    if "toolbox" in low or low.startswith("fedora-toolbox") or envinfo.get("toolbox"):
        kind = "toolbox"
    elif envinfo.get("distrobox") or re.search(r"distrobox", envinfo.get("manager", "")):
        kind = "distrobox"
    else:
        kind = engine
    return {"key": name if envinfo.get("name") else marker[:12], "name": name, "kind": kind}


def container_info(pdir):
    """Read container metadata only; never the container's secrets."""
    root = Path(pdir) / "root"
    info = {}
    text = G.read_text(root / "run/.containerenv", 16384)
    for ln in text.splitlines():
        k, sep, v = ln.partition("=")
        if sep and k in ("name", "id", "engine"):
            info[k] = G.clean(v.strip().strip('"'))
    if info:
        env = {}
        for item in G.read_bytes(Path(pdir) / "environ", 65536).split(b"\0"):
            k, sep, v = item.partition(b"=")
            if sep and k in (b"TOOLBOX_PATH", b"CONTAINER_ID", b"container_manager"):
                env[k.decode()] = v.decode("utf-8", "replace")
        if env.get("container_manager") == "distrobox":
            info["manager"] = "distrobox"
        if "TOOLBOX_PATH" in env:
            info["toolbox"] = "1"
    return info


def appimage_of(p):
    env = p.get("env", {})
    a = env.get("APPIMAGE", "")
    if a:
        return a
    exe = p.get("exe", "")
    m = re.match(r"^(/tmp/\.mount_[^/]+|/[^/]+/\.mount_[^/]+)(?:/|$)", exe)
    if m:
        return m.group(1)
    if exe.lower().endswith(".appimage"):
        return exe
    return ""


def classify_process(p, catalog, apps=None):
    """Identify one process. Returns a dictionary with a stable id and friendly details."""
    apps = apps or AppIndex(catalog.home, system=False)
    comm = p.get("comm") or ""
    exe = p.get("exe") or ""
    fp = p.get("flatpak") or ""
    cg = p.get("cgroup") or ""
    args = p.get("args") or []
    unit, unit_kind = systemd_unit(cg)

    up = updater_of(p)
    if up:
        names = {"rpm-ostree": "rpm-ostree", "bootc": "bootc", "dnf": "DNF", "packagekit": "PackageKit",
                 "ujust": "ujust", "topgrade": "topgrade", "fwupd": "Firmware updates (fwupd)",
                 "flatpak": "Flatpak", "apt": "APT", "pacman": "pacman", "zypper": "Zypper",
                 "snapd": "Snap", "discover": "KDE Discover", "gnome-software": "GNOME Software"}
        desc = "Downloads and installs updates for Linux, firmware, or installed apps."
        if up == "fwupd":
            desc = "Checks for and downloads firmware updates for your hardware."
        elif up == "flatpak":
            desc = "Installs and updates Flatpak apps."
        return _result("update:" + up, f"{names.get(up, up)} - {UPDATE_TITLE}", UPDATES, desc,
                       detail=unit)

    for n in (comm, G.base(exe)):
        if n in CORE:
            name, desc = CORE[n]
            canon = n
            if n.startswith("systemd-resolve"):
                canon = "systemd-resolved"
            elif n.startswith("systemd-network"):
                canon = "systemd-networkd"
            elif n.startswith("systemd-timesyn"):
                canon = "systemd-timesyncd"
            elif n == "chrony":
                canon = "chronyd"
            key = ("core:" if n in CORE_ESSENTIAL else "service:") + canon
            return _result(key, name, SERVICES, desc, detail=unit)

    g = catalog.identify(p)
    if g and g.get("kind") != "app":
        meta = apps.find(fp, exe, G.base(exe), comm) or {}
        kind = g.get("kind")
        labels = ", ".join(G.labels(g))
        if kind == "launcher":
            desc = f"Game launcher or store program ({labels})."
        elif kind == "vr":
            desc = f"Virtual reality program or service ({labels})."
        else:
            desc = f"Game ({labels})."
        if g.get("vr") and kind == "game":
            desc = f"Virtual reality game ({labels})."
        return _result(g["id"], g["name"], GAMES, desc, meta.get("icon", ""),
                       detail=fp or unit, store=G.clean(g.get("store") or ""),
                       source=G.clean(g.get("source") or "") if g.get("source") != g.get("store") else "",
                       kind=kind or "game")

    if fp:
        meta = apps.find(fp) or {}
        known = FLATPAK_DESC.get(fp)
        name = (g or {}).get("name") or meta.get("name") or fp
        if name == fp:
            name = meta.get("name") or (known[0] if known else fp)
        desc = meta.get("description") or (known[1] if known else "App installed as a Flatpak, in its own sandbox.")
        return _result("flatpak:" + fp, name, FLATPAK, desc, meta.get("icon", ""), detail=fp)

    snap = ""
    for part in cg.split("/"):
        m = re.match(r"^snap\.([a-z0-9][a-z0-9-]*)\..+\.(?:scope|service)$", part)
        if m:
            snap = m.group(1)
            break
    if not snap:
        m = re.match(r"^/snap/([^/]+)/", exe)
        if m:
            snap = m.group(1)
    if not snap:
        snap = (p.get("env") or {}).get("SNAP_NAME", "")
    if snap:
        meta = apps.find("snap:" + snap, G.base(exe)) or {}
        return _result("snap:" + snap, meta.get("name") or snap, SNAP,
                       meta.get("description") or "App installed as a Snap package.", meta.get("icon", ""),
                       detail=snap)

    container = container_of(p)
    if container:
        prog = comm or G.base(exe) or "(unknown program)"
        key = "container:" + G.digest(container["key"]) + ":" + prog
        return _result(key, f"{prog} (in {container['name']})", CONTAINERS,
                       f"Program running inside the {container['kind']} container '{container['name']}'.",
                       detail=container["name"])

    ai = appimage_of(p)
    if ai:
        meta = apps.find(ai, G.base(ai)) or {}
        filename = G.base(ai)
        name = filename if not ai.startswith("/tmp/.mount_") else filename + " (AppImage)"
        desc = meta.get("description") or (
            f"{meta['name']}, a portable AppImage program." if meta.get("name") else
            "Portable AppImage program, run as a single file.")
        # Keep the id stable across renamed files? The filename is what the user sees.
        return _result("appimage:" + G.digest(filename), name, APPIMAGE, desc, meta.get("icon", ""),
                       detail=ai)

    env = p.get("env") or {}
    win = ""
    if G.is_wine(exe) or G.is_wine(comm) or env.get("WINEPREFIX"):
        win = next((G.base(a) for a in [exe] + list(args[:4]) if G.base(a).lower().endswith(".exe")), "")
    if win or G.is_wine(exe):
        w = win or comm or G.base(exe)
        return _result("wine-helper:" + G.digest(w.lower()), w, WINE,
                       "Windows program running through Wine or Proton.", detail=env.get("WINEPREFIX", ""))

    browser = next((n for n in (G.base(exe).lower(), comm.lower()) if n in BROWSERS_KNOWN), "")
    meta = apps.find(exe, G.base(exe), comm, G.base(args[0]) if args else "") or {}
    if browser:
        name, desc = BROWSERS_KNOWN[browser]
        return _result("app:" + (comm or browser), name, BROWSERS if desc == "Web browser." else NATIVE,
                       desc, meta.get("icon", ""), detail=unit)

    if unit.endswith(".service"):
        prog = comm or G.base(exe)
        info = COMMON.get(prog) or COMMON.get(G.base(exe))
        baseunit = unit[:-8]
        # one service can contain several programs; keep programs distinct
        key = "service:" + re.sub(r"@.*$", "", unit) + ":" + prog
        desc = info[1] if info else (
            f"Background service running for your user ({unit})." if unit_kind == "user" else
            f"Background service running for the whole computer ({unit}).")
        name = info[0] if info else (meta.get("name") or f"{baseunit} ({prog})")
        return _result(key, name, SERVICES, desc, meta.get("icon", ""), detail=unit)

    prog = comm or G.base(exe)
    if not prog:
        return _result("app:(unknown program)", "(unknown program)", UNKNOWN_CAT,
                       "The program could not be identified; it may have closed already.")
    info = COMMON.get(prog) or COMMON.get(G.base(exe))
    name = meta.get("name") or (info[0] if info else prog)
    desc = meta.get("description") or (info[1] if info else "Program installed directly on Linux.")
    return _result("app:" + prog, name, NATIVE, desc, meta.get("icon", ""), detail=unit)


def unknown():
    return _result("app:(unknown program)", "(unknown program)", UNKNOWN_CAT,
                   "The program could not be identified; it may have closed already.")


# Extra environment fields needed to recognise Snap apps.
G.ENV_KEYS.update({"SNAP_NAME"})


def read_process(catalog, pid, proc="/proc"):
    p = catalog.process(pid, proc)
    cg = p.get("cgroup", "")
    if re.search(r"libpod|docker|crio|containerd|kubepods|[0-9a-f]{64}", cg):
        p["container"] = container_info(Path(proc) / str(pid))
    return p
