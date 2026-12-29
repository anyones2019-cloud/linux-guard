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
LAUNCHERS = "Game launchers"
COMPANIONS = "Game companions & tools"
COMPAT = "Steam compatibility tools"
VR_TOOLS = "VR tools"
CLOUD = "Cloud storage"
FLATPAK = "Flatpak apps"
SNAP = "Snap apps"
APPIMAGE = "AppImages"
BROWSERS = "Browsers"
NATIVE = "Native apps"
SERVICES = "Background services"
CONTAINERS = "Containers"
WINE = "Wine/Proton programs"
UNKNOWN_CAT = "Unknown programs"
CATEGORIES = [UPDATES, LAUNCHERS, GAMES, COMPANIONS, COMPAT, VR_TOOLS, CLOUD, FLATPAK, SNAP, APPIMAGE, BROWSERS, NATIVE, SERVICES, CONTAINERS, WINE, UNKNOWN_CAT]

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
    "konqueror": ("Konqueror", "Web browser."),
    "falkon": ("Falkon", "Web browser."),
    "brave-browser": ("Brave", "Web browser."),
    "vivaldi": ("Vivaldi", "Web browser."),
    "vivaldi-stable": ("Vivaldi", "Web browser."),
    "microsoft-edge": ("Microsoft Edge", "Web browser."),
    "edge": ("Microsoft Edge", "Web browser."),
    "google-chrome-stable": ("Google Chrome", "Web browser."),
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
    UPDATES: "system-software-update", LAUNCHERS: "applications-games", GAMES: "applications-games",
    COMPANIONS: "applications-utilities", COMPAT: "applications-utilities", VR_TOOLS: "applications-utilities", CLOUD: "folder-cloud", FLATPAK: "flatpak-discover",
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


def own_program(*values):
    for v in values:
        if not v:
            continue
        s = str(v).strip().lower()
        if s.startswith(("flatpak:", "wine:", "steam:")):
            continue
        rest = s.split(":", 1)[1] if s.startswith(("app:", "service:", "core:", "update:", "desktop:", "snap:", "appimage:")) else s
        parts = [s] if not s.startswith("service:") else [s, s.split(":")[-1]]
        parts.append(rest)
        for p in parts:
            b = p.rsplit("/", 1)[-1]
            if b in ("linux-guard", "linux guard", "linuxguard", "linux-guard.py", "linux-guard.desktop",
                     "freshclam", "clamav signature updates", "outbound_helper.py", "outbound_helper",
                     "linux-guard-outbound", "linux-guard-outbound-control.service", "linux-guard-outbound.service"):
                return True
            if b.startswith(("linux_guard-", "linux-guard-")) and (b.endswith(".appimage") or "test" in b
                                                                    or b.endswith(".sh")):
                if b.startswith("lg-test-game"):
                    continue
                return True
    return False


def own_process(p):
    """Recognise Linux Guard itself and the programs it uses for signature updates."""
    exe = G.base(p.get("exe") or "")
    comm = p.get("comm") or ""
    args = [str(x) for x in (p.get("args") or [])]
    appimage = G.base((p.get("env") or {}).get("APPIMAGE", ""))
    names = [exe, comm, G.base(args[0]) if args else ""]
    # Programs opened from Linux Guard inherit APPIMAGE. Only the AppImage runtime itself counts.
    if appimage and args and G.base(args[0]) == appimage:
        names.append(appimage)
    for n in names:
        low = n.lower().removesuffix(" (deleted)")
        if low in ("linux-guard", "freshclam", "linuxguard", "linux-guard.py"):
            return True
        if low.endswith(".appimage") and re.match(r"^linux[-_]guard[-_.]", low):
            return True
    if "/usr/share/linux-guard/" in exe or "/usr/local/libexec/linux-guard-outbound/" in exe:
        return True
    if re.match(r"^(python[0-9.]*|pypy[0-9.]*|bash|sh|dash)$", exe.lower() or (G.base(args[0]).lower() if args else "")):
        rest = args[1:5]
        for i, arg in enumerate(rest):
            b = G.base(arg).lower()
            if arg == "-m" and i + 1 < len(rest):
                mod = rest[i + 1]
                return mod == "linuxguard" or mod.startswith("linuxguard.")
            if b in ("linux-guard", "linux-guard.py", "outbound_helper.py", "test-outbound-run.sh", "test-outbound-run.py"):
                return True
            if re.search(r"/(?:linuxguard)/(?:__main__|cli)\.py$", arg):
                return True
            if arg == "-c" and i + 1 < len(rest):
                code = rest[i + 1]
                return bool(re.search(r"(?:^|[;\s])(?:from|import)\s+linuxguard(?:[.\s;,]|$)", code))
            if not arg.startswith("-"):
                break
    return False


def default_mode(app_id, name="", process=""):
    if own_program(app_id) or (not app_id and own_program(name, process)):
        return "granted"
    return "granted" if is_core_or_update(app_id) else "watch"


class AppIndex:
    """Desktop, Flatpak and Snap metadata. Built once per catalogue."""

    def __init__(self, home=None, system=True, data=None):
        self.home = Path(home or os.environ.get("HOME") or Path.home())
        self.by_id, self.by_exe = {}, {}
        self.snaps = {}
        self.system = system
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
                cats = de.get("Categories", "").split(";")
                if "WebBrowser" in cats:
                    meta["type"] = "Web browser"
                elif "Email" in cats:
                    meta["type"] = "Email app"
                fp = p.stem if ("/flatpak/exports/" in str(d) or "/flatpak/" in str(d)) else ""
                summary = self._appstream(fp) if fp else self._system_summary(p.stem)
                if summary:
                    meta["summary"] = summary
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

    @staticmethod
    def _read_summary(folder):
        import xml.etree.ElementTree as ET
        for p in G.ls(folder):
            if p.suffix != ".xml":
                continue
            text = G.read_text(p, 512 * 1024)
            if not text or "<!ENTITY" in text:
                continue
            try:
                root = ET.fromstring(text)
            except ET.ParseError:
                continue
            for child in root:
                lang = child.get("{http://www.w3.org/XML/1998/namespace}lang")
                if child.tag in ("summary", "{http://www.freedesktop.org/appstream/1.0}summary") and not lang:
                    value = " ".join("".join(child.itertext()).split())
                    if value:
                        return G.clean(value)
        return ""

    def _appstream(self, fid):
        if not fid or "/" in fid or fid in (".", ".."):
            return ""
        roots = [self.home / ".local/share/flatpak"]
        if getattr(self, "system", True):
            roots.append(Path("/var/lib/flatpak"))
        for root in roots:
            current = root / "app" / fid / "current/active"
            for sub in ("files/share/metainfo", "files/share/appdata", "export/share/metainfo"):
                value = self._read_summary(current / sub)
                if value:
                    return value
        return ""

    def _system_summary(self, name):
        # Native apps: look only for metadata named after this desktop entry.
        if not getattr(self, "system", False) or not name or "/" in name:
            return ""
        import xml.etree.ElementTree as ET
        for root in (self.home / ".local/share/metainfo", Path("/usr/local/share/metainfo"),
                     Path("/usr/share/metainfo"), Path("/usr/share/appdata")):
            for suffix in (".metainfo.xml", ".appdata.xml"):
                p = root / (name + suffix)
                if not p.is_file():
                    continue
                text = G.read_text(p, 512 * 1024)
                if not text or "<!ENTITY" in text:
                    continue
                try:
                    doc = ET.fromstring(text)
                except ET.ParseError:
                    continue
                for child in doc:
                    if child.tag == "summary" and not child.get("{http://www.w3.org/XML/1998/namespace}lang"):
                        value = " ".join("".join(child.itertext()).split())
                        if value:
                            return G.clean(value)
        return ""

    def find(self, *keys):
        for k in keys:
            if k and k in self.by_id:
                return self.by_id[k]
            if k and k in self.by_exe:
                return self.by_exe[k]
        return None

    def export(self):
        return {"by_id": self.by_id, "by_exe": self.by_exe}


# Well-known apps: short descriptions that are easier to understand than many desktop-file comments.
BUILTIN_APPS = {
    "com.brave.Browser": ("Web browser", "Web browser."),
    "org.mozilla.firefox": ("Web browser", "Web browser."),
    "com.google.Chrome": ("Web browser", "Web browser."),
    "org.chromium.Chromium": ("Web browser", "Web browser."),
    "io.gitlab.librewolf-community": ("Web browser", "Web browser."),
    "com.microsoft.Edge": ("Web browser", "Web browser."),
    "com.vivaldi.Vivaldi": ("Web browser", "Web browser."),
    "com.opera.Opera": ("Web browser", "Web browser."),
    "one.ablaze.floorp": ("Web browser", "Web browser."),
    "app.zen_browser.zen": ("Web browser", "Web browser."),
    "org.gnome.Epiphany": ("Web browser", "Web browser."),
    "org.kde.falkon": ("Web browser", "Web browser."),
    "org.kde.konqueror": ("Web browser", "Web browser."),
    "org.mozilla.Thunderbird": ("Email app", "Email program."),
    "org.mozilla.thunderbird": ("Email app", "Email program."),
    "com.discordapp.Discord": ("Chat app", "Chat and voice program."),
    "org.telegram.desktop": ("Chat app", "Messaging program."),
    "org.signal.Signal": ("Chat app", "Messaging program."),
    "com.slack.Slack": ("Chat app", "Chat program for teams."),
    "com.spotify.Client": ("Music app", "Plays music."),
    "org.videolan.VLC": ("Media player", "Plays videos and music."),
    "org.qbittorrent.qBittorrent": ("Download app", "Downloads and shares torrent files."),
    "com.transmissionbt.Transmission": ("Download app", "Downloads and shares torrent files."),
    "org.kde.dolphin": ("File manager", "Browses and manages files and folders."),
    "brave": ("Web browser", "Web browser."),
    "brave-browser": ("Web browser", "Web browser."),
}


def builtin_app(key="", name=""):
    key = str(key or "")
    prefix, _, rest = key.partition(":")
    if prefix in ("flatpak", "app", "snap"):
        if rest in BUILTIN_APPS:
            return BUILTIN_APPS[rest]
        if prefix != "flatpak" and rest.lower() in BROWSERS_KNOWN:
            desc = BROWSERS_KNOWN[rest.lower()][1]
            return ("Web browser" if desc == "Web browser." else "Email app", desc)
    return None


def refresh_app_description(r, apps=None):
    """Use current metadata for programs remembered from before the last update."""
    key = str(r.get("id") or "")
    if r.get("category") not in (FLATPAK, SNAP, NATIVE, APPIMAGE):
        return r
    known = builtin_app(key)
    meta = None
    if apps is not None:
        prefix, _, rest = key.partition(":")
        if prefix == "flatpak":
            meta = apps.find(rest)
            if not meta:
                summary = apps._appstream(rest)
                meta = {"summary": summary} if summary else None
        elif prefix == "snap":
            meta = apps.find(key)
        elif prefix == "app":
            meta = apps.find(rest)
    meta = meta or {}
    native = COMMON.get(key.partition(":")[2]) if key.startswith("app:") else None
    desc = ((known[1] if known else "") or (native[1] if native else "") or meta.get("summary"))
    if not desc and apps is not None and meta.get("description"):
        desc = meta["description"]
    if not desc and key.startswith("flatpak:") and key[8:] in FLATPAK_DESC:
        desc = FLATPAK_DESC[key[8:]][1]
    if desc:
        r["description"] = desc
    if meta.get("type"):
        r["app_type"] = meta["type"]
    return r


def packaging(key):
    key = str(key or "")
    return "Flatpak" if key.startswith("flatpak:") else "Snap" if key.startswith("snap:") else \
        "AppImage" if key.startswith("appimage:") else ""


def display_category(r):
    """Plain-English type shown beside a program, keeping its installation format."""
    key = str(r.get("id") or "")
    cat = str(r.get("category") or "")
    pack = packaging(key)
    if not pack:
        return ""
    known = builtin_app(key)
    kind = known[0] if known else str(r.get("app_type") or "")
    if cat in (FLATPAK, SNAP, APPIMAGE):
        if not kind and cat == FLATPAK and r.get("description") in ("Web browser", "Web browser."):
            kind = "Web browser"
        if kind:
            return f"{kind} ({pack})"
        return f"Application ({pack})"
    if cat in (GAMES, LAUNCHERS, COMPANIONS, COMPAT, VR_TOOLS, CLOUD) or proton_ag_info(key):
        p = proton_ag_info(key)
        if p:
            label = "VPN" if p["name"] == "Proton VPN" else "Email app"
        else:
            label = {"companion": "Game companion", "tool": "Steam compatibility tool",
                     "launcher": "Game launcher", "game": "Game", "vr-tool": "VR tools"}.get(r.get("kind"), cat)
        return f"{label} ({pack})"
    return ""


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


def game_category(g):
    kind = g.get("kind")
    if kind == "launcher":
        return LAUNCHERS
    if kind == "companion":
        return COMPANIONS
    if kind == "tool":
        return COMPAT
    if kind == "vr-tool":
        return VR_TOOLS
    return GAMES


def _classify_process(p, catalog, apps=None):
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
        desc = G.game_description(g)
        return _result(g["id"], g["name"], game_category(g), desc, meta.get("icon", ""),
                       detail=fp or unit, launcher=g.get("launcher", ""),
                       launcher_name=(catalog.games.get(g.get("launcher", "")) or {}).get("name", ""),
                       companion_for=g.get("companion_for", ""), store=G.clean(g.get("store") or ""),
                       source=G.clean(g.get("source") or "") if g.get("source") != g.get("store") else "",
                       kind=kind or "game")

    if fp:
        meta = apps.find(fp) or {}
        if not meta and hasattr(apps, "_appstream"):
            summary = apps._appstream(fp)
            if summary:
                meta = {"summary": summary}
        known = FLATPAK_DESC.get(fp)
        name = (g or {}).get("name") or meta.get("name") or fp
        if name == fp:
            name = meta.get("name") or (known[0] if known else fp)
        builtin = builtin_app("flatpak:" + fp)
        desc = ((builtin[1] if builtin else "") or meta.get("summary") or (known[1] if known else "") or
                meta.get("description") or "App installed as a Flatpak, in its own sandbox.")
        extra = {"app_type": meta["type"]} if meta.get("type") else {}
        return _result("flatpak:" + fp, name, FLATPAK, desc, meta.get("icon", ""), detail=fp, **extra)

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
        builtin = builtin_app("snap:" + snap) or next(
            (BUILTIN_APPS[k] for k in BUILTIN_APPS
             if "." in k and k.rsplit(".", 1)[-1].lower() == snap.lower()), None)
        return _result("snap:" + snap, meta.get("name") or snap, SNAP,
                       (builtin[1] if builtin else "") or meta.get("summary") or meta.get("description") or
                       "App installed as a Snap package.", meta.get("icon", ""), detail=snap,
                       **({"app_type": meta["type"]} if meta.get("type") else {}))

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
    desc = ((info[1] if info else "") or meta.get("summary") or meta.get("description") or
            "Program installed directly on Linux.")
    return _result("app:" + prog, name, NATIVE, desc, meta.get("icon", ""), detail=unit)


PROTON_AG = {
    "vpn": ("Proton VPN", "VPN app from Proton AG. Sends your internet traffic through Proton's private network.",
            "VPN, Proton AG"),
    "mail": ("Proton Mail", "Email app from Proton AG for sending and reading Proton Mail.", "Email, Proton AG"),
    "bridge": ("Proton Bridge", "Email app from Proton AG. Connects desktop email programs such as Thunderbird to Proton Mail.",
               "Email, Proton AG"),
}
_PROTON_PATTERNS = [
    ("vpn", re.compile(r"(?:com\.protonvpn\.www|me\.proton\.vpn|proton\.vpn(?:\..*)?|ch\.protonvpn\..*|"
                       r"proton[ _.-]?vpn(?:[ _.-]?(?:app|gui|cli|gtk|daemon|service|nm|pkla))*)"
                       r"(?:[-_. ].*(?:appimage))?(?:\.appimage|\.exe|\.py|\.desktop)?", re.I)),
    ("bridge", re.compile(r"(?:ch\.protonmail\.protonmail-bridge|proton[ _.-]?mail[ _.-]?brid(?:ge?)?|"
                          r"proton[ _.-]?bridge)(?:[-_. ].*appimage)?(?:\.appimage|\.exe|\.desktop)?", re.I)),
    ("mail", re.compile(r"(?:com\.protonmail\..*|me\.proton\.mail|ch\.proton\.mail|ch\.protonmail\.protonmail|"
                        r"proton[ _.-]?mail(?:[ _.-]?(?:desktop|app|gui))?)"
                        r"(?:[-_. ].*appimage)?(?:\.appimage|\.exe|\.desktop)?", re.I)),
]


def proton_ag_info(*values):
    for v in values:
        if not v:
            continue
        v = str(v).strip()
        for prefix in ("flatpak:", "snap:", "app:", "desktop:"):
            if v.startswith(prefix):
                v = v[len(prefix):]
        if v.startswith("service:"):
            parts = v.split(":")
            hit = proton_ag_info(*[x.removesuffix(".service") for x in parts[1:]])
            if hit:
                return hit
            continue
        low = v.lower()
        if "/protonmail/bridge/" in low and G.base(low) in ("bridge", "proton-bridge", "protonmail-bridge"):
            k = "bridge"
        else:
            k = None
        if not k:
            b = G.base(v)
            for key, pattern in _PROTON_PATTERNS:
                if pattern.fullmatch(b):
                    k = key
                    break
        if k:
            name, desc, label = PROTON_AG[k]
            return {"name": name, "description": desc, "label": label}


def apply_proton_ag(info):
    if not info or info.get("category") in (UPDATES, GAMES, LAUNCHERS, COMPANIONS, COMPAT, VR_TOOLS):
        return info
    key = str(info.get("id") or "")
    hit = proton_ag_info(key, info.get("name"))
    if hit:
        info.update(name=hit["name"], description=hit["description"])
    return info


def classify_process(p, catalog, apps=None):
    if own_process(p):
        fresh = G.base(p.get("exe") or "") == "freshclam" or p.get("comm") == "freshclam"
        if fresh:
            return _result("app:freshclam", "ClamAV signature updates", SERVICES,
                           "Linux Guard's virus signature updates. Always allowed.", mode="granted")
        return _result("app:linux-guard", "Linux Guard", NATIVE,
                       "Linux Guard itself and its updates. Always allowed.", mode="granted")
    info = _classify_labelled_process(p, catalog, apps)
    if _cloud_candidate(info):
        hit = cloud_process(p)
        if hit:
            info.update(hit)
            info["icon"] = info.get("icon") if info.get("icon") and info.get("icon") not in CAT_ICON.values() \
                else CAT_ICON[CLOUD]
            return info
        return apply_cloud(info)
    return info


def _classify_labelled_process(p, catalog, apps=None):
    info = _classify_process(p, catalog, apps)
    if info.get("category") in (UPDATES, GAMES, LAUNCHERS, COMPANIONS, COMPAT, VR_TOOLS):
        return info
    args = p.get("args") or []
    exe = p.get("exe") or ""
    values = [p.get("flatpak") or "", (p.get("env") or {}).get("APPIMAGE", ""), exe, p.get("comm") or ""]
    if args:
        values.append(args[0])
    if re.match(r"^python[0-9.]*$", G.base(exe).lower()) and len(args) > 1:
        if args[1] == "-m" and len(args) > 2:
            values.append(args[2])
        elif not args[1].startswith("-"):
            values.append(args[1])
    hit = proton_ag_info(*values)
    if hit:
        info.update(name=hit["name"], description=hit["description"])
        return info
    return apply_proton_ag(info)


# (names, friendly name, description). These change the label only; saved per-program choices keep their ids.
CLOUD_APPS = [
    (("megasync", "megasync.bin", "nz.mega.megasync", "mega cloud storage"),
     "MEGA cloud storage", "Syncs your files with MEGA (mega.io) cloud storage."),
    (("dropbox", "com.dropbox.client"),
     "Dropbox", "Syncs your files with Dropbox cloud storage."),
    (("nextcloud", "nextcloudcmd", "com.nextcloud.desktopclient.nextcloud", "nextcloud desktop"),
     "Nextcloud", "Syncs your files with your Nextcloud cloud storage."),
    (("owncloud", "owncloudcmd", "org.owncloud.owncloud", "owncloud desktop", "org.owncloud.owncloudv2"),
     "ownCloud", "Syncs your files with your ownCloud cloud storage."),
    (("insync", "com.insynchq.insync", "insync-headless"),
     "Insync", "Syncs your files with cloud storage such as Google Drive, OneDrive and Dropbox."),
    (("google drive", "google drive (cloud storage)", "google-drive", "googledrive", "drivefs",
      "kio_gdrive", "kio-gdrive", "gdrive"),
     "Google Drive (cloud storage)", "Opens and syncs your files with Google Drive cloud storage."),
    (("gvfsd-google",),
     "Google Drive (cloud storage)", "Opens Google Drive files in the file manager through GNOME Online Accounts."),
    (("onedriver", "org.onedriver.onedriver", "com.jstaf.onedriver"),
     "OneDrive (cloud storage)", "OneDriver opens your Microsoft OneDrive cloud storage as a folder on this computer."),
    (("onedrive", "onedrive-abraunegg", "abraunegg-onedrive", "io.github.abraunegg.onedrive",
      "microsoft onedrive", "onedrive (cloud storage)", "gvfsd-onedrive"),
     "OneDrive (cloud storage)", "Syncs your files with Microsoft OneDrive cloud storage."),
    (("pcloud", "pcloudcc", "pcloud drive", "pclouddrive", "pcloud-drive", "com.pcloud.pcloud",
      "com.pcloud.pclouddrive", "ch.pcloud.pcloud"),
     "pCloud", "Syncs and opens your files in pCloud cloud storage."),
    (("proton drive", "proton-drive", "protondrive", "proton_drive", "me.proton.drive", "me.proton.drive.app"),
     "Proton Drive", "Syncs your files with Proton Drive, the cloud storage service from Proton AG."),
    (("syncthing", "syncthing-gtk", "syncthingtray", "syncthingtk", "me.syncthing.syncthingtray",
      "me.kozec.syncthingtk", "com.github.syncthing.syncthing"),
     "Syncthing (peer-to-peer sync)", "Peer-to-peer sync: keeps files in sync directly between your own computers and other devices."),
    (("rclone", "rclone-browser", "org.rclone.rclone"),
     "rclone", "Copies and syncs files with cloud storage services that you choose."),
]
_CLOUD_BY_NAME = {n: (name, desc) for names, name, desc in CLOUD_APPS for n in names}


def cloud_info(*values):
    for v in values:
        if not v:
            continue
        v = str(v).strip()
        for prefix in ("flatpak:", "snap:", "app:"):
            if v.startswith(prefix):
                v = v[len(prefix):]
        if v.startswith("service:"):
            hit = cloud_info(*[re.split(r"[@.]", x)[0] if "." in x or "@" in x else x
                               for x in v.split(":")[1:]])
            if hit:
                return hit
            continue
        b = G.base(v).lower()
        if b.endswith(" (deleted)"):
            b = b[:-10]
        if b.endswith(".py") and b[:-3] in _CLOUD_BY_NAME:
            b = b[:-3]
        if b.endswith(".appimage"):
            stem = b[:-len(".appimage")]
            if stem in _CLOUD_BY_NAME:
                b = stem
            else:
                m = re.match(r"^(megasync|dropbox|nextcloud|owncloud|insync|onedriver|onedrive|pcloud(?:drive)?|"
                             r"proton[-_ ]?drive|syncthingtray|syncthing|rclone)[-_ .].+$", stem)
                if m:
                    b = m.group(1)
        if b in _CLOUD_BY_NAME:
            name, desc = _CLOUD_BY_NAME[b]
            return {"name": name, "description": desc, "category": CLOUD}
    return None


def _cloud_candidate(info, category_key="category"):
    return info and info.get(category_key) not in (UPDATES, GAMES, LAUNCHERS, COMPANIONS, COMPAT, VR_TOOLS)


RCLONE_TYPES = {
    "drive": "Google Drive", "onedrive": "OneDrive", "dropbox": "Dropbox", "mega": "MEGA",
    "pcloud": "pCloud", "protondrive": "Proton Drive", "webdav": "WebDAV", "s3": "S3",
    "sftp": "SFTP", "box": "Box", "google cloud storage": "Google Cloud Storage",
    "googlephotos": "Google Photos", "b2": "Backblaze B2", "yandex": "Yandex Disk",
    "jottacloud": "Jottacloud", "koofr": "Koofr", "iclouddrive": "iCloud Drive", "ftp": "FTP",
    "smb": "SMB", "http": "HTTP", "crypt": "encrypted storage", "local": "local storage",
}


def rclone_cloud(args):
    """Use only the command line; do not read rclone's configuration, which can contain sign-in tokens."""
    types = []
    def add(t):
        t = t.lower()
        if t in RCLONE_TYPES and t not in types:
            types.append(t)
    remotes = []
    for i, raw in enumerate(args[1:], 1):
        a = str(raw)
        if a in ("--config", "--log-file", "--cache-dir"):
            continue
        if i > 1 and str(args[i - 1]) in ("--config", "--log-file", "--cache-dir"):
            continue
        if a.startswith("--"):
            m = re.match(r"^--(drive|onedrive|dropbox|mega|pcloud|protondrive|webdav|s3|sftp|box)-[a-z0-9-]+(?:=|$)", a)
            if m:
                add(m.group(1))
            continue
        if a.startswith("/") or a.startswith("-") or "://" in a:
            continue
        m = re.match(r"^:([a-z0-9]+)(?:[,:])", a)
        if m:
            add(m.group(1))
            continue
        m = re.match(r"^([^/:=,]+)(?:,([^:]*))?:", a)
        if m:
            remotes.append(m.group(1))
            if m.group(2):
                t = re.search(r"(?:^|,)type=([a-z0-9]+)(?:,|$)", m.group(2))
                if t:
                    add(t.group(1))
    if len(types) == 1:
        t = types[0]
        label = RCLONE_TYPES[t]
        if t == "drive":
            name = "Google Drive (cloud storage)"
        elif t == "onedrive":
            name = "OneDrive (cloud storage)"
        else:
            name = f"rclone - {label}"
        action = "Mounts" if any(str(a) in ("mount", "cmount", "nfsmount") for a in args[1:]) else "Copies or syncs"
        desc = f"{action} files with {label} using rclone (remote type: {t})."
        return {"name": name, "description": desc, "category": CLOUD}
    if len(types) > 1:
        names = ", ".join(RCLONE_TYPES[t] for t in types)
        return {"name": "rclone", "description": f"Copies and syncs files with cloud storage using rclone. Remote types: {names}.",
                "category": CLOUD}
    if remotes:
        remote = remotes[0]
        n = re.sub(r"[^a-z0-9]", "", remote.lower())
        hint = {"gdrive": "drive", "googledrive": "drive", "google": "drive", "onedrive": "onedrive",
                "dropbox": "dropbox", "mega": "mega", "pcloud": "pcloud", "protondrive": "protondrive"}.get(n)
        if hint:
            label = RCLONE_TYPES[hint]
            name = {"drive": "Google Drive (cloud storage)", "onedrive": "OneDrive (cloud storage)"}.get(
                hint, f"rclone - {label}")
            return {"name": name,
                    "description": G.clean(f"rclone uses the remote named '{remote}', which suggests {label}. "
                                           "The command does not show the remote's actual type."),
                    "category": CLOUD}
        return {"name": "rclone",
                "description": G.clean(f"Copies and syncs files with cloud storage using the rclone remote '{remote}'. "
                                       "The command does not show the remote's type."),
                "category": CLOUD}
    return None


def kde_cloud(p):
    exe = p.get("exe") or ""
    args = [str(a) for a in (p.get("args") or [])]
    names = {G.base(x).lower() for x in (exe, p.get("comm") or "", args[0] if args else "") if x}
    workers = {"kioworker", "kioslave5", "kioslave", "kioslave4"}
    hosts = {"kiod", "kiod5", "kiod6", "dolphin"}
    protocol = ""
    if names & workers:
        # KIO starts: kioworker /path/to/kio_gdrive.so gdrive ...
        for a in args[1:3]:
            b = G.base(a).lower()
            if re.fullmatch(r"kio_gdrive(?:\.so(?:\.\d+)*)?", b) or b == "gdrive":
                protocol = "gdrive"
            elif re.fullmatch(r"kio_onedrive(?:\.so(?:\.\d+)*)?", b) or b == "onedrive":
                protocol = "onedrive"
    elif names & hosts:
        if p.get("cloud_library") in ("gdrive", "onedrive"):
            protocol = p["cloud_library"]
        for a in args[1:]:
            if a.startswith("gdrive:"):
                protocol = "gdrive"
            elif a.startswith("onedrive:"):
                protocol = "onedrive"
    if protocol == "gdrive":
        return {"name": "Google Drive (cloud storage)",
                "description": "Opens Google Drive files in KDE's Dolphin and other KDE programs (KDE kio-gdrive).",
                "category": CLOUD}
    if protocol == "onedrive":
        return {"name": "OneDrive (cloud storage)",
                "description": "Opens Microsoft OneDrive files in KDE's Dolphin and other KDE programs.",
                "category": CLOUD}
    return None


def apply_cloud(info):
    if _cloud_candidate(info):
        if info.get("category") == CLOUD:
            return info
        hit = cloud_info(info.get("id"), info.get("name"))
        if hit:
            info.update(hit)
            if not info.get("icon") or info.get("icon") in CAT_ICON.values():
                info["icon"] = CAT_ICON[CLOUD]
    return info


def cloud_process(p):
    kde = kde_cloud(p)
    if kde:
        return kde
    args = p.get("args") or []
    exe = p.get("exe") or ""
    values = [p.get("flatpak") or "", (p.get("env") or {}).get("APPIMAGE", ""), exe, p.get("comm") or ""]
    if args:
        values.append(args[0])
    if re.match(r"^python[0-9.]*$", G.base(exe).lower()) and len(args) > 1:
        if args[1] == "-m" and len(args) > 2:
            values.append(args[2])
        elif not args[1].startswith("-"):
            values.append(args[1])
    hit = cloud_info(*values)
    if hit and hit["name"] == "rclone":
        return rclone_cloud(args) or hit
    return hit


def unknown():
    return _result("app:(unknown program)", "(unknown program)", UNKNOWN_CAT,
                   "The program could not be identified; it may have closed already.")


# Extra environment fields needed to recognise Snap apps.
G.ENV_KEYS.update({"SNAP_NAME"})


def read_process(catalog, pid, proc="/proc"):
    p = catalog.process(pid, proc)
    cg = p.get("cgroup", "")
    if G.base(p.get("exe") or "").lower() in ("kiod", "kiod5", "kiod6", "dolphin"):
        # Some KDE cloud workers run inside the desktop program. Look only for the cloud worker library.
        maps = G.read_text(Path(proc) / str(pid) / "maps", 4 * 1024 * 1024)
        if re.search(r"/kio_gdrive\.so(?:[.\s]|$)", maps):
            p["cloud_library"] = "gdrive"
        elif re.search(r"/kio_onedrive\.so(?:[.\s]|$)", maps):
            p["cloud_library"] = "onedrive"

    if re.search(r"libpod|docker|crio|containerd|kubepods|[0-9a-f]{64}", cg):
        p["container"] = container_info(Path(proc) / str(pid))
    return p
