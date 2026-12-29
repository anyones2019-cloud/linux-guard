# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Find games, launchers and VR tools and map running processes to them.
Only the standard library is used: the root helper runs a copy of this file and of outbound_net.py."""
import configparser, hashlib, json, os, re, shlex, shutil, sqlite3, stat, struct, unicodedata
from pathlib import Path


def clean(s):
    return "".join(ch if ch.isprintable() else "?" for ch in str(s))[:300]


def read_bytes(path, limit=4 * 1024 * 1024):
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except (OSError, ValueError):
        return b""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return b""
        out, n = [], 0
        while n < limit:
            b = os.read(fd, min(65536, limit - n))
            if not b:
                break
            out.append(b)
            n += len(b)
        return b"".join(out)
    except OSError:
        return b""
    finally:
        os.close(fd)


def read_text(path, limit=4 * 1024 * 1024):
    return read_bytes(path, limit).decode("utf-8", "replace")


def read_json(path, default=None):
    try:
        return json.loads(read_text(path))
    except ValueError:
        return default


def D(x):
    return x if isinstance(x, dict) else {}


def L(x):
    return x if isinstance(x, list) else []


def ls(path):
    try:
        return [Path(path) / n for n in sorted(os.listdir(path))]
    except (OSError, ValueError):
        return []


def isdir(p):
    try:
        return Path(p).is_dir()
    except (OSError, ValueError):
        return False


def exists(p):
    try:
        return Path(p).exists()
    except (OSError, ValueError):
        return False


def real(p):
    try:
        return os.path.realpath(str(p))
    except (OSError, ValueError):
        return str(p)


def base(p):
    return str(p).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def inside(p, d):
    return bool(p and d and (p == d or p.startswith(d.rstrip("/") + "/")))


def digest(s):
    return hashlib.sha256(str(s).encode("utf-8", "replace")).hexdigest()[:16]


def ini(path):
    cp = configparser.RawConfigParser(interpolation=None, strict=False)
    cp.optionxform = str
    try:
        cp.read_string(read_text(path))
    except configparser.Error:
        pass
    return cp


# Known launchers: (stable id, friendly name, store, is VR)
KNOWN = {
    "steam": ("launcher:steam", "Steam", "Steam", False),
    "heroic": ("launcher:heroic", "Heroic Games Launcher", "Heroic", False),
    "legendary": ("launcher:legendary", "Legendary", "Epic", False),
    "nile": ("launcher:nile", "Nile", "Amazon", False),
    "lutris": ("launcher:lutris", "Lutris", "Lutris", False),
    "faugus": ("launcher:faugus", "Faugus Launcher", "Faugus", False),
    "minigalaxy": ("launcher:minigalaxy", "Minigalaxy", "GOG", False),
    "bottles": ("launcher:bottles", "Bottles", "Bottles", False),
    "itch": ("launcher:itch", "itch.io", "itch.io", False),
    "rsi": ("launcher:rsi", "RSI Launcher", "RSI", False),
    "ea": ("launcher:ea", "EA app", "EA", False),
    "gog": ("launcher:gog-galaxy", "GOG Galaxy", "GOG", False),
    "epic": ("launcher:epic", "Epic Games Launcher", "Epic", False),
    "amazon": ("launcher:amazon", "Amazon Games", "Amazon", False),
    "ubisoft": ("launcher:ubisoft", "Ubisoft Connect", "Ubisoft", False),
    "battlenet": ("launcher:battlenet", "Battle.net", "Battle.net", False),
    "steamvr": ("vr:steamvr", "SteamVR", "VR", True),
    "monado": ("vr:monado", "Monado", "VR", True),
    "wayvr": ("vr:wayvr", "WayVR", "VR", True),
    "alvr": ("vr:alvr", "ALVR", "VR", True),
    "wivrn": ("vr:wivrn", "WiVRn", "VR", True),
    "vorpx": ("vr:vorpx", "vorpX", "VR", True),
    "pimax": ("vr:pimax", "Pimax service", "VR", True),
}
BY_ID = {v[0]: v for v in KNOWN.values()}
PROC_KNOWN = {}
for _k, _names in {
    "steam": "steam steamwebhelper",
    "heroic": "heroic gogdl",
    "legendary": "legendary",
    "nile": "nile",
    "lutris": "lutris",
    "faugus": "faugus-launcher faugus faugus-run",
    "minigalaxy": "minigalaxy",
    "bottles": "bottles",
    "itch": "itch itch.exe",
    "rsi": "RSI Launcher.exe|RSI-Launcher.exe|RSI Launcher",
    "ea": "EADesktop.exe EABackgroundService.exe EALauncher.exe EAConnect_microsoft.exe EALocalHostSvc.exe "
          "Origin.exe OriginService.exe OriginWebHelpersService.exe Link2EA.exe",
    "gog": "GalaxyClient.exe|GalaxyClient Helper.exe|GalaxyClient Web Helper.exe|GalaxyClientService.exe|"
           "GalaxyCommunication.exe|GalaxyUpdater.exe",
    "epic": "EpicGamesLauncher.exe EpicWebHelper.exe",
    "amazon": "Amazon Games UI.exe|Amazon Games.exe|AGSService.exe",
    "ubisoft": "upc.exe UbisoftConnect.exe UbisoftGameLauncher.exe UbisoftGameLauncher64.exe UplayWebCore.exe "
               "UplayService.exe",
    "battlenet": "Battle.net.exe|Battle.net Launcher.exe",
    "steamvr": "vrserver vrcompositor vrmonitor vrdashboard vrstartup",
    "monado": "monado-service monado monado-gui",
    "wayvr": "wayvr wayvr-dashboard",
    "alvr": "alvr_launcher alvr-launcher alvr_dashboard alvr-dashboard alvr_server",
    "wivrn": "wivrn-server wivrn-dashboard",
    "vorpx": "vorpx.exe vorpxcontrol.exe vorpx_control.exe vorpx64.exe",
    "pimax": "pimaxclient.exe pimaxserver.exe pimaxservice.exe piservice.exe pimax-service pimaxd pimaxplay.exe",
}.items():
    for _n in (_names.split("|") if "|" in _names else _names.split()):
        PROC_KNOWN[_n.lower()] = _k

FLATPAK_KNOWN = {
    "com.valvesoftware.Steam": "steam",
    "com.heroicgameslauncher.hgl": "heroic",
    "net.lutris.Lutris": "lutris",
    "io.github.Faugus.faugus-launcher": "faugus",
    "com.usebottles.bottles": "bottles",
    "io.github.sharkwouter.Minigalaxy": "minigalaxy",
    "org.freedesktop.Monado": "monado",
    "io.github.galister.wivrn": "wivrn",
}

WINE_SYSTEM = {
    "services.exe", "winedevice.exe", "plugplay.exe", "svchost.exe", "explorer.exe", "rpcss.exe",
    "conhost.exe", "tabtip.exe", "wineboot.exe", "winedbg.exe", "msiexec.exe", "rundll32.exe",
    "regsvr32.exe", "winemenubuilder.exe", "start.exe", "cmd.exe", "wineconsole.exe", "ctfmon.exe",
}
SKIP_EXE = re.compile(r"^(unins\d*|uninstall.*|setup.*|install.*|vc_?redist.*|dxsetup.*|directx.*|"
                      r".*crash.*|dotnet.*|physx.*|oalinst.*)$", re.I)



HELPER_NAME = re.compile(
    r"^(?:"
    r"easy[ _-]?anti[ _-]?cheat.*|eac[ _-].*|start_protected_game|"
    r"battl[ _-]?eye.*|beservice.*|be[ _-]?launcher|"
    r"vc[ _-]?redist.*|vcredist.*|vcrun.*|(?:microsoft[ _-]?)?visual[ _-]?c(?:\+\+|pp).*|"
    r"direct[ _-]?x.*|dx[ _-]?setup.*|dxwebsetup.*|"
    r"power[ _-]?shell.*|pwsh(?:[-_. ].*)?|\.?net(?:[ _-]?(?:framework|runtime|desktop|core|\d).*)?|"
    r"dotnet.*|ndp\d.*|(?:microsoft[ _-]?)?\.net.*|microsoft[ _-]?(?:dotnet|windows desktop runtime).*|"
    r"unins\d*.*|uninstall.*|uninst.*|"
    r".*crash[ _-]?(?:report(?:er)?|handler|sender|dump|reporter).*|.*crashpad.*|crashreport.*|"
    r"unity[ _-]?crash.*|bs[ _-]?crash.*|"
    r"(?:nvidia[ _-]?)?physx.*|oalinst.*|openal.*|xna[ _-]?framework.*|"
    r"(?:microsoft[ _-]?)?(?:edge[ _-]?)?webview2.*|"
    r"_?common[ _-]?redist|redistributables?|"
    r"wine[ _-]?(?:mono|gecko)|windows[ _-]?(?:mono)|"
    r"epic[ _-]?online[ _-]?services|eos[ _-]?(?:overlay|bootstrapper|sdk).*|"
    r"7[ _-]?zip.*|winrar.*|notepad\+\+.*|"
    r"qtwebengineprocess|cef[ _-]?sharp.*|"
    r"monado[ _-]?build"
    r")$", re.I)


def is_helper(name):
    """Known runtime, installer, anti-cheat or crash-reporting program, not a game."""
    if not name:
        return False
    n = base(str(name)).strip()
    n = re.sub(r"\.(exe|msi|appimage|sh)$", "", n, flags=re.I)
    if n.lower() in ("monado-build", "monado build"):
        return False
    return bool(HELPER_NAME.fullmatch(n))


def desktop_id(stem):
    text = unicodedata.normalize("NFKD", str(stem)).encode("ascii", "ignore").decode("ascii").lower()
    # Keep executable extensions readable but replace punctuation with dashes.
    slug = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    return "desktop:" + (slug or digest(str(stem)))


def normal_name(name):
    text = unicodedata.normalize("NFKD", str(name or "")).casefold()
    text = re.sub(r"\.(exe|appimage)$", "", text.strip())
    text = re.sub(r"\s*\((?:flatpak|native|linux|steam)\)\s*$", "", text)
    return "".join(ch for ch in text if ch.isalnum())


COMPANION_TOOLS = [
    (re.compile(r"gameglass", re.I), "GameGlass Hub", "companion", "GameGlass", "rsi:starcitizen",
     "GameGlass Hub: touch-screen cockpit controls and overlays for games such as Star Citizen."),
    (re.compile(r"sc[ _.-]?cockpit", re.I), "SC Cockpit Suite", "companion", "SC Cockpit", "rsi:starcitizen",
     "SC Cockpit Suite: cockpit controls and companion tools for Star Citizen."),
    (re.compile(r"lug[ _.-]?helper|linux[ _.-]?users[ _.-]?group[ _.-]?helper", re.I),
     "LUG Helper", "companion", "LUG", "rsi:starcitizen",
     "LUG Helper: helps install and maintain Star Citizen on Linux."),
    (re.compile(r"proton[ _.-]?plus", re.I), "ProtonPlus", "tool", "", "",
     "ProtonPlus: downloads Proton/Wine versions for running Windows games (Valve's Proton, not Proton VPN or Proton Mail)."),
    (re.compile(r"proton[ _.-]?up|pupgui2", re.I), "ProtonUp-Qt", "tool", "", "",
     "ProtonUp-Qt: downloads Proton/Wine versions for running Windows games (Valve's Proton, not Proton VPN or Proton Mail)."),
]


def companion_info(*values):
    for v in values:
        if not v:
            continue
        for pattern, name, kind, store, game, desc in COMPANION_TOOLS:
            if pattern.search(str(v)):
                return {"name": name, "kind": kind, "store": store, "companion_for": game, "description": desc}
    return None


def mark_companion(g, *extra):
    if not g or g.get("source") == "Manual":
        return g
    ident = str(g.get("id", ""))
    values = [ident, g.get("name", "")] + list(g.get("flatpaks") or []) + list(extra)
    info = companion_info(*values)
    if info:
        g["kind"] = info["kind"]
        g["name"] = (info["name"] if info["kind"] == "companion" or not g.get("name") or
                     g.get("name") in (g.get("flatpaks") or []) else g["name"])
        if info["store"]:
            g["store"] = info["store"]
        g["companion_for"] = info["companion_for"]
        g["launcher"] = ""
        g["vr"] = False
    return g


def game_description(g):
    kind = g.get("kind")
    if kind in ("companion", "tool"):
        info = companion_info(g.get("id"), g.get("name"), *(g.get("flatpaks") or []))
        if info:
            return info["description"]
        return "Companion program or tool for games."
    l = ", ".join(labels(g))
    if kind == "launcher":
        return f"Game launcher or store program ({l})."
    if kind == "vr":
        return f"Virtual reality program or service ({l})."
    if kind == "vr-tool":
        return f"Script or tool for starting, stopping or setting up virtual reality ({l})."
    if g.get("vr"):
        return f"Virtual reality game ({l})."
    return f"Game ({l})."


def is_script(path):
    if str(path).lower().endswith((".sh", ".bash", ".zsh", ".fish", ".py", ".ksh")):
        return True
    try:
        return bool(path) and Path(path).is_file() and read_bytes(path, 2) == b"#!"
    except OSError:
        return False


def is_wine(n):
    n = base(n).lower()
    return n in ("wine", "wine64", "wine32", "wine-preloader", "wine64-preloader", "wineserver", "proton",
                 "umu-run", "wine64-staging") or n.startswith("wine64-") or n.startswith("wine-")


def is_star_citizen(n):
    return bool(re.fullmatch(r"starcitizen[^/\\]*\.exe", base(n).lower()))


def parse_vdf(text):
    """Valve's text KeyValues format (libraryfolders.vdf, appmanifest_*.acf)."""
    toks = []
    for m in re.finditer(r'//[^\n]*|"((?:\\.|[^"\\])*)"|([{}])|([^\s{}"]+)', text):
        if m.group(0).startswith("//"):
            continue
        if m.group(2):
            toks.append((m.group(2), True))
        else:
            v = m.group(1) if m.group(1) is not None else m.group(3)
            toks.append((v.replace('\\"', '"').replace("\\\\", "\\"), False))
        if len(toks) > 100000:
            break
    root = {}
    stack = [root]
    key = None
    for v, br in toks:
        if br and v == "{":
            child = {}
            if key is not None:
                stack[-1][key] = child
            stack.append(child)
            key = None
            if len(stack) > 40:
                break
        elif br and v == "}":
            if len(stack) > 1:
                stack.pop()
            key = None
        elif key is None:
            key = v.lower()
        else:
            stack[-1][key] = v
            key = None
    return root


def parse_shortcuts(data):
    """Steam's binary shortcuts.vdf (non-Steam games added to Steam)."""
    pos = 0

    def cstr():
        nonlocal pos
        end = data.index(b"\0", pos)
        s = data[pos:end].decode("utf-8", "replace")
        pos = end + 1
        return s

    def obj(depth=0):
        nonlocal pos
        out = {}
        if depth > 10:
            raise ValueError("too deep")
        while pos < len(data):
            t = data[pos]
            pos += 1
            if t == 8:
                return out
            k = cstr().lower()
            if t == 0:
                out[k] = obj(depth + 1)
            elif t == 1:
                out[k] = cstr()
            elif t == 2:
                out[k] = struct.unpack_from("<I", data, pos)[0]
                pos += 4
            else:
                raise ValueError("unknown type")
        return out
    try:
        return [D(v) for v in D(obj().get("shortcuts")).values()]
    except (ValueError, struct.error):
        return []


ENV_KEYS = {"WINEPREFIX", "STEAM_COMPAT_DATA_PATH", "STEAM_COMPAT_INSTALL_PATH", "STEAM_COMPAT_APP_ID",
            "SteamAppId", "SteamGameId", "STEAM_APP_ID", "APPIMAGE", "FLATPAK_ID", "OPENXR_RUNTIME",
            "XR_RUNTIME_JSON"}


def cgroup_of(pdir):
    for ln in read_text(Path(pdir) / "cgroup", 65536).splitlines():
        if ln.startswith("0::"):
            return ln[3:]
    return ""


def entry(key, name, source, kind="game", paths=(), files=(), prefix="", vr=False, launcher="", store=""):
    return {"id": str(key), "name": clean(name), "source": source, "store": store or source, "kind": kind,
            "paths": [str(p) for p in paths if p], "files": [str(p) for p in files if p],
            "prefix": str(prefix or ""), "vr": bool(vr), "launcher": launcher or "", "started_by": ""}


class Catalog:
    def __init__(self, home=None, system=True, manual=(), entries=None):
        self.home = Path(home or os.environ.get("HOME") or Path.home())
        self.system = system
        self.games = {}
        self.aliases = {}
        self.helpers = []
        self.prefixes = []
        self._index = None
        if entries is not None:              # a catalogue sent to the root helper
            for g in entries:
                self.add(mark_companion(dict(g)))
            return
        for g in manual:
            if isinstance(g, dict) and g.get("id") and g.get("name"):
                self.add(dict(g))
        self.roots = [("", self.home / ".config", self.home / ".local/share")]
        for fp in ls(self.home / ".var/app"):
            if isdir(fp):
                self.roots.append((fp.name, fp / "config", fp / "data"))
        self.steam_libs = []
        for fn in (self.steam, self.heroic, self.minigalaxy, self.lutris, self.faugus, self.bottles,
                   self.itch, self.wine, self.standalone, self.flatpak, self.launchers, self.desktop, self.vr):
            try:
                fn()
            except (OSError, ValueError, TypeError, KeyError, AttributeError):
                continue                     # one damaged file must not hide every other game
        self.link()
        for g in list(self.games.values()):
            mark_companion(g)

    # -------------------------------------------------------------- helpers
    def h(self, p):
        return self.home / p

    def ab(self, p):
        if not isinstance(p, (str, Path)) or not p:
            return ""
        s = str(p)
        if s.startswith("~/"):
            s = str(self.home) + s[1:]
        return os.path.normpath(s) if s.startswith("/") else ""

    def scoped(self, *ids):
        return [(c, d) for label, c, d in self.roots if not label or label in ids]

    def add(self, g):
        if g.get("source") != "Manual":
            for o in self.games.values():
                if o.get("source") == "Manual" and set(o.get("files", [])) & set(g.get("files", [])):
                    return o
        broad = {"/", "/usr", "/usr/bin", "/usr/local/bin", "/bin", "/opt", "/home", "/tmp", "/usr/games",
                 str(self.home), str(self.home / "Games"), str(self.home / "games"),
                 str(self.home / "Downloads"), str(self.home / ".local/bin"), str(self.home / "Applications")}
        g["paths"] = [p for p in g.get("paths", []) if p and p not in broad]
        old = self.games.get(g["id"])
        if old is not None:
            for k in ("paths", "files"):
                for p in g.get(k, []):
                    if p not in old.setdefault(k, []):
                        old[k].append(p)
            for k in ("prefix", "launcher"):
                if not old.get(k) and g.get(k):
                    old[k] = g[k]
            old["vr"] = bool(old.get("vr") or g.get("vr"))
            self._index = None
            return old
        self.games[g["id"]] = g
        self._index = None
        return g

    def known(self, k, paths=(), files=(), prefix=""):
        key, name, store, vr = KNOWN[k]
        return self.add(entry(key, name, store, "vr" if vr else "launcher", paths, files, prefix, vr))

    def covered(self, path):
        for g in self.games.values():
            if any(inside(path, p) for p in g.get("paths", [])):
                return g
            if path in g.get("files", []):
                return g
        return None

    @staticmethod
    def pretty(p):
        n = base(p)
        return re.sub(r"\.(appimage|x86_64|x86|exe|sh|run|bin)$", "", n, flags=re.I) or n

    def store_hint(self, folder):
        low = str(folder).lower().replace("\\", "/") + "/"
        for frag, store in (("/roberts space industries/", "RSI"), ("/electronic arts/", "EA"),
                            ("/ea games/", "EA"), ("/origin games/", "EA"), ("/gog games/", "GOG"),
                            ("/gog galaxy/games/", "GOG"), ("/epic games/", "Epic"),
                            ("/ubisoft/", "Ubisoft"), ("/amazon games/", "Amazon"), ("/vorpx/", "VR")):
            if frag in low:
                return store
        names = {p.name.lower() for p in ls(folder)}
        if any(re.fullmatch(r"goggame-\d+\.info", n) for n in names) or "gameinfo" in names:
            return "GOG"
        if ".egstore" in names:
            return "Epic"
        if exists(Path(folder) / "__Installer/installerdata.xml") or (names & {"eadesktop.exe", "link2ea.exe"}):
            return "EA"
        return ""

    def apply_hint(self, g, folder):
        hint = self.store_hint(folder)
        if hint and hint != g["source"]:
            if g["source"] in ("Standalone", "Wine", "Bottles", "Lutris", "Faugus", "Heroic"):
                g["store"] = hint
            elif hint == "EA" and "EA" not in g["store"]:
                g["store"] += " / EA"
        return g

    @staticmethod
    def vr_files(folder):
        if not folder:
            return False
        for sub in ("", "bin", "bin/win64", "bin/linux64", "Binaries/Win64", "lib", "lib64"):
            for fn in ("openvr_api.dll", "openxr_loader.dll", "libopenvr_api.so", "libopenxr_loader.so",
                       "actions.json", "openxr_manifest.json"):
                if fn != "actions.json" and exists(Path(folder) / sub / fn):
                    return True
        return False

    # -------------------------------------------------------------- Steam
    def steam(self):
        roots = [self.h(p) for p in (
            ".steam/steam", ".steam/root", ".steam/debian-installation", ".local/share/Steam",
            ".var/app/com.valvesoftware.Steam/.local/share/Steam",
            ".var/app/com.valvesoftware.Steam/.steam/steam", "snap/steam/common/.local/share/Steam")]
        libs = {}
        for r in roots:
            if not isdir(r / "steamapps"):
                continue
            self.known("steam")
            libs.setdefault(real(r), Path(r))
            lf = D(parse_vdf(read_text(r / "steamapps/libraryfolders.vdf")).get("libraryfolders"))
            for k, v in lf.items():
                p = self.ab(v.get("path")) if isinstance(v, dict) else (self.ab(v) if k.isdigit() else "")
                if p:
                    libs.setdefault(real(p), Path(p))
            for u in ls(r / "userdata"):
                for sc in parse_shortcuts(read_bytes(u / "config/shortcuts.vdf")):
                    self.steam_shortcut(sc)
        self.steam_libs = list(libs.values())
        for lib in self.steam_libs:
            for mf in ls(lib / "steamapps"):
                m = re.fullmatch(r"appmanifest_(\d+)\.acf", mf.name)
                if not m:
                    continue
                st = D(parse_vdf(read_text(mf)).get("appstate"))
                appid = m.group(1)
                inst = st.get("installdir") if isinstance(st.get("installdir"), str) else ""
                name = st.get("name") if isinstance(st.get("name"), str) else (inst or "Steam app " + appid)
                folder = str(lib / "steamapps/common" / inst) if inst else ""
                if appid == "250820":
                    self.known("steamvr", paths=[folder])
                    continue
                if re.match(r"^(proton|steam linux runtime|steamlinuxruntime|steamworks shared)",
                            (inst or name).lower()):
                    continue
                prefix = lib / "steamapps/compatdata" / appid / "pfx"
                flags = json.dumps({k: v for k, v in st.items()
                                    if "vr" in k.lower() or k.lower() in ("categories", "common")}).lower()
                vr = bool(re.search(r'"(?:vr_only|vronly|vr-only|vr_supported|steamvr|openvr|vr)"\s*:\s*"(?:1|true|yes)"',
                                    flags)) or self.vr_files(folder)
                g = self.add(entry("steam:" + appid, name, "Steam", paths=[folder],
                                   prefix=str(prefix) if isdir(prefix) else "", vr=vr, launcher="launcher:steam"))
                if folder and isdir(folder):
                    self.apply_hint(g, folder)
            for cd in ls(lib / "steamapps/compatdata"):
                p = cd / "pfx"
                if isdir(p / "drive_c"):
                    self.prefix_launchers(p)

    def steam_shortcut(self, sc):
        exe = str(sc.get("exe") or "").strip('"')
        name = str(sc.get("appname") or "")
        try:
            opts = shlex.split(str(sc.get("launchoptions") or ""))
        except ValueError:
            opts = []
        if is_wine(exe):
            exe = next((a for a in opts if a.lower().endswith(".exe") and a.startswith("/")), "")
        exe = self.ab(exe)
        if not exe or not name:
            return
        aid = sc.get("appid")
        key = "steam-shortcut:" + (str(aid) if isinstance(aid, int) else digest(name + exe))
        self.add_file_game(key, name, exe, "Steam", launcher="launcher:steam", use_folder=False)

    def add_file_game(self, key, name, exe, source, prefix="", launcher="", store="", paths=None,
                      use_folder=True):
        b = base(exe).lower()
        if b in PROC_KNOWN:
            return self.known(PROC_KNOWN[b], files=[exe], prefix=prefix)
        if is_star_citizen(b):
            return self.add(entry("rsi:starcitizen", "Star Citizen", "RSI",
                                  paths=[str(Path(exe).parent)], files=[exe], prefix=prefix, launcher="launcher:rsi"))
        if paths is None:
            paths = [str(Path(exe).parent)] if exe and use_folder else []
        g = self.add(entry(key, name, source, paths=paths, files=[exe], prefix=prefix, launcher=launcher,
                           store=store))
        if exe:
            self.apply_hint(g, str(Path(exe).parent))
        return g

    # -------------------------------------------------------------- Heroic / GOG / Epic / Amazon
    def heroic_names(self, p):
        data = read_json(p, {})
        items = data if isinstance(data, list) else L(D(data).get("games")) or L(D(data).get("library"))
        out = {}
        for v in items:
            v = D(v)
            product = D(v.get("product"))
            app = v.get("app_name") or product.get("id") or v.get("id")
            title = v.get("title") or product.get("title")
            if app and title:
                out[str(app)] = str(title)
        return out

    def heroic(self):
        for c, _d in self.scoped("com.heroicgameslauncher.hgl"):
            hero = c / "heroic"
            for p in (c / "legendary/installed.json", hero / "legendaryConfig/legendary/installed.json"):
                for app, v in D(read_json(p, {})).items():
                    v = D(v)
                    folder = self.ab(v.get("install_path"))
                    if folder and not v.get("is_dlc"):
                        self.add(entry("epic:" + app, v.get("title") or app, "Epic", paths=[folder],
                                       launcher="launcher:heroic"))
            names = self.heroic_names(hero / "store_cache/gog_library.json")
            for p in (hero / "gog_store/installed.json", c / "gogdl/installed.json"):
                data = read_json(p, {})
                items = data if isinstance(data, list) else L(D(data).get("installed"))
                for v in items:
                    v = D(v)
                    app = str(v.get("appName") or v.get("app_name") or "")
                    folder = self.ab(v.get("install_path") or v.get("install_dir"))
                    if app and not v.get("is_dlc"):
                        self.add(entry("gog:" + app, names.get(app) or v.get("title") or base(folder) or app,
                                       "GOG", paths=[folder], launcher="launcher:heroic"))
            names = self.heroic_names(hero / "store_cache/nile_library.json")
            for p in (hero / "nile_config/nile/installed.json", c / "nile/installed.json"):
                data = read_json(p, [])
                if isinstance(data, dict):
                    data = data.get("installed") if isinstance(data.get("installed"), list) else [
                        dict(v, id=v.get("id", k)) for k, v in data.items() if isinstance(v, dict)]
                for v in L(data):
                    v = D(v)
                    app = str(v.get("id") or v.get("app_name") or "")
                    folder = self.ab(v.get("path") or v.get("install_path"))
                    if app and folder:
                        self.add(entry("amazon:" + app, names.get(app) or v.get("title") or base(folder),
                                       "Amazon", paths=[folder], launcher="launcher:heroic"))
            for v in L(D(read_json(hero / "sideload_apps/library.json", {})).get("games")):
                v = D(v)
                ins = D(v.get("install"))
                app = str(v.get("app_name") or "")
                exe = self.ab(ins.get("executable"))
                folder = self.ab(v.get("folder_name"))
                if app and v.get("is_installed") is not False and (exe or folder):
                    self.add_file_game("heroic:" + app, v.get("title") or app, exe, "Heroic",
                                       launcher="launcher:heroic", store="Standalone",
                                       paths=[folder] if folder else None)

    def minigalaxy(self):
        for c, d in self.scoped("io.github.sharkwouter.Minigalaxy"):
            cfgp = c / "minigalaxy/config.json"
            cfg = D(read_json(cfgp, {}))
            present = isdir(c / "minigalaxy") or isdir(d / "minigalaxy")
            launcher = "launcher:minigalaxy" if present else ""
            for p in (d / "minigalaxy/installed_games.json", c / "minigalaxy/installed_games.json",
                      d / "minigalaxy/installed.json", c / "minigalaxy/installed.json"):
                data = read_json(p, {})
                items = list(data.items()) if isinstance(data, dict) else list(enumerate(L(data)))
                for k, v in items:
                    v = D(v)
                    folder = self.ab(v.get("install_dir") or v.get("install_path") or v.get("path"))
                    if folder:
                        self.add(entry("gog:" + str(v.get("id") or k), v.get("name") or base(folder), "GOG",
                                       paths=[folder], launcher="launcher:minigalaxy"))
            dirs = []
            if cfg.get("install_dir"):
                dirs.append(self.ab(cfg["install_dir"]))
            if c == self.home / ".config":
                dirs.append(str(self.h("GOG Games")))
            for folder in dirs:
                for p in ls(folder) if folder else []:
                    if isdir(p) and not self.covered(str(p)):
                        self.local_game(p, source="GOG", launcher=launcher)

    # -------------------------------------------------------------- Lutris, Faugus, Bottles
    def lutris(self):
        stores = {"gog": "GOG", "egs": "Epic", "ea_app": "EA", "ea": "EA", "origin": "EA",
                  "amazon": "Amazon", "steam": "Steam", "ubisoft": "Ubisoft", "battlenet": "Battle.net",
                  "itchio": "itch.io"}
        for c, d in self.scoped("net.lutris.Lutris"):
            rows, cfgs = {}, {}
            db = d / "lutris/pga.db"
            if exists(db):
                try:
                    con = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=0.5)
                    try:
                        con.row_factory = sqlite3.Row
                        for r in con.execute("SELECT * FROM games"):
                            r = dict(r)
                            rows[str(r.get("configpath") or r.get("slug") or r.get("id"))] = r
                    finally:
                        con.close()
                except sqlite3.Error:
                    pass
            for folder in (c / "lutris/games", d / "lutris/games"):
                for p in ls(folder):
                    if p.suffix in (".yml", ".yaml"):
                        y = {}
                        for ln in read_text(p).splitlines():
                            m = re.match(r"^\s{0,4}([A-Za-z_-]+):\s*(.*?)\s*$", ln)
                            if m and m.group(1) in ("exe", "prefix", "name", "main_file", "working_dir"):
                                v = m.group(2)
                                if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
                                    v = v[1:-1]
                                y.setdefault(m.group(1), v)
                        cfgs[p.stem] = y
            for key in sorted(set(rows) | set(cfgs)):
                r, y = rows.get(key, {}), cfgs.get(key, {})
                if r and r.get("installed") in (0, False):
                    continue
                name = r.get("name") or y.get("name") or re.sub(r"-\d+$", "", key)
                exe = self.ab(y.get("exe") or y.get("main_file"))
                prefix = self.ab(y.get("prefix"))
                directory = self.ab(r.get("directory") or y.get("working_dir"))
                store = stores.get(str(r.get("service") or "").lower(), "Lutris")
                if directory and not exe and ("starcitizen" in str(name).lower().replace(" ", "")):
                    pass
                self.add_file_game("lutris:" + str(r.get("slug") or key), name, exe, "Lutris", prefix=prefix,
                                   launcher="launcher:lutris", store=store,
                                   paths=[directory] if directory else None)
                if prefix:
                    self.scan_prefix(prefix)

    def faugus(self):
        for c, d in self.scoped("io.github.Faugus.faugus-launcher"):
            for p in (d / "faugus-launcher/games.json", c / "faugus-launcher/games.json"):
                data = read_json(p, [])
                if isinstance(data, dict):
                    data = data.get("games", list(data.values()))
                for v in L(data):
                    v = D(v)
                    exe, prefix = self.ab(v.get("path")), self.ab(v.get("prefix"))
                    if exe:
                        self.add_file_game("faugus:" + str(v.get("gameid") or digest(exe)),
                                           v.get("title") or v.get("gameid") or base(exe), exe, "Faugus",
                                           prefix=prefix, launcher="launcher:faugus", store="Standalone")
                    if prefix:
                        self.scan_prefix(prefix)

    def bottles(self):
        for _c, d in self.scoped("com.usebottles.bottles"):
            roots = [d / "bottles/bottles"]
            for p in ls(d / "bottles/data"):
                if p.name in ("custom_bottles_path", "custom_bottles_path.json"):
                    t = read_text(p, 65536).strip()
                    j = None
                    try:
                        j = json.loads(t)
                    except ValueError:
                        pass
                    vals = list(j.values()) if isinstance(j, dict) else [j if isinstance(j, str) else t]
                    roots += [Path(v) for v in vals if isinstance(v, str) and v.startswith("/")]
            for r in roots:
                for b in ls(r):
                    if not isdir(b):
                        continue
                    text = read_text(b / "bottle.yml")
                    m = re.search(r"(?ms)^External_Programs:[ \t]*\n(.*?)(?=^\S|\Z)", text)
                    if m:
                        for block in re.split(r"(?m)^  (?=\S)", m.group(1)):
                            fields = {}
                            for fm in re.finditer(r"(?m)^\s+(path|name):\s*(.*?)\s*$", block):
                                fields[fm.group(1)] = fm.group(2).strip("'\"")
                            exe = self.ab(fields.get("path"))
                            if exe:
                                self.add_file_game("bottles:" + digest(str(b) + exe),
                                                   fields.get("name") or self.pretty(exe), exe, "Bottles",
                                                   prefix=str(b), launcher="launcher:bottles", store="Standalone")
                    self.scan_prefix(b)

    def itch(self):
        it = self.h(".config/itch")
        dirs = [it / "apps", self.h(".local/share/itch/apps")]
        db = it / "db/butler.db"
        if exists(db):
            try:
                con = sqlite3.connect(db.as_uri() + "?mode=ro", uri=True, timeout=0.5)
                try:
                    for (p,) in con.execute("SELECT path FROM install_locations"):
                        if p:
                            dirs.append(Path(p))
                    for folder, loc, title, gid in con.execute(
                            "SELECT c.install_folder_name, l.path, g.title, g.id FROM caves c "
                            "LEFT JOIN install_locations l ON l.id=c.install_location_id "
                            "LEFT JOIN games g ON g.id=c.game_id"):
                        if folder and loc:
                            self.add(entry("itch:" + str(gid or digest(str(loc) + folder)), title or folder,
                                           "itch.io", paths=[str(Path(loc) / folder)], launcher="launcher:itch"))
                finally:
                    con.close()
            except sqlite3.Error:
                pass
        for d in dict.fromkeys(dirs):
            for p in ls(d):
                if isdir(p) and not self.covered(str(p)):
                    self.add(entry("itch:" + digest(str(p)), p.name, "itch.io", paths=[str(p)],
                                   launcher="launcher:itch"))
        if isdir(it):
            self.known("itch", paths=[str(it / "broth")] if isdir(it / "broth") else [])

    # -------------------------------------------------------------- Wine
    def prefix_launchers(self, p):
        c = Path(p) / "drive_c"
        places = [
            ("Program Files/Electronic Arts/EA Desktop", "ea"),
            ("Program Files (x86)/Electronic Arts/EA Desktop", "ea"),
            ("Program Files (x86)/Origin", "ea"),
            ("Program Files (x86)/GOG Galaxy", "gog"),
            ("Program Files/GOG Galaxy", "gog"),
            ("Program Files (x86)/Epic Games/Launcher", "epic"),
            ("Program Files/Epic Games/Launcher", "epic"),
            ("Program Files (x86)/Ubisoft/Ubisoft Game Launcher", "ubisoft"),
            ("Program Files (x86)/Battle.net", "battlenet"),
            ("Program Files/Amazon/Amazon Games", "amazon"),
            ("Program Files/vorpX", "vorpx"),
            ("Program Files (x86)/vorpX", "vorpx"),
            ("Program Files/Pimax", "pimax"),
            ("Program Files (x86)/Pimax", "pimax"),
        ]
        for u in ls(c / "users"):
            places += [(str(u.relative_to(c) / "AppData/Local/RSI Launcher"), "rsi"),
                       (str(u.relative_to(c) / "AppData/Local/Electronic Arts/EA Desktop"), "ea"),
                       (str(u.relative_to(c) / "AppData/Local/Amazon Games"), "amazon")]
        for pf in ("Program Files", "Program Files (x86)", ""):
            rsi = c / pf / "Roberts Space Industries"
            if isdir(rsi):
                for f in ls(rsi):
                    if f.name.lower() == "rsi launcher":
                        self.known("rsi", paths=[str(f)], prefix=str(p))
                if isdir(rsi / "StarCitizen"):
                    self.add(entry("rsi:starcitizen", "Star Citizen", "RSI", paths=[str(rsi / "StarCitizen")],
                                   prefix=str(p), launcher="launcher:rsi"))
        for rel, k in places:
            if isdir(c / rel):
                self.known(k, paths=[str(c / rel)], prefix=str(p))

    def scan_prefix(self, p):
        p = Path(p)
        if isdir(p / "pfx/drive_c"):
            p = p / "pfx"
        if not isdir(p / "drive_c"):
            return
        rp = real(p)
        if rp in [real(x) for x in self.prefixes]:
            return
        self.prefixes.append(p)
        self.prefix_launchers(p)
        c = p / "drive_c"
        budget = [500]
        for r in (c / "Program Files", c / "Program Files (x86)", c / "GOG Games", c / "Games",
                  c / "EA Games", c / "Origin Games"):
            for first in ls(r):
                if not isdir(first) or first.is_symlink():
                    continue
                low = first.name.lower()
                if is_helper(first.name):
                    helper_files = [str(x) for x in ls(first) if x.is_file() and x.suffix.lower() == ".exe"]
                    self.helpers.append({"name": first.name, "prefix": str(p), "paths": [str(first)],
                                         "files": helper_files})
                    continue
                if low in ("common files", "windows", "internet explorer", "windows nt", "windows media player",
                           "microsoft", "wine", "dotnet", "reference assemblies", "msbuild", "windowsapps",
                           "roberts space industries", "steam", "installshield installation information"):
                    continue
                candidates = [first]
                if low in ("electronic arts", "ea games", "ea", "epic games", "amazon"):
                    candidates = [x for x in ls(first) if isdir(x)]
                elif low == "gog galaxy":
                    candidates = [x for x in ls(first / "Games") if isdir(x)]
                elif low == "ubisoft":
                    candidates = [x for x in ls(first / "Ubisoft Game Launcher/games") if isdir(x)]
                for folder in candidates:
                    if self.covered(str(folder)):
                        continue
                    exes = []
                    stack = [(folder, 0)]
                    while stack and budget[0] > 0:
                        d, depth = stack.pop()
                        budget[0] -= 1
                        for x in ls(d):
                            if x.is_symlink():
                                continue
                            if isdir(x):
                                if depth < 3 and x.name.lower() not in (
                                        "redist", "_commonredist", "__installer", "directx", "vcredist", "support"):
                                    stack.append((x, depth + 1))
                            elif x.suffix.lower() == ".exe":
                                n = x.name.lower()
                                if n not in WINE_SYSTEM and (n in PROC_KNOWN or
                                        (not SKIP_EXE.match(x.stem) and not is_helper(n))):
                                    exes.append(x)
                    games = [x for x in exes if x.name.lower() not in PROC_KNOWN]
                    for x in exes:
                        if x.name.lower() in PROC_KNOWN:
                            self.known(PROC_KNOWN[x.name.lower()], files=[str(x)], prefix=str(p))
                    if games:
                        g = self.add(entry("wine:" + digest(real(folder)), folder.name, "Wine",
                                           paths=[str(folder)], files=[str(x) for x in games[:12]], prefix=str(p)))
                        self.apply_hint(g, folder)
                        g["vr"] = g["vr"] or self.vr_files(folder) or g["store"] == "VR"
                    if budget[0] <= 0:
                        return

    def wine(self):
        cands = [self.h(".wine")] + [p for p in ls(self.home) if p.name.startswith(".wine") and p.name != ".wine"]
        cands.append(self.h("Games/star-citizen"))
        for parent in ("Games", "games", ".local/share/wineprefixes", ".wineprefixes", "Wine", "Faugus",
                       ".local/share/lutris/prefixes", ".playonlinux/wineprefixes", "Games/Heroic/Prefixes",
                       "Games/Heroic/Prefixes/default"):
            cands += [p for p in ls(self.h(parent)) if isdir(p)]
        for p in cands:
            self.scan_prefix(p)

    # -------------------------------------------------------------- standalone
    @staticmethod
    def executable(p):
        try:
            if not p.is_file():
                return False
            if p.suffix.lower() == ".exe":
                return True
            if not os.access(p, os.X_OK):
                return False
            magic = read_bytes(p, 4)
            return magic == b"\x7fELF" or magic[:2] == b"#!"
        except OSError:
            return False

    def folder_hints(self, folder):
        names = {p.name.lower() for p in ls(folder)}
        if names & {"unityplayer.dll", "unityplayer.so", "gameinfo", "steam_api.dll", "steam_api64.dll",
                    ".itch-tree", "renpy", "data.win", "libgodot.so"}:
            return True
        if any(re.fullmatch(r"goggame-\d+\.info", n) or n.endswith((".pck", ".love", ".x86_64", ".x86"))
               for n in names):
            return True
        return "start.sh" in names and bool(names & {"game", "data", "docs", "support"})

    def local_game(self, folder, source="Standalone", launcher=""):
        folder = Path(folder)
        if is_helper(folder.name):
            return None
        files = [str(p) for p in ls(folder) if self.executable(p) and p.name.lower() not in WINE_SYSTEM
                 and not SKIP_EXE.match(p.stem)]
        name, gid = folder.name, ""
        for p in ls(folder):
            m = re.fullmatch(r"goggame-(\d+)\.info", p.name)
            if m:
                gid = m.group(1)
                name = str(D(read_json(p, {})).get("name") or name)
        if exists(folder / "gameinfo"):
            source = "GOG"
            lines = read_text(folder / "gameinfo", 65536).splitlines()
            if lines and lines[0].strip() and name == folder.name:
                name = lines[0].strip()
        if gid:
            source = "GOG"
        if exists(folder / ".itch-tree"):
            source = "itch.io"
        if files and all(base(f).lower() in PROC_KNOWN for f in files):
            return self.known(PROC_KNOWN[base(files[0]).lower()], paths=[str(folder)], files=files)
        g = self.add(entry("gog:" + gid if gid else "local:" + digest(real(folder)), name, source,
                           paths=[str(folder)], files=files[:20], launcher=launcher))
        self.apply_hint(g, folder)
        g["vr"] = bool(g.get("vr") or self.vr_files(folder))
        return g

    def standalone(self):
        roots = [self.h(p) for p in ("Games", "games", "GOG Games", ".local/share/games", "Applications/Games",
                                     "AppImages/Games", ".local/opt")]
        if self.system:
            roots += [Path("/opt"), Path("/usr/games"), Path("/usr/local/games")]
        seen = set()
        for root in roots:
            if not isdir(root) or real(root) in seen:
                continue
            seen.add(real(root))
            for p in ls(root):
                if p.name.startswith("."):
                    continue
                if isdir(p):
                    if isdir(p / "drive_c") or isdir(p / "pfx/drive_c") or self.covered(str(p)):
                        continue
                    if p.name.lower() in ("heroic", "heroic games"):
                        for sub in ls(p):
                            if isdir(sub) and sub.name != "Prefixes" and not self.covered(str(sub)):
                                if self.folder_hints(sub) or any(self.executable(x) for x in ls(sub)):
                                    self.local_game(sub)
                        continue
                    if root in (Path("/opt"), self.h(".local/opt")) and not self.folder_hints(p):
                        continue                     # /opt also holds programs that are not games
                    found = self.folder_hints(p) or any(self.executable(x) for x in ls(p))
                    if not found:
                        found = any(self.executable(x) for sub in ("bin", "game", "linux", "Linux")
                                    for x in ls(p / sub))
                    if found:
                        self.local_game(p)
                elif self.executable(p) and not self.covered(str(p)) and not is_helper(p.name):
                    self.add_file_game("file:" + digest(real(p)), self.pretty(p), str(p), "Standalone",
                                       use_folder=False)

    # -------------------------------------------------------------- Flatpak, launchers, desktop files, VR
    def flatpak(self):
        roots = [self.h(".local/share/flatpak")]
        if self.system:
            roots.insert(0, Path("/var/lib/flatpak"))
        for r in roots:
            for app in ls(r / "app"):
                if not isdir(app):
                    continue
                fid = app.name
                de = ini(r / "exports/share/applications" / (fid + ".desktop"))
                name = de.get("Desktop Entry", "Name", fallback=fid)
                cats = de.get("Desktop Entry", "Categories", fallback="").split(";")
                if fid in FLATPAK_KNOWN:
                    g = self.known(FLATPAK_KNOWN[fid])
                else:
                    vr = bool(re.search(r"(monado|wayvr|alvr|wivrn|openxr|steamvr)", fid, re.I))
                    g = self.add(entry("flatpak:" + fid, name, "VR" if vr else "Flatpak",
                                       "vr" if vr else ("game" if "Game" in cats else "app"), vr=vr))
                if fid not in g.setdefault("flatpaks", []):
                    g["flatpaks"].append(fid)

    def launchers(self):
        path = None if self.system else str(self.h(".local/bin"))
        for cmd in ("steam", "heroic", "lutris", "faugus-launcher", "bottles", "minigalaxy", "legendary", "nile",
                    "monado-service", "wayvr", "alvr_launcher", "alvr-launcher", "wivrn-server", "itch"):
            p = shutil.which(cmd, path=path)
            if p:
                self.known(PROC_KNOWN[cmd], files=[p])

    def merge_desktop(self, target, old_id, chosen="", direct=False):
        self.aliases[old_id] = target["id"]
        self.aliases[desktop_id(old_id.split(":", 1)[1])] = target["id"]
        # Associate only a specific program file. A shared wrapper may start several different games.
        if chosen and direct:
            b = base(chosen).lower()
            generic = {"xdg-open", "gio", "kioclient", "kioclient5", "kioclient6", "kde-open", "kde-open5",
                       "flatpak", "env", "sh", "bash", "dash", "zsh", "fish", "python", "python3", "snap",
                       "gamemoderun", "mangohud", "steam", "lutris", "heroic", "faugus-launcher"}
            if b not in generic and not is_wine(b):
                owner = self.match_path(chosen)
                if owner is None:
                    target.setdefault("files", []).append(chosen)
                    self._index = None
        self.aliases.pop(target["id"], None) if self.aliases.get(target["id"]) == target["id"] else None
        return target

    def desktop_target(self, p, de, name, args, prefix=""):
        tokens = []
        for a in args:
            tokens.append(a)
            if " " in a and not a.startswith("/") or ("steam://" in a.lower() and " " in a):
                try:
                    tokens.extend(shlex.split(a))
                except ValueError:
                    pass
        # Some desktop files put a Steam URL and other commands inside a shell command.
        joined = " ".join(tokens)
        steam_ids = re.findall(r"(?i)steam://(?:rungameid|run|launch)/(\d+)", joined)
        for i, a in enumerate(tokens):
            if a.lower() in ("-applaunch", "--applaunch") and i + 1 < len(tokens) and tokens[i + 1].isdigit():
                steam_ids.append(tokens[i + 1])
            else:
                m = re.fullmatch(r"--?applaunch=(\d+)", a, re.I)
                if m:
                    steam_ids.append(m.group(1))
        for sid in steam_ids:
            n = int(sid)
            if n > 0xFFFFFFFF:
                high = str(n >> 32)
                for key in ("steam-shortcut:" + high, "steam:" + high):
                    if key in self.games:
                        return self.games[key], "", False
            for key in ("steam:" + sid, "steam-shortcut:" + sid):
                if key in self.games:
                    return self.games[key], "", False

        # Executable paths identify a particular installed game or launcher.
        workdir = de.get("Path", "")
        for i, a in enumerate(tokens):
            t = translate_win(a, prefix)
            path = self.ab(t)
            if not path and workdir and i == 0 and not t.startswith("-"):
                candidate = Path(workdir) / t
                if candidate.is_absolute() and candidate.is_file():
                    path = str(candidate)
            if not path and i == 0 and t:
                path = shutil.which(t, path=None if self.system else str(self.h(".local/bin"))) or ""
            if path:
                g = self.match_path(path)
                if g and g.get("kind") != "app":
                    return g, path, True

        steam_specific = bool(steam_ids)

        # The command itself, or a command wrapped by another program, may be a known launcher.
        candidates = [tokens[0]] if tokens else []
        for i, a in enumerate(tokens):
            if a in FLATPAK_KNOWN or a.lower() in PROC_KNOWN and a.lower().endswith(".exe"):
                candidates.append(a)
            elif tokens and base(tokens[0]).lower() in ("sh", "bash", "dash", "zsh", "gamemoderun",
                                                       "mangohud", "distrobox", "toolbox", "prime-run") and i > 0:
                candidates.append(a)
        if not steam_specific:
            for a in candidates:
                b = base(a.rstrip(";")).lower()
                k = FLATPAK_KNOWN.get(a) or PROC_KNOWN.get(b)
                if k:
                    return self.known(k), "", False
                if re.fullmatch(r"(?:bazzite[-_])?steam(?:[-_](?:big[-_]?picture|bpm|bigpicture|gamepadui))?(?:\.sh)?", b):
                    return self.known("steam"), "", False
            if re.search(r"(?i)steam://(?:open|nav)/", joined):
                return self.known("steam"), "", False

        def by_name(value, aliases=True):
            n = normal_name(value)
            if not n:
                return None
            if aliases:
                for k, (key, label, store, vr) in KNOWN.items():
                    if n in (normal_name(label), normal_name(k)):
                        if key in self.games:
                            return self.games[key]
                        # A desktop shortcut under a known launcher's exact name identifies that launcher.
                        return self.known(k)
                if n in ("steambigpicturemode", "steambigpicture", "steambpm", "bigpicturemode"):
                    return self.known("steam")
            wm = re.fullmatch(r"steamapp(\d+)", n)
            if wm and "steam:" + wm.group(1) in self.games:
                return self.games["steam:" + wm.group(1)]
            matches = [g for g in self.games.values()
                       if g.get("kind") not in ("app", "vr-tool") and normal_name(g.get("name")) == n]
            if len(matches) == 1:
                return matches[0]
            if matches:
                priority = lambda g: (0 if g.get("source") == "Manual" else
                                      1 if g.get("kind") == "launcher" else
                                      2 if str(g.get("id", "")).startswith("steam:") else 3,
                                      str(g.get("id", "")))
                matches.sort(key=priority)
                # Multiple unrelated desktop shortcuts with the same name are ambiguous; merge only
                # into an installed launcher or store game.
                best = matches[0]
                if priority(best)[0] <= 2:
                    return best
            return None

        wmclass = de.get("StartupWMClass", "")
        if wmclass:
            k = PROC_KNOWN.get(wmclass.lower()) or FLATPAK_KNOWN.get(wmclass)
            if k and not steam_specific:
                return self.known(k), "", False
            g = by_name(wmclass, aliases=not steam_specific)
            if g:
                return g, "", False
        if steam_specific:
            return None, "", False
        g = by_name(name)
        if g:
            return g, "", False
        # Desktop file names made by Steam and other launchers.
        m = re.fullmatch(r"(?i)(?:steam|steamapp)[-_](?:app[-_]?)?(\d+)", p.stem)
        if m and "steam:" + m.group(1) in self.games:
            return self.games["steam:" + m.group(1)], "", False
        g = by_name(p.stem) if p.stem != name else None
        return g, "", False

    def desktop(self):
        dirs = [self.h(".local/share/applications"), self.h("Desktop")]
        if self.system:
            dirs += [Path("/usr/local/share/applications"), Path("/usr/share/applications")]
        for d in dirs:
            for p in sorted(ls(d), key=lambda x: x.name):
                if p.suffix != ".desktop":
                    continue
                cp = ini(p)
                if not cp.has_section("Desktop Entry"):
                    continue
                de = cp["Desktop Entry"]
                name, ex = de.get("Name", p.stem), de.get("Exec", "")
                cats = de.get("Categories", "").split(";")
                vr = bool(re.search(r"\b(wayvr|alvr|monado|steamvr|wivrn|vorpx|pimax|openxr)\b",
                                    name + " " + p.name, re.I))
                companion = companion_info(name, p.stem)
                if de.get("Hidden", "").lower() == "true" or not ex or (
                        "Game" not in cats and not vr and not companion):
                    continue
                try:
                    args = [a for a in shlex.split(ex) if not re.fullmatch(r"%[a-zA-Z]", a)]
                except ValueError:
                    continue
                prefix = ""
                while args and (args[0] == "env" or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", args[0])):
                    a = args.pop(0)
                    if a.startswith("WINEPREFIX="):
                        prefix = self.ab(a.split("=", 1)[1])
                if not args:
                    continue
                first = base(args[0]).lower()
                chosen = args[0]
                old_id = "desktop:" + p.stem

                if not companion and (is_helper(name) or
                        any(is_helper(a) for a in args[-1:] if a.lower().endswith(".exe"))):
                    continue

                target, matched, direct = self.desktop_target(p, de, name, args, prefix)
                if target is not None:
                    # A VR helper script is separate from the runtime it starts or stops.
                    token_script = next((self.ab(a) for a in args[:2] if self.ab(a) and is_script(self.ab(a))), "")
                    if not (vr and token_script and target.get("kind") == "vr" and
                            self.vr_tool_script(name, p.stem, token_script)):
                        self.merge_desktop(target, old_id, matched, direct)
                        continue

                if companion and first in ("flatpak", "snap"):
                    fid = next((x for x in args[1:] if not x.startswith("-") and x not in ("run", "--command")
                                and companion_info(x)), "")
                    if fid:
                        key = first + ":" + fid
                        if key not in self.games:
                            g = self.add(entry(key, companion["name"], "Flatpak" if first == "flatpak" else "Snap"))
                            if first == "flatpak":
                                g["flatpaks"] = [fid]
                        else:
                            g = self.games[key]
                        mark_companion(g, name, p.stem)
                        self.merge_desktop(g, old_id)
                        continue
                if is_wine(chosen) or first == "bottles-cli":
                    chosen = next((a for a in args[1:] if a.lower().endswith(".exe")), "")
                elif first in ("flatpak", "lutris", "heroic", "faugus-launcher", "snap"):
                    continue
                elif first == "steam":
                    continue
                if not chosen:
                    continue
                chosen = translate_win(chosen, prefix)
                chosen_path = self.ab(chosen) or (shutil.which(chosen) or "")
                chosen = chosen_path
                if not chosen:
                    continue

                script = chosen
                if base(chosen).lower() in ("sh", "bash", "dash", "zsh", "fish", "python", "python3") or \
                        re.fullmatch(r"python3(?:\.\d+)?", base(chosen).lower()):
                    script = next((self.ab(a) for a in args[1:] if self.ab(a)), chosen)
                vr_tool = vr and self.vr_tool_script(name, p.stem, script)
                if vr_tool or (companion and script != chosen):
                    chosen = script
                if self.covered(chosen):
                    target = self.match_path(chosen)
                    if target:
                        self.merge_desktop(target, old_id)
                    continue
                key = desktop_id(p.stem)
                if key in self.games:
                    key += "-" + digest(str(p))[:6]
                parent = Path(chosen).parent
                own = inside(chosen, str(self.home)) or inside(chosen, "/opt")
                paths = [str(parent)] if own and not vr_tool else []
                g = self.add_file_game(key, name, chosen, "VR" if vr else "Standalone",
                                       prefix=prefix, paths=paths)
                self.aliases[old_id] = g["id"] if old_id != g["id"] else self.aliases.get(old_id, g["id"])
                if old_id == g["id"]:
                    self.aliases.pop(old_id, None)
                if vr:
                    g["vr"] = True
                if vr_tool:
                    g["kind"] = "vr-tool"
                    m = re.search(r"\b(wayvr|alvr|monado|steamvr|wivrn|vorpx|pimax|openxr)\b",
                                  name + " " + p.name + " " + ex, re.I)
                    if m:
                        k = m.group(1).lower()
                        k = "monado" if k == "openxr" else k
                        parent_vr = self.known(k)
                        g["launcher"] = parent_vr["id"]
                if companion:
                    mark_companion(g, name, p.stem)

    @staticmethod
    def vr_tool_script(name, stem, path):
        text = (name + " " + stem).lower()
        action = re.search(r"(^|[\s_.-])(build|start|stop|restart|install|setup|enable|disable|"
                           r"launch|reset|update|toggle|restart)([\s_.-]|$)", text)
        return bool(is_script(path) or action)

    def vr(self):
        manifests = [self.h(".config/openxr/1/active_runtime.json")]
        if self.system:
            manifests += [Path("/etc/xdg/openxr/1/active_runtime.json"), Path("/etc/openxr/1/active_runtime.json")]
        for m in manifests:
            rt = D(D(read_json(m, {})).get("runtime"))
            low = (str(rt.get("name", "")) + " " + str(rt.get("library_path", ""))).lower()
            for k in ("monado", "pimax", "alvr", "wivrn", "steamvr"):
                if k in low:
                    self.known(k)
        opts = [self.h(".local/bin"), self.h("Applications"), self.h("AppImages")]
        if self.system:
            opts.append(Path("/opt"))
        for o in opts:
            for p in ls(o):
                low = p.name.lower()
                for word, k in (("wayvr", "wayvr"), ("alvr", "alvr"), ("monado", "monado"), ("wivrn", "wivrn"),
                                ("pimax", "pimax"), ("heroic", "heroic"), ("lutris", "lutris"),
                                ("faugus", "faugus"), ("minigalaxy", "minigalaxy")):
                    if word in low:
                        if isdir(p) and not self.covered(str(p)):
                            self.known(k, paths=[str(p)])
                        elif self.executable(p) and not self.covered(str(p)):
                            self.known(k, files=[str(p)])
                        break

    def link(self):
        for g in list(self.games.values()):
            if g.get("kind") != "game":
                continue
            store = g.get("store", "")
            target = ""
            if store == "EA" or store.endswith(" / EA"):
                target = "launcher:ea"
            elif store == "RSI":
                target = "launcher:rsi"
            elif store == "VR" and "vorpx" in g.get("name", "").lower():
                target = "launcher:none"
            if target in BY_ID and g.get("launcher") != target:
                g["started_by"] = g.get("launcher", "")
                g["launcher"] = target
        for g in list(self.games.values()):
            for l in (g.get("launcher"), g.get("started_by")):
                if l and l not in self.games and l in BY_ID:
                    k = next(k for k, v in KNOWN.items() if v[0] == l)
                    self.known(k)

    # -------------------------------------------------------------- running processes
    def index(self):
        if self._index is None:
            files, dirs = {}, []
            ordered = sorted(self.games.values(), key=lambda g: g.get("source") != "Manual")
            for g in ordered:
                for f in g.get("files", []):
                    files.setdefault(f, g)
                    files.setdefault(real(f), g)
                for d in g.get("paths", []):
                    dirs.append((d, g))
                    if real(d) != d:
                        dirs.append((real(d), g))
            dirs.sort(key=lambda x: (x[1].get("source") != "Manual", -len(x[0])))
            self._index = files, dirs
        return self._index

    def match_path(self, path):
        if not path or not path.startswith("/"):
            return None
        files, dirs = self.index()
        if path in files:
            return files[path]
        for d, g in dirs:
            if inside(path, d):
                return g
        return None

    def process(self, pid, proc="/proc"):
        pdir = Path(proc) / str(pid)

        def link(n):
            try:
                s = os.readlink(pdir / n)
                return s[:-10] if s.endswith(" (deleted)") else s
            except OSError:
                return ""
        env = {}
        # Only a short list of game-related variables is kept; nothing else from the environment is stored.
        for item in read_bytes(pdir / "environ", 256 * 1024).split(b"\0"):
            k, sep, v = item.partition(b"=")
            if sep:
                ks = k.decode("ascii", "ignore")
                if ks in ENV_KEYS:
                    env[ks] = v.decode("utf-8", "replace")
        cg = cgroup_of(pdir)
        m = re.search(r"app-flatpak-(.+)-\d+\.scope", cg)
        fp = m.group(1) if m else env.get("FLATPAK_ID", "")
        if not fp:
            marker = pdir / "root/.flatpak-info"
            if exists(marker):
                fp = ini(marker).get("Application", "name", fallback="")
        return {"pid": int(pid), "comm": clean(read_text(pdir / "comm", 4096).strip()),
                "exe": link("exe"), "cwd": link("cwd"),
                "args": [a.decode("utf-8", "replace") for a in
                         read_bytes(pdir / "cmdline", 65536).split(b"\0") if a],
                "env": env, "flatpak": clean(fp), "cgroup": cg}

    def identify(self, p):
        comm, exe, args, env = p.get("comm", ""), p.get("exe", ""), p.get("args", []), p.get("env", {})
        fp = p.get("flatpak", "")
        prefix = env.get("WINEPREFIX") or ""
        if not prefix and env.get("STEAM_COMPAT_DATA_PATH"):
            prefix = env["STEAM_COMPAT_DATA_PATH"].rstrip("/") + "/pfx"
        first = args[0] if args else ""
        wine = is_wine(exe) or is_wine(comm) or (first.lower().endswith(".exe")) or bool(env.get("WINEPREFIX"))
        candidates = [c for c in (env.get("APPIMAGE", ""), exe, translate_win(first, prefix)) if c]
        interpreter = bool(re.match(r"^(python[0-9.]*|bash|sh|dash|java|mono)$", base(exe).lower()))
        if wine or interpreter:
            for a in args[1:4]:
                if a.startswith("-"):
                    continue
                t = translate_win(a, prefix)
                if t.startswith("/") or a.lower().endswith(".exe"):
                    candidates.append(t)
                if not wine:
                    break

        files = self.index()[0]
        for c in candidates:
            g = files.get(c)
            if g and g.get("source") == "Manual":
                return g

        # Store launchers stay separate even when Steam starts them (for example the EA app).
        for c in candidates:
            b = base(c).lower()
            k = PROC_KNOWN.get(b)
            if k and (b.endswith(".exe") or k == "rsi"):
                return self.known_existing(k, prefix)
            if is_star_citizen(b):
                if "rsi:starcitizen" in self.games:
                    return self.games["rsi:starcitizen"]
                m = re.search(r"(?i)^(.*?/Roberts Space Industries/StarCitizen)(?:/|$)", c.replace("\\", "/"))
                return self.add(entry("rsi:starcitizen", "Star Citizen", "RSI",
                                      paths=[m.group(1)] if m and m.group(1).startswith("/") else [],
                                      prefix=prefix, launcher="launcher:rsi"))
        if comm.lower().startswith("vorpx"):
            return self.known_existing("vorpx", prefix)

        for c in candidates:
            g = self.match_path(c)
            if g:
                return g

        sid = ""
        for k in ("SteamAppId", "STEAM_COMPAT_APP_ID", "SteamGameId", "STEAM_APP_ID"):
            v = env.get(k, "")
            if v.isdigit() and v != "0":
                sid = v
                break
        win_exe = ""
        if wine:
            win_exe = next((c for c in candidates if base(c).lower().endswith(".exe")), "")
        helper_name = win_exe or next((c for c in (exe, first) if c and is_helper(c)), "")
        helper_folder = any(is_helper(h.get("paths", [""])[0]) and
                            any(inside(c, h["paths"][0]) for c in candidates)
                            for h in getattr(self, "helpers", []))
        if (helper_name and is_helper(helper_name)) or helper_folder:
            # Helpers are not separate games. Keep a helper with its only parent game when known.
            if sid:
                for key in ("steam:" + sid, "steam-shortcut:" + sid):
                    if key in self.games:
                        return self.games[key]
            if prefix:
                same = [g for g in self.games.values()
                        if g.get("prefix") and g.get("kind") == "game" and real(g["prefix"]) == real(prefix)]
                if len(same) == 1:
                    return same[0]
            return None
        if sid:
            for key in ("steam:" + sid, "steam-shortcut:" + sid):
                if key in self.games:
                    return self.games[key]
            folder = self.ab(env.get("STEAM_COMPAT_INSTALL_PATH", ""))
            if folder or (win_exe and base(win_exe).lower() not in WINE_SYSTEM):
                return self.add(entry("steam:" + sid, base(folder) if folder else self.pretty(win_exe), "Steam",
                                      paths=[folder], prefix=prefix, launcher="launcher:steam"))

        names = [base(exe).lower(), comm.lower(), base(first).lower()]
        if interpreter and len(args) > 1:
            script = args[2] if args[1] == "-m" and len(args) > 2 else (args[3] if len(args) > 3 and
                                                                         args[1] == "python" else args[1])
            names.append(base(script).lower().removesuffix(".py").split(".")[0])
        for n in names:
            if n in PROC_KNOWN:
                return self.known_existing(PROC_KNOWN[n], prefix)

        cwd = p.get("cwd", "")
        if wine and cwd:
            g = self.match_path(cwd)
            if g and g.get("kind") == "game":
                return g

        for c in candidates:
            c = c.replace("\\", "/")
            m = re.match(r"^(.*/steamapps/common/[^/]+)(?:/|$)", c)
            if m:
                return self.add(entry("local:" + digest(m.group(1)), base(m.group(1)), "Steam",
                                      paths=[m.group(1)], launcher="launcher:steam"))
            for root in (str(self.home / "Games"), str(self.home / "games"), str(self.home / "GOG Games"),
                         "/usr/games", "/usr/local/games"):
                if inside(c, root) and c != root and "/drive_c/" not in c:
                    rel = c[len(root) + 1:].split("/")
                    store = "GOG" if root.endswith("GOG Games") else "Standalone"
                    if len(rel) >= 2:
                        folder = root + "/" + rel[0]
                        if rel[0].lower() == "heroic" and len(rel) >= 3:
                            folder += "/" + rel[1]
                        return self.add(entry("local:" + digest(folder), base(folder), store, paths=[folder]))
                    return self.add(entry("file:" + digest(c), self.pretty(c), store, files=[c]))

        if win_exe and base(win_exe).lower() not in WINE_SYSTEM:
            # A Windows helper in a prefix that belongs to exactly one game: count it as that game.
            if prefix:
                same = [g for g in self.games.values()
                        if g.get("prefix") and g.get("kind") == "game" and real(g["prefix"]) == real(prefix)]
                if len(same) == 1:
                    return same[0]
            t = win_exe.replace("\\", "/")
            low = t.lower()
            store = next((s for frag, s in (("/electronic arts/", "EA"), ("/ea games/", "EA"),
                                            ("/gog games/", "GOG"), ("/epic games/", "Epic"),
                                            ("/ubisoft/", "Ubisoft")) if frag in low), "Wine")
            launcher = {"EA": "launcher:ea"}.get(store, "")
            if launcher:
                self.known_existing("ea", prefix)
            return self.add(entry("wine-exe:" + digest((real(prefix) if prefix else "") + "|" + base(t).lower()),
                                  self.pretty(t), store, files=[t] if t.startswith("/") else [],
                                  prefix=prefix, launcher=launcher))

        if fp:
            if fp in FLATPAK_KNOWN:
                return self.known_existing(FLATPAK_KNOWN[fp], prefix)
            key = "flatpak:" + fp
            if key not in self.games:
                g = entry(key, fp, "Flatpak", "app")
                g["flatpaks"] = [fp]
                self.add(mark_companion(g))
            return self.games[key]
        return None

    def known_existing(self, k, prefix=""):
        key = KNOWN[k][0]
        return self.games.get(key) or self.known(k, prefix=prefix)


def translate_win(arg, prefix):
    if not arg:
        return ""
    a = arg.strip('"')
    m = re.match(r"^([A-Za-z]):[\\/](.*)$", a)
    if not m:
        return a
    drive, rest = m.group(1).lower(), m.group(2).replace("\\", "/")
    if drive == "z":
        return os.path.normpath("/" + rest)
    if not prefix:
        return a
    direct = Path(prefix) / "dosdevices" / (drive + ":")
    if exists(direct):
        start = Path(real(direct))
    elif drive == "c":
        start = Path(prefix) / "drive_c"
    else:
        return a
    target = start / rest
    if exists(target):
        return os.path.normpath(str(target))
    cur = start                                  # Windows does not care about upper and lower case
    for part in rest.split("/"):
        if not part:
            continue
        nxt = cur / part
        if not exists(nxt):
            alt = next((x for x in ls(cur) if x.name.lower() == part.lower()), None)
            if alt is not None:
                nxt = alt
        cur = nxt
    return os.path.normpath(str(cur))


def manual_entry(path, name=None):
    p = Path(os.path.expanduser(str(path))).absolute()
    if not p.is_file():
        raise RuntimeError(f"{p} is not a file. Choose the game's program (executable, AppImage, .exe or start script).")
    files = list(dict.fromkeys([os.path.normpath(str(p)), real(p)]))
    return entry("manual:" + digest(real(p)), clean(name or Catalog.pretty(p)), "Manual",
                 files=files, store="Standalone")


def labels(g):
    out = [g.get("store") or g.get("source") or "Standalone"]
    src = g.get("source")
    if src and src not in out[0].split(" / "):
        out.append("via " + src if src in ("Steam", "Heroic", "Lutris", "Faugus", "Bottles") else src)
    if g.get("vr") and "VR" not in out:
        out.append("VR")
    return out


def identity(catalog, p):
    """(stable id, friendly name) for any process: a game if recognised, otherwise the program itself."""
    g = catalog.identify(p)
    if g:
        return g["id"], g["name"]
    n = p.get("comm") or "(unknown program)"
    return "app:" + n, n
