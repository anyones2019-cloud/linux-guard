# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Find each program's icon among the files installed on this computer.
No third-party logos are bundled and nothing is downloaded."""
import hashlib, lzma, os, re, shlex, shutil, struct, subprocess, tempfile, threading, time
from pathlib import Path
from urllib.parse import unquote, urlparse

from . import common, outbound_apps as A, outbound_games as G

EXT = (".png", ".svg", ".jpg", ".jpeg", ".webp", ".ico", ".xpm")
MAX_IMAGE = 16 * 1024 * 1024

NAMED = {
    "launcher:steam": ["steam", "com.valvesoftware.Steam", "steam_tray"],
    "launcher:heroic": ["heroic", "com.heroicgameslauncher.hgl"],
    "launcher:lutris": ["lutris", "net.lutris.Lutris"],
    "launcher:rsi": ["rsi-launcher", "RSI Launcher", "RSI Launcher.exe", "rsilauncher"],
    "launcher:ea": ["ea-app", "EA app", "EADesktop", "origin"],
    "launcher:gog-galaxy": ["gog-galaxy", "GalaxyClient"],
    "launcher:bottles": ["bottles", "com.usebottles.bottles"],
    "launcher:faugus": ["faugus-launcher", "io.github.Faugus.faugus-launcher"],
    "launcher:itch": ["itch", "io.itch.itch"],
}
CLOUD_NAMES = [
    (r"^MEGA ", ["megasync", "MEGAsync", "nz.mega.MEGAsync", "mega"]),
    (r"^Google Drive", ["google-drive", "googledrive", "kio-gdrive"]),
    (r"^OneDrive", ["onedrive", "onedriver", "microsoft-onedrive"]),
    (r"^Dropbox", ["dropbox", "com.dropbox.Client"]),
    (r"^Nextcloud", ["Nextcloud", "nextcloud", "com.nextcloud.desktopclient.nextcloud"]),
    (r"^ownCloud", ["ownCloud", "owncloud", "org.owncloud.ownCloud"]),
    (r"^Insync", ["insync", "insync-logo"]),
    (r"^pCloud", ["pcloud", "pCloud", "pclouddrive"]),
    (r"^Proton Drive", ["proton-drive", "me.proton.drive"]),
    (r"^Syncthing", ["syncthing", "syncthingtray"]),
    (r"^rclone", ["rclone"]),
]
OTHER_NAMES = {
    "Proton VPN": ["protonvpn", "protonvpn-app", "com.protonvpn.www"],
    "Proton Mail": ["proton-mail", "Proton Mail", "me.proton.mail"],
    "Proton Bridge": ["protonmail-bridge", "ch.protonmail.protonmail-bridge"],
}


def norm(s):
    return "".join(ch for ch in str(s or "").casefold() if ch.isalnum())


def image(path):
    """Return an absolute local image path if the file is a readable-looking image."""
    if not path:
        return ""
    try:
        p = Path(path)
        if not p.is_file():
            return ""
        size = p.stat().st_size
        if size <= 0 or size > MAX_IMAGE:
            return ""
        with open(p, "rb") as f:
            head = f.read(512)
        if (head.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"\x00\x00\x01\x00"))
                or (head[:4] == b"RIFF" and head[8:12] == b"WEBP")
                or b"<svg" in head or b"<?xml" in head[:100] and b"svg" in head
                or head.startswith(b"/* XPM */")):
            return str(p)
    except (OSError, ValueError):
        pass
    return ""


def _children(p):
    return G.ls(p)


class Resolver:
    def __init__(self, catalog=None, home=None, system=None):
        self.catalog = catalog
        if home is None:
            home = catalog.home if catalog is not None else common.HOME
        self.home = Path(home)
        self.system = (catalog.system if catalog is not None else True) if system is None else system
        self.icons = {}
        self.by_name, self.by_exe, self.by_desktop = {}, {}, {}
        self._heroic = None
        self.cache = {}
        self.created = time.monotonic()
        self._index_icons()
        self._index_desktop()

    def roots(self):
        out = [(self.home / ".config", self.home / ".local/share")]
        for fp in _children(self.home / ".var/app"):
            if fp.is_dir():
                out.append((fp / "config", fp / "data"))
        return out

    def _theme(self):
        for p, section, key in (
            (self.home / ".config/kdeglobals", "Icons", "Theme"),
            (self.home / ".config/gtk-3.0/settings.ini", "Settings", "gtk-icon-theme-name"),
            (self.home / ".config/gtk-4.0/settings.ini", "Settings", "gtk-icon-theme-name"),
        ):
            try:
                v = G.ini(p).get(section, key, fallback="").strip()
                if v:
                    return v
            except Exception:
                pass
        return ""

    def _index_icons(self):
        h = self.home
        roots = [h / ".icons", h / ".local/share/icons",
                 h / ".local/share/flatpak/exports/share/icons"]
        for fp in _children(h / ".var/app"):
            local = fp / "data/icons"
            if local.is_dir():
                roots.append(local)
        pixmaps = []
        if self.system:
            roots += [Path("/var/lib/flatpak/exports/share/icons"), Path("/usr/local/share/icons"),
                      Path("/usr/share/icons"), Path("/var/lib/snapd/desktop/icons")]
            pixmaps += [Path("/usr/local/share/pixmaps"), Path("/usr/share/pixmaps")]
        theme = self._theme()
        scores = {}

        def walk(root, flat=False):
            if not root.is_dir():
                return
            seen = set()
            for base, dirs, files in os.walk(root, followlinks=True):
                try:
                    real = os.path.realpath(base)
                except OSError:
                    continue
                if real in seen:
                    dirs[:] = []
                    continue
                seen.add(real)
                rel = Path(base).relative_to(root).parts
                if len(rel) >= 5:
                    dirs[:] = []
                dirs.sort()
                for fn in files:
                    stem, ext = os.path.splitext(fn)
                    if ext.lower() not in EXT:
                        continue
                    p = os.path.join(base, fn)
                    th = rel[0] if rel and not flat else ""
                    rank = 0 if theme and th == theme else 1 if th == "hicolor" else \
                        2 if th in ("breeze", "Adwaita", "breeze-dark") else 3
                    if stem.endswith("-symbolic") or "symbolic" in rel:
                        rank += 10
                    size = 0
                    for part in rel:
                        m = re.fullmatch(r"(\d+)(?:x\d+)?", part)
                        if m:
                            size = int(m.group(1))
                        elif part == "scalable":
                            size = 128
                    # Prefer a reasonably large icon, but keep the user's theme first.
                    score = (rank, abs(128 - size) if size else 100, 0 if ext.lower() == ".png" else 1)
                    old = self.icons.get(stem)
                    if old is None or score < scores[stem]:
                        self.icons[stem] = p
                        scores[stem] = score

        for r in roots:
            walk(r)
        for r in pixmaps:
            walk(r, flat=True)
        self.flat_roots = roots

    def _index_desktop(self):
        dirs = [self.home / ".local/share/applications", self.home / "Desktop",
                self.home / ".local/share/flatpak/exports/share/applications"]
        for fp in _children(self.home / ".var/app"):
            p = fp / "data/applications"
            if p.is_dir():
                dirs.append(p)
        if self.system:
            dirs += [Path("/var/lib/flatpak/exports/share/applications"), Path("/usr/local/share/applications"),
                     Path("/usr/share/applications"), Path("/var/lib/snapd/desktop/applications")]
        aliases = getattr(self.catalog, "aliases", {}) or {}
        self.alias_icons = {}
        for d in dirs:
            for p in _children(d):
                if p.suffix != ".desktop":
                    continue
                cp = G.ini(p)
                if not cp.has_section("Desktop Entry"):
                    continue
                de = cp["Desktop Entry"]
                icon = de.get("Icon", "").strip()
                if not icon:
                    continue
                self.by_desktop.setdefault(p.stem, icon)
                name = norm(de.get("Name", ""))
                if name:
                    self.by_name.setdefault(name, [])
                    if icon not in self.by_name[name]:
                        self.by_name[name].append(icon)
                old = "desktop:" + p.stem
                if old in aliases:
                    self.alias_icons.setdefault(aliases[old], []).append(icon)
                try:
                    args = shlex.split(de.get("Exec", ""))
                except ValueError:
                    args = []
                flat = next((a for a in args[:1] if G.base(a) == "flatpak"), "")
                for a in args:
                    if a.startswith("/") and G.base(a).lower() not in (
                            "env", "sh", "bash", "wine", "wine64", "python", "python3", "flatpak", "xdg-open"):
                        self.by_exe.setdefault(a, []).append(icon)
                    elif flat and a == p.stem:
                        self.by_exe.setdefault("flatpak:" + a, []).append(icon)

    def lookup(self, name):
        if not name or not isinstance(name, str):
            return ""
        if name.startswith("file://"):
            name = unquote(urlparse(name).path)
        elif name.startswith("~/"):
            name = str(self.home / name[2:])
        if name.startswith("/"):
            return image(name)
        if "/" in name or "\x00" in name:
            return ""
        for n in dict.fromkeys((name, os.path.splitext(name)[0] if name.lower().endswith(EXT) else name)):
            p = self.icons.get(n)
            if p:
                found = image(p)
                if found:
                    return found
        return ""

    def first(self, values):
        for v in values:
            found = self.lookup(v)
            if found:
                return found
        return ""

    def steam_roots(self):
        out = []
        for parent in [self.home, self.home / ".var/app/com.valvesoftware.Steam",
                       self.home / "snap/steam/common"]:
            for rel in (".steam/steam", ".steam/root", ".steam/debian-installation", ".steam/ubuntu-auto-install",
                        ".local/share/Steam", ".var/app/com.valvesoftware.Steam"):
                p = parent / rel
                if p.is_dir() and p not in out:
                    out.append(p)
        return out

    def steam(self, key):
        aid = key.split(":", 1)[1] if ":" in key else ""
        if not aid.isdigit():
            return ""
        for root in self.steam_roots():
            cache = root / "appcache/librarycache"
            candidates = [cache / f"{aid}_icon.{e}" for e in ("jpg", "png", "jpeg", "ico")]
            folder = cache / aid
            if folder.is_dir():
                children = _children(folder)
                candidates += [p for p in children if p.name.lower().startswith("icon")]
                # Newer Steam stores the small square icon under a hash name.
                candidates += [p for p in children if re.fullmatch(r"[0-9a-fA-F]{32,64}\.(jpg|jpeg|png)", p.name)]
                for p in children:
                    if p.is_dir():
                        candidates += [x for x in _children(p)
                                       if re.fullmatch(r"(icon|[0-9a-fA-F]{32,64})\.(jpg|jpeg|png)", x.name)]
            for c in candidates:
                found = image(c)
                if found:
                    return found
            found = self.lookup("steam_icon_" + aid)
            if found:
                return found
        found = self.lookup("steam_icon_" + aid)
        if found:
            return found
        # Custom artwork chosen in Steam.
        for root in self.steam_roots():
            for user in _children(root / "userdata"):
                grid = user / "config/grid"
                for suffix in ("", "p", "_hero"):
                    for ext in ("png", "jpg", "jpeg", "webp"):
                        found = image(grid / f"{aid}{suffix}.{ext}")
                        if found:
                            return found
            cache = root / "appcache/librarycache"
            for p in (cache / aid / "header.jpg", cache / aid / "library_600x900.jpg",
                      cache / f"{aid}_header.jpg", cache / f"{aid}_library_600x900.jpg",
                      cache / aid / "logo.png", cache / f"{aid}_logo.png"):
                found = image(p)
                if found:
                    return found
        return ""

    def heroic(self):
        if self._heroic is not None:
            return self._heroic
        self._heroic = {}
        for c, _ in self.roots():
            hero = c / "heroic"
            if not hero.is_dir():
                continue
            files = [hero / "store_cache" / n for n in
                     ("gog_library.json", "nile_library.json", "legendary_library.json", "zoom_library.json")]
            files += [hero / "sideload_apps/library.json", hero / "store_cache/steam_library.json"]
            legendary = [c / "legendary/metadata", hero / "legendaryConfig/legendary/metadata"]
            for folder in legendary:
                files += [p for p in _children(folder) if p.suffix == ".json"]

            def visit(v, depth=0):
                if depth > 5:
                    return
                if isinstance(v, list):
                    for x in v:
                        visit(x, depth + 1)
                    return
                if not isinstance(v, dict):
                    return
                art = [v.get(k) for k in ("art_icon", "art_square", "art_cover", "icon", "image")
                       if isinstance(v.get(k), str) and v.get(k)]
                if art:
                    ids = [v.get(k) for k in ("app_name", "appName", "id")]
                    for i in ids:
                        if isinstance(i, (str, int)) and str(i):
                            self._heroic.setdefault(str(i), []).extend((hero, a) for a in art)
                if v.get("app_name") is None and isinstance(v.get("metadata"), dict):
                    pass
                for k in ("games", "library", "items", "data"):
                    if k in v:
                        visit(v[k], depth + 1)

            for p in files:
                if not p.is_file():
                    continue
                data = G.read_json(p, {})
                visit(data)
                if p.parent.name == "metadata" and isinstance(data, dict):
                    meta = G.D(data.get("metadata"))
                    for im in G.L(meta.get("keyImages")):
                        im = G.D(im)
                        if isinstance(im.get("url"), str):
                            self._heroic.setdefault(p.stem, []).append((hero, im["url"]))
        return self._heroic

    def store_art(self, key, g):
        prefix, _, app = key.partition(":")
        if prefix in ("epic", "gog", "amazon", "heroic"):
            for hero, art in self.heroic().get(app, []):
                if art.startswith(("http://", "https://")):
                    p = hero / "images-cache" / hashlib.sha256(art.encode()).hexdigest()
                    found = image(p)
                else:
                    found = self.lookup(art) if art.startswith(("/", "file://")) else ""
                if found:
                    return found
            for c, _ in self.roots():
                hero = c / "heroic"
                for folder in (hero / "images", hero / "images-cache", hero / "custom-images"):
                    if app and "/" not in app:
                        for ext in EXT:
                            found = image(folder / (app + ext))
                            if found:
                                return found
        if prefix == "lutris" and app and "/" not in app:
            for c, d in self.roots():
                found = self.lookup("lutris_" + app)
                if found:
                    return found
                for p in [d / "lutris/icons" / f"lutris_{app}.png", d / "lutris/icons" / f"{app}.png"] + \
                         [d / "lutris" / sub / (app + ext) for sub in ("coverart", "banners") for ext in EXT]:
                    found = image(p)
                    if found:
                        return found
        return ""

    def appimage(self, path):
        p = Path(path)
        if p.is_dir():
            roots = [p]
        else:
            roots = [Path(str(p) + ".extracted")]
        for root in roots:
            found = image(root / ".DirIcon")
            if found:
                return found
        if not p.is_file() or not p.name.lower().endswith(".appimage"):
            return ""
        try:
            st = p.stat()
        except OSError:
            return ""
        cache = Path(common.STATE_DIR) / "outbound-icons"
        token = hashlib.sha256(f"{p}|{st.st_size}|{st.st_mtime_ns}".encode()).hexdigest()[:24]
        saved = cache / (token + ".img")
        found = image(saved)
        if found:
            return found
        missing = cache / (token + ".none")
        if missing.exists():
            return ""

        try:
            data = _embedded_appimage_icon(p)
            cache.mkdir(parents=True, exist_ok=True, mode=0o700)
            if not data:
                missing.touch(mode=0o600)
                return ""
            fd, tmp = tempfile.mkstemp(dir=cache, prefix=".icon-")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
                if not image(tmp):
                    return ""
                os.replace(tmp, saved)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            return str(saved)
        except (OSError, ValueError, struct.error):
            return ""

    def resolve(self, row):
        key = str(row.get("id") or "")
        category = row.get("category") or ""
        name = str(row.get("name") or "")
        existing = str(row.get("icon") or "")
        ck = (key, name, category, existing)
        if ck in self.cache:
            return self.cache[ck]

        g = (getattr(self.catalog, "games", {}) or {}).get(key, {}) if self.catalog is not None else {}
        generic = set(A.CAT_ICON.values())
        result = ""

        if key.startswith(("steam:", "steam-shortcut:")):
            result = self.steam(key)

        if not result and existing and existing not in generic:
            result = self.lookup(existing)

        if not result:
            candidates = list(self.alias_icons.get(key, []))
            prefix, _, rest = key.partition(":")
            if prefix in ("desktop", "flatpak"):
                candidates.append(self.by_desktop.get(rest, ""))
            if prefix == "snap":
                candidates.append(self.by_desktop.get(rest + "_" + rest, ""))
                if self.system and rest and "/" not in rest:
                    candidates += [str(Path("/snap") / rest / "current/meta/gui" / n)
                                   for n in ("icon.png", "icon.svg", "icon.jpg")]
            for fp in list(g.get("flatpaks") or []) + ([row.get("flatpak")] if row.get("flatpak") else []):
                candidates += [self.by_desktop.get(fp, ""), fp]
            if prefix == "flatpak":
                candidates.append(rest)
            for f in g.get("files") or []:
                candidates += self.by_exe.get(f, [])
                b = G.base(f)
                if b.lower().endswith(".exe"):
                    candidates += [b[:-4], b[:-4].lower()]
            for folder in g.get("paths") or []:
                fp = str(folder).rstrip("/") + "/"
                for exe, icons in self.by_exe.items():
                    if exe.startswith(fp):
                        candidates += icons
            candidates += self.by_name.get(norm(name), [])
            if g.get("name") and g.get("name") != name:
                candidates += self.by_name.get(norm(g["name"]), [])
            result = self.first(candidates)

        if not result:
            result = self.store_art(key, g)

        if not result:
            named = list(NAMED.get(key, []))
            named += OTHER_NAMES.get(name, [])
            if category == A.CLOUD:
                for pattern, values in CLOUD_NAMES:
                    if re.search(pattern, name):
                        named += values
                        break
            if key.startswith("app:"):
                named.append(key[4:])
            elif key.startswith("snap:"):
                named.append(key[5:])
            elif key.startswith("service:"):
                named.append(key.rsplit(":", 1)[-1])
            elif key.startswith("vr:"):
                named.append(key[3:])
            elif key.startswith("launcher:"):
                named.append(key[9:])
            if key.startswith(("launcher:", "vr:")) and name:
                named += [name.lower(), name]
            result = self.first(named)

        if not result:
            files = list(g.get("files") or [])
            if key.startswith("appimage:") and str(row.get("detail") or "").startswith("/"):
                files.insert(0, str(row["detail"]))
            if row.get("appimage"):
                files.insert(0, row["appimage"])
            for f in files[:4]:
                if str(f).lower().endswith(".appimage"):
                    result = self.appimage(f)
                    if result:
                        break

        if not result and g:
            broad = {"/", str(self.home), "/usr", "/usr/bin", "/opt", "/usr/games",
                     str(self.home / ".local/bin"), str(self.home / "Games")}
            folders = [p for p in (g.get("paths") or []) if p and p not in broad]
            for folder in folders[:3]:
                for stem in ("icon", ".DirIcon", norm(name), str(g.get("name") or "")):
                    if not stem:
                        continue
                    for ext in (("",) if stem == ".DirIcon" else EXT):
                        result = image(Path(folder) / (stem + ext))
                        if result:
                            break
                    if result:
                        break
                if result:
                    break

        if not result and category == A.CLOUD:
            result = self.first(["folder-cloud", "folder-remote", "cloud"])
        if not result and existing:
            result = self.lookup(existing)
        if not result:
            fallback = A.CAT_ICON.get(category, "application-x-executable")
            result = self.first([fallback, "application-x-executable", "applications-other"]) or fallback
        self.cache[ck] = result
        return result


class _SquashFS:
    """Read one icon out of an AppImage without starting the AppImage."""
    def __init__(self, path):
        self.f = open(path, "rb")
        try:
            head = self.f.read(64)
            if len(head) < 64 or head[4:6] != b"\x02\x01" or head[8:11] != b"AI\x02":
                raise ValueError("not a 64-bit AppImage")
            shoff = struct.unpack_from("<Q", head, 40)[0]
            ent, num = struct.unpack_from("<HH", head, 58)
            self.base = shoff + ent * num
            self.f.seek(self.base)
            h = self.f.read(96)
            v = struct.unpack("<IIIIIHHHHHHQQQQQQQQ", h)
            if v[0] != 0x73717368 or v[9] != 4:
                raise ValueError("not squashfs")
            self.block = v[3]
            if not 4096 <= self.block <= 1024 * 1024:
                raise ValueError("invalid block size")
            self.comp = v[5]
            self.root = v[11]
            self.inodes, self.dirs, self.fragments = v[15], v[16], v[17]
            self.meta_cache = {}
        except BaseException:
            self.f.close()
            raise

    def unpack(self, data, compressed, limit):
        if not compressed:
            return data
        if self.comp == 1:
            out = zlib.decompress(data)
        elif self.comp == 4:
            out = lzma.decompress(data)
        elif self.comp in (5, 6):
            import ctypes, ctypes.util
            if self.comp == 6:
                lib = ctypes.CDLL(ctypes.util.find_library("zstd") or "libzstd.so.1")
                fn = lib.ZSTD_decompress
                fn.restype = ctypes.c_size_t
                fn.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t]
                lib.ZSTD_isError.argtypes = [ctypes.c_size_t]
                lib.ZSTD_isError.restype = ctypes.c_uint
            else:
                lib = ctypes.CDLL(ctypes.util.find_library("lz4") or "liblz4.so.1")
                fn = lib.LZ4_decompress_safe
                fn.restype = ctypes.c_int
                fn.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
            buf = ctypes.create_string_buffer(limit)
            if self.comp == 6:
                n = fn(buf, limit, data, len(data))
                if lib.ZSTD_isError(n):
                    raise ValueError("zstd error")
            else:
                n = fn(data, buf, len(data), limit)
                if n < 0:
                    raise ValueError("lz4 error")
            out = buf.raw[:n]
        else:
            raise ValueError("unsupported compression")
        if len(out) > limit:
            raise ValueError("decompressed block too large")
        return out

    def meta(self, pos):
        if pos not in self.meta_cache:
            self.f.seek(self.base + pos)
            hdr = self.f.read(2)
            if len(hdr) != 2:
                raise ValueError("truncated metadata")
            n = struct.unpack("<H", hdr)[0]
            size = n & 0x7FFF
            data = self.unpack(self.f.read(size), not bool(n & 0x8000), 8192)
            self.meta_cache[pos] = (data, pos + 2 + size)
        return self.meta_cache[pos]

    def stream(self, table, block, offset, size):
        pos = table + block
        out = bytearray()
        while len(out) < size:
            data, nxt = self.meta(pos)
            if offset > len(data):
                raise ValueError("invalid metadata offset")
            out += data[offset:offset + size - len(out)]
            offset = 0
            pos = nxt
            if not data:
                break
        return bytes(out)

    def inode(self, ref):
        block, offset = ref >> 16, ref & 0xFFFF
        # An inode with many block records can be larger than this; icons are small.
        return self.stream(self.inodes, block, offset, 2048)

    def listing(self, ref):
        d = self.inode(ref)
        typ = struct.unpack_from("<H", d, 0)[0]
        if typ == 1:
            start, _, size, offset, _ = struct.unpack_from("<IIHHI", d, 16)
        elif typ == 8:
            _, size, start, _, _, offset, _ = struct.unpack_from("<IIIIHHI", d, 16)
        else:
            raise ValueError("not a directory")
        size -= 3
        if size < 0 or size > 1024 * 1024:
            raise ValueError("invalid directory")
        raw = self.stream(self.dirs, start, offset, size)
        out = {}
        i = 0
        while i + 12 <= len(raw):
            count, start, _ = struct.unpack_from("<III", raw, i)
            i += 12
            for _ in range(count + 1):
                off, _, typ, n = struct.unpack_from("<HhHH", raw, i)
                i += 8
                name = raw[i:i+n+1].decode("utf-8", "replace")
                i += n + 1
                out[name] = (start << 16) | off
        return out

    def content(self, root, name, seen=None):
        seen = set() if seen is None else seen
        if name in seen or name not in root or len(seen) > 5:
            return b""
        seen.add(name)
        d = self.inode(root[name])
        typ = struct.unpack_from("<H", d, 0)[0]
        if typ in (3, 10):
            _, n = struct.unpack_from("<II", d, 16)
            target = d[24:24+n].decode("utf-8", "replace")
            if target.startswith("/") or "/" in target:
                return b""
            return self.content(root, target, seen)
        if typ == 2:
            start, frag, off, size = struct.unpack_from("<IIII", d, 16)
            pos = 32
        elif typ == 9:
            start, size, _, _, frag, off, _ = struct.unpack_from("<QQQIIII", d, 16)
            pos = 56
        else:
            return b""
        if size > MAX_IMAGE:
            return b""
        full = size // self.block if frag != 0xFFFFFFFF else (size + self.block - 1) // self.block
        out = bytearray()
        for i in range(full):
            if pos + 4 * (i + 1) > len(d):
                raise ValueError("too many blocks")
            n = struct.unpack_from("<I", d, pos + 4*i)[0]
            if n == 0:
                out += b"\x00" * self.block
                continue
            length = n & 0xFFFFFF
            self.f.seek(self.base + start)
            out += self.unpack(self.f.read(length), not bool(n & 0x1000000), self.block)
            start += length
        if frag != 0xFFFFFFFF:
            index, idx = divmod(frag, 8192 // 16)
            self.f.seek(self.base + self.fragments + index * 8)
            ptr = struct.unpack("<Q", self.f.read(8))[0]
            table, _ = self.meta(ptr)
            start, n, _ = struct.unpack_from("<QII", table, idx * 16)
            self.f.seek(self.base + start)
            fragment = self.unpack(self.f.read(n & 0xFFFFFF), not bool(n & 0x1000000), self.block)
            out += fragment[off:off + size - len(out)]
        return bytes(out[:size])


def _embedded_appimage_icon(path):
    sq = None
    try:
        sq = _SquashFS(path)
        root = sq.listing(sq.root)
        names = [".DirIcon"] + [n for n in sorted(root) if n.lower().endswith((".png", ".svg", ".xpm"))]
        for n in names:
            data = sq.content(root, n)
            if data:
                return data
    except (OSError, ValueError, struct.error, EOFError, IndexError, zlib.error, lzma.LZMAError, AttributeError):
        return b""
    finally:
        if sq is not None:
            sq.f.close()
    return b""



_lock = threading.RLock()
_cached = {"resolver": None, "catalog": None}


def get_resolver(catalog=None):
    if catalog is None:
        from . import outbound
        catalog = outbound.get_catalog()
    with _lock:
        r = _cached["resolver"]
        if r is None or _cached["catalog"] is not catalog or time.monotonic() - r.created > 60:
            r = Resolver(catalog)
            _cached.update(resolver=r, catalog=catalog)
        return r


def decorate(rows, catalog=None):
    try:
        r = get_resolver(catalog)
    except (OSError, ValueError, RuntimeError):
        return rows
    with _lock:
        for row in rows:
            try:
                row["icon"] = r.resolve(row)
            except (OSError, ValueError, TypeError, KeyError):
                row["icon"] = row.get("icon") or A.CAT_ICON.get(row.get("category"), "")
    return rows


def for_event(e):
    if not isinstance(e, dict):
        return common.app_icon()
    group = e.get("group_events")
    if isinstance(group, list) and group:
        ids = {str(x.get("app_id") or "") for x in group if isinstance(x, dict)}
        if len(ids) != 1:
            return common.app_icon()
        e = group[0]
    try:
        from . import outbound_explain
        info = outbound_explain.info_for(e)
        key = str(e.get("app_id") or "")
        inv = outbound_explain.outbound.load_inventory().get(key, {})
        row = {"id": key, "name": str(e.get("program") or ""), "category": info.get("category", ""),
               "flatpak": e.get("flatpak") or "",
               "icon": inv.get("icon", "") if isinstance(inv, dict) else ""}
        return get_resolver().resolve(row) or common.app_icon()
    except Exception:
        return common.app_icon()
