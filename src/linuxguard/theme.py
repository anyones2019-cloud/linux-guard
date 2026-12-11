# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Colours of the desktop, for the Linux Guard window.

The window is drawn with Qt's Fusion style (built into Qt, always there). Fusion can be given any palette, so
this module finds out what the desktop looks like and builds a matching palette:

* light or dark: the setting "appearance" (system | light | dark), else LG_DARK, else the desktop portal
  (org.freedesktop.appearance color-scheme), Qt's own answer, GNOME/Budgie/Cinnamon... gsettings
  (color-scheme, gtk-theme), GTK's settings.ini (also written by nwg-look, LXAppearance), xsettingsd,
  KDE's kdeglobals, GTK_THEME;
* accent colour: the setting "accent" (system | a preset | #rrggbb), else the portal's accent-color, GNOME's
  accent-color, KDE's AccentColor / selection colour, else the selection colour of the GTK theme;
* background and text colours: KDE's colour scheme (kdeglobals), otherwise the GTK theme's own colours
  (@define-color theme_bg_color ... in the theme's gtk.css), otherwise a neutral light or dark set.

Qt cannot draw with a GTK theme engine (the AppImage does not bundle GTK, and GTK 3 / GTK 4 themes are CSS
for GTK widgets), so the *colours* of the theme are followed, not its exact shapes, scroll bars or fonts.
"""
import configparser, os, re, shutil
from pathlib import Path

from .common import HOME, load_config

# ---------------------------------------------------------------- colour maths
def parse_color(s):
    """'#rgb', '#rrggbb', '#rrggbbaa', 'rgb(r,g,b)', 'rgba(...)' -> (r, g, b) or None."""
    if s is None:
        return None
    s = str(s).strip().strip("'\"").lower()
    m = re.fullmatch(r"#([0-9a-f]{3})", s)
    if m:
        return tuple(int(c * 2, 16) for c in m.group(1))
    m = re.fullmatch(r"#([0-9a-f]{6})(?:[0-9a-f]{2})?", s)
    if m:
        h = m.group(1)
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
    m = re.fullmatch(r"rgba?\(\s*([\d.]+%?)\s*,\s*([\d.]+%?)\s*,\s*([\d.]+%?)\s*(?:,\s*[\d.]+\s*)?\)", s)
    if m:
        out = []
        for v in m.groups():
            out.append(int(round(float(v[:-1]) * 2.55)) if v.endswith("%") else int(round(float(v))))
        return tuple(max(0, min(255, v)) for v in out)
    m = re.fullmatch(r"(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})", s)      # kdeglobals: 239,240,241
    if m:
        return tuple(max(0, min(255, int(v))) for v in m.groups())
    return NAMED.get(s)


NAMED = {"white": (255, 255, 255), "black": (0, 0, 0), "red": (255, 0, 0), "gray": (128, 128, 128),
         "grey": (128, 128, 128)}


def hexc(c):
    return "#%02x%02x%02x" % tuple(c)


def luminance(c):
    def f(v):
        v /= 255.0
        return v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4
    r, g, b = (f(x) for x in c)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def mix(a, b, t):
    """t = 0 -> a, t = 1 -> b."""
    return tuple(int(round(x + (y - x) * t)) for x, y in zip(a, b))


def is_dark(c):
    return luminance(c) < 0.18


def readable(fg, bg, minimum=4.5):
    """fg moved towards black or white (whichever helps) until it has `minimum` contrast against bg."""
    fg = tuple(fg)
    if contrast(fg, bg) >= minimum:
        return fg
    target = (0, 0, 0) if luminance(bg) > 0.18 else (255, 255, 255)
    best = fg
    for i in range(1, 21):
        best = mix(fg, target, i / 20.0)
        if contrast(best, bg) >= minimum:
            return best
    return best


def hue(c):
    import colorsys
    h, _l, s = colorsys.rgb_to_hls(*(x / 255.0 for x in c))
    return h * 360.0, s


def hue_distance(a, b):
    d = abs(hue(a)[0] - hue(b)[0]) % 360.0
    return min(d, 360.0 - d)


# ---------------------------------------------------------------- status colours (green / amber / red / grey)
# Base shades: deep ones for light backgrounds, bright ones for dark backgrounds. Each is then pushed until it
# reaches WCAG AA (4.5:1) against the real background, and moved in hue if it would be mistaken for the accent.
STATUS_BASE = {
    False: {"good": (27, 122, 58), "warn": (150, 84, 0), "bad": (183, 28, 43), "muted": (90, 90, 90)},
    True: {"good": (98, 214, 128), "warn": (255, 183, 77), "bad": (255, 112, 112), "muted": (170, 170, 170)},
}
STATUS_ALT = {   # used when the accent is close in hue to the status colour
    "good": [(20, 140, 150), (70, 200, 210)],       # teal
    "warn": [(170, 120, 0), (255, 205, 90)],
    "bad": [(190, 30, 110), (255, 120, 190)],       # crimson / pink
    "muted": [(90, 90, 90), (170, 170, 170)],
}


def status_colors(dark, backgrounds, accent=None):
    """{'good','warn','bad','muted': (r,g,b)} readable (>= 4.5:1) on every colour in `backgrounds`."""
    out = {}
    for key, (light_c, dark_c) in ((k, (STATUS_BASE[False][k], STATUS_BASE[True][k])) for k in STATUS_BASE[False]):
        c = dark_c if dark else light_c
        if accent is not None and key != "muted" and hue(accent)[1] > 0.35 and hue_distance(accent, c) < 22:
            alt = STATUS_ALT[key][1 if dark else 0]
            if hue_distance(accent, alt) > hue_distance(accent, c):
                c = alt
        for bg in backgrounds:
            c = readable(c, bg, 4.5)
        out[key] = c
    return out


# ---------------------------------------------------------------- known accents
GNOME_ACCENTS = {          # libadwaita accent colours (GNOME 47+)
    "blue": (53, 132, 228), "teal": (33, 144, 164), "green": (58, 148, 74), "yellow": (200, 136, 0),
    "orange": (237, 91, 0), "red": (230, 45, 66), "pink": (213, 97, 153), "purple": (145, 65, 172),
    "slate": (111, 131, 150),
}
PRESETS = dict(GNOME_ACCENTS)
PRESETS.update({
    "neon-pink": (255, 43, 214), "neon-cyan": (0, 240, 255), "neon-green": (57, 255, 20),
})
ACCENT_CHOICES = ("system",) + tuple(PRESETS)

# theme-name -> (background, text, base, accent) for themes whose gtk.css we cannot read (built into GTK) or
# that only exist as a name. Values are approximations of each theme's window colours.
KNOWN_THEMES = {
    "adwaita": ((250, 250, 250), (0, 0, 6), (255, 255, 255), (53, 132, 228)),
    "adwaita-dark": ((36, 36, 36), (255, 255, 255), (30, 30, 30), (120, 174, 237)),
    "highcontrast": ((255, 255, 255), (0, 0, 0), (255, 255, 255), (0, 0, 0)),
    "highcontrastinverse": ((0, 0, 0), (255, 255, 255), (0, 0, 0), (255, 255, 255)),
}


def _run(cmd, timeout=3):
    import subprocess
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except Exception:
        return ""


def _config_home():
    return Path(os.environ.get("XDG_CONFIG_HOME") or (HOME / ".config"))


def _ini(path):
    cp = configparser.RawConfigParser(strict=False, delimiters=("=",))
    cp.optionxform = str
    try:
        cp.read(path, encoding="utf-8")
    except Exception:
        pass
    return cp


# ---------------------------------------------------------------- theme name
def gtk_theme_name():
    """The GTK theme the user chose, and where the name came from."""
    v = os.environ.get("GTK_THEME", "").split(":")[0].strip()
    if v:
        return v, "GTK_THEME"
    for d in ("gtk-4.0", "gtk-3.0"):
        cp = _ini(_config_home() / d / "settings.ini")
        if cp.has_option("Settings", "gtk-theme-name"):
            return cp.get("Settings", "gtk-theme-name").strip(), f"{d}/settings.ini"
    xd = _config_home() / "xsettingsd" / "xsettingsd.conf"
    try:
        m = re.search(r'Net/ThemeName\s+"([^"]+)"', xd.read_text(errors="ignore"))
        if m:
            return m.group(1), "xsettingsd"
    except OSError:
        pass
    if shutil.which("gsettings"):
        out = _run(["gsettings", "get", "org.gnome.desktop.interface", "gtk-theme"]).strip("'\" ")
        if out:
            return out, "gsettings"
    return "", ""


def prefer_dark_flag():
    for d in ("gtk-4.0", "gtk-3.0"):
        cp = _ini(_config_home() / d / "settings.ini")
        for k in ("gtk-application-prefer-dark-theme",):
            if cp.has_option("Settings", k):
                return cp.get("Settings", k).strip().lower() in ("1", "true", "yes")
    return None


def kdeglobals():
    for p in (_config_home() / "kdeglobals",):
        if p.exists():
            return _ini(p)
    return None


# ---------------------------------------------------------------- light / dark
def _portal_read(key):
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and not os.path.exists(f"/run/user/{os.getuid()}/bus"):
        return ""
    if shutil.which("gdbus"):
        return _run(["gdbus", "call", "--session", "--timeout", "2", "--dest", "org.freedesktop.portal.Desktop",
                     "--object-path", "/org/freedesktop/portal/desktop", "--method",
                     "org.freedesktop.portal.Settings.ReadOne", "org.freedesktop.appearance", key])
    if shutil.which("dbus-send"):
        return _run(["dbus-send", "--session", "--print-reply", "--reply-timeout=2000",
                     "--dest=org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                     "org.freedesktop.portal.Settings.ReadOne", "string:org.freedesktop.appearance", f"string:{key}"])
    return ""


def system_dark(qt_scheme=None, theme_bg=None):
    """(dark: bool, source: str) for the desktop's own preference."""
    v = os.environ.get("LG_DARK")
    if v in ("0", "1"):
        return v == "1", "LG_DARK"
    out = _portal_read("color-scheme")
    if "uint32 1" in out:
        return True, "portal"
    if "uint32 2" in out:
        return False, "portal"
    if qt_scheme == "dark":
        return True, "Qt platform theme"
    if shutil.which("gsettings"):
        cs = _run(["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"])
        if "prefer-dark" in cs:
            return True, "gsettings color-scheme"
        if "prefer-light" in cs:
            return False, "gsettings color-scheme"
    kde = kdeglobals()
    if kde is not None:
        for sec, key in (("General", "ColorScheme"), ("KDE", "LookAndFeelPackage")):
            if kde.has_option(sec, key):
                name = kde.get(sec, key).lower()
                if "dark" in name:
                    return True, "kdeglobals"
                if sec == "General":
                    bg = kde_colors(kde).get("window")
                    if bg:
                        return is_dark(bg), "kdeglobals colours"
    flag = prefer_dark_flag()
    if flag:
        return True, "settings.ini prefer-dark"
    name, src = gtk_theme_name()
    if name and re.search(r"dark|black|inverse|nord|dracula|mocha|macchiato|frappe", name.lower()):
        return True, f"theme name ({src})"
    if theme_bg is not None:
        return is_dark(theme_bg), "theme background"
    if qt_scheme == "light":
        return False, "Qt platform theme"
    return False, "default (light)"


# ---------------------------------------------------------------- colours from the desktop
def kde_colors(kde=None):
    kde = kde if kde is not None else kdeglobals()
    res = {}
    if kde is None:
        return res
    def get(sec, key):
        return parse_color(kde.get(sec, key)) if kde.has_option(sec, key) else None
    res["window"] = get("Colors:Window", "BackgroundNormal")
    res["window_fg"] = get("Colors:Window", "ForegroundNormal")
    res["base"] = get("Colors:View", "BackgroundNormal")
    res["base_fg"] = get("Colors:View", "ForegroundNormal")
    res["button"] = get("Colors:Button", "BackgroundNormal")
    res["button_fg"] = get("Colors:Button", "ForegroundNormal")
    res["accent"] = get("General", "AccentColor") or get("Colors:Selection", "BackgroundNormal")
    res["selection_fg"] = get("Colors:Selection", "ForegroundNormal")
    return {k: v for k, v in res.items() if v}


_DEF_RE = re.compile(r"@define-color\s+([\w-]+)\s+([^;]+);")


def gtk_theme_colors(name):
    """Colours of a GTK 3 theme from its gtk.css @define-color lines (theme_bg_color, theme_fg_color,
    theme_base_color, theme_selected_bg_color). {} when the theme has no readable gtk.css."""
    if not name:
        return {}
    dirs = [HOME / ".themes", _config_home() / "gtk-3.0", HOME / ".local/share/themes",
            Path("/usr/local/share/themes"), Path("/usr/share/themes")]
    txt = None
    for d in dirs:
        for sub in ("gtk-3.0", "gtk-3.20", ""):
            f = d / name / sub / "gtk.css" if sub else d / name / "gtk.css"
            try:
                if f.is_file() and f.stat().st_size > 0:
                    txt = f.read_text(errors="ignore")
                    break
            except OSError:
                pass
        if txt is not None:
            break
    if txt is None:
        return {}
    defs = {}
    for k, v in _DEF_RE.findall(txt):
        defs.setdefault(k, v.strip())

    def resolve(v, depth=0):
        v = v.strip()
        if depth > 6:
            return None
        if v.startswith("@"):
            nxt = defs.get(v[1:])
            return resolve(nxt, depth + 1) if nxt else None
        m = re.fullmatch(r"(?:shade|mix)\((.*)\)", v)
        if m and v.startswith("shade"):
            parts = [p.strip() for p in m.group(1).split(",")]
            c = resolve(parts[0], depth + 1)
            try:
                fac = float(parts[1])
            except (ValueError, IndexError):
                return c
            if c is None:
                return None
            return mix(c, (255, 255, 255), min(1.0, fac - 1.0)) if fac > 1 else mix((0, 0, 0), c, fac)
        return parse_color(v)

    out = {}
    for key, names in (("window", ("theme_bg_color",)), ("window_fg", ("theme_fg_color",)),
                       ("base", ("theme_base_color",)), ("base_fg", ("theme_text_color",)),
                       ("accent", ("theme_selected_bg_color",)),
                       ("selection_fg", ("theme_selected_fg_color",))):
        for n in names:
            if n in defs:
                c = resolve(defs[n])
                if c:
                    out[key] = c
                    break
    return out


def portal_accent():
    out = _portal_read("accent-color")
    m = re.search(r"\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)\s*\)", out)
    if not m:
        return None
    vals = [float(x) for x in m.groups()]
    if any(v < 0 for v in vals):
        return None                                   # no accent set
    return tuple(max(0, min(255, int(round(v * 255)))) for v in vals)


def gnome_accent():
    if shutil.which("gsettings"):
        v = _run(["gsettings", "get", "org.gnome.desktop.interface", "accent-color"]).strip("'\" ")
        return GNOME_ACCENTS.get(v)
    return None


# ---------------------------------------------------------------- the result
class Theme:
    def __init__(self, dark, bg, fg, base, base_fg, button, accent, source, accent_source, theme_name):
        self.dark, self.bg, self.fg, self.base, self.base_fg = dark, bg, fg, base, base_fg
        self.button, self.accent = button, accent
        self.source, self.accent_source, self.theme_name = source, accent_source, theme_name
        self.status = status_colors(dark, [bg, base, button], accent)

    def accent_text(self):
        """Text colour to put on the accent (selection)."""
        return (0, 0, 0) if contrast((0, 0, 0), self.accent) >= contrast((255, 255, 255), self.accent) else (255, 255, 255)

    def summary(self):
        return (f"{'dark' if self.dark else 'light'} ({self.source}); theme '{self.theme_name or '-'}'; "
                f"accent {hexc(self.accent)} ({self.accent_source})")


LIGHT = dict(bg=(246, 245, 244), fg=(0, 0, 6), base=(255, 255, 255), button=(246, 245, 244))
DARK = dict(bg=(36, 36, 36), fg=(255, 255, 255), base=(30, 30, 30), button=(48, 48, 48))


def detect(cfg=None, qt_scheme=None, platform_palette=None):
    cfg = cfg if cfg is not None else _safe_cfg()
    theme_name, _src = gtk_theme_name()
    kde = kde_colors()
    gtk = gtk_theme_colors(theme_name) if not kde else {}
    known = KNOWN_THEMES.get(theme_name.lower().replace(" ", ""), {}) if not (kde or gtk) else {}
    colors = dict(kde or gtk)
    if not colors and platform_palette and platform_palette.get("window"):
        # colours Qt itself got from the platform theme (xdg-desktop-portal / GTK / KDE); only when they are
        # not just Qt's built-in default light palette
        pw = tuple(platform_palette["window"])
        if pw not in ((239, 239, 239), (240, 240, 240), (236, 236, 236)):
            colors = {k: tuple(v) for k, v in platform_palette.items() if v}
    if known and not colors:
        colors = dict(zip(("window", "window_fg", "base", "accent"), known))

    mode = str(cfg.get("appearance", "system")).lower()
    if mode in ("light", "dark"):
        dark, source = mode == "dark", "setting"
    else:
        dark, source = system_dark(qt_scheme, colors.get("window"))

    fallback = DARK if dark else LIGHT
    bg = colors.get("window") or fallback["bg"]
    # the desktop's colours must agree with the chosen mode (e.g. setting Light while the theme is dark)
    if is_dark(bg) != dark:
        bg = fallback["bg"]
        colors = {}
    fg = colors.get("window_fg") or fallback["fg"]
    base = colors.get("base") or fallback["base"]
    if is_dark(base) != dark:
        base = fallback["base"]
    base_fg = colors.get("base_fg") or fg
    button = colors.get("button") or bg
    if is_dark(button) != dark:
        button = fallback["button"]
    fg = readable(fg, bg, 4.5)
    base_fg = readable(base_fg, base, 4.5)

    accent, asrc = None, ""
    want = str(cfg.get("accent", "system")).lower()
    if want != "system":
        accent = PRESETS.get(want) or parse_color(want)
        asrc = "setting"
    if accent is None:
        for fn, nm in ((portal_accent, "portal"), (gnome_accent, "gsettings accent-color")):
            accent = fn()
            if accent:
                asrc = nm
                break
    if accent is None and colors.get("accent"):
        accent, asrc = colors["accent"], "KDE colours" if kde else "GTK theme"
    if accent is None:
        accent, asrc = ((120, 174, 237) if dark else (53, 132, 228)), "default"
    return Theme(dark, bg, fg, base, base_fg, button, accent, source, asrc, theme_name)


def _safe_cfg():
    try:
        return load_config()
    except Exception:
        return {}
