# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Paths, config, action log, notifications and small helpers."""
import json, os, re, shutil, subprocess, time, hashlib
from pathlib import Path

from . import APP, APP_NAME

HOME = Path(os.environ.get("HOME", str(Path.home())))


def _xdg(var, default):
    v = os.environ.get(var)
    return Path(v) if v else HOME / default


DATA = _xdg("XDG_DATA_HOME", ".local/share") / APP
CONF_DIR = _xdg("XDG_CONFIG_HOME", ".config") / APP
CONF_FILE = CONF_DIR / "config.json"
DB_DIR = DATA / "clamav-db"          # official ClamAV CVDs (freshclam keeps them up to date)
LMD_DIR = DATA / "lmd-sigs"          # Linux Malware Detect ClamAV-format signatures
YARA_DIR = DATA / "yara"             # YARA Forge core rules (downloaded on first update)
QUAR_DIR = DATA / "quarantine"
STATE_DIR = DATA / "state"
LOG_FILE = DATA / "actions.jsonl"
UNIT_DIR = _xdg("XDG_CONFIG_HOME", ".config") / "systemd" / "user"
AUTOSTART_DIR = _xdg("XDG_CONFIG_HOME", ".config") / "autostart"

DEFAULTS = {
    "auto_delete_days": 7,      # 0 = delete straight away, -1 = never
    "yara_action": "warn",      # warn | quarantine  (YARA hits are "suspicious", never auto-deleted)
    "use_yara": True,
    "email_client": "auto",     # auto | thunderbird | kmail | evolution | none
    "email_paths": [],          # extra mbox files / maildir folders
    "watch_dirs": [],           # empty = your Downloads folder
    "max_file_mb": 500,
    "steam_lan": False,         # firewall: allow Steam Remote Play / LAN streaming in
    "update_before_scan": True,   # refresh signatures before a scan (skipped if recent / offline)
    "update_interval_min": 60,    # ...but not if the last good update is younger than this
    "scan_exclude": ["~/.cache", "~/.local/share/Steam/steamapps", "~/.steam/steam/steamapps"],
    "schedule": "off",            # scheduled QUICK scan: off | daily | weekly | monthly | yearly
    "schedule_type": "quick",     # (old, kept for compatibility; the schedule above is the quick one)
    "schedule_full": "off",       # scheduled FULL scan: off | daily | weekly | monthly | yearly
    "schedule_full_time": "12:30",
    "schedule_full_weekday": "Mon",
    "schedule_time": "12:30",     # HH:MM, local time (a laptop that was off catches up when it starts)
    "schedule_weekday": "Mon",    # weekly scans run on this day
    "media_usb": True,            # scan USB drives (USB-A and USB-C sticks, card readers) when they are mounted
    "media_optical": True,        # scan CDs / DVDs when they are mounted
    "media_scan_type": "quick",   # quick (top folders, capped) | full (the whole drive)
    "offer_master_password": True,  # offer to set a master password when protection is first turned on
    "update_check": True,         # about once a day, ask GitHub if a newer Linux Guard is out (never installs by itself)
    "tray_minimize": True,        # closing the window keeps Linux Guard in the system tray (when there is a tray)
    "tray_autostart": True,       # start the tray icon at login (XDG autostart entry, added by install)
    "arch_news": True,            # Arch news watch (only on Arch-based systems)
    "arch_news_pause": False,     # pause pacman upgrades when unread important Arch news exists
    "outbound_notification_seconds": 15,  # 0 = stay until dismissed
    "appearance": "system",       # window colours: system (follow the desktop) | light | dark
    "accent": "system",           # accent colour: system (desktop's) | blue, teal, ... | neon-pink, neon-cyan | #rrggbb
}                                # (scan_exclude only applies to the 'full' scan of your home folder)
INT_KEYS = {"outbound_notification_seconds": (0, 300), "auto_delete_days": (-1, 3650), "max_file_mb": (1, 100000), "update_interval_min": (1, 10080)}
BOOL_KEYS = ("use_yara", "steam_lan", "update_before_scan", "media_usb", "media_optical", "offer_master_password",
             "update_check", "tray_minimize", "tray_autostart", "arch_news", "arch_news_pause")
SCHEDULES = ("off", "daily", "weekly", "monthly", "yearly")
# Donations: switched OFF until there are accounts. Fill in the URLs (e.g. "https://ko-fi.com/<name>",
# "https://github.com/sponsors/<name>") and the "Donate" button and tray item appear. Empty = hidden.
DONATE_URLS = {
    "ko-fi": "",
    "github-sponsors": "",
}
DONATE_LABELS = {"ko-fi": "Ko-fi", "github-sponsors": "GitHub Sponsors"}


def donate_links():
    """[(label, url)] of the donation pages that are filled in (empty list = no Donate button)."""
    out = []
    for k, url in DONATE_URLS.items():
        url = (url or "").strip()
        if url.startswith("https://"):
            out.append((DONATE_LABELS.get(k, k), url))
    return out


WEEKDAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_ACCENTS = ("blue", "teal", "green", "yellow", "orange", "red", "pink", "purple", "slate",
            "neon-pink", "neon-cyan", "neon-green")
LOG_MAX = 5 * 1024 * 1024
DELETE_CHOICES = [(0, "Immediately"), (1, "After 1 day"), (7, "After 7 days"),
                  (30, "After 30 days"), (-1, "Never (I'll decide)")]


def ensure_dirs():
    for d in (DATA, CONF_DIR, DB_DIR, LMD_DIR, YARA_DIR, STATE_DIR):
        d.mkdir(parents=True, exist_ok=True)
    QUAR_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(QUAR_DIR, 0o700)
    os.chmod(DATA, 0o700)


def load_config():
    """Config with defaults; a damaged or hand-edited file can never break the program."""
    cfg = dict(DEFAULTS)
    try:
        raw = json.loads(CONF_FILE.read_text())
        if isinstance(raw, dict):
            cfg.update(raw)
    except (OSError, ValueError):
        pass
    for k, (lo, hi) in INT_KEYS.items():
        try:
            cfg[k] = min(hi, max(lo, int(cfg[k])))
        except (TypeError, ValueError):
            cfg[k] = DEFAULTS[k]
    for k in BOOL_KEYS:
        if not isinstance(cfg[k], bool):
            cfg[k] = DEFAULTS[k]
    for k in ("email_paths", "watch_dirs", "scan_exclude"):
        if not isinstance(cfg[k], list):
            cfg[k] = list(DEFAULTS[k])
    if cfg["yara_action"] not in ("warn", "quarantine"):
        cfg["yara_action"] = "warn"
    if cfg["email_client"] not in ("auto", "thunderbird", "kmail", "evolution", "none"):
        cfg["email_client"] = "auto"
    # migration: before 1.0.7 there was one schedule with a type; a "full" one becomes the full schedule
    if cfg.get("schedule_type") == "full" and cfg.get("schedule", "off") != "off" and cfg.get("schedule_full", "off") == "off":
        cfg["schedule_full"] = cfg["schedule"]
        cfg["schedule_full_time"] = cfg.get("schedule_time", "12:30")
        cfg["schedule_full_weekday"] = cfg.get("schedule_weekday", "Mon")
        cfg["schedule"] = "off"
    cfg["schedule_type"] = "quick"
    for k in ("schedule", "schedule_full"):
        if cfg.get(k) not in SCHEDULES:
            cfg[k] = "off"
    for k in ("schedule_type", "media_scan_type"):
        if cfg[k] not in ("quick", "full"):
            cfg[k] = "quick"
    for k in ("schedule_time", "schedule_full_time"):
        if not valid_time(cfg.get(k)):
            cfg[k] = DEFAULTS[k]
    if str(cfg.get("appearance", "system")).lower() not in ("system", "light", "dark"):
        cfg["appearance"] = "system"
    acc = str(cfg.get("accent", "system")).lower()
    if acc != "system" and acc not in _ACCENTS and not re.fullmatch(r"#[0-9a-f]{6}", acc):
        cfg["accent"] = "system"
    for k in ("schedule_monthday", "schedule_full_monthday"):
        try:
            cfg[k] = min(28, max(1, int(cfg.get(k, 1))))
        except (TypeError, ValueError):
            cfg[k] = 1
    for k in ("schedule_date", "schedule_full_date"):
        m = re.fullmatch(r"(\d{1,2})-(\d{1,2})", str(cfg.get(k, "")))
        ok = False
        if m:
            mo, dd = int(m.group(1)), int(m.group(2))
            ok = 1 <= mo <= 12 and 1 <= dd <= 28
        cfg[k] = f"{int(m.group(1)):02d}-{int(m.group(2)):02d}" if ok else "01-01"
    for k in ("schedule_weekday", "schedule_full_weekday"):
        if cfg.get(k) not in WEEKDAYS:
            cfg[k] = "Mon"
    return cfg


def valid_time(t):
    """'HH:MM' with a real hour and minute."""
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", str(t or ""))
    return bool(m)


def save_config(cfg):
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONF_FILE.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(cfg, indent=2) + "\n")
    os.replace(tmp, CONF_FILE)


def delete_label(days):
    for d, label in DELETE_CHOICES:
        if d == days:
            return label
    return f"After {days} days"


# ---------------------------------------------------------------- action log
def log_action(action, path="", detail="", **extra):
    """Append to the action log. Never raises (a full disk must not break a scan)."""
    rec = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "action": action,
           "path": str(path), "detail": str(detail)}
    rec.update(extra)
    try:
        DATA.mkdir(parents=True, exist_ok=True)
        try:
            if LOG_FILE.stat().st_size > LOG_MAX:      # keep one old generation
                os.replace(LOG_FILE, LOG_FILE.with_suffix(".jsonl.1"))
        except OSError:
            pass
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
    except (OSError, ValueError, TypeError):
        pass
    return rec


def read_log(limit=200):
    try:
        with open(LOG_FILE, "rb") as fb:                # only the tail: the file can be large
            fb.seek(0, os.SEEK_END)
            size = fb.tell()
            fb.seek(max(0, size - 400 * limit))
            lines = fb.read().decode("utf-8", "replace").splitlines()
            if size > 400 * limit:
                lines = lines[1:]
    except OSError:
        return []
    out = []
    for ln in lines[-limit:]:
        try:
            out.append(json.loads(ln))
        except ValueError:
            pass
    return out


def read_state(name, default=None):
    try:
        return json.loads((STATE_DIR / name).read_text())
    except (OSError, ValueError):
        return default


def write_state(name, obj):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    p = STATE_DIR / name
    tmp = p.with_name(f"{name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(obj))
    os.replace(tmp, p)


# ---------------------------------------------------------------- helpers
def sha256_file(path, limit=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def downloads_dir():
    """The user's XDG Downloads folder (falls back to ~/Downloads)."""
    try:
        txt = (_xdg("XDG_CONFIG_HOME", ".config") / "user-dirs.dirs").read_text()
        m = re.search(r'^XDG_DOWNLOAD_DIR="([^"]+)"', txt, re.M)
        if m:
            return Path(m.group(1).replace("$HOME", str(HOME)))
    except OSError:
        pass
    return HOME / "Downloads"


def watch_dirs(cfg=None):
    cfg = cfg or load_config()
    dirs = [Path(os.path.expanduser(d)) for d in cfg.get("watch_dirs") or []]
    return dirs or [downloads_dir()]


def human_size(n):
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


APP_ID = "io.github.anyones2019_cloud.LinuxGuard"   # desktop file name = icon name = Wayland app id


def app_icon(size=256):
    """The penguin icon for notifications: the copy in the user's icon folder (made by install), else the
    one inside the AppImage, else just the icon name (found if the icon theme has it)."""
    data = _xdg("XDG_DATA_HOME", ".local/share") / "icons/hicolor"
    cands = [data / f"{size}x{size}/apps/{APP_ID}.png"]
    src = os.environ.get("LG_ICON_DIR")
    if src:
        cands.append(Path(src) / f"{size}x{size}/apps/{APP_ID}.png")
    if os.environ.get("LG_ICON"):
        cands.append(Path(os.environ["LG_ICON"]))
    for c in cands:
        try:
            if c.is_file():
                return str(c.resolve())
        except OSError:
            pass
    return APP_ID


def notify(title, body, urgency="normal", icon=None, timeout=None):
    """Desktop notification with the Linux Guard penguin icon and the app name 'Linux Guard'. Never raises."""
    icon = icon or app_icon()
    expire = -1 if timeout is None else int(timeout)
    try:
        if shutil.which("notify-send"):
            subprocess.run(["notify-send", *([] if timeout is None else
                             ["-t", str(expire), "-h", "boolean:transient:false"]),
                            "-a", APP_NAME, "-i", icon, "-h", f"string:desktop-entry:{APP_ID}",
                            "-u", urgency, title, body], timeout=10, capture_output=True)
            return True
        hints = f"{{'desktop-entry': <'{APP_ID}'>, 'urgency': <byte {2 if urgency == 'critical' else 1}>}}"
        if timeout is not None:
            hints = hints[:-1] + ", 'transient': <false>}"
        if shutil.which("gdbus"):
            subprocess.run(["gdbus", "call", "--session", "--dest", "org.freedesktop.Notifications",
                            "--object-path", "/org/freedesktop/Notifications",
                            "--method", "org.freedesktop.Notifications.Notify", APP_NAME, "0",
                            icon, title, body, "[]", hints, str(expire)], timeout=10, capture_output=True)
            return True
        if shutil.which("busctl"):
            subprocess.run(["busctl", "--user", "call", "org.freedesktop.Notifications",
                            "/org/freedesktop/Notifications", "org.freedesktop.Notifications", "Notify",
                            "susssasa{sv}i", APP_NAME, "0", icon, title, body, "0",
                            *(["3", "desktop-entry", "s", APP_ID, "urgency", "y",
                                  "2" if urgency == "critical" else "1", "transient", "b", "false", str(expire)]
                                 if timeout is not None else
                                 ["1", "desktop-entry", "s", APP_ID, "-1"])],
                           timeout=10, capture_output=True)
            return True
    except Exception:
        pass
    return False


def appimage_path():
    """Path of the running AppImage (stable path for systemd units / menu entries)."""
    p = os.environ.get("APPIMAGE")
    if p:
        return Path(p)
    return None


def run(cmd, **kw):
    """subprocess.run that never raises for a missing program or a hang."""
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("errors", "replace")
    try:
        return subprocess.run(cmd, **kw)
    except FileNotFoundError as e:
        return subprocess.CompletedProcess(cmd, 127, "", str(e))
    except PermissionError as e:
        return subprocess.CompletedProcess(cmd, 126, "", str(e))
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", "timed out")
