# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Downloads watch (inotify) and the systemd user units that run it, the updates, the scheduled
scans and the USB / disc watcher."""
import re, ctypes, ctypes.util, os, select, shutil, stat, struct, sys, time
from pathlib import Path

from .common import (HOME, UNIT_DIR, appimage_path, load_config, log_action, notify, watch_dirs, run, WEEKDAYS,
                     QUAR_DIR, read_state, write_state, _xdg)
from . import engine, quarantine

IN_CLOSE_WRITE, IN_MOVED_TO, IN_CREATE, IN_DELETE_SELF = 0x8, 0x80, 0x100, 0x400
IN_ISDIR, IN_Q_OVERFLOW, IN_IGNORED = 0x40000000, 0x4000, 0x8000
MASK = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE_SELF
PARTIAL = (".part", ".crdownload", ".download", ".tmp", ".opdownload", ".partial", ".!qB", ".aria2", ".lg-tmp",
           ".linux-guard-tmp")
QUIET_SECS, MAX_WAIT = 3, 30

WATCH_UNIT = "linux-guard-watch.service"
UPD_SERVICE = "linux-guard-update.service"
UPD_TIMER = "linux-guard-update.timer"
SCAN_SERVICE = "linux-guard-scan.service"
SCAN_TIMER = "linux-guard-scan.timer"
SCAN_FULL_SERVICE = "linux-guard-scan-full.service"
SCAN_FULL_TIMER = "linux-guard-scan-full.timer"
MEDIA_UNIT = "linux-guard-media.service"
OUTBOUND_UNIT = "linux-guard-outbound.service"
ALL_UNITS = (WATCH_UNIT, UPD_SERVICE, UPD_TIMER, SCAN_SERVICE, SCAN_TIMER, SCAN_FULL_SERVICE, SCAN_FULL_TIMER,
             MEDIA_UNIT, OUTBOUND_UNIT)
INSTALL_PATH = HOME / "Applications" / "Linux-Guard-x86_64.AppImage"


def is_partial(name):
    return name.startswith(".") or name.endswith(PARTIAL) or name.startswith(".goutputstream")


class Inotify:
    def __init__(self):
        self.libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
        self.fd = self.libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        if self.fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self.wds = {}

    def add(self, path, depth=3):
        path = str(path)
        if str(QUAR_DIR) in path:
            return
        wd = self.libc.inotify_add_watch(self.fd, os.fsencode(path), MASK)
        if wd < 0:
            return
        self.wds[wd] = path
        if depth > 0:
            try:
                for e in os.scandir(path):
                    if e.is_dir(follow_symlinks=False) and not e.name.startswith("."):
                        self.add(e.path, depth - 1)
            except OSError:
                pass

    def read(self, timeout):
        r, _, _ = select.select([self.fd], [], [], timeout)
        if not r:
            return []
        try:
            buf = os.read(self.fd, 65536)
        except BlockingIOError:
            return []
        out, i = [], 0
        while i + 16 <= len(buf):
            wd, mask, cookie, ln = struct.unpack_from("iIII", buf, i)
            name = buf[i + 16:i + 16 + ln].split(b"\0", 1)[0].decode("utf-8", "surrogateescape")
            i += 16 + ln
            if mask & IN_Q_OVERFLOW:                      # wd is -1 for this event
                out.append((mask, ""))
                continue
            if mask & IN_IGNORED:
                self.wds.pop(wd, None)
                continue
            base = self.wds.get(wd)
            if base is None:
                continue
            out.append((mask, os.path.join(base, name) if name else base))
        return out


def scan_batch(paths, log=print):
    """Scan newly arrived files (files only, never symlinks, never our own / read-only mounts)."""
    files = []
    for p in paths:
        try:
            if (os.path.isfile(p) and not os.path.islink(p) and not is_partial(os.path.basename(p))
                    and "\n" not in p and not engine.is_own_or_squash_path(p)):
                files.append(p)
        except OSError:
            pass
    if not files:
        return []
    if not engine.have_signatures():
        engine.seed_from_bundle()
    limit = load_config()["max_file_mb"] * 1024 * 1024
    big = [f for f in files if _size(f) > limit]
    for f in big:
        log(f"too large to scan automatically ({limit // 1048576} MB limit): {f}")
        log_action("not-scanned", f, "larger than the scan size limit")
    files = [f for f in files if f not in big]
    if not files:
        return []
    res = engine.scan_paths(files, files=files)
    if res.engine_failed:
        # signatures may have been swapped by an update at that very moment: wait and retry once
        time.sleep(8)
        res = engine.scan_paths(files, files=files)
    for e in res.errors[:5]:
        log("warning: " + e)
    if res.engine_failed:
        log("the virus scanner failed - these files were NOT checked: " + ", ".join(files[:3]))
        log_action("watch-scan-failed", files[0], "; ".join(res.errors[:2]))
        return []
    if res.detections:
        quarantine.apply_policy_all(res.detections, source="watch", notify_user=True)
        for d in res.detections:
            log(f"FOUND {d.threat} in {d.path} -> {d.action}")
    else:
        log(f"scanned {len(files)} new file(s): clean")
    return res.detections


def _size(p):
    try:
        return os.path.getsize(p)
    except OSError:
        return 0


def _recent_files(dirs, since):
    """Files changed after `since` (used after a restart or an inotify overflow)."""
    out = []
    for d in dirs:
        for root, dnames, names in os.walk(d, onerror=lambda e: None):
            dnames[:] = [x for x in dnames if not x.startswith(".") and not os.path.islink(os.path.join(root, x))]
            for n in names:
                fp = os.path.join(root, n)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mtime >= since:
                    out.append(fp)
                if len(out) >= 300:
                    return out
    return out


def run_watch(dirs=None, log=print, stop=None):
    dirs = [Path(d) for d in (dirs or watch_dirs())]
    try:
        ino = Inotify()
    except OSError as e:
        log(f"cannot watch for new files ({e}); the system's inotify limit may be used up")
        log_action("watch-error", detail=f"inotify: {e}")
        raise SystemExit(1)
    for d in dirs:
        try:
            d.mkdir(parents=True, exist_ok=True)
        except OSError as e:
            log(f"cannot create {d}: {e}")
        ino.add(d)
    if not ino.wds:
        log("nothing could be watched - check that the folder exists")
        log_action("watch-error", detail="no watchable folder")
        raise SystemExit(1)
    log("watching: " + ", ".join(map(str, dirs)))
    log_action("watch-started", ", ".join(map(str, dirs)))
    pending, first, last = set(), 0.0, 0.0
    # files that arrived while the watch was off (restart, login, update): scan what is newer than last run
    since = read_state("watch.json", {}).get("alive", 0) if isinstance(read_state("watch.json", {}), dict) else 0
    if since:
        catch = _recent_files(dirs, since - 5)
        if catch:
            log(f"checking {len(catch)} file(s) that arrived while the watch was off")
            pending.update(catch)
            first = last = time.time() - QUIET_SECS
    next_purge, next_beat = 0.0, 0.0
    while not (stop and stop()):
        now = time.time()
        if now >= next_purge:
            n = quarantine.purge_due()
            if n:
                log(f"deleted {n} quarantined item(s) whose grace period ended")
            next_purge = now + 3600
        if now >= next_beat:
            next_beat = now + 60
            try:
                write_state("watch.json", {"alive": now})
            except OSError:
                pass
            watched = set(ino.wds.values())            # a watched folder that was deleted and re-created
            for d in dirs:                            # needs a fresh watch
                if str(d) not in watched and d.is_dir():
                    ino.add(d)
                    log(f"watching {d} again")
        for mask, path in ino.read(1.0):
            if mask & IN_Q_OVERFLOW:
                log("too many file events at once - re-checking recent files")
                pending.update(_recent_files(dirs, now - 600))
                last = time.time()
                first = first or last
                continue
            if mask & IN_ISDIR:
                if mask & (IN_CREATE | IN_MOVED_TO):
                    ino.add(path, 2)
                    for root, _, names in os.walk(path):   # files moved in with the folder
                        pending.update(os.path.join(root, n) for n in names)
                    last = time.time()
                    first = first or last
                continue
            if mask & (IN_CLOSE_WRITE | IN_MOVED_TO):
                pending.add(path)
                last = time.time()
                first = first or last
        if pending and (time.time() - last >= QUIET_SECS or time.time() - first >= MAX_WAIT):
            batch, pending, first = sorted(pending), set(), 0.0
            try:
                scan_batch(batch, log)
            except Exception as e:  # keep watching whatever happens
                log(f"scan error: {e}")
                log_action("watch-error", detail=str(e))


# --------------------------------------------------------------- systemd user units
def exe_for_units():
    """The AppImage the background services should run: the file we are running from when it sits
    in a managed place (Gear Lever's folder, ~/Applications), otherwise our own install copy."""
    cur = appimage_path()
    if cur and cur.exists() and (is_gearlever_managed(cur) or str(cur) == str(INSTALL_PATH)):
        return cur
    if INSTALL_PATH.exists():
        return INSTALL_PATH
    return cur


def gearlever_dirs():
    return [HOME / "AppImages"]


def gearlever_desktop_for(exe):
    """The menu entry Gear Lever made for this AppImage (None if there is none)."""
    apps = _xdg("XDG_DATA_HOME", ".local/share") / "applications"
    try:
        target = os.path.realpath(str(exe))
        for f in apps.glob("*.desktop"):
            try:
                txt = f.read_text(errors="replace")
            except OSError:
                continue
            if "X-AppImage-Version" not in txt and "gearlever" not in txt.lower():
                continue
            for ln in txt.splitlines():
                if ln.startswith(("Exec=", "TryExec=")):
                    first = ln.split("=", 1)[1].strip().split(" ")[0].strip('"')
                    if first and os.path.realpath(os.path.expanduser(first)) == target:
                        return f
    except OSError:
        pass
    return None


def is_gearlever_managed(exe):
    """True if Gear Lever owns this file (it lives in its AppImages folder or it made a menu entry for it)."""
    try:
        real = os.path.realpath(str(exe))
        for d in gearlever_dirs():
            if real == str(d) or real.startswith(str(d) + os.sep):
                return True
    except OSError:
        pass
    return gearlever_desktop_for(exe) is not None


def _unit_esc(p):
    """Escape a path for a systemd unit file (% and $ are special there)."""
    return str(p).replace("%", "%%").replace("$", "$$")


def unit_exe():
    """The program path currently written into our service files (None if no units)."""
    try:
        for ln in (UNIT_DIR / WATCH_UNIT).read_text().splitlines():
            if ln.startswith("ExecStart="):
                return ln.split("=", 1)[1].split('"')[1].replace("%%", "%").replace("$$", "$")
    except (OSError, IndexError):
        pass
    return None


def systemctl(*args):
    return run(["systemctl", "--user", *args], timeout=60)


def _sched_keys(kind):
    """Config keys of the quick ('quick') or full ('full') schedule."""
    if kind == "full":
        return "schedule_full", "schedule_full_time", "schedule_full_weekday"
    return "schedule", "schedule_time", "schedule_weekday"


def _sched_extra_keys(kind):
    return ("schedule_full_monthday", "schedule_full_date") if kind == "full" else ("schedule_monthday", "schedule_date")


def on_calendar(cfg=None, kind="quick"):
    """systemd OnCalendar= value for the scheduled quick / full scan (None when it is off)."""
    cfg = cfg or load_config()
    k_how, k_time, k_day = _sched_keys(kind)
    how = cfg.get(k_how, "off")
    hh, mm = (cfg.get(k_time) or "12:30").split(":")
    t = f"{int(hh):02d}:{int(mm):02d}:00"
    if how == "daily":
        return f"*-*-* {t}"
    if how == "weekly":
        return f"{cfg.get(k_day, 'Mon')} *-*-* {t}"
    k_md, k_date = _sched_extra_keys(kind)
    if how == "monthly":
        return f"*-*-{int(cfg.get(k_md, 1)):02d} {t}"
    if how == "yearly":
        mo, dd = str(cfg.get(k_date, "01-01")).split("-")
        return f"*-{int(mo):02d}-{int(dd):02d} {t}"
    return None


def next_run(cfg=None, kind="quick", now=None, use_timer=True):
    """Datetime of the next run of the quick / full schedule, or None when it is off.
    Asks the systemd timer first (NextElapseUSecRealtime); otherwise works it out from the settings."""
    import datetime as dt
    cfg = cfg or load_config()
    k_how, k_time, k_day = _sched_keys(kind)
    how = cfg.get(k_how, "off")
    if how == "off":
        return None
    timer = SCAN_FULL_TIMER if kind == "full" else SCAN_TIMER
    if use_timer and shutil.which("systemctl"):
        out = systemctl("show", timer, "-p", "NextElapseUSecRealtime", "--value").stdout.strip()
        if out and out not in ("n/a", "0"):
            try:                                   # e.g. "Mon 2026-12-14 12:30:00 GMT"
                m = re.search(r"(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d)", out)
                if m:
                    return dt.datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
            except ValueError:
                pass
    now = now or dt.datetime.now()
    hh, mm = (int(x) for x in (cfg.get(k_time) or "12:30").split(":"))
    k_md, k_date = _sched_extra_keys(kind)
    if how == "daily":
        cand = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
        return cand if cand > now else cand + dt.timedelta(days=1)
    if how == "weekly":
        wd = WEEKDAYS.index(cfg.get(k_day, "Mon"))
        cand = now.replace(hour=hh, minute=mm, second=0, microsecond=0)
        cand += dt.timedelta(days=(wd - cand.weekday()) % 7)
        return cand if cand > now else cand + dt.timedelta(days=7)
    if how == "monthly":
        d = int(cfg.get(k_md, 1))
        cand = now.replace(day=d, hour=hh, minute=mm, second=0, microsecond=0)
        if cand <= now:
            y, mth = (now.year + (now.month == 12), now.month % 12 + 1)
            cand = cand.replace(year=y, month=mth)
        return cand
    mo, dd = (int(x) for x in str(cfg.get(k_date, "01-01")).split("-"))
    cand = now.replace(month=mo, day=dd, hour=hh, minute=mm, second=0, microsecond=0)
    return cand if cand > now else cand.replace(year=now.year + 1)


def next_run_text(cfg=None, kind="quick"):
    n = next_run(cfg, kind)
    return "" if n is None else "Next run: " + n.strftime("%a %d %b, %H:%M")


def schedule_text(cfg=None, kind=None):
    """'quick scan every day at 12:30' for one kind, or both joined by '; ' (kind=None). 'off' if none."""
    cfg = cfg or load_config()
    if kind is None:
        parts = [t for t in (schedule_text(cfg, "quick"), schedule_text(cfg, "full")) if t != "off"]
        return "; ".join(parts) if parts else "off"
    k_how, k_time, k_day = _sched_keys(kind)
    how = cfg.get(k_how, "off")
    if how == "off":
        return "off"
    when = {"daily": "every day", "weekly": f"every {cfg.get(k_day, 'Mon')}",
            "monthly": "on the 1st of each month", "yearly": "on 1 January"}[how]
    return f"{kind} scan {when} at {cfg.get(k_time)}"


def schedule_summary(cfg=None):
    """Short text for the main page: 'Daily quick scan, 12:30; weekly full scan, Mon 12:30'."""
    cfg = cfg or load_config()
    parts = []
    for kind in ("quick", "full"):
        k_how, k_time, k_day = _sched_keys(kind)
        how = cfg.get(k_how, "off")
        if how == "off":
            continue
        word = {"daily": "Daily", "weekly": "Weekly", "monthly": "Monthly", "yearly": "Yearly"}[how]
        day = f" {cfg.get(k_day, 'Mon')}" if how == "weekly" else ""
        parts.append(f"{word} {kind} scan,{day} {cfg.get(k_time)}")
    return "; ".join(parts) if parts else "No scheduled scan — Set one"


def _write_scan_timer(cfg=None):
    cal = on_calendar(cfg, "quick") or "*-01-01 12:30:00"      # unit stays valid when the schedule is off
    (UNIT_DIR / SCAN_TIMER).write_text(f"""[Unit]
Description=Linux Guard - scheduled virus scan

[Timer]
OnCalendar={cal}
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
""")


def _write_units(exe, cfg=None):
    exe_e = _unit_esc(exe)
    UNIT_DIR.mkdir(parents=True, exist_ok=True)
    (UNIT_DIR / WATCH_UNIT).write_text(f"""[Unit]
Description=Linux Guard - scan new files in Downloads for malware
After=graphical-session.target
ConditionPathExists={exe_e}

[Service]
Type=simple
ExecStart="{exe_e}" watch-run
Restart=on-failure
RestartSec=30
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=default.target
""")
    (UNIT_DIR / UPD_SERVICE).write_text(f"""[Unit]
Description=Linux Guard - update virus signatures
After=network-online.target
ConditionPathExists={exe_e}

[Service]
Type=oneshot
ExecStart="{exe_e}" update --quiet --auto
Nice=10
IOSchedulingClass=idle
""")
    (UNIT_DIR / UPD_TIMER).write_text("""[Unit]
Description=Linux Guard - update virus signatures every 6 hours

[Timer]
OnBootSec=10min
OnCalendar=*-*-* 00/6:00:00
RandomizedDelaySec=30min
Persistent=true

[Install]
WantedBy=timers.target
""")
    (UNIT_DIR / SCAN_SERVICE).write_text(f"""[Unit]
Description=Linux Guard - scheduled virus scan
ConditionPathExists={exe_e}

[Service]
Type=oneshot
ExecStart="{exe_e}" scheduled-scan --type quick
Nice=15
IOSchedulingClass=idle
""")
    cal = on_calendar(cfg, "full") or "*-01-01 12:30:00"
    (UNIT_DIR / SCAN_FULL_SERVICE).write_text(f"""[Unit]
Description=Linux Guard - scheduled full virus scan
ConditionPathExists={exe_e}

[Service]
Type=oneshot
ExecStart="{exe_e}" scheduled-scan --type full
Nice=15
IOSchedulingClass=idle
""")
    (UNIT_DIR / SCAN_FULL_TIMER).write_text(f"""[Unit]
Description=Linux Guard - scheduled full virus scan

[Timer]
OnCalendar={cal}
RandomizedDelaySec=5min
Persistent=true

[Install]
WantedBy=timers.target
""")
    _write_scan_timer(cfg)
    (UNIT_DIR / MEDIA_UNIT).write_text(f"""[Unit]
Description=Linux Guard - scan USB drives and discs when they are plugged in
After=graphical-session.target
ConditionPathExists={exe_e}

[Service]
Type=simple
ExecStart="{exe_e}" media-run
Restart=on-failure
RestartSec=30
Nice=10
IOSchedulingClass=idle

[Install]
WantedBy=default.target
""")
    systemctl("daemon-reload")


def _need_exe():
    exe = exe_for_units()
    if not exe:
        raise RuntimeError("run this from the AppImage (the background service needs a fixed program path)")
    return exe


def ensure_watch_dirs(cfg=None):
    """Create the watched folders (e.g. ~/Downloads on a fresh minimal install) so the watch can start."""
    made = []
    for d in watch_dirs(cfg):
        if not d.exists():
            try:
                d.mkdir(parents=True, exist_ok=True)
                made.append(d)
            except OSError:
                pass
    return made


def watch_on():
    exe = _need_exe()
    made = ensure_watch_dirs()
    _write_units(exe)
    r = systemctl("enable", "--now", WATCH_UNIT)
    log_action("watch-on", detail=", ".join(map(str, watch_dirs())) + (" (created)" if made else ""))
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def watch_off():
    r = systemctl("disable", "--now", WATCH_UNIT)
    log_action("watch-off")
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def timer_on():
    exe = _need_exe()
    _write_units(exe)
    r = systemctl("enable", "--now", UPD_TIMER)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def timer_off():
    r = systemctl("disable", "--now", UPD_TIMER)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def schedule_apply(cfg=None):
    """Turn the quick and full scan timers on/off to match the settings. Returns (ok, message)."""
    cfg = cfg or load_config()
    exe = None
    results = []
    for kind, timer in (("quick", SCAN_TIMER), ("full", SCAN_FULL_TIMER)):
        k_how = _sched_keys(kind)[0]
        if cfg.get(k_how, "off") == "off":
            if (UNIT_DIR / timer).exists():
                r = systemctl("disable", "--now", timer)
                results.append((r.returncode == 0, (r.stderr or r.stdout).strip()))
            continue
        if exe is None:
            exe = _need_exe()
            _write_units(exe, cfg)
        else:
            _write_units(exe, cfg)
        r = systemctl("enable", timer)
        if r.returncode == 0:
            r = systemctl("restart", timer)      # starts it, or picks up a changed time / interval
        results.append((r.returncode == 0, (r.stderr or r.stdout).strip()))
    ok = all(r[0] for r in results)
    log_action("schedule", detail=schedule_text(cfg))
    return ok, "; ".join(r[1] for r in results if not r[0])


def media_wanted(cfg=None):
    cfg = cfg or load_config()
    return bool(cfg.get("media_usb") or cfg.get("media_optical"))


def media_on():
    exe = _need_exe()
    _write_units(exe)
    r = systemctl("enable", MEDIA_UNIT)
    if r.returncode == 0:
        r = systemctl("restart", MEDIA_UNIT)      # starts it, or makes it re-read the settings
    log_action("media-on")
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def media_off():
    r = systemctl("disable", "--now", MEDIA_UNIT)
    log_action("media-off")
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def media_apply(cfg=None):
    return media_on() if media_wanted(cfg) else media_off()


def media_is_on():
    return unit_state(MEDIA_UNIT)[0] == "active"


def schedule_is_on():
    return unit_state(SCAN_TIMER)[0] == "active"


def unit_state(unit):
    if not shutil.which("systemctl"):
        return "unknown", "unknown"
    a = systemctl("is-active", unit).stdout.strip() or "unknown"
    e = systemctl("is-enabled", unit).stdout.strip() or "unknown"
    return a, e


def watch_is_on():
    return unit_state(WATCH_UNIT)[0] == "active"


def timer_is_on():
    return unit_state(UPD_TIMER)[0] == "active"
