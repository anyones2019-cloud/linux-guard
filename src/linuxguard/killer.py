# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""'Kill' part of the threat policy: stop running copies of a detected file and find/disable
the entries that would start it again. Only processes owned by you are stopped; anything
running as another user (e.g. root) is reported, never escalated silently."""
import os, re, shutil, signal, subprocess, time
from pathlib import Path

from .common import HOME, UNIT_DIR, log_action, read_state, write_state, run

AUTOSTART_DIR = HOME / ".config/autostart"
DISABLED_SUFFIX = ".linux-guard-disabled"


def _uses(pid, path):
    real = os.path.realpath(path)
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        if exe in (path, real) or exe in (path + " (deleted)", real + " (deleted)"):
            return "running program"
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            args = [a.decode("utf-8", "surrogateescape") for a in f.read().split(b"\0") if a]
        if any(a in (path, real) for a in args[1:]):
            return "script being run"
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/maps") as f:
            for ln in f:
                if ln.rstrip().endswith((path, real)):
                    return "loaded library"
    except OSError:
        pass
    return None


def _is_our_process(pid):
    """Do not stop other Linux Guard instances (GUI, watch, this scan)."""
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
        if "Linux-Guard" in exe or "linux-guard" in exe.lower():
            return True
    except OSError:
        pass
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmd = f.read(800)
        if b"linuxguard" in cmd or b"Linux-Guard" in cmd or b"linux-guard" in cmd:
            return True
    except OSError:
        pass
    app = os.environ.get("APPIMAGE")
    if app:
        try:
            if os.path.samefile(os.readlink(f"/proc/{pid}/exe"), app):
                return True
        except OSError:
            pass
    return False


def find_processes(path):
    me, out = os.getpid(), []
    for d in os.listdir("/proc"):
        if not d.isdigit() or int(d) == me or _is_our_process(int(d)):
            continue
        how = _uses(d, path)
        if how:
            try:
                uid = os.stat(f"/proc/{d}").st_uid
                name = Path(f"/proc/{d}/comm").read_text().strip()
            except OSError:
                continue
            out.append({"pid": int(d), "uid": uid, "name": name, "how": how})
    return out


def stop_processes(path, grace=3.0):
    """SIGTERM then SIGKILL every process of yours using the file. Returns message list."""
    msgs = []
    if "/.mount_" in os.path.abspath(path) or path.startswith("/tmp/.mount_"):
        return msgs
    procs = find_processes(path)
    mine = [p for p in procs if p["uid"] == os.getuid()]
    for p in procs:
        if p["uid"] != os.getuid():
            msgs.append(f"process {p['name']} (pid {p['pid']}) runs as another user (uid {p['uid']}) - NOT stopped; "
                        "restart the computer to end it")
            log_action("process-not-stopped", path, f"{p['name']} pid {p['pid']} uid {p['uid']}")
    for p in mine:
        try:
            os.kill(p["pid"], signal.SIGTERM)
        except OSError:
            pass
    end = time.time() + grace
    while mine and time.time() < end and any(os.path.exists(f"/proc/{p['pid']}") for p in mine):
        time.sleep(0.1)
    for p in mine:
        forced = False
        if os.path.exists(f"/proc/{p['pid']}"):
            try:
                os.kill(p["pid"], signal.SIGKILL)
                forced = True
            except OSError:
                pass
        msgs.append(f"stopped {p['name']} (pid {p['pid']}, {p['how']}){' - forced' if forced else ''}")
        log_action("process-stopped", path, f"{p['name']} pid {p['pid']}{' (SIGKILL)' if forced else ''}")
    return msgs


def find_autostart(path):
    """Startup entries that mention the file: KDE autostart, systemd user units, crontab."""
    found = []
    pats = {path, os.path.realpath(path)}
    hit = lambda txt: any(p in txt for p in pats)
    if AUTOSTART_DIR.is_dir():
        for f in AUTOSTART_DIR.glob("*.desktop"):
            try:
                if hit(f.read_text(errors="replace")):
                    found.append({"type": "autostart", "file": str(f), "label": f"KDE autostart entry {f.name}"})
            except OSError:
                pass
    if UNIT_DIR.is_dir():
        for f in UNIT_DIR.iterdir():
            if f.suffix in (".service", ".timer", ".path", ".socket") and f.is_file():
                try:
                    if hit(f.read_text(errors="replace")):
                        found.append({"type": "systemd", "file": str(f), "unit": f.name,
                                      "label": f"background service {f.name}"})
                except OSError:
                    pass
    if shutil.which("crontab"):
        r = run(["crontab", "-l"], timeout=10)
        if r.returncode == 0:
            for ln in r.stdout.splitlines():
                if hit(ln) and not ln.lstrip().startswith("#"):
                    found.append({"type": "cron", "line": ln, "label": f"scheduled task: {ln[:80]}"})
    for rc in (".bashrc", ".bash_profile", ".profile", ".zshrc"):
        f = HOME / rc
        try:
            if f.is_file() and hit(f.read_text(errors="replace")):
                found.append({"type": "shellrc", "file": str(f), "label": f"line in {rc} (edit it by hand)"})
        except OSError:
            pass
    return found


def disable_autostart(entries):
    """Disable the given entries (reversibly). Returns message list."""
    msgs = []
    for e in entries:
        try:
            if e["type"] == "autostart":
                f = Path(e["file"])
                if f.exists():
                    f.rename(str(f) + DISABLED_SUFFIX)
                msgs.append(f"disabled {e['label']} (renamed to {f.name}{DISABLED_SUFFIX})")
            elif e["type"] == "systemd":
                run(["systemctl", "--user", "disable", "--now", e["unit"]], timeout=30)
                f = Path(e["file"])
                if f.exists():
                    f.rename(str(f) + DISABLED_SUFFIX)
                run(["systemctl", "--user", "daemon-reload"], timeout=30)
                msgs.append(f"stopped and disabled {e['label']}")
            elif e["type"] == "cron":
                r = run(["crontab", "-l"], timeout=10)
                new = "\n".join(("# disabled by Linux Guard: " + ln) if ln == e["line"] else ln
                                for ln in r.stdout.splitlines()) + "\n"
                subprocess.run(["crontab", "-"], input=new, text=True, timeout=10, check=True)
                msgs.append(f"commented out {e['label']}")
            else:
                msgs.append(f"not changed automatically: {e['label']}")
                continue
            log_action("autostart-disabled", e.get("file", ""), e["label"])
        except Exception as ex:
            msgs.append(f"could not disable {e['label']}: {ex}")
    return msgs


# pending entries found by the background watch (it can't ask you); the window asks later
def add_pending(path, entries):
    if not entries:
        return
    pend = read_state("pending_autostart.json", []) or []
    pend.append({"path": path, "entries": entries, "time": time.time()})
    write_state("pending_autostart.json", pend)


def take_pending():
    pend = read_state("pending_autostart.json", []) or []
    write_state("pending_autostart.json", [])
    return pend
