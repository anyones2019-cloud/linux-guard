# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Quick security check-up: a plain-English health report. This is not a rootkit
detector; it checks settings and scans the places malware usually hides to start itself."""
import json, os, shutil, time
from pathlib import Path

from .common import HOME, run, downloads_dir
from . import engine, firewall, watch, pkgscan

HIDING_PLACES = [HOME / ".config/autostart", HOME / ".local/bin", HOME / "bin", HOME / ".config/systemd/user",
                 HOME / ".local/share/applications", HOME / ".bashrc", HOME / ".bash_profile", HOME / ".profile",
                 Path("/tmp"), Path("/var/tmp"), Path("/dev/shm")]
OWN_UNITS = set(watch.ALL_UNITS)


def quick_targets():
    return [str(downloads_dir())] + [str(p) for p in HIDING_PLACES if p.exists()]


def listening_ports():
    """Ports that accept connections from other computers (not just this one)."""
    r = run(["ss", "-H", "-tulnp"], timeout=15)
    out = []
    for ln in r.stdout.splitlines():
        f = ln.split()
        if len(f) < 5:
            continue
        local = f[4]
        addr, _, port = local.rpartition(":")
        if addr.startswith(("127.", "[::1]", "::1")) or "%lo" in addr:
            continue
        prog = ""
        if "users:((" in ln:
            prog = ln.split('users:(("', 1)[1].split('"', 1)[0]
        out.append((f[0], port, prog or "(system service)"))
    return sorted(set(out))


def autostart_items():
    items = []
    d = HOME / ".config/autostart"
    if d.is_dir():
        items += [f"autostart: {p.name}" for p in d.glob("*.desktop")]
    u = HOME / ".config/systemd/user"
    if u.is_dir():
        items += [f"user service: {p.name}" for p in u.iterdir()
                  if p.suffix in (".service", ".timer") and p.name not in OWN_UNITS]
    return items


def system_age_days():
    if not shutil.which("rpm-ostree"):
        return None
    r = run(["rpm-ostree", "status", "--json"], timeout=30)
    try:
        deps = json.loads(r.stdout)["deployments"]
        booted = next(d for d in deps if d.get("booted"))
        return (time.time() - booted["timestamp"]) / 86400
    except Exception:
        return None


def run_checkup(out=print, scan=True, progress=None):
    good, warn = 0, 0

    def ok(msg):
        nonlocal good
        good += 1
        out("  [ OK ] " + msg)

    def bad(msg):
        nonlocal warn
        warn += 1
        out("  [WARN] " + msg)

    out("Security check-up")
    info = engine.signature_info()
    m = info.get("clamav_mtime")
    if not info["clamav"]:
        bad("No virus signatures yet - choose 'Update signatures'.")
    else:
        age = (time.time() - m) / 86400 if m else 99
        d = info["clamav"].get("daily", {})
        (ok if age < 3 else bad)(f"Virus signatures: daily version {d.get('version', '?')}, "
                                 f"{'updated' if age < 3 else 'last updated'} {age:.0f} day(s) ago")
    (ok if watch.watch_is_on() else bad)("Downloads watch is " + ("ON" if watch.watch_is_on() else "OFF"))
    (ok if watch.timer_is_on() else bad)("Automatic signature updates are " + ("ON" if watch.timer_is_on() else "OFF"))
    st = firewall.status()
    if not st["available"]:
        bad("No firewall installed (install one: " + (st.get("install_hint") or firewall.install_hint()) + ")")
    elif not st["running"]:
        bad("Firewall is not running! (" + firewall.summary(st) + ")")
    elif st.get("need_admin"):
        ok("Firewall: " + firewall.summary(st))
    else:
        (ok if st["hardened"] else bad)("Firewall: " + firewall.summary(st))
    se = run(["getenforce"], timeout=5).stdout.strip()
    if se:
        (ok if se == "Enforcing" else bad)(f"SELinux (system protection): {se}")
    sc = firewall.read_sysctl("net.ipv4.tcp_syncookies")
    if sc is not None:
        (ok if sc == "1" else bad)("SYN-flood protection " + ("on" if sc == "1" else "off"))
    age = system_age_days()
    if age is not None:
        (ok if age < 21 else bad)(f"Fedora system image is {age:.0f} day(s) old" +
                                  ("" if age < 21 else " - install updates in Discover"))
    ports = listening_ports()
    if ports:
        out("  [INFO] Programs accepting connections from your network (the firewall decides who can reach them):")
        for proto, port, prog in ports:
            out(f"           {proto} port {port}: {prog}")
    try:
        pk = pkgscan.audit_all()
        hi, me = len(pk.high), len(pk.medium)
        if hi or me:
            bad(f"Package Guard: {hi} high and {me} medium warning(s) in package recipes / Flatpak / Snap "
                "permissions - run: linux-guard packages")
        else:
            ok(f"Package Guard: nothing suspicious in {len(pk.checked)} package recipe(s) / Flatpak / Snap item(s)")
    except Exception as ex:          # never let the package audit break the check-up
        out(f"  [INFO] Package Guard could not run ({type(ex).__name__}).")
    items = autostart_items()
    if items:
        out("  [INFO] Things that start automatically when you log in (check you recognise them):")
        for i in items:
            out("           " + i)
    dets = []
    if scan:
        out("  Scanning the places malware hides to start itself...")
        targets = [str(p) for p in HIDING_PLACES if p.exists()]
        res = engine.scan_paths(targets, progress=progress)
        dets = res.detections
        (ok if not dets else bad)(f"Startup places & temp folders: {res.scanned} files scanned, "
                                  f"{len(dets)} threat(s)")
    out(f"Result: {good} OK, {warn} warning(s).")
    return dets
