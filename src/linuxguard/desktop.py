# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Install / uninstall: copy the AppImage to ~/Applications, app-menu entry + icon,
automatic signature updates."""
import os, shutil, stat
from pathlib import Path

from .common import HOME, DATA, CONF_DIR, ensure_dirs, log_action, run, appimage_path, _xdg
from . import engine, watch, firewall

APPS_DIR = _xdg("XDG_DATA_HOME", ".local/share") / "applications"
ICON_DIR = _xdg("XDG_DATA_HOME", ".local/share") / "icons/hicolor/256x256/apps"
DESKTOP_FILE = APPS_DIR / "linux-guard.desktop"


def desktop_dir():
    try:
        txt = (_xdg("XDG_CONFIG_HOME", ".config") / "user-dirs.dirs").read_text()
        for ln in txt.splitlines():
            if ln.startswith("XDG_DESKTOP_DIR="):
                return Path(ln.split("=", 1)[1].strip('"').replace("$HOME", str(HOME)))
    except OSError:
        pass
    return HOME / "Desktop"


def desktop_entry(exe):
    return f"""[Desktop Entry]
Type=Application
Name=Linux Guard
GenericName=Virus scanner and firewall
Comment=Scan for malware, watch Downloads, check email attachments, harden the firewall
Exec="{exe}" gui
Icon=linux-guard
Terminal=false
Categories=System;Security;Utility;
Keywords=antivirus;virus;malware;trojan;clamav;firewall;security;
StartupWMClass=linux-guard
"""


def install_desktop(exe=None, desktop_icon=True):
    exe = exe or watch.exe_for_units()
    if not exe:
        raise RuntimeError("run this from the AppImage file (it needs a fixed program path)")
    exe = Path(exe)
    gl = watch.gearlever_desktop_for(exe)
    if gl:                                    # Gear Lever already made the menu entry: don't add a second one
        remove_own_menu_entries()
        log_action("menu-entry", detail=f"left to Gear Lever ({gl.name})")
        return []
    APPS_DIR.mkdir(parents=True, exist_ok=True)
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    icon = os.environ.get("LG_ICON")
    if icon and os.path.exists(icon):
        shutil.copyfile(icon, ICON_DIR / "linux-guard.png")
    DESKTOP_FILE.write_text(desktop_entry(exe))
    done = [str(DESKTOP_FILE)]
    if desktop_icon:
        dd = desktop_dir()
        if dd.is_dir():
            d = dd / "linux-guard.desktop"
            d.write_text(desktop_entry(exe))
            os.chmod(d, 0o755)
            done.append(str(d))
    for cmd in (["update-desktop-database", str(APPS_DIR)], ["kbuildsycoca6"], ["kbuildsycoca5"]):
        if shutil.which(cmd[0]):
            run(cmd, timeout=60)
    log_action("menu-entry", detail=", ".join(done))
    return done


def remove_own_menu_entries():
    gone = []
    for p in (DESKTOP_FILE, desktop_dir() / "linux-guard.desktop"):
        try:
            if p.exists():
                p.unlink()
                gone.append(str(p))
        except OSError:
            pass
    return gone


def install(out=print):
    src = appimage_path()
    if not src or not src.exists():
        raise RuntimeError("run 'install' from the downloaded AppImage file")
    ensure_dirs()
    managed = watch.is_gearlever_managed(src)
    if managed:
        dst = src                              # Gear Lever owns this file: leave it where it is
        out(f"This copy is managed by Gear Lever ({src}); it stays where it is.")
    else:
        dst = watch.INSTALL_PATH
        if src.resolve() != dst.resolve():
            dst.parent.mkdir(parents=True, exist_ok=True)
            out(f"Copying the app to {dst} ...")
            tmp = dst.with_suffix(".new")
            shutil.copyfile(src, tmp)
            os.chmod(tmp, 0o755)
            os.replace(tmp, dst)
    out("Setting up virus signatures (bundled copy, if any; otherwise they download on the first scan)...")
    engine.seed_from_bundle()
    if managed and not watch.gearlever_desktop_for(dst):
        out("Gear Lever has not added a menu entry yet - adding a simple one. If you add the app to Gear Lever later, "
            "start Linux Guard once and the duplicate is removed.")
        install_desktop(dst)
    elif managed:
        out("The app-menu entry comes from Gear Lever.")
        remove_own_menu_entries()
    else:
        out("Adding Linux Guard to your app menu and desktop...")
        install_desktop(dst)
    was_watching = watch.unit_state(watch.WATCH_UNIT)[1] == "enabled"
    ok, msg = watch.timer_on()
    out("Automatic signature updates every 6 hours: " + ("ON" if ok else "could not be turned on: " + msg))
    if was_watching:
        watch.systemctl("restart", watch.WATCH_UNIT)
    log_action("installed", dst)
    return dst


def reconcile():
    """Cheap clean-up on every start. Never raises.
    - if Gear Lever made its own menu entry for this file, remove ours (no duplicates);
    - if the background services point at a file that no longer exists (renamed/moved by Gear Lever or an
      update) and we are running from a managed place, point them at the file we are running from."""
    try:
        cur = appimage_path()
        if not cur or not cur.exists():
            return
        gl = watch.gearlever_desktop_for(cur)
        if gl and (DESKTOP_FILE.exists() or (desktop_dir() / "linux-guard.desktop").exists()):
            remove_own_menu_entries()
            log_action("menu-entry", detail=f"duplicate removed, Gear Lever entry {gl.name} is used")
        old = watch.unit_exe()
        if old and not os.path.exists(old) and str(old) != str(cur) and (
                gl or watch.is_gearlever_managed(cur) or str(cur) == str(watch.INSTALL_PATH)):
            active = watch.unit_state(watch.WATCH_UNIT)[0] == "active"
            watch._write_units(cur)
            if active:
                watch.systemctl("restart", watch.WATCH_UNIT)
            log_action("units-repointed", detail=f"{old} -> {cur}")
    except Exception as e:
        try:
            log_action("reconcile-error", detail=str(e))
        except Exception:
            pass


def firewall_needs_restore():
    """True if Linux Guard's firewall zone is still in place."""
    try:
        st = firewall.status()
        return bool(st.get("available") and st.get("running") and
                    (st.get("default_zone") == firewall.ZONE or firewall.zone_exists()))
    except Exception:
        return False


def uninstall(out=print, purge=False, remove_app=False, restore_firewall=True, gui=False):
    """Remove everything Linux Guard added. Returns a list of things that still need doing by hand.
    Order matters: the firewall is put back first (it needs the saved settings), purge comes last."""
    todo = []
    for u in (watch.WATCH_UNIT, watch.UPD_TIMER):
        watch.systemctl("disable", "--now", u)
    for u in (watch.WATCH_UNIT, watch.UPD_SERVICE, watch.UPD_TIMER):
        p = watch.UNIT_DIR / u
        if p.exists():
            p.unlink()
    watch.systemctl("daemon-reload")
    gone = remove_own_menu_entries()
    icon = ICON_DIR / "linux-guard.png"
    if icon.exists():
        icon.unlink()
    out("Background services and menu entries removed.")
    if restore_firewall:
        if firewall_needs_restore():
            out("The firewall is still set to Linux Guard's zone. Putting it back to how it was "
                "(this asks for your password: it sets the default zone back and removes the 'linux-guard' zone).")
            ok, msg = firewall.undo(gui=gui, out=out)
            out(msg)
            if not ok:
                cmds = firewall.manual_undo_commands()
                todo.append("Put the firewall back by running these commands:\n    " + "\n    ".join(cmds))
        else:
            out("Firewall: nothing of Linux Guard's is left to undo.")
    else:
        out("Firewall left as it is (Linux Guard's zone is still active if you had hardened it).")
    if purge:
        out("Deleting signatures, quarantine, log and settings (anything still in quarantine is deleted with them)...")
        for base in (Path(DATA), CONF_DIR):
            for q in Path(base).rglob("*"):
                try:
                    os.chmod(q, 0o700 if q.is_dir() else 0o600)
                except OSError:
                    pass
            shutil.rmtree(base, ignore_errors=True)
        out("Signatures, quarantine, log and settings deleted.")
    else:
        out(f"Your signatures, quarantine and log are kept in {DATA} (run uninstall with --purge to delete them; "
            "files in quarantine are deleted too).")
        log_action("uninstalled", detail=f"purge={purge} app={remove_app}")
    app = watch.INSTALL_PATH
    cur = appimage_path()
    if remove_app:
        for f in {app, cur} - {None}:
            try:
                if f.exists():
                    f.unlink()
                    out(f"Deleted the app file {f}.")
            except OSError as e:
                todo.append(f"Delete the app file yourself: rm '{f}'  ({e.strerror})")
        gl = watch.gearlever_desktop_for(cur) if cur else None
        if gl:
            todo.append("Gear Lever still lists the app; remove it there too (or delete the file "
                        f"{gl} if it stays behind).")
    else:
        out(f"The app file itself ({cur or app}) was not touched. Run uninstall with --remove-app to delete it too.")
    return todo
