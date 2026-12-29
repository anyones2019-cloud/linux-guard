# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Install / uninstall: copy the AppImage to ~/Applications, app-menu entry + icon,
automatic signature updates."""
import os, shutil, stat
from pathlib import Path

from .common import (HOME, DATA, CONF_DIR, ensure_dirs, log_action, run, appimage_path, load_config, read_state,
                     write_state, _xdg, APP_ID as _APP_ID, AUTOSTART_DIR)
from . import engine, watch, firewall

APPS_DIR = _xdg("XDG_DATA_HOME", ".local/share") / "applications"
ICON_DIR = _xdg("XDG_DATA_HOME", ".local/share") / "icons/hicolor/256x256/apps"
# App ID (AppStream component ID = desktop file name = icon name). 1.0.4 changed the hyphen in the
# GitHub name to an underscore, because AppStream warns about hyphens in the domain part of an ID.
APP_ID = _APP_ID                           # io.github.anyones2019_cloud.LinuxGuard
DESKTOP_NAME = APP_ID + ".desktop"
ICON_NAME = APP_ID
OLD_DESKTOP_NAMES = ("linux-guard.desktop",)        # written by 1.0.0 - 1.0.3
OLD_ICON_NAMES = ("linux-guard",)
DESKTOP_FILE = APPS_DIR / DESKTOP_NAME
BIN_DIR = HOME / ".local/bin"
LAUNCHER = BIN_DIR / "linux-guard"
AUTOSTART_FILE = AUTOSTART_DIR / (APP_ID + ".tray.desktop")      # the tray icon at login
LAUNCHER_MARK = "# Linux Guard launcher (written by 'linux-guard install')"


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
Icon={ICON_NAME}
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
        remove_own_menu_entries()          # also old-ID entries of ours; Gear Lever's own entry is kept
        log_action("menu-entry", detail=f"left to Gear Lever ({gl.name})")
        return []
    APPS_DIR.mkdir(parents=True, exist_ok=True)
    ICON_DIR.mkdir(parents=True, exist_ok=True)
    install_icons()
    DESKTOP_FILE.write_text(desktop_entry(exe))
    done = [str(DESKTOP_FILE)]
    if desktop_icon:
        dd = desktop_dir()
        if dd.is_dir():
            d = dd / DESKTOP_NAME
            d.write_text(desktop_entry(exe))
            os.chmod(d, 0o755)
            trust_desktop_file(d)
            done.append(str(d))
    migrate_old_menu_entries()             # remove/rename entries and icons left by 1.0.0 - 1.0.3
    _refresh_menus()
    log_action("menu-entry", detail=", ".join(done))
    return done


def tray_autostart_entry(exe):
    return f"""[Desktop Entry]
Type=Application
Name=Linux Guard (tray icon)
Comment=Shows the Linux Guard icon in the system tray; skipped quietly when the desktop has no tray
Exec="{exe}" tray
Icon={ICON_NAME}
Terminal=false
NoDisplay=true
X-GNOME-Autostart-enabled=true
X-GNOME-Autostart-Delay=5
StartupNotify=false
"""


def tray_autostart_on(exe=None):
    """Write the autostart entry that starts the tray icon at login. Returns the file or None."""
    exe = exe or watch.exe_for_units()
    if not exe:
        return None
    try:
        AUTOSTART_FILE.parent.mkdir(parents=True, exist_ok=True)
        text = tray_autostart_entry(exe)
        if not AUTOSTART_FILE.exists() or AUTOSTART_FILE.read_text() != text:
            AUTOSTART_FILE.write_text(text)
        return AUTOSTART_FILE
    except OSError:
        return None


def tray_autostart_off():
    try:
        if AUTOSTART_FILE.exists():
            AUTOSTART_FILE.unlink()
            return True
    except OSError:
        pass
    return False


def tray_autostart_apply(cfg=None):
    """Make the autostart entry match the setting (tray_autostart)."""
    cfg = cfg or load_config()
    if cfg.get("tray_autostart", True):
        return tray_autostart_on()
    tray_autostart_off()
    return None


def trust_desktop_file(path):
    """Mark a desktop shortcut as trusted so GNOME (Nautilus / Desktop Icons) and XFCE start it on a
    double-click instead of showing a gear with a red X and 'Allow Launching'. Needs gio; never raises."""
    if not shutil.which("gio"):
        return False
    ok = run(["gio", "set", str(path), "metadata::trusted", "true"], timeout=15).returncode == 0
    if "xfce" in os.environ.get("XDG_CURRENT_DESKTOP", "").lower():
        import hashlib
        try:
            h = hashlib.sha256(Path(path).read_bytes()).hexdigest()
            run(["gio", "set", "-t", "string", str(path), "metadata::xfce-exe-checksum", h], timeout=15)
        except OSError:
            pass
    return ok


def launcher_text(exe):
    q = "'" + str(exe).replace("'", "'\\''") + "'"
    return f"#!/bin/sh\n{LAUNCHER_MARK}\nexec {q} \"$@\"\n"


def _launcher_ours():
    try:
        return LAUNCHER_MARK in LAUNCHER.read_text(errors="replace")
    except OSError:
        return False


def install_launcher(exe):
    """~/.local/bin/linux-guard, so 'linux-guard' works in a terminal and dmenu / rofi / wofi find it.
    A file of that name that is not ours is left alone. Returns the path or None."""
    if LAUNCHER.exists() and not _launcher_ours():
        return None
    try:
        BIN_DIR.mkdir(parents=True, exist_ok=True)
        tmp = LAUNCHER.with_name(".linux-guard.new")
        tmp.write_text(launcher_text(exe))
        os.chmod(tmp, 0o755)
        os.replace(tmp, LAUNCHER)
        return LAUNCHER
    except OSError:
        return None


def launcher_target():
    try:
        for ln in LAUNCHER.read_text(errors="replace").splitlines():
            if ln.startswith("exec "):
                import shlex
                return shlex.split(ln[5:])[0]
    except (OSError, ValueError, IndexError):
        pass
    return None


def remove_launcher():
    if _launcher_ours():
        try:
            LAUNCHER.unlink()
            return True
        except OSError:
            pass
    return False


def _same_file(a, b):
    try:
        return a.stat().st_size == b.stat().st_size and a.read_bytes() == b.read_bytes()
    except OSError:
        return False


def icons_outdated():
    """True if the icon in the user's icon folder is not the one this AppImage carries
    (for example the shield icon of 1.0.4 after an update to 1.0.5)."""
    src = os.environ.get("LG_ICON_DIR")
    if not src:
        return False
    new = Path(src) / "256x256" / "apps" / (ICON_NAME + ".png")
    old = ICON_DIR / (ICON_NAME + ".png")
    return new.is_file() and old.exists() and not _same_file(new, old)


def refresh_icon_caches():
    """Make the desktop pick up a changed icon: GTK's cache for the user's hicolor folder (if it
    has one), the folder's time stamp (watched by Qt/KDE) and KDE's icon cache file, which is
    rebuilt the next time a program starts. The panel / menu that is already running may keep
    the old picture until you log in again."""
    base = ICON_DIR.parent.parent
    try:
        os.utime(base)
    except OSError:
        pass
    if (base / "index.theme").exists() and shutil.which("gtk-update-icon-cache"):
        run(["gtk-update-icon-cache", "-f", "-t", str(base)], timeout=60)
    for f in (HOME / ".cache").glob("icon-cache.kcache"):
        try:
            f.unlink()
        except OSError:
            pass


def install_icons():
    """Copy the app icon into the user's icon theme folder: every size the AppImage carries
    (LG_ICON_DIR, 1.0.5 and later), otherwise the single 256 px icon (LG_ICON)."""
    base = ICON_DIR.parent.parent                       # .../icons/hicolor
    done = []
    src = os.environ.get("LG_ICON_DIR")
    if src and os.path.isdir(src):
        for d in sorted(Path(src).glob("*/apps")):
            f = d / (ICON_NAME + ".png")
            if f.is_file():
                dst = base / d.parent.name / "apps"
                dst.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(f, dst / f.name)
                done.append(d.parent.name)
    icon = os.environ.get("LG_ICON")
    if "256x256" not in done and icon and os.path.exists(icon):
        ICON_DIR.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(icon, ICON_DIR / (ICON_NAME + ".png"))
        done.append("256x256")
    if done:
        refresh_icon_caches()
    return done


def _is_gearlever_entry(p):
    """True if a desktop file was written by Gear Lever (we never delete those)."""
    try:
        txt = p.read_text(errors="replace")
    except OSError:
        return False
    return "X-AppImage-Version" in txt or "gearlever" in txt.lower()


def _menu_dirs():
    return (APPS_DIR, desktop_dir())


def remove_own_menu_entries():
    gone = []
    for d in _menu_dirs():
        for name in (DESKTOP_NAME,) + OLD_DESKTOP_NAMES:
            p = d / name
            try:
                if p.exists() and not _is_gearlever_entry(p):
                    p.unlink()
                    gone.append(str(p))
            except OSError:
                pass
    return gone


def _icon_dirs():
    base = _xdg("XDG_DATA_HOME", ".local/share")
    dirs = [ICON_DIR]
    for root in (base / "icons", HOME / ".icons"):
        try:
            for d in root.glob("*/**/apps"):
                if d.is_dir() and d not in dirs:
                    dirs.append(d)
        except OSError:
            pass
    pix = base / "pixmaps"
    if pix.is_dir():
        dirs.append(pix)
    return dirs


def migrate_old_menu_entries():
    """Move menu entries, desktop shortcuts and icons written by 1.0.0 - 1.0.3 (linux-guard.desktop,
    linux-guard.png) to the new app ID, so there is never a second 'Linux Guard' in the menu.
    Entries made by Gear Lever are left alone. Returns the list of removed old files."""
    gone = []
    for d in _menu_dirs():
        for name in OLD_DESKTOP_NAMES:
            old = d / name
            try:
                if not old.is_file() or _is_gearlever_entry(old):
                    continue
                txt = old.read_text(errors="replace")
                if "Name=Linux Guard" not in txt:      # not written by Linux Guard: leave it
                    continue
                for o in OLD_ICON_NAMES:
                    txt = txt.replace(f"\nIcon={o}\n", f"\nIcon={ICON_NAME}\n")
                new = d / DESKTOP_NAME
                if not new.exists():
                    new.write_text(txt)
                    os.chmod(new, os.stat(old).st_mode & 0o777)
                old.unlink()
                gone.append(str(old))
            except OSError:
                pass
    for d in _icon_dirs():
        for o in OLD_ICON_NAMES:
            for ext in (".png", ".svg"):
                old = d / (o + ext)
                try:
                    if not old.is_file() or _icon_used_by_other_entry(o):
                        continue
                    new = d / (ICON_NAME + ext)
                    if not new.exists():
                        shutil.copyfile(old, new)
                    old.unlink()
                    gone.append(str(old))
                except OSError:
                    pass
    if gone:
        _refresh_menus()
        log_action("menu-entry", detail="old ID cleaned up: " + ", ".join(gone))
    return gone


def _icon_used_by_other_entry(name):
    """True if a desktop file that is not ours (e.g. one made by Gear Lever) uses this icon name."""
    ours = {DESKTOP_NAME} | set(OLD_DESKTOP_NAMES)
    for d in _menu_dirs():
        try:
            files = list(d.glob("*.desktop"))
        except OSError:
            continue
        for f in files:
            if f.name in ours and not _is_gearlever_entry(f):
                continue
            try:
                lines = f.read_text(errors="replace").splitlines()
            except OSError:
                continue
            for ln in lines:
                if ln.startswith("Icon=") and Path(ln[5:].strip()).stem == name:
                    return True
    return False


def _refresh_menus():
    for cmd in (["update-desktop-database", str(APPS_DIR)], ["kbuildsycoca6"], ["kbuildsycoca5"]):
        if shutil.which(cmd[0]):
            run(cmd, timeout=60)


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
    lp = install_launcher(dst)
    if lp:
        out(f"Command 'linux-guard' added ({lp}); app launchers such as rofi, wofi and dmenu find it too." +
            ("" if str(BIN_DIR) in os.environ.get("PATH", "").split(":") else
             f" ({BIN_DIR} is not in your PATH yet; it usually is after you log in again.)"))
    cfg0 = load_config()
    if cfg0.get("tray_autostart", True) and tray_autostart_on(dst):
        out("Tray icon at login: ON (it is skipped quietly on a desktop without a system tray).")
    was_watching = watch.unit_state(watch.WATCH_UNIT)[1] == "enabled"
    ok, msg = watch.timer_on()
    out("Automatic signature updates every 6 hours: " + ("ON" if ok else "could not be turned on: " + msg))
    if was_watching:
        watch.systemctl("restart", watch.WATCH_UNIT)
    from . import outbound
    try:
        started, msg = outbound.enable_default(exe=dst)
    except (RuntimeError, OSError) as e:
        started, msg = False, str(e)
    watch_outbound = watch.UNIT_DIR / watch.OUTBOUND_UNIT
    if not started and watch_outbound.exists() and watch.unit_state(watch.OUTBOUND_UNIT)[1] == "enabled":
        watch_outbound.write_text(outbound.unit_text(dst))
        watch.systemctl("daemon-reload")
        watch.systemctl("restart", watch.OUTBOUND_UNIT)
    watch_state, _ = outbound.service_status()
    if msg and watch_state != "ON":
        out("Outbound Watch (background, monitor only): could not be turned on: " + msg +
            ". Turn it on later with: linux-guard outbound on")
    elif watch_state == "ON":
        out("Outbound Watch (background, monitor only): ON. Turn it off with: linux-guard outbound off")
    else:
        out("Outbound Watch (background, monitor only): OFF. Turn it on with: linux-guard outbound on")
    out("Outbound Control (blocking): " + ("unchanged; check with: linux-guard outbound control status"
                                           if _outbound_control_installed() else
                                           "OFF (optional; install does not turn blocking on)."))
    cfg = load_config()
    if watch.media_wanted(cfg):
        ok, msg = watch.media_on()
        out("USB drive and disc scanning: " + ("ON" if ok else "could not be turned on: " + msg))
    if cfg.get("schedule", "off") != "off":
        ok, msg = watch.schedule_apply(cfg)
        out("Scheduled scan (" + watch.schedule_text(cfg) + "): " + ("ON" if ok else "could not be turned on: " + msg))
    log_action("installed", dst)
    return dst


def gearlever_linux_guard_entry():
    """A Gear Lever menu entry for Linux Guard, found by its content (used when we do not know which
    AppImage file we are running from). None if there is none."""
    try:
        for f in APPS_DIR.glob("*.desktop"):
            if not _is_gearlever_entry(f):
                continue
            for ln in f.read_text(errors="replace").splitlines():
                if ln.startswith("Name=") and ln[5:].strip().lower().startswith("linux guard"):
                    return f
    except OSError:
        pass
    return None


def reconcile(first_run=False, enable_outbound=True):
    """Cheap clean-up on every start. Never raises.
    - if Gear Lever made its own menu entry for this file, remove ours (no duplicates);
    - if the background services point at a file that no longer exists (renamed/moved by Gear Lever or an
      update) and we are running from a managed place, point them at the file we are running from."""
    try:
        cur = appimage_path()
        gl = watch.gearlever_desktop_for(cur) if cur and cur.exists() else gearlever_linux_guard_entry()
        if gl and any((d / n).exists() for d in _menu_dirs() for n in (DESKTOP_NAME,) + OLD_DESKTOP_NAMES):
            if remove_own_menu_entries():
                log_action("menu-entry", detail=f"duplicate removed, Gear Lever entry {gl.name} is used")
        elif not gl:
            migrate_old_menu_entries()        # 1.0.0 - 1.0.3 menu entry / icon -> new app ID
            if icons_outdated() and DESKTOP_FILE.exists():
                install_icons()               # new icon after an update (1.0.5: the knight penguin)
                _refresh_menus()
                log_action("icon-updated")
        if not cur or not cur.exists():
            return
        lt = launcher_target()
        if lt and _launcher_ours() and not os.path.exists(lt) and str(lt) != str(cur):
            install_launcher(cur)             # the AppImage was moved or renamed (Gear Lever update)
        elif not LAUNCHER.exists() and not read_state("launcher.json") and (
                str(cur) == str(watch.INSTALL_PATH) or watch.is_gearlever_managed(cur)):
            write_state("launcher.json", {"done": True})   # once, after an update to 1.0.6
            if install_launcher(cur):
                log_action("launcher", detail=str(LAUNCHER))
        _enable_media_after_upgrade()
        if enable_outbound:
            enable_outbound_after_upgrade(cur, first_run=first_run)
        if AUTOSTART_FILE.exists() and (str(cur) == str(watch.INSTALL_PATH) or watch.is_gearlever_managed(cur)):
            tray_autostart_on(cur)            # still points at the file we run from
        elif not AUTOSTART_FILE.exists() and not read_state("tray_autostart.json") and (
                str(cur) == str(watch.INSTALL_PATH) or watch.is_gearlever_managed(cur)):
            write_state("tray_autostart.json", {"done": True})      # once, after an update to 1.0.7
            if load_config().get("tray_autostart", True):
                tray_autostart_on(cur)
        from . import outbound
        outbound.repoint(cur)
        old = watch.unit_exe()
        if old and not os.path.exists(old) and str(old) != str(cur) and (
                gl or watch.is_gearlever_managed(cur) or str(cur) == str(watch.INSTALL_PATH)):
            active = [u for u in (watch.WATCH_UNIT, watch.MEDIA_UNIT) if watch.unit_state(u)[0] == "active"]
            watch._write_units(cur)
            for u in active:
                watch.systemctl("restart", u)
            log_action("units-repointed", detail=f"{old} -> {cur}")
    except Exception as e:
        try:
            log_action("reconcile-error", detail=str(e))
        except Exception:
            pass


def _outbound_control_installed():
    from . import outbound_control
    return outbound_control.installed()


def enable_outbound_after_upgrade(cur=None, first_run=False):
    """Once, when an installed AppImage starts after a new install or an upgrade from 1.1.0. Never raises."""
    try:
        cur = cur or appimage_path()
        if not cur or not Path(cur).exists():
            return
        installed = (first_run or str(cur) == str(watch.INSTALL_PATH) or watch.is_gearlever_managed(cur)
                     or DESKTOP_FILE.exists())
        if not installed:
            return
        from . import outbound
        if outbound.watch_choice_file().exists():
            return
        exe = watch.exe_for_units()
        if exe:
            ok, msg = outbound.enable_default(exe=exe)
            if msg:
                log_action("outbound-default", detail="could not turn on: " + msg)
    except Exception as e:
        try:
            log_action("outbound-default", detail=f"could not turn on: {e}")
        except Exception:
            pass


def _enable_media_after_upgrade():
    """Once, after an update to 1.0.5: if the Downloads watch is on, turn the USB / disc scan on too
    (unless it was switched off in the settings)."""
    if read_state("media_upgrade.json"):
        return
    write_state("media_upgrade.json", {"done": True})
    if (watch.UNIT_DIR / watch.MEDIA_UNIT).exists() or not watch.media_wanted():
        return
    if watch.unit_state(watch.WATCH_UNIT)[1] == "enabled" and watch.exe_for_units():
        ok, _msg = watch.media_on()
        log_action("media-on", detail="turned on with the Downloads watch after the update" if ok else "could not turn on")


def firewall_needs_restore():
    """True if Linux Guard's firewall zone is still in place."""
    try:
        st = firewall.status()
        if st.get("backend") == "ufw":
            return firewall.undo_possible(st)
        return bool(st.get("available") and st.get("running") and
                    (st.get("default_zone") == firewall.ZONE or firewall.zone_exists()))
    except Exception:
        return False


def uninstall(out=print, purge=False, remove_app=False, restore_firewall=True, gui=False):
    """Remove everything Linux Guard added. Returns a list of things that still need doing by hand.
    Order matters: the firewall is put back first (it needs the saved settings), purge comes last."""
    todo = []
    for u in (watch.WATCH_UNIT, watch.UPD_TIMER, watch.SCAN_TIMER, watch.MEDIA_UNIT):
        watch.systemctl("disable", "--now", u)
    if (watch.UNIT_DIR / watch.OUTBOUND_UNIT).exists():
        watch.systemctl("disable", "--now", watch.OUTBOUND_UNIT)
    from . import outbound_control
    if outbound_control.installed():
        ok, msg = outbound_control.disable(gui=gui)
        if not ok:
            todo.append("Remove Outbound Control (" + msg + "):\n    " +
                        "\n    ".join(outbound_control.manual_disable_commands()))
        else:
            out("Outbound Control: turned off and removed.")
    for u in watch.ALL_UNITS:
        p = watch.UNIT_DIR / u
        if p.exists():
            p.unlink()
    watch.systemctl("daemon-reload")
    gone = remove_own_menu_entries()
    tray_autostart_off()
    remove_launcher()
    for d in _icon_dirs():
        for n in (ICON_NAME,) + OLD_ICON_NAMES:
            for ext in (".png", ".svg"):
                icon = d / (n + ext)
                try:
                    if icon.exists() and not _icon_used_by_other_entry(n):
                        icon.unlink()
                except OSError:
                    pass
    out("Background services, menu entries and the 'linux-guard' command removed.")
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
