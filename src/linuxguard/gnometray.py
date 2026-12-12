# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""GNOME tray helper (1.0.9). Stock GNOME (Fedora Workstation, Debian, Arch...) hides tray icons unless the
"AppIndicator and KStatusNotifierItem Support" shell extension is installed and enabled.

  status()          -> "not-gnome" | "enabled" | "disabled" | "missing"
  auto_enable()     -> installed but switched off: switch it on quietly ("enabled" / "disabled" / "missing" ...)
  package_command() -> the argv that installs the extension with this system's package manager
  install_extension() -> run that through pkexec (the normal password window, no terminal), then enable it

Everything has short time-outs and never raises: a failure just means "no change".
"""
import os, re, shutil
from pathlib import Path

from .common import run, HOME

UUIDS = ("appindicatorsupport@rgcjonas.gmail.com", "ubuntu-appindicators@ubuntu.com")
PACKAGE = "gnome-shell-extension-appindicator"
DONE_MSG = ("Done \u2014 log out and log back in once to see the tray icon in your top bar.")
DONE_MSG_OSTREE = ("Done \u2014 restart the computer once (this system keeps its programs in an image) to see the "
                   "tray icon in your top bar.")


def is_gnome(env=None):
    env = os.environ if env is None else env
    return "gnome" in (env.get("XDG_CURRENT_DESKTOP", "") + ":" + env.get("DESKTOP_SESSION", "")).lower()


def _ext_dirs():
    return [Path("/usr/share/gnome-shell/extensions"), Path("/usr/local/share/gnome-shell/extensions"),
            HOME / ".local/share/gnome-shell/extensions"]


def installed_uuids(dirs=None):
    found = []
    for u in UUIDS:
        for d in (dirs if dirs is not None else _ext_dirs()):
            try:
                if (Path(d) / u).is_dir():
                    found.append(u)
                    break
            except OSError:
                pass
    return found


def _list_enabled():
    """UUIDs of enabled extensions: gnome-extensions, else the gsettings key."""
    if shutil.which("gnome-extensions"):
        r = run(["gnome-extensions", "list", "--enabled"], timeout=10)
        if r.returncode == 0:
            return [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    if shutil.which("gsettings"):
        r = run(["gsettings", "get", "org.gnome.shell", "enabled-extensions"], timeout=10)
        if r.returncode == 0:
            return re.findall(r"'([^']+)'", r.stdout)
    return []


def status(env=None, dirs=None):
    if not is_gnome(env):
        return "not-gnome"
    inst = installed_uuids(dirs)
    enabled = set(_list_enabled())
    if any(u in enabled for u in UUIDS):
        return "enabled"          # (an enabled-but-not-installed uuid in the list does not count as working)
    return "disabled" if inst else "missing"


def _enable(uuid):
    if shutil.which("gnome-extensions"):
        r = run(["gnome-extensions", "enable", uuid], timeout=15)
        if r.returncode == 0:
            return True
    # the running shell does not know a freshly installed extension yet: put it in the list, it starts at next login
    if shutil.which("gsettings"):
        cur = run(["gsettings", "get", "org.gnome.shell", "enabled-extensions"], timeout=10)
        if cur.returncode == 0:
            items = re.findall(r"'([^']+)'", cur.stdout)
            if uuid not in items:
                items.append(uuid)
            new = "[" + ", ".join("'" + i + "'" for i in items) + "]"
            return run(["gsettings", "set", "org.gnome.shell", "enabled-extensions", new], timeout=10).returncode == 0
    return False


def auto_enable(env=None, dirs=None):
    """Installed but off -> turn it on. Returns the status afterwards (or what happened)."""
    st = status(env, dirs)
    if st != "disabled":
        return st
    for u in installed_uuids(dirs):
        if _enable(u):
            return "enabled"
    return "disabled"


def detect_package_manager(which=shutil.which, ostree=None):
    if ostree is None:
        ostree = os.path.exists("/run/ostree-booted")
    if ostree and which("rpm-ostree"):
        return "rpm-ostree"
    for pm in ("dnf", "apt-get", "pacman", "zypper"):
        if which(pm):
            return pm
    return None


def package_command(pm=None, which=shutil.which):
    """The argv (without pkexec) that installs the extension, or None when no package manager is known."""
    pm = pm or detect_package_manager(which)
    cmds = {
        "dnf": ["dnf", "install", "-y", PACKAGE],
        "apt-get": ["apt-get", "install", "-y", PACKAGE],
        "pacman": ["pacman", "-S", "--noconfirm", "--needed", PACKAGE],
        "zypper": ["zypper", "--non-interactive", "install", PACKAGE],
        "rpm-ostree": ["rpm-ostree", "install", PACKAGE],
    }
    return list(cmds[pm]) if pm in cmds else None


def install_extension(env=None, runner=run, which=shutil.which, ostree=None):
    """Install through pkexec (the usual password window). Returns (ok, plain-English message)."""
    pm = detect_package_manager(which, ostree)
    cmd = package_command(pm, which)
    if not cmd:
        return False, ("Linux Guard does not know this system's package manager. Install the package "
                       f"\"{PACKAGE}\" from your software centre, then log out and in.")
    if not which("pkexec"):
        return False, ("No password window is available on this system (pkexec is missing). Install the package "
                       f"\"{PACKAGE}\" from your software centre, then log out and in.")
    r = runner(["pkexec", which(pm) or pm] + cmd[1:], timeout=900)
    if r.returncode in (126, 127):       # pkexec: window closed / not allowed / no agent
        return False, "The password window was cancelled or not allowed, so nothing was installed."
    if r.returncode != 0:
        tail = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()[-1:] or [""]
        return False, f"The install did not finish ({tail[0][:200]})."
    if pm == "rpm-ostree":
        return True, DONE_MSG_OSTREE
    for u in UUIDS:
        if _enable(u):
            break
    return True, DONE_MSG
