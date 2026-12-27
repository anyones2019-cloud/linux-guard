# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Package Guard: screen AUR build recipes (PKGBUILD / .install) for malicious commands, and audit
installed Flatpak apps and Snap packages for risky permissions.

Everything here only READS files and asks flatpak/snap to LIST things. It never builds, installs,
runs or changes a package. A warning is a reason to look closely, not proof that a package is bad."""
import glob, os, re, shutil
from dataclasses import dataclass, field
from pathlib import Path

from .common import HOME, run

HIGH, MEDIUM, INFO = "high", "medium", "info"


@dataclass
class Finding:
    severity: str          # high | medium | info
    category: str          # short name, e.g. "download-and-run"
    where: str             # file path, or "flatpak:app.id" / "snap:name"
    line: int              # line number in the file (0 when it does not apply)
    text: str              # the matching line, shortened
    why: str               # plain-English explanation

    def as_line(self):
        loc = self.where + (f":{self.line}" if self.line else "")
        return f"[{self.severity.upper():6}] {self.category}: {loc}\n           {self.why}" + \
               (f"\n           > {self.text}" if self.text else "")


@dataclass
class PackageReport:
    findings: list = field(default_factory=list)
    checked: list = field(default_factory=list)     # what was looked at
    notes: list = field(default_factory=list)       # e.g. "Flatpak is not installed - skipped"
    snap_dirs: list = field(default_factory=list)   # writable ~/snap folders (for ClamAV/YARA scans)

    @property
    def high(self):
        return [f for f in self.findings if f.severity == HIGH]

    @property
    def medium(self):
        return [f for f in self.findings if f.severity == MEDIUM]


def _short(s, n=160):
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[:n - 1] + "…"


# ------------------------------------------------------------------ AUR PKGBUILD / .install screening
# (regex, category, severity, plain-English explanation)
_RULES = [
    # remote download-and-execute
    (r"\b(curl|wget|aria2c)\b[^\n]*\|\s*(sudo\s+)?(/usr/bin/|/bin/)?(env\s+)?(ba|z|da)?sh\b",
     "download-and-run", HIGH,
     "Downloads something from the internet and runs it straight away (piped into a shell). You cannot see what it does."),
    (r"\b(curl|wget|aria2c)\b[^\n]*\|\s*(sudo\s+)?(python[0-9.]*|perl|ruby|node)\b",
     "download-and-run", HIGH,
     "Downloads something from the internet and runs it straight away with a script interpreter."),
    (r"\b(ba|z)?sh\s+(-c\s+)?[\"']?\$\(\s*(curl|wget)\b|\b(ba)?sh\s+<\(\s*(curl|wget)\b|\bsource\s+<\(\s*(curl|wget)\b",
     "download-and-run", HIGH,
     "Runs the output of a download as shell commands."),
    # obfuscated payloads
    (r"\bbase64\s+(--decode|-d|-D)\b[^\n]*\|\s*(sudo\s+)?(python[0-9.]*|perl|eval|(ba|z)?sh)\b",
     "obfuscated-payload", HIGH,
     "Decodes hidden (base64) text and runs it. Hiding code like this is a common trick of malware."),
    (r"\bbase64\s+(--decode|-d|-D)\b[^\n]*\|\s*(gunzip|zcat)\b",
     "obfuscated-payload", MEDIUM,
     "Unpacks hidden, compressed code. Often used to hide what a script really does."),
    (r"\bxxd\s+(-r|-p\s+-r|-r\s+-p)\b[^\n]*\|\s*(sudo\s+)?(python[0-9.]*|perl|eval|(ba)?sh)\b",
     "obfuscated-payload", HIGH,
     "Turns hidden hex text back into code and runs it."),
    (r"\beval\s+[\"']?\$\(\s*(echo|printf)\b[^\n]*(base64|\\\\x[0-9a-f]{2})",
     "obfuscated-payload", HIGH,
     "Builds commands from scrambled text and runs them (eval)."),
    (r"\beval\s+[\"']?\$\(\s*(curl|wget)\b",
     "obfuscated-payload", HIGH,
     "Downloads commands from the internet and runs them with eval."),
    (r"\bopenssl\s+(enc|base64)\b[^\n]*-d[^\n]*\|\s*(ba)?sh\b",
     "obfuscated-payload", HIGH,
     "Decrypts hidden code and runs it."),
    # Tor / .onion / raw IP / hidden drops
    (r"\.onion\b",
     "hidden-download", HIGH,
     "Contacts a Tor hidden service (.onion address). Normal packages download from ordinary websites."),
    (r"\b(torsocks|torify)\b",
     "hidden-download", MEDIUM,
     "Sends traffic through Tor, which hides where it goes."),
    (r"https?://(\d{1,3}\.){3}\d{1,3}(:\d+)?/",
     "hidden-download", MEDIUM,
     "Downloads from a bare numeric IP address instead of a named website, a common sign of a malware server."),
    (r"(>|>>|\s-O\s|\s-o\s|--output[= ])\s*[\"']?(/(tmp|var/tmp|dev/shm)/[.\w-]+)",
     "hidden-drop", MEDIUM,
     "Saves a file in a temporary folder (/tmp, /var/tmp or /dev/shm) where hidden programs are often dropped."),
    (r"\bchmod\s+(\+x|[0-7]*7[0-7]{2}|a\+x|u\+x)\b[^\n]*(/(tmp|var/tmp|dev/shm)/|\s\.[\w-]+)",
     "hidden-drop", HIGH,
     "Makes a file in a temporary folder, or a hidden dot-file, executable so it can run."),
    # npm / pip supply-chain tricks
    (r"\b(crypto-javascript|atomic-lockfile)\b",
     "supply-chain-package", HIGH,
     "Names a package known from 2026 supply-chain attacks (crypto-javascript / atomic-lockfile)."),
    (r"[\"']?(preinstall|postinstall)[\"']?\s*:",
     "install-hook", MEDIUM,
     "Has an npm install hook (preinstall/postinstall) that runs code automatically when packages are installed."),
    (r"\bnpm\s+(install|i|ci)\b[^\n]*(https?://|git\+|github:)",
     "install-hook", MEDIUM,
     "Installs an npm package straight from a web or git address instead of the normal registry."),
    (r"\bpip[0-9.]*\s+install\b[^\n]*(https?://|git\+)",
     "install-hook", MEDIUM,
     "Installs a Python package straight from a web or git address."),
    # credential / secret theft
    (r"(\.ssh/(id_[a-z0-9]+|authorized_keys|known_hosts)\b|\bid_rsa\b|\bid_ed25519\b|\bauthorized_keys\b|\bknown_hosts\b)",
     "credential-theft", HIGH,
     "Touches SSH keys or the SSH trust files, which could let someone log in to other computers as you."),
    (r"(Login Data|cookies\.sqlite|logins\.json|key[34]\.db)",
     "credential-theft", HIGH,
     "Touches browser files that hold saved passwords or login cookies."),
    (r"(\.mozilla/firefox|\.config/(google-chrome|chromium|BraveSoftware))[^\n]*(Cookies|cookie)",
     "credential-theft", HIGH,
     "Looks for the cookies stored by a web browser."),
    (r"(discord(canary|ptb)?/(Local Storage|leveldb)|discord[^\n]{0,40}token|slack[^\n]{0,30}token|"
     r"\.vault-token|Telegram Desktop/tdata)",
     "credential-theft", HIGH,
     "Looks for Discord, Slack, Vault or Telegram login tokens."),
    (r"(^|[\s\"'/=])\.env\b",
     "credential-theft", MEDIUM,
     "Reads .env files, which often hold passwords and API keys."),
    (r"(\.gnupg/|\.aws/credentials|\.kube/config|\.docker/config\.json|\.git-credentials|\.password-store)",
     "credential-theft", HIGH,
     "Touches stored secrets (GPG keys, cloud, Kubernetes, Docker, git or password-store credentials)."),
    # reverse shells
    (r"/dev/(tcp|udp)/",
     "reverse-shell", HIGH,
     "Opens a network connection from the shell (/dev/tcp), the classic way to build a reverse shell."),
    (r"\b(nc|ncat|netcat)\b[^\n]*\s-[a-z]*e[a-z]*\s",
     "reverse-shell", HIGH,
     "Uses netcat with -e, which hands a shell to a remote computer."),
    (r"\b(ba)?sh\s+-i\s*>&\s*/dev/",
     "reverse-shell", HIGH,
     "Starts an interactive shell connected to a network socket (reverse shell)."),
    (r"\bsocat\b[^\n]*(exec|system)[:=]",
     "reverse-shell", HIGH,
     "Uses socat to run a program over the network, a common reverse-shell trick."),
    (r"\bpty\.spawn\s*\(",
     "reverse-shell", HIGH,
     "Python pty.spawn starts an interactive shell, often used for reverse shells."),
    (r"\bpython[0-9.]*\s+-c\s+[^\n]*socket[^\n]*(subprocess|os\.dup2|pty)",
     "reverse-shell", HIGH,
     "A Python one-liner that connects a shell to a network socket (reverse shell)."),
    (r"\bmkfifo\b[^\n]*/tmp/[^\n]*\|\s*(nc|ncat|netcat)\b",
     "reverse-shell", HIGH,
     "Builds a reverse shell with a named pipe and netcat."),
    # persistence
    (r"(>>?|\btee\b(\s+-a)?|\bsed\s+-i|\bcp\b|\bmv\b|\bln\b)[^\n]*"
     r"((~|\$HOME|\$\{HOME\}|/home/[^/\s]+)/(\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|\.bash_login)\b)",
     "persistence", HIGH,
     "Changes a shell start-up file (~/.bashrc, ~/.zshrc, ~/.profile) so something runs every time you open a terminal."),
    (r"(>>?|\btee\b|\bcp\b|\bmv\b|\bln\b|\binstall\b)[^\n]*/etc/(cron|crontab)",
     "persistence", HIGH,
     "Adds a scheduled job under /etc/cron, so something runs again and again."),
    (r"(^|[;&|(]\s*|\s)crontab\s+(-|[^\s-])",
     "persistence", MEDIUM,
     "Changes the user's scheduled jobs (crontab), which can make something run again and again."),
    (r"(>>?|\btee\b|\bcp\b|\bmv\b|\bln\b|\binstall\b|\bmkdir\b)[^\n]*"
     r"(~|\$HOME|\$\{HOME\}|/home/[^/\s]+)/\.config/systemd/user\b",
     "persistence", HIGH,
     "Adds a user systemd service in your home folder, so something starts every time you log in."),
    (r"(>>?|\btee\b|\bcp\b|\bmv\b|\bln\b|\binstall\b)[^\n]*"
     r"(~|\$HOME|\$\{HOME\}|/home/[^/\s]+)/\.config/autostart\b",
     "persistence", HIGH,
     "Adds an autostart entry in your home folder, so something starts every time you log in."),
]
_COMPILED = [(re.compile(rx), cat, sev, why) for rx, cat, sev, why in _RULES]

HELPERS = ("yay", "paru", "trizen", "pikaur", "aura")
_OFFICIAL_SUFFIX = {"", "-bin", "-git", "-devel", "-git-bin", "-debug"}


def _lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def typosquat_of(name):
    """Return the AUR helper a package name imitates, or None if it looks fine."""
    n = (name or "").strip().lower()
    if not n:
        return None
    for h in HELPERS:
        if n == h or (n.startswith(h) and n[len(h):] in _OFFICIAL_SUFFIX):
            return None
    for h in HELPERS:
        if n.startswith(h + "-") or n.startswith(h + "_"):
            return h
        base = re.split(r"[-_]", n)[0]
        if base != h and len(base) >= 3 and _lev(base, h) == 1:
            return h
        if len(n) >= 3 and _lev(n, h) == 1:
            return h
    return None


def _pkg_names(text):
    names = []
    for m in re.finditer(r"^\s*pkgname\s*=\s*\(?([^)\n]*)\)?", text, re.M):
        names += [x.strip("'\"") for x in m.group(1).split() if x.strip("'\"")]
    return names


def _logical_lines(text):
    """Join lines that end with a backslash, keeping the first line's number."""
    out, buf, start = [], "", 0
    for no, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = no
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
            continue
        out.append((start, buf + raw))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def scan_pkgbuild_text(text, path="", name=""):
    """Screen the text of a PKGBUILD or .install file. Returns a list of Finding."""
    findings, seen = [], set()
    for no, line in _logical_lines(text or ""):
        if line.lstrip().startswith("#"):
            continue
        for rx, cat, sev, why in _COMPILED:
            if rx.search(line):
                key = (cat, no)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(sev, cat, str(path or name or "PKGBUILD"), no, _short(line), why))
    names = ([name] if name else []) + _pkg_names(text or "")
    for n in dict.fromkeys(x for x in names if x):
        h = typosquat_of(n)
        if h:
            findings.append(Finding(HIGH, "typosquatting", str(path or n), 0, n,
                                    f"The name '{n}' looks like the AUR helper '{h}' but is not the real one. "
                                    f"Fake look-alike packages are a common way to spread malware."))
            break
    return findings


def _read(path, limit=2_000_000):
    try:
        with open(path, "rb") as f:
            return f.read(limit).decode("utf-8", "replace")
    except OSError:
        return None


def _is_recipe(fn):
    return fn == "PKGBUILD" or fn.endswith(".install") or fn == ".INSTALL"


def _recipe_files(folder):
    try:
        return sorted(p for p in Path(folder).iterdir() if p.is_file() and _is_recipe(p.name))
    except OSError:
        return []


def scan_pkgbuild_file(path):
    """Screen one PKGBUILD/.install file, or every recipe file in a folder. Returns a PackageReport."""
    rep = PackageReport()
    p = Path(str(path)).expanduser()
    if not p.exists():
        rep.notes.append(f"Not found: {p}")
        return rep
    if p.is_dir():
        files = _recipe_files(p)
        try:
            for sub in sorted(x for x in p.iterdir() if x.is_dir() and x.name not in (".git", "src", "pkg")):
                files += _recipe_files(sub)
        except OSError:
            pass
    else:
        files = [p]
    if not files:
        rep.notes.append(f"No PKGBUILD or .install file found in {p}")
    for f in files:
        text = _read(f)
        if text is None:
            rep.notes.append(f"Could not read {f}")
            continue
        rep.checked.append(str(f))
        found = scan_pkgbuild_text(text, str(f))
        # a cached recipe sits in a folder named after the package: catch look-alike folder names too
        folder = f.parent.name
        if not any(x.category == "typosquatting" for x in found) and typosquat_of(folder) \
                and not folder.startswith("makepkg"):
            found += scan_pkgbuild_text("", str(f), name=folder)
        rep.findings += found
    return rep


def aur_cache_dirs(home=None):
    home = Path(home) if home else HOME
    dirs = [home / ".cache" / h for h in ("yay", "paru", "pikaur", "aura", "trizen")]
    dirs += [Path(x) for x in glob.glob("/tmp/makepkg*")]
    return [d for d in dirs if d.is_dir()]


def scan_aur_caches(home=None):
    """Find PKGBUILD/.install files in the AUR helper caches and screen them."""
    rep = PackageReport()
    dirs = aur_cache_dirs(home)
    if not dirs:
        rep.notes.append("No AUR helper cache folders found (yay, paru, pikaur, aura, trizen) - nothing to screen.")
        return rep
    seen = set()
    for d in dirs:
        count = 0
        for root, subdirs, files in os.walk(d):
            subdirs[:] = [s for s in subdirs if s not in (".git", "src", "pkg")]
            if len(Path(root).relative_to(d).parts) > 4:
                subdirs[:] = []
                continue
            for fn in files:
                if not _is_recipe(fn):
                    continue
                f = Path(root) / fn
                rp = os.path.realpath(f)
                if rp in seen:
                    continue
                seen.add(rp)
                text = _read(f)
                if text is None:
                    continue
                count += 1
                rep.checked.append(str(f))
                found = scan_pkgbuild_text(text, str(f))
                folder = f.parent.name
                if not any(x.category == "typosquatting" for x in found) and typosquat_of(folder):
                    found += scan_pkgbuild_text("", str(f), name=folder)
                rep.findings += found
        rep.notes.append(f"AUR cache {d}: {count} recipe file(s) screened.")
    return rep


# ------------------------------------------------------------------ Flatpak
_FP_FS = {
    "host": (HIGH, "Can read and change almost every file on the computer (filesystem access: host)."),
    "host-os": (MEDIUM, "Can read the system files of the operating system (filesystem access: host-os)."),
    "host-etc": (MEDIUM, "Can read and change system settings in /etc (filesystem access: host-etc)."),
    "home": (MEDIUM, "Can read and change all files in your home folder (filesystem access: home)."),
}


def parse_flatpak_permissions(text, app=""):
    """Findings from `flatpak info --show-permissions` output (or a manifest's finish-args)."""
    out = []
    where = f"flatpak:{app}" if app else "flatpak"
    t = text or ""
    fs = []
    m = re.search(r"^\s*filesystems\s*=\s*(.*)$", t, re.M)
    if m:
        fs = [x.strip() for x in m.group(1).split(";") if x.strip()]
    fs += re.findall(r"--filesystem=([^\s\"']+)", t)
    for entry in dict.fromkeys(fs):
        if entry.startswith("!"):
            continue
        base = entry.split(":")[0]
        if re.search(r"(^|/)\.ssh\b|\.gnupg\b", entry):
            out.append(Finding(HIGH, "flatpak-secrets", where, 0, entry,
                               "This Flatpak can reach your SSH or GPG keys."))
        elif base in _FP_FS:
            sev, why = _FP_FS[base]
            out.append(Finding(sev, "flatpak-filesystem", where, 0, entry, why))
    talks = re.findall(r"--(?:system-)?talk-name=([\w.\-]+)", t)
    for sec in re.finditer(r"^\s*\[(?:Session|System) Bus Policy\]\s*$(.*?)(?=^\s*\[|\Z)", t, re.M | re.S):
        for ln in sec.group(1).splitlines():
            mm = re.match(r"\s*([\w.\-]+)\s*=\s*(talk|own)\s*$", ln)
            if mm:
                talks.append(mm.group(1))
    if "org.freedesktop.Flatpak" in talks:
        out.append(Finding(HIGH, "flatpak-sandbox-escape", where, 0, "org.freedesktop.Flatpak=talk",
                           "Can talk to Flatpak itself, which can be used to run commands outside the sandbox "
                           "(sandbox escape)."))
    devs = []
    m = re.search(r"^\s*devices\s*=\s*(.*)$", t, re.M)
    if m:
        devs = [x.strip() for x in m.group(1).split(";") if x.strip()]
    devs += re.findall(r"--device=([\w-]+)", t)
    if "all" in devs:
        out.append(Finding(MEDIUM, "flatpak-devices", where, 0, "devices=all",
                           "Can use every device, including webcams and other hardware (--device=all)."))
    socks = []
    m = re.search(r"^\s*sockets\s*=\s*(.*)$", t, re.M)
    if m:
        socks = [x.strip() for x in m.group(1).split(";") if x.strip()]
    socks += re.findall(r"--socket=([\w-]+)", t)
    if "session-bus" in socks:
        out.append(Finding(MEDIUM, "flatpak-session-bus", where, 0, "socket=session-bus",
                           "Can talk to every program on your desktop session bus without filtering."))
    return out


def _host_cmd(prog):
    """The command to run a host tool. Inside a toolbox container, use flatpak-spawn --host if needed."""
    if shutil.which(prog):
        return [prog]
    if Path("/run/.containerenv").exists() and shutil.which("flatpak-spawn"):
        return ["flatpak-spawn", "--host", prog]
    return None


def audit_flatpaks(runner=None):
    rep = PackageReport()
    run_ = runner or run
    cmd = ["flatpak"] if runner else _host_cmd("flatpak")
    if not cmd:
        rep.notes.append("Flatpak is not installed - Flatpak audit skipped.")
        return rep
    r = run_(cmd + ["list", "--app", "--columns=application,name,branch"], timeout=60)
    if r.returncode != 0:
        if r.returncode in (126, 127) or "not found" in (r.stderr or ""):
            rep.notes.append("Flatpak is not installed - Flatpak audit skipped.")
        else:
            rep.notes.append("Could not list Flatpak apps: " + _short(r.stderr or r.stdout))
        return rep
    apps = []
    for ln in r.stdout.splitlines():
        cols = ln.split("\t") if "\t" in ln else ln.split()
        if cols and cols[0].strip() and "." in cols[0]:
            apps.append(cols[0].strip())
    n = 0
    for app in apps:
        p = run_(cmd + ["info", "--show-permissions", app], timeout=30)
        if p.returncode != 0:
            rep.notes.append(f"Could not read permissions of {app}.")
            continue
        n += 1
        rep.checked.append("flatpak:" + app)
        rep.findings += parse_flatpak_permissions(p.stdout, app)
    rep.notes.append(f"Flatpak: {n} app(s) audited.")
    return rep


# ------------------------------------------------------------------ Snap
RISKY_SNAP_IFACES = {
    "ssh-keys": (HIGH, "Can read your SSH keys (ssh-keys interface)."),
    "personal-files": (HIGH, "Can read or change chosen hidden files in your home folder (personal-files interface)."),
    "system-files": (MEDIUM, "Can read or change chosen system files (system-files interface)."),
    "password-manager-service": (HIGH, "Can talk to the password manager service."),
}


def parse_snap_list(text):
    """([(name, notes)], findings) from `snap list`; findings for classic (unconfined) snaps."""
    snaps, out = [], []
    for i, ln in enumerate((text or "").splitlines()):
        cols = ln.split()
        if not cols or (i == 0 and cols[0].lower() == "name"):
            continue
        name = cols[0]
        notes = cols[-1] if len(cols) >= 6 else ""
        snaps.append((name, notes))
        if "classic" in notes.split(","):
            out.append(Finding(MEDIUM, "snap-classic", f"snap:{name}", 0, _short(ln),
                               "Installed with classic confinement, so it is not sandboxed and can use your files "
                               "like a normal program."))
    return snaps, out


def parse_snap_connections(text):
    """Findings for risky connected interfaces from `snap connections`."""
    out, seen = [], set()
    for i, ln in enumerate((text or "").splitlines()):
        cols = ln.split()
        if len(cols) < 3 or (i == 0 and cols[0].lower() == "interface"):
            continue
        iface, plug, slot = cols[0], cols[1], cols[2]
        if slot == "-" or plug == "-":
            continue                      # not connected
        snap = plug.split(":", 1)[0]
        key = (snap, iface, plug)
        if key in seen:
            continue
        seen.add(key)
        if iface in RISKY_SNAP_IFACES:
            sev, why = RISKY_SNAP_IFACES[iface]
            out.append(Finding(sev, "snap-interface", f"snap:{snap}", 0, _short(ln), why))
        elif iface == "home":
            out.append(Finding(INFO, "snap-interface", f"snap:{snap}", 0, _short(ln),
                               "Can read files in your home folder (home interface), except hidden files."))
    return out


def snap_writable_dirs(home=None):
    d = (Path(home) if home else HOME) / "snap"
    if not d.is_dir():
        return []
    try:
        return sorted(str(p) for p in d.iterdir() if p.is_dir())
    except OSError:
        return []


def audit_snaps(runner=None, home=None):
    rep = PackageReport()
    run_ = runner or run
    rep.snap_dirs = snap_writable_dirs(home)
    cmd = ["snap"] if runner else _host_cmd("snap")
    if not cmd:
        rep.notes.append("Snap is not installed - Snap audit skipped.")
        return rep
    r = run_(cmd + ["list"], timeout=60)
    if r.returncode != 0:
        if r.returncode in (126, 127) or "not found" in (r.stderr or ""):
            rep.notes.append("Snap is not installed - Snap audit skipped.")
        else:
            rep.notes.append("Could not list snaps: " + _short(r.stderr or r.stdout))
        return rep
    snaps, f = parse_snap_list(r.stdout)
    rep.findings += f
    rep.checked += ["snap:" + n for n, _ in snaps]
    c = run_(cmd + ["connections"], timeout=60)
    if c.returncode == 0:
        rep.findings += parse_snap_connections(c.stdout)
    else:
        rep.notes.append("Could not read snap connections.")
    rep.notes.append(f"Snap: {len(snaps)} snap(s) audited.")
    return rep


# ------------------------------------------------------------------ all together
def audit_all(home=None, runner=None):
    rep = PackageReport()
    for part in (scan_aur_caches(home), audit_flatpaks(runner), audit_snaps(runner, home)):
        rep.findings += part.findings
        rep.checked += part.checked
        rep.notes += part.notes
        rep.snap_dirs += part.snap_dirs
    return rep


def report_lines(rep, title="Package Guard"):
    lines = [title]
    for n in rep.notes:
        lines.append("  " + n)
    order = {HIGH: 0, MEDIUM: 1, INFO: 2}
    for f in sorted(rep.findings, key=lambda f: order.get(f.severity, 3)):
        lines += ["  " + x for x in f.as_line().splitlines()]
    hi, me = len(rep.high), len(rep.medium)
    if not hi and not me:
        lines.append(f"Result: nothing suspicious found ({len(rep.checked)} item(s) checked).")
    else:
        lines.append(f"Result: {hi} high and {me} medium warning(s) in {len(rep.checked)} item(s) checked. "
                     "Check each one before you build or keep the package.")
    if rep.snap_dirs:
        lines.append("Snap data folders you can scan with a normal scan: " + ", ".join(rep.snap_dirs[:10]))
    return lines
