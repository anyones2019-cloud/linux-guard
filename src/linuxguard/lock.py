# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Master password: asked before protection is switched off or settings are changed.

Only a salted scrypt hash is kept, in a root-owned file under /etc/linux-guard (readable by everyone,
writable only by root). The password itself is never written anywhere. Changing it needs the
computer's root password. It protects Linux Guard from changes made by a normal user account;
it is no defence against the root user itself."""
import base64, hashlib, hmac, json, os, shlex, stat, secrets, sys, time
from pathlib import Path

from .common import CONF_DIR, log_action, read_state, write_state

SYSTEM_DIR = Path("/etc/linux-guard") / str(os.getuid())
LOCK_FILE = SYSTEM_DIR / "master-password.json"
LEGACY_FILE = CONF_DIR / "master-password.json"
ROOT_UID = 0
MIN_LEN = 6
MAX_TRIES = 5            # wrong passwords in a row before a pause
PAUSE_SECS = 60
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}
_session = {"password": None, "until": 0.0, "record": None}
_migrated = False

ACTIONS = {
    "watch-off": "turn off the Downloads watch",
    "timer-off": "turn off automatic signature updates",
    "schedule": "change or turn off scheduled scans",
    "media": "change or turn off USB / disc scanning",
    "firewall-undo": "undo the firewall hardening",
    "settings": "change settings",
    "uninstall": "uninstall Linux Guard",
    "restore": "restore a file from quarantine",
    "quarantine-delete-all": "delete everything in quarantine",
    "self-update": "update Linux Guard to the newest version",
    "lock-off": "turn off the master password",
    "lock-change": "change the master password",
    "outbound-watch-off": "turn off Outbound Watch",
    "outbound-control-set": "change a program's Outbound Control setting",
    "outbound-control-on": "turn on Outbound Control",
    "outbound-control-off": "turn off Outbound Control",
}

FORGOT_HINT = "(Forgot it? Run: linux-guard lock reset — this asks for your root password)"

BROKEN = ("The protected master password record is missing or damaged. Linux Guard stays locked. "
          "Enter your root password to reset the master password with: linux-guard lock reset")


def marker_file():
    return LOCK_FILE.with_name("master-password.enabled")


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _read(path, protected=True):
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("not a regular file")
        if protected:
            parent = path.parent.lstat()
            dirs = [parent]
            if path.parent.parent == SYSTEM_DIR.parent:
                dirs.append(path.parent.parent.lstat())
            if (st.st_uid != ROOT_UID or st.st_mode & 0o022 or
                    any(d.st_uid != ROOT_UID or not stat.S_ISDIR(d.st_mode) or d.st_mode & 0o022
                        for d in dirs)):
                raise ValueError("the master password file is not protected by root")
        d = json.loads(f.read(65536).decode("utf-8"))
    if not isinstance(d, dict) or not d.get("hash") or not d.get("salt"):
        raise ValueError("damaged master password file")
    bytes.fromhex(d["hash"])
    bytes.fromhex(d["salt"])
    return d


def state():
    """(status, record). status: none, protected, legacy or broken. Broken means locked."""
    if _exists(LOCK_FILE):
        try:
            return "protected", _read(LOCK_FILE)
        except (OSError, ValueError, TypeError):
            return "broken", None
    if _exists(marker_file()):
        return "broken", None
    if _exists(LEGACY_FILE):
        try:
            return "legacy", _read(LEGACY_FILE, protected=False)
        except (OSError, ValueError, TypeError):
            return "broken", None
    return "none", None


def is_set():
    return state()[0] != "none"


def _derive(password, salt, kdf=None):
    kdf = kdf or {"algo": "scrypt", **SCRYPT}
    pw = password.encode("utf-8")
    if kdf.get("algo") == "scrypt":
        return hashlib.scrypt(pw, salt=salt, n=int(kdf["n"]), r=int(kdf["r"]), p=int(kdf["p"]),
                              maxmem=128 * 1024 * 1024, dklen=32)
    return hashlib.pbkdf2_hmac("sha256", pw, salt, int(kdf.get("iterations", 600000)), dklen=32)


def _kdf():
    try:
        hashlib.scrypt(b"x", salt=b"y", n=2, r=1, p=1)
        return {"algo": "scrypt", **SCRYPT}
    except (AttributeError, ValueError):
        return {"algo": "pbkdf2-sha256", "iterations": 600000}


def check_strength(password):
    """None if fine, otherwise the reason it is refused."""
    if not password or len(password) < MIN_LEN:
        return f"The master password needs at least {MIN_LEN} characters."
    if password.strip() != password:
        return "The master password can't start or end with a space."
    return None


ROOT_WRITER = r'''
import base64, fcntl, hashlib, json, os, shutil, subprocess, sys, tempfile
from pathlib import Path
data = json.loads(base64.b64decode(sys.argv[1]))
lock = Path(data["file"])
marker = lock.with_name("master-password.enabled")
folder = lock.parent

def secure(d):
    if d.is_symlink():
        sys.exit("Refusing a symbolic link: " + str(d))
    d.mkdir(mode=0o755, exist_ok=True)
    os.chown(d, 0, 0)
    os.chmod(d, 0o755)

def write(p, b):
    fd, tmp = tempfile.mkstemp(prefix=".master-", dir=str(folder))
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(b)
            f.flush()
            os.fsync(f.fileno())
        os.chown(tmp, 0, 0)
        os.chmod(tmp, 0o644)
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

secure(folder.parent)
secure(folder)
guard = os.open(str(folder / ".write-lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
fcntl.flock(guard, fcntl.LOCK_EX)
current = b""
if lock.is_symlink() or marker.is_symlink():
    if not data["reset"]:
        sys.exit("The master password file is a symbolic link; reset the master password.")
elif lock.is_file():
    current = lock.read_bytes()
fingerprint = hashlib.sha256(current).hexdigest() if current else ""
if not data["reset"]:
    if fingerprint != data["expected"]:
        sys.exit("The master password changed in the meantime; nothing was changed.")
    if not current and marker.exists():
        sys.exit("The master password record is missing; reset the master password.")

def remove_path(p):
    if p.is_dir() and not p.is_symlink():
        shutil.rmtree(p)
    else:
        p.unlink(missing_ok=True)

if data["record"] is None:
    remove_path(lock)
    remove_path(marker)
else:
    # The marker is written first: an interruption leaves Linux Guard locked.
    write(marker, b'{"enabled": true}\n')
    write(lock, (json.dumps(data["record"]) + "\n").encode())
if shutil.which("restorecon"):
    subprocess.run(["restorecon", "-RF", str(folder.parent)], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=False)
'''


def root_message(action):
    return f"Enter your root password to {action}"


def _root_change(record, action, gui=False, reset=False):
    from .firewall import run_as_root
    message = root_message(action)
    current = b""
    try:
        if LOCK_FILE.is_file() and not LOCK_FILE.is_symlink():
            current = LOCK_FILE.read_bytes()
    except OSError:
        pass
    data = {"file": str(LOCK_FILE), "record": record, "reset": bool(reset),
            "expected": hashlib.sha256(current).hexdigest() if current else ""}
    encoded = base64.b64encode(json.dumps(data).encode()).decode()
    script = ("#!/bin/bash\nset -e\n/usr/bin/python3 -I -c " + shlex.quote(ROOT_WRITER) + " " +
              shlex.quote(encoded) + "\n")
    if not gui:
        print(message + ".", file=sys.stderr, flush=True)
    rc, out = run_as_root(script, gui=gui, prompt=message)
    if rc != 0:
        detail = (out or "").strip()
        suffix = f": {detail}" if detail else "."
        return False, f"{message}. The change was not made" + suffix
    st, saved = state()
    if record is None:
        if _exists(LOCK_FILE) or _exists(marker_file()):
            return False, "The protected master password was not removed. Linux Guard stays locked."
    elif st != "protected" or saved != record:
        return False, "The protected master password could not be verified after saving."
    _session.update(password=None, until=0.0, record=None)
    return True, ""


def _drop_legacy():
    try:
        LEGACY_FILE.unlink(missing_ok=True)
        return ""
    except OSError as e:
        return f" The old copy at {LEGACY_FILE} could not be deleted ({e})."


def migrate(gui=False, automatic=False):
    """Move a password from Linux Guard 1.1 or earlier into the root-owned folder."""
    global _migrated
    st, rec = state()
    if _exists(LOCK_FILE) or _exists(marker_file()):
        if st == "protected" and _exists(LEGACY_FILE):
            _drop_legacy()
        return True, ""
    if not _exists(LEGACY_FILE):
        return True, ""
    if automatic:
        if _migrated:
            return False, ""
        _migrated = True
    if st == "broken":
        log_action("master-password", detail="old master password file is damaged; still locked")
        return False, BROKEN
    ok, msg = _root_change(rec, "move the master password to protected storage", gui=gui)
    if not ok:
        log_action("master-password", detail="migration failed; old master password is still required")
        return False, msg + " Your old master password is still required."
    leftover = _drop_legacy()
    log_action("master-password", detail="moved to protected storage")
    return True, "Master password moved to protected storage." + leftover


def set_password(new, current=None, gui=False):
    """Set (or change) the master password. Returns (ok, message)."""
    st, _ = state()
    if st == "broken":
        return False, BROKEN
    changing = st != "none"
    if changing and not verify(current or ""):
        return False, "The current master password is wrong.\n" + FORGOT_HINT
    why = check_strength(new)
    if why:
        return False, why
    salt = secrets.token_bytes(16)
    kdf = _kdf()
    rec = {"version": 1, "kdf": kdf, "salt": salt.hex(), "hash": _derive(new, salt, kdf).hex(),
           "set": time.strftime("%Y-%m-%d %H:%M:%S")}
    action = "change the master password" if changing else "set the master password"
    ok, msg = _root_change(rec, action, gui=gui)
    if not ok:
        return False, msg
    leftover = _drop_legacy()
    log_action("master-password", detail="changed" if changing else "set")
    return True, "Master password saved." + leftover


def had_wrong_password():
    st = read_state("lock.json", {}) or {}
    return bool(st.get("fails") or paused_for())


def paused_for():
    """Seconds left of the pause after too many wrong passwords (0 = may try)."""
    st = read_state("lock.json", {}) or {}
    left = float(st.get("pause_until", 0)) - time.time()
    return max(0, int(left + 0.999))


def verify(password):
    """True if `password` is the master password. Wrong guesses are counted; after MAX_TRIES in a
    row there is a pause of PAUSE_SECS during which every try fails."""
    status, d = state()
    if not d or paused_for():
        return False
    try:
        salt, want = bytes.fromhex(d["salt"]), bytes.fromhex(d["hash"])
        kdf = d.get("kdf") or {"algo": "scrypt", **SCRYPT}
        ok = hmac.compare_digest(_derive(password or "", salt, kdf), want)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    st = read_state("lock.json", {}) or {}
    if ok:
        _session.update(password=password, until=time.time() + 300, record=d.get("hash"))
        if st.get("fails"):
            write_state("lock.json", {"fails": 0})
        return True
    fails = int(st.get("fails", 0)) + 1
    rec = {"fails": fails}
    if fails >= MAX_TRIES:
        rec = {"fails": 0, "pause_until": time.time() + PAUSE_SECS}
        log_action("master-password", detail=f"{MAX_TRIES} wrong passwords - paused for {PAUSE_SECS} s")
    try:
        write_state("lock.json", rec)
    except OSError:
        pass
    return False


def remove(current, gui=False):
    status, _ = state()
    if status == "none":
        return True, "No master password is set."
    if status == "broken":
        return False, BROKEN
    if not verify(current or ""):
        return False, "The current master password is wrong.\n" + FORGOT_HINT
    ok, msg = _root_change(None, "turn off the master password", gui=gui)
    if not ok:
        return False, msg
    leftover = _drop_legacy()
    log_action("master-password", detail="turned off")
    return True, "Master password turned off." + leftover


def reset_with_admin(gui=False):
    """Forgotten password: ask for the root password (pkexec / sudo), then remove the master password."""
    ok, msg = _root_change(None, "reset the master password", gui=gui, reset=True)
    if not ok:
        return False, "Not reset. " + msg
    leftover = _drop_legacy()
    write_state("lock.json", {"fails": 0})
    log_action("master-password", detail="reset with the root password")
    return True, "Master password removed. Set a new one in Settings (or: linux-guard lock set)." + leftover


def describe(action):
    return ACTIONS.get(action, "change a protected Linux Guard setting")


def friendly_log(record):
    """Show protected actions in plain English, including entries saved by earlier versions."""
    action = str(record.get("action", ""))
    detail = str(record.get("detail", ""))
    if action in ACTIONS:
        text = ACTIONS[action]
        action = text[:1].upper() + text[1:]
    if action == "unlocked" and detail in ACTIONS:
        detail = ACTIONS[detail]
    if action == "master-password" and detail.startswith("wrong password for: "):
        key = detail[len("wrong password for: "):]
        if key in ACTIONS:
            detail = "wrong password for: " + ACTIONS[key]
    return action, detail


def session_password():
    """The master password verified recently in this process, for the Outbound Control helper."""
    status, d = state()
    if d and _session["password"] is not None and time.time() < _session["until"] \
            and _session["record"] == d.get("hash"):
        return _session["password"]
    return None


def require(action, ask):
    """Gate for a protected action. Returns (allowed, message). Without a master password everything
    is allowed. A missing or damaged protected record keeps Linux Guard locked."""
    status, _ = state()
    if status == "none":
        return True, ""
    if status == "broken":
        try:
            log_action("master-password", detail=f"protected record missing or damaged; refused to {describe(action)}")
        except OSError:
            pass
        return False, BROKEN
    left = paused_for()
    if left:
        return False, f"Too many wrong passwords. Try again in {left} s."
    pw = ask(f"Linux Guard master password (to {describe(action)}):")
    if pw is None:
        return False, "Cancelled - nothing was changed."
    if verify(pw):
        log_action("unlocked", detail=describe(action))
        return True, ""
    log_action("master-password", detail=f"wrong password for: {describe(action)}")
    left = paused_for()
    return False, ("Wrong master password - nothing was changed." +
                   (f" Too many tries; wait {left} s." if left else "") +
                   "\n" + FORGOT_HINT)
