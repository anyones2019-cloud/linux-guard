# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Master password: asked before protection is switched off or settings are changed.

Only a salted scrypt hash is kept (config folder, file mode 600); the password itself is never
written anywhere. This stops someone else at the keyboard from turning Linux Guard off through
the app. It cannot stop someone who already has your user account in a terminal (they could
delete the config folder), and it is no defence against root."""
import hashlib, hmac, json, os, secrets, time

from .common import CONF_DIR, log_action, read_state, write_state

LOCK_FILE = CONF_DIR / "master-password.json"
MIN_LEN = 6
MAX_TRIES = 5            # wrong passwords in a row before a pause
PAUSE_SECS = 60
SCRYPT = {"n": 2 ** 15, "r": 8, "p": 1}

# Actions the password protects (the key is logged; the text is what the user is told).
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
}


def is_set():
    try:
        d = json.loads(LOCK_FILE.read_text())
        return isinstance(d, dict) and bool(d.get("hash")) and bool(d.get("salt"))
    except (OSError, ValueError):
        return False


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


def set_password(new, current=None):
    """Set (or change) the master password. Returns (ok, message)."""
    if is_set() and not verify(current or ""):
        return False, "The current master password is wrong."
    why = check_strength(new)
    if why:
        return False, why
    salt = secrets.token_bytes(16)
    kdf = _kdf()
    rec = {"version": 1, "kdf": kdf, "salt": salt.hex(), "hash": _derive(new, salt, kdf).hex(),
           "set": time.strftime("%Y-%m-%d %H:%M:%S")}
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    tmp = LOCK_FILE.with_name(LOCK_FILE.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(json.dumps(rec) + "\n")
    os.replace(tmp, LOCK_FILE)
    os.chmod(LOCK_FILE, 0o600)
    log_action("master-password", detail="changed" if current else "set")
    return True, "Master password saved."


def paused_for():
    """Seconds left of the pause after too many wrong passwords (0 = may try)."""
    st = read_state("lock.json", {}) or {}
    left = float(st.get("pause_until", 0)) - time.time()
    return max(0, int(left + 0.999))


def verify(password):
    """True if `password` is the master password. Wrong guesses are counted; after MAX_TRIES in a
    row there is a pause of PAUSE_SECS during which every try fails."""
    try:
        d = json.loads(LOCK_FILE.read_text())
        salt, want = bytes.fromhex(d["salt"]), bytes.fromhex(d["hash"])
        kdf = d.get("kdf") or {"algo": "scrypt", **SCRYPT}
    except (OSError, ValueError, KeyError, TypeError):
        return False
    if paused_for():
        return False
    ok = hmac.compare_digest(_derive(password or "", salt, kdf), want)
    st = read_state("lock.json", {}) or {}
    if ok:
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


def remove(current):
    if not is_set():
        return True, "No master password is set."
    if not verify(current or ""):
        return False, "The master password is wrong."
    LOCK_FILE.unlink()
    log_action("master-password", detail="turned off")
    return True, "Master password turned off."


def reset_with_admin(gui=False):
    """Forgotten password: prove you are an administrator of this computer (pkexec / sudo
    password), then the master password is removed."""
    from .firewall import run_as_root
    rc, _txt = run_as_root("exit 0\n", gui=gui)
    if rc != 0:
        return False, "Not reset - the administrator password was not given."
    try:
        LOCK_FILE.unlink()
    except FileNotFoundError:
        pass
    write_state("lock.json", {"fails": 0})
    log_action("master-password", detail="reset with the administrator password")
    return True, "Master password removed. Set a new one in Settings (or: lock set)."


def describe(action):
    return ACTIONS.get(action, action)


def require(action, ask):
    """Gate for a protected action. `ask(prompt)` returns the typed password or None (cancelled).
    Returns (allowed, message). Without a master password everything is allowed."""
    if not is_set():
        return True, ""
    left = paused_for()
    if left:
        return False, f"Too many wrong passwords. Try again in {left} s."
    pw = ask(f"Master password needed to {describe(action)}:")
    if pw is None:
        return False, "Cancelled - nothing was changed."
    if verify(pw):
        log_action("unlocked", detail=action)
        return True, ""
    log_action("master-password", detail=f"wrong password for: {action}")
    left = paused_for()
    return False, ("Wrong master password - nothing was changed." +
                   (f" Too many tries; wait {left} s." if left else ""))
