# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Update notice and self-update (1.0.7).

About once a day (and at most once per program start) Linux Guard asks GitHub which release is the
newest: https://api.github.com/repos/<owner>/linux-guard/releases/latest, without any token. If the
tag is newer than the running version, the window shows a banner, `status` prints a line, and one
desktop notification per new version is sent. Everything here fails quietly (offline, rate limit,
no release, bad answer) and the window never waits for it: the check runs in a thread.

`self_update()` downloads the release AppImage and SHA256SUMS into a temporary folder, checks the
file with sha256sum, then runs the new AppImage with `install` (the same as install.sh), which
replaces the installed copy and keeps settings, signatures and quarantine.
"""
import hashlib, json, os, re, shutil, subprocess, tempfile, time
import urllib.error, urllib.request

from . import __version__, APP_NAME
from .common import load_config, read_state, write_state, log_action, notify, appimage_path

OWNER = "anyones2019-cloud"
REPO = "linux-guard"
API_URL = f"https://api.github.com/repos/{OWNER}/{REPO}/releases/latest"
DOWNLOAD_URL = f"https://github.com/{OWNER}/{REPO}/releases/download/{{tag}}/{{name}}"
RELEASES_PAGE = f"https://github.com/{OWNER}/{REPO}/releases/latest"
APP_FILE = "Linux-Guard-x86_64.AppImage"
SUMS_FILE = "SHA256SUMS"
STATE = "update_check.json"
CHECK_EVERY = 24 * 3600            # about once a day
RETRY_AFTER_FAILURE = 3 * 3600     # offline, rate limited or an odd answer: try again in a few hours
API_MAX = 1024 * 1024
APP_MAX = 600 * 1024 * 1024
TAG_RE = re.compile(r"^v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})$")

_checked_this_start = False        # at most one network check per program start


def parse_version(s):
    """'v1.0.7' or '1.0.7' -> (1, 0, 7); anything else (a pre-release tag, junk) -> None."""
    m = TAG_RE.match(str(s or "").strip())
    return tuple(int(x) for x in m.groups()) if m else None


def is_newer(tag, current=None):
    a, b = parse_version(tag), parse_version(current or __version__)
    return bool(a and b and a > b)


def _http_get(url, timeout=6, limit=API_MAX):
    """GET without credentials. Raises on any problem; the callers catch it."""
    req = urllib.request.Request(url, headers={"User-Agent": f"linux-guard/{__version__}",
                                               "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("answer too large")
    return data


def fetch_latest(timeout=6):
    """The newest release as {'tag', 'version', 'url'}, or None (no release, odd answer).
    Raises OSError / ValueError when the network or the answer is unusable."""
    try:
        raw = _http_get(API_URL, timeout)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None                      # no release (yet)
        raise OSError(f"HTTP {e.code}")      # 403 / 429 = rate limited, and so on
    j = json.loads(raw.decode("utf-8", "replace"))
    if not isinstance(j, dict) or j.get("draft") or j.get("prerelease"):
        return None
    tag = str(j.get("tag_name") or "")
    v = parse_version(tag)
    if not v:
        return None
    url = str(j.get("html_url") or "")
    if not url.startswith(f"https://github.com/{OWNER}/{REPO}/"):
        url = RELEASES_PAGE
    return {"tag": tag if tag.startswith("v") else "v" + tag, "version": ".".join(map(str, v)), "url": url}


def available(cfg=None):
    """The newer release found by an earlier check ({'tag', 'version', 'url'}), or None. Reads only the
    saved answer, never the network, so it is safe to call from the window thread."""
    cfg = cfg or load_config()
    if not cfg.get("update_check", True):
        return None
    st = read_state(STATE, {}) or {}
    if st.get("tag") and is_newer(st["tag"]):
        return {"tag": st["tag"], "version": st.get("version") or st["tag"].lstrip("v"), "url": st.get("url") or RELEASES_PAGE}
    return None


def check(force=False, notify_user=False, fetch=None):
    """Ask GitHub if it is due (once a day, once per start) and remember the answer. Never raises, never
    prompts. Returns available(). `force` skips the timing and the on/off setting (for `self-update`)."""
    global _checked_this_start
    try:
        cfg = load_config()
        if not force:
            if not cfg.get("update_check", True) or os.environ.get("LG_NO_UPDATE_CHECK") or _checked_this_start:
                return available(cfg)
            st = read_state(STATE, {}) or {}
            wait = CHECK_EVERY if st.get("ok") else RETRY_AFTER_FAILURE
            if time.time() - (st.get("time") or 0) < wait:
                _checked_this_start = True
                if notify_user:
                    _notify_once()
                return available(cfg)
        _checked_this_start = True
        st = read_state(STATE, {}) or {}
        st["time"] = time.time()
        try:
            rel = (fetch or fetch_latest)()
            st["ok"] = True
            for k in ("tag", "version", "url"):
                st.pop(k, None)
            if rel:
                st.update(tag=rel["tag"], version=rel["version"], url=rel["url"])
        except Exception:
            st["ok"] = False                  # offline, rate limited, odd answer: stay quiet, try later
        write_state(STATE, st)
        if notify_user:
            _notify_once()
        return available(cfg) if not force else available({**cfg, "update_check": True})
    except Exception:
        return None


def _notify_once():
    """One pop-up per new version (the version is remembered)."""
    try:
        cfg = load_config()
        a = available(cfg)
        if not a:
            return False
        st = read_state(STATE, {}) or {}
        if st.get("notified") == a["version"]:
            return False
        st["notified"] = a["version"]
        write_state(STATE, st)
        notify(f"{APP_NAME} {a['version']} is out",
               "A new version is ready. Open Linux Guard and press 'Update now' (or run: linux-guard self-update).")
        log_action("update-available", detail=a["version"])
        return True
    except Exception:
        return False


def status_line():
    """One line for `status`, from the saved answer (no network)."""
    cfg = load_config()
    if not cfg.get("update_check", True):
        return "Update check     : OFF (settings update-check on)"
    a = available(cfg)
    if a:
        return f"Update check     : Linux Guard {a['version']} is out - run: linux-guard self-update"
    st = read_state(STATE, {}) or {}
    if st.get("time") and st.get("ok"):
        return "Update check     : up to date (checked " + time.strftime("%Y-%m-%d", time.localtime(st["time"])) + ")"
    return "Update check     : not checked yet (needs internet)"


# ------------------------------------------------------------------ self-update
def verify_download(folder, name=APP_FILE, sums=SUMS_FILE):
    """True if `name` in `folder` matches its line in the SHA256SUMS file there (sha256sum -c)."""
    folder = str(folder)
    line = None
    try:
        with open(os.path.join(folder, sums), encoding="utf-8", errors="replace") as f:
            for ln in f:
                parts = ln.strip().split(None, 1)
                if len(parts) == 2 and parts[1].lstrip("*") == name and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
                    line = ln.strip()
                    break
    except OSError:
        return False
    if not line:
        return False
    if shutil.which("sha256sum"):
        r = subprocess.run(["sha256sum", "-c", "-"], input=line + "\n", cwd=folder, capture_output=True, text=True)
        return r.returncode == 0
    h = hashlib.sha256()
    with open(os.path.join(folder, name), "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower() == line.split()[0].lower()


def _download(url, dest, limit, progress=None):
    req = urllib.request.Request(url, headers={"User-Agent": f"linux-guard/{__version__}"})
    done = 0
    with urllib.request.urlopen(req, timeout=30) as r, open(dest, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        while True:
            chunk = r.read(1 << 20)
            if not chunk:
                break
            done += len(chunk)
            if done > limit:
                raise ValueError("download too large")
            f.write(chunk)
            if progress:
                progress("Downloading", done, total)


def _scrubbed_env():
    env = dict(os.environ)
    for k in ("APPIMAGE", "APPDIR", "ARGV0", "OWD"):
        env.pop(k, None)                       # the new AppImage sets its own
    return env


def self_update(out=print, progress=None, fetch=None, download=None, runner=None, rel=None):
    """Download the newest release, verify it, install it. Returns (ok, message). Never raises.
    fetch / download / runner can be replaced (tests). Settings, signatures and quarantine are kept: only
    the program file, menu entries and the launcher are replaced (same as `install`)."""
    tmp = None
    try:
        cur = appimage_path()
        if not cur and not runner:
            return False, "Linux Guard is not running from the AppImage, so it can not replace itself. Download the newest AppImage and run: install"
        from . import watch
        if cur and watch.is_gearlever_managed(cur):
            return False, "This copy is managed by Gear Lever - update it there (Gear Lever > Linux Guard > Update)."
        out("Looking for the newest version...")
        try:
            rel = rel or (fetch or fetch_latest)()
        except Exception as e:
            return False, f"Could not reach GitHub ({e}). Check your internet connection and try again."
        if not rel:
            return False, "No release was found on GitHub."
        if not is_newer(rel["tag"]):
            return True, f"{APP_NAME} {__version__} is already the newest version."
        tag = rel["tag"]
        out(f"Linux Guard {rel['version']} is out (you have {__version__}). Downloading...")
        tmp = tempfile.mkdtemp(prefix="linux-guard-update-")
        get = download or _download
        get(DOWNLOAD_URL.format(tag=tag, name=SUMS_FILE), os.path.join(tmp, SUMS_FILE), API_MAX)
        get(DOWNLOAD_URL.format(tag=tag, name=APP_FILE), os.path.join(tmp, APP_FILE), APP_MAX, progress)
        out("Checking the download (sha256sum)...")
        if not verify_download(tmp):
            return False, "The download does not match SHA256SUMS - nothing was installed."
        app = os.path.join(tmp, APP_FILE)
        os.chmod(app, 0o755)
        out("Installing the new version...")
        run = runner or (lambda args, env: subprocess.run(args, env=env, capture_output=True, text=True, timeout=900))
        r = run([app, "install"], _scrubbed_env())
        if r.returncode != 0:                  # no FUSE: unpack and run from a temporary folder
            env = _scrubbed_env()
            env["APPIMAGE_EXTRACT_AND_RUN"] = "1"
            r2 = run([app, "install"], env)
            if r2.returncode != 0:
                tail = ((r2.stderr or r2.stdout or r.stderr or "").strip().splitlines() or ["install step failed"])[-1]
                return False, f"The new version could not be installed ({tail}). The old version is still in place."
            r = r2
        for ln in (r.stdout or "").splitlines():
            if ln.strip():
                out("  " + ln.strip())
        log_action("self-update", detail=f"{__version__} -> {rel['version']}")
        return True, f"Linux Guard {rel['version']} is installed. Close this window and open Linux Guard again to use it."
    except Exception as e:
        return False, f"The update did not work ({type(e).__name__}: {e}). The old version is still in place."
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
