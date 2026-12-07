# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Detection engines: ClamAV (official signatures + Linux Malware Detect signatures)
and YARA (YARA Forge "core" rule set). Also signature updates."""
import fcntl, io, json, stat as stat_mod, os, shutil, socket, subprocess, tarfile, tempfile, threading, time
import urllib.request, zipfile, hashlib
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .common import (DATA, DB_DIR, LMD_DIR, YARA_DIR, QUAR_DIR, load_config, log_action,
                     read_state, write_state, sha256_file, run)

UA = f"linux-guard/{__version__}"
LMD_VER_URL = "https://cdn.rfxn.com/downloads/maldet.sigs.ver"
LMD_PACK_URL = "https://cdn.rfxn.com/downloads/maldet-sigpack.tgz"
YARA_API = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest"
LMD_FILES = ("rfxn.hdb", "rfxn.ndb", "rfxn.hsb")
CA_CANDIDATES = ("/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-bundle.crt",
                 "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem")
SKIP_TOP = ("/proc", "/sys", "/dev", "/run")
SKIP_TOP_EXCEPT = ("/dev/shm", "/run/media")      # RAM disk (malware hides there) and USB sticks / SD cards
_SQUASH_FS = {"squashfs", "fuse.squashfs", "fuse.AppImage"}
_VIRTUAL_FS = {"proc", "sysfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "debugfs", "tracefs", "securityfs",
               "pstore", "bpf", "fusectl", "configfs", "mqueue", "hugetlbfs", "binfmt_misc", "autofs",
               "fuse.portal", "fuse.gvfsd-fuse", "efivarfs", "selinuxfs"}
UPDATE_BACKOFF_FAIL = 30 * 60          # after a failed refresh, don't try again (at scan time) for 30 min
UPDATE_BACKOFF_RATELIMIT = 6 * 3600    # after a 403/429/cool-down answer, leave the mirror alone for 6 h
FRESHCLAM_MAX_SECONDS = 20 * 60
LOCK_FILE = DATA / "update.lock"


def under(path, prefix):
    """True if path is prefix or inside it (a real directory-boundary test, not startswith)."""
    prefix = prefix.rstrip("/") or "/"
    return path == prefix or path.startswith(prefix + "/") or prefix == "/"


@dataclass
class Detection:
    path: str
    threat: str
    engine: str            # ClamAV | Linux Malware Detect | YARA
    kind: str = "malware"  # malware | suspicious
    action: str = ""       # filled in by the policy
    qid: str = ""
    stopped: list = field(default_factory=list)    # processes that were stopped
    autostart: list = field(default_factory=list)  # startup entries that would run it again


@dataclass
class ScanResult:
    scanned: int = 0
    skipped: int = 0
    detections: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    seconds: float = 0.0
    yara_used: bool = False
    unreadable: int = 0          # files ClamAV could not open (no permission) - skipped, not a failure
    engine_failed: bool = False  # ClamAV itself did not run properly: the result cannot be trusted
    notes: list = field(default_factory=list)


# --------------------------------------------------------------- locations
def clam_dir():
    d = os.environ.get("LG_CLAM_DIR")
    return Path(d) if d else None


def bundled_db():
    d = os.environ.get("LG_BUNDLED_DB")
    return Path(d) if d else None


def clam_env():
    env = dict(os.environ)
    cd = clam_dir()
    if cd:
        env["LD_LIBRARY_PATH"] = str(cd / "lib") + (":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else "")
        env["CVD_CERTS_DIR"] = str(cd / "certs")
    for ca in CA_CANDIDATES:
        if os.path.exists(ca):
            env.setdefault("CURL_CA_BUNDLE", ca)
            break
    return env


def clam_bin(name):
    cd = clam_dir()
    if cd and (cd / "bin" / name).exists():
        return str(cd / "bin" / name)
    return shutil.which(name) or name


# --------------------------------------------------------------- signature info
def cvd_header(path):
    """Parse a .cvd/.cld header -> dict(name, date, version, sigs)."""
    try:
        with open(path, "rb") as f:
            h = f.read(512).decode("ascii", "replace")
        p = h.split(":")
        if p[0] != "ClamAV-VDB":
            return None
        return {"name": Path(path).stem, "date": p[1].strip(), "version": int(p[2]), "sigs": int(p[3]),
                "file": str(path)}
    except (OSError, ValueError, IndexError):
        return None


def db_files(d):
    out = {}
    for name in ("main", "daily", "bytecode"):
        for ext in (".cld", ".cvd"):
            p = Path(d) / (name + ext)
            if p.exists():
                h = cvd_header(p)
                if h and (name not in out or h["version"] > out[name]["version"]):
                    out[name] = h
    return out


def cvd_built(h):
    """Build time of a database from its header ('06 Dec 2026 06-28 +0000') as a timestamp, or None."""
    try:
        txt = h["date"].split(" +")[0].split(" -")[0].strip()
        return datetime.strptime(txt, "%d %b %Y %H-%M").replace(tzinfo=timezone.utc).timestamp()
    except (KeyError, ValueError, AttributeError):
        return None


def signature_info():
    info = {"clamav": db_files(DB_DIR), "lmd": None, "yara": None, "daily_built": None}
    try:
        v = LMD_DIR / "maldet.sigs.ver"
        if v.exists():
            info["lmd"] = v.read_text().strip()
    except OSError:
        pass
    y = read_state("yara.json")
    if y and (YARA_DIR / "core.yarc").exists():
        info["yara"] = y
    d = info["clamav"].get("daily")
    if d:
        info["daily_built"] = cvd_built(d)
    try:
        info["clamav_mtime"] = max(os.path.getmtime(h["file"]) for h in info["clamav"].values())
    except (ValueError, OSError):
        info["clamav_mtime"] = None
    lu = read_state("last_update.json") or {}
    info["last_ok"] = lu.get("ok_time")
    info["last_try"] = lu.get("time")
    info["last_ok_flag"] = lu.get("ok")
    return info


def _ago(ts, now=None):
    if not ts:
        return "never"
    d = max(0, (now or time.time()) - ts)
    if d < 90:
        return "just now"
    if d < 5400:
        return f"{d / 60:.0f} min ago"
    if d < 36 * 3600:
        return f"{d / 3600:.0f} h ago"
    return f"{d / 86400:.0f} days ago"


def signature_summary(info=None):
    """Plain-English lines: signature versions, how old they are, when last refreshed."""
    info = info or signature_info()
    c = info["clamav"]
    lines = []
    if c:
        d = c.get("daily", {})
        built = info.get("daily_built")
        lines.append(f"ClamAV {sum(h['sigs'] for h in c.values()) / 1e6:.2f} million signatures, daily v{d.get('version', '?')}"
                     + (f", published {datetime.fromtimestamp(built).strftime('%d %b %H:%M')} ({_ago(built)})" if built else ""))
    else:
        lines.append("ClamAV signatures: NONE")
    lines.append(f"Linux Malware Detect {info['lmd'] or 'not installed'}; YARA Forge "
                 + (f"{info['yara']['tag']} ({info['yara'].get('rules', '?')} rules)" if info["yara"] else "not installed yet"))
    if info.get("last_ok"):
        lines.append(f"Last successful signature refresh: {_ago(info['last_ok'])}")
    elif info.get("last_try"):
        lines.append(f"Last refresh attempt: {_ago(info['last_try'])} (did not fully succeed)")
    elif not c:
        lines.append("No signatures downloaded yet - they are fetched at the first scan, or run: update")
    else:
        lines.append("Signatures have not been refreshed yet (using the copy that came with the app)")
    return lines


def have_signatures():
    return "main" in db_files(DB_DIR) and "daily" in db_files(DB_DIR)


def _copy_atomic(src, dst):
    """Copy via a temp name in the same folder, so a full disk can never leave half a database."""
    tmp = Path(str(dst) + f".{os.getpid()}.part")
    try:
        shutil.copyfile(src, tmp)
        os.replace(tmp, dst)
    finally:
        if tmp.exists():
            tmp.unlink()


def _ver_gt(a, b):
    try:
        return int(a) > int(b)
    except (TypeError, ValueError):
        try:
            int(a)
            return True          # ours is garbage, theirs is a proper number: take theirs
        except (TypeError, ValueError):
            return False


def seed_from_bundle(force=False):
    """First run (or newer AppImage): copy the signatures shipped inside the AppImage
    into ~/.local/share/linux-guard so scanning works offline straight away.
    freshclam.dat is never shipped: every install gets its own update ID."""
    b = bundled_db()
    if not b or not b.exists():
        return False
    DB_DIR.mkdir(parents=True, exist_ok=True)
    LMD_DIR.mkdir(parents=True, exist_ok=True)
    changed = False
    have = db_files(DB_DIR)
    for name, h in db_files(b / "clamav").items():
        if force or name not in have or h["version"] > have[name]["version"]:
            new = DB_DIR / Path(h["file"]).name
            _copy_atomic(h["file"], new)              # new file first ...
            for old in DB_DIR.glob(name + ".c[lv]d"):  # ... then drop the other generation
                if old != new:
                    old.unlink()
            for old in DB_DIR.glob(name + "-*.cvd.sign"):
                old.unlink()
            for sg in (b / "clamav").glob(f"{name}-*.cvd.sign"):
                _copy_atomic(sg, DB_DIR / sg.name)
            changed = True
    bv = b / "lmd" / "maldet.sigs.ver"
    cur_f = LMD_DIR / "maldet.sigs.ver"
    cur = cur_f.read_text().strip() if cur_f.exists() else ""
    if bv.exists() and (force or not cur or _ver_gt(bv.read_text().strip(), cur)):
        for f in sorted((b / "lmd").iterdir(), key=lambda f: f.name == "maldet.sigs.ver"):  # version file last
            _copy_atomic(f, LMD_DIR / f.name)
        changed = True
    if changed:
        log_action("signatures-installed", detail="copied the signatures bundled in the app")
    return changed


# --------------------------------------------------------------- updates
def _ssl_ctx():
    import ssl
    for ca in CA_CANDIDATES:
        if os.path.exists(ca):
            return ssl.create_default_context(cafile=ca)
    return ssl.create_default_context()


def _fetch(url, timeout=60, limit=200 * 1024 * 1024):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout, context=_ssl_ctx()) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("download is unexpectedly large")
    return data


def freshclam_conf(quick=False):
    """freshclam settings: user-writable DB dir, one attempt only (never hammer the mirror)."""
    cd = clam_dir()
    conf = DATA / "freshclam.conf"
    lines = [f"DatabaseDirectory {DB_DIR}", "DatabaseMirror database.clamav.net",
             "DNSDatabaseInfo current.cvd.clamav.net", "Foreground yes",
             f"ConnectTimeout {10 if quick else 30}", "ReceiveTimeout 120", "MaxAttempts 1",
             "TestDatabases yes", "Bytecode yes"]
    if cd:
        lines.append(f"CVDCertsDirectory {cd / 'certs'}")
    try:
        import pwd
        lines.append(f"DatabaseOwner {pwd.getpwuid(os.getuid()).pw_name}")   # freshclam as root would look for a 'clamav' user
    except (ImportError, KeyError):
        pass
    DATA.mkdir(parents=True, exist_ok=True)
    conf.write_text("\n".join(lines) + "\n")
    return conf


_RATE_RE = None


def rate_limited(text):
    """Did the mirror tell us to back off (HTTP 403/429, cool-down, blocked)?"""
    import re
    global _RATE_RE
    if _RATE_RE is None:
        _RATE_RE = re.compile(r"(error code|status|http)[^\n]{0,20}\b(429|403)\b|cool-?\s?down|rate.?limit|"
                              r"blocked|too many requests", re.I)
    return bool(_RATE_RE.search(text or ""))


def update_clamav(out=print, quick=False):
    """Run freshclam. Returns (ok, last_output_lines). Never raises; has an overall time limit."""
    try:
        DB_DIR.mkdir(parents=True, exist_ok=True)
        conf = freshclam_conf(quick)
        p = subprocess.Popen([clam_bin("freshclam"), f"--config-file={conf}", "--stdout"], env=clam_env(),
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    except (OSError, ValueError) as e:
        return False, f"freshclam could not be started ({e})"
    timer = threading.Timer(FRESHCLAM_MAX_SECONDS if not quick else 300, p.kill)
    timer.start()
    lines = []
    try:
        for ln in p.stdout:
            ln = ln.rstrip()
            lines.append(ln)
            if any(k in ln for k in ("updated", "up-to-date", "ERROR", "WARNING: FreshClam", "Downloading",
                                     "cool-down", "blocked", "OUTDATED")):
                out("   " + ln)
        rc = p.wait()
    finally:
        timer.cancel()
        if p.poll() is None:
            p.kill()
            p.wait()
        p.stdout.close()
    return rc == 0, "\n".join(lines[-40:])


def update_lmd(out=print, quick=False):
    t = 10 if quick else 30
    try:
        remote = _fetch(LMD_VER_URL, t, 4096).decode("ascii", "replace").strip()
    except Exception as e:
        return False, f"could not reach rfxn.com ({e})"
    if not remote.isdigit():
        return False, "rfxn.com returned an unexpected version answer - kept the current signatures"
    vf = LMD_DIR / "maldet.sigs.ver"
    try:
        local = vf.read_text().strip() if vf.exists() else ""
    except OSError:
        local = ""
    if local and not _ver_gt(remote, local):
        return True, f"Linux Malware Detect signatures are up to date ({local})"
    try:
        pack = _fetch(LMD_PACK_URL, 60 if quick else 120, 100 * 1024 * 1024)
        want = _fetch(LMD_PACK_URL + ".sha256", t, 4096).decode("ascii", "replace").split()[0]
    except Exception as e:
        return False, f"download failed ({e})"
    if hashlib.sha256(pack).hexdigest() != want:
        return False, "download did not match its checksum - not installed"
    try:
        with tempfile.TemporaryDirectory() as td:
            with tarfile.open(fileobj=io.BytesIO(pack)) as tf:
                for m in tf.getmembers():
                    base = os.path.basename(m.name)
                    if m.isfile() and base in LMD_FILES + ("maldet.sigs.ver",):
                        with open(os.path.join(td, base), "wb") as f:
                            f.write(tf.extractfile(m).read())
            if not os.path.exists(os.path.join(td, "rfxn.hdb")):
                return False, "the downloaded pack had no signature files - kept the old ones"
            # check ClamAV can load them before replacing the working copy
            probe = os.path.join(td, "probe.txt")
            open(probe, "w").close()
            r = run([clam_bin("clamscan"), "--no-summary", "-d", td, probe], env=clam_env(), timeout=300)
            os.unlink(probe)
            if r.returncode not in (0, 1):
                return False, "new Linux Malware Detect signatures failed ClamAV's load test - kept the old ones"
            LMD_DIR.mkdir(parents=True, exist_ok=True)
            for f in sorted(os.listdir(td), key=lambda n: n == "maldet.sigs.ver"):   # version file last
                _copy_atomic(os.path.join(td, f), LMD_DIR / f)
    except (OSError, tarfile.TarError) as e:
        return False, f"could not install the new signatures ({e}) - kept the old ones"
    return True, f"Linux Malware Detect signatures updated to {remote}"


def yara_available():
    try:
        import yara  # noqa
        return True
    except Exception:
        return False


def update_yara(out=print, force=False, quick=False):
    global _YARA_RULES
    if not yara_available():
        return False, "YARA engine not available in this build"
    st = read_state("yara.json", {}) or {}
    have = (YARA_DIR / "core.yarc").exists()
    if not force and time.time() - st.get("checked", 0) < 20 * 3600 and have:
        return True, f"YARA Forge rules checked recently ({st.get('tag')})"
    t = 10 if quick else 30
    try:
        rel = json.loads(_fetch(YARA_API, t, 5 * 1024 * 1024))
        tag = rel["tag_name"]
        url = next(a["browser_download_url"] for a in rel["assets"] if a["name"] == "yara-forge-rules-core.zip")
    except Exception as e:
        return False, f"could not check YARA Forge ({e})"
    if tag == st.get("tag") and have:
        st["checked"] = time.time()
        write_state("yara.json", st)
        return True, f"YARA Forge core rules are up to date ({tag})"
    import yara
    try:
        z = zipfile.ZipFile(io.BytesIO(_fetch(url, 60 if quick else 120, 100 * 1024 * 1024)))
        name = next(n for n in z.namelist() if n.endswith(".yar"))
        src = z.read(name).decode("utf-8", "replace")
        rules = yara.compile(source=src)
    except Exception as e:
        return False, f"YARA Forge rules could not be installed ({e})"
    try:
        YARA_DIR.mkdir(parents=True, exist_ok=True)
        tmp = YARA_DIR / f"core.yarc.{os.getpid()}.tmp"
        rules.save(str(tmp))
        os.replace(tmp, YARA_DIR / "core.yarc")
        (YARA_DIR / "yara-rules-core.yar").write_text(src)
        n = src.count("\nrule ") + src.count("\nprivate rule ")
        write_state("yara.json", {"tag": tag, "checked": time.time(), "rules": n})
    except OSError as e:
        return False, f"YARA Forge rules could not be saved ({e})"
    _YARA_RULES = None
    return True, f"YARA Forge core rules installed ({tag}, about {n} rules)"


class UpdateLock:
    """One signature update at a time (manual, timer and scan-time updates must not overlap)."""

    def __init__(self, wait=0):
        self.wait, self.fd = wait, None

    def __enter__(self):
        DATA.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(str(LOCK_FILE), os.O_CREAT | os.O_RDWR, 0o600)
        end = time.time() + self.wait
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.time() >= end:
                    os.close(self.fd)
                    self.fd = None
                    raise BlockingIOError("another update is already running")
                time.sleep(1)

    def __exit__(self, *a):
        if self.fd is not None:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            finally:
                os.close(self.fd)


def _guard(fn, label):
    """Run one update step; any unexpected error becomes a message instead of a crash."""
    try:
        return fn()
    except Exception as e:   # disk full, damaged file, odd server answer ...
        return False, f"{label} update failed ({type(e).__name__}: {e})"


def update_all(out=print, quick=False, wait=300):
    """Update every signature source. Returns (all_ok, list of messages).
    Records the result in state/last_update.json (also the back-off after failures)."""
    try:
        lock = UpdateLock(wait).__enter__()
    except BlockingIOError:
        return False, ["another update is already running - try again in a minute"]
    try:
        now = time.time()
        msgs, ok, limited = [], True, False
        out("Updating ClamAV virus signatures (freshclam)...")
        good, tail = _guard(lambda: update_clamav(out, quick), "ClamAV")
        ok &= good
        if rate_limited(tail) and not good:
            limited = True
        last = [l for l in str(tail).splitlines() if l.strip()]
        if good:
            msgs.append("ClamAV: signatures up to date")
        elif limited:
            msgs.append("ClamAV: the mirror asked us to wait (rate limit) - using the signatures we have")
        elif not online(3.0):
            msgs.append("ClamAV: no internet connection - using the signatures we have")
        else:
            msgs.append("ClamAV: update FAILED - " + (last[-1] if last else "no details"))
        if "OUTDATED" in str(tail):
            msgs.append("ClamAV: this program's scanning engine is getting old - install a newer Linux Guard")
        out("Updating Linux Malware Detect signatures...")
        good, m = _guard(lambda: update_lmd(out, quick), "LMD")
        ok &= good
        msgs.append("LMD: " + m)
        if load_config().get("use_yara", True):
            out("Updating YARA Forge rules...")
            good, m = _guard(lambda: update_yara(out, quick=quick), "YARA")
            msgs.append("YARA: " + m)
        for m in msgs:
            out("  " + m)
        prev = read_state("last_update.json", {}) or {}
        backoff = 0 if ok else now + (UPDATE_BACKOFF_RATELIMIT if limited else UPDATE_BACKOFF_FAIL)
        try:
            write_state("last_update.json", {"time": now, "ok": ok, "msgs": msgs,
                                              "ok_time": now if ok else prev.get("ok_time"),
                                              "backoff_until": backoff, "rate_limited": limited, "offline": False})
        except OSError:
            pass
        log_action("update", detail="; ".join(msgs), ok=ok)
        return ok, msgs
    finally:
        lock.__exit__()


def online(timeout=4.0):
    """Cheap reachability test (does not download anything)."""
    for host in ("database.clamav.net", "cdn.rfxn.com"):
        try:
            with socket.create_connection((host, 443), timeout=timeout):
                return True
        except OSError:
            continue
    return False


def refresh_if_needed(out=print, force=False, scheduled=False):
    """Scan-time refresh. NEVER raises and never stops a scan.
    Skips when: switched off, last good update is recent, we are in a back-off after a failure /
    rate limit, another update is running, or we are offline. Returns (status, message)."""
    try:
        cfg = load_config()
        have = have_signatures()
        st = read_state("last_update.json", {}) or {}
        now = time.time()
        if not force and not scheduled and not cfg.get("update_before_scan", True) and have:
            return "disabled", "signature refresh before scans is switched off"
        interval = int(cfg.get("update_interval_min", 60)) * 60
        age = now - (st.get("ok_time") or 0)
        if not force and have and st.get("ok_time") and age < interval:
            return "recent", f"signatures were refreshed {_ago(st['ok_time'], now)} - no refresh needed"
        if not force and have and now < (st.get("backoff_until") or 0):
            mins = ((st["backoff_until"] - now) / 60)
            why = ("the mirror asked us to wait" if st.get("rate_limited") else
                   "we were offline a moment ago" if st.get("offline") else "the last refresh failed")
            return "backoff", f"not refreshing again yet ({why}; next try in {mins:.0f} min) - using current signatures"
        if not online():
            _note_offline(st, now)
            return "offline", "no internet connection - scanning with the signatures we have"
        out("Refreshing virus signatures before the scan...")
        try:
            lock = UpdateLock(0).__enter__()
        except BlockingIOError:
            return "busy", "another signature update is running - scanning with the current signatures"
        lock.__exit__()
        ok, msgs = update_all(out, quick=True, wait=0)
        if ok:
            return "updated", "signatures refreshed"
        return "failed", "signature refresh did not fully work (" + "; ".join(m for m in msgs if "FAILED" in m or "wait" in m
                                                                           or "could not" in m or "failed" in m)[:300] \
            + ") - scanning with the signatures we have"
    except Exception as e:
        log_action("update-error", detail=f"{type(e).__name__}: {e}")
        return "failed", f"signature refresh skipped ({e}) - scanning with the signatures we have"


def _note_offline(st, now):
    try:
        st = dict(st)
        st["backoff_until"] = now + 10 * 60
        st["rate_limited"] = False
        st["offline"] = True
        write_state("last_update.json", st)
    except OSError:
        pass


# --------------------------------------------------------------- scanning
def _mount_table():
    """(dest, fstype, opts) longest prefix first. Cached for one scan."""
    rows = []
    try:
        with open("/proc/self/mounts") as f:
            for ln in f:
                p = ln.split()
                if len(p) < 4:
                    continue
                dest = p[1].replace("\\040", " ").replace("\\011", "\t")
                rows.append((dest, p[2], p[3]))
    except OSError:
        pass
    rows.sort(key=lambda r: len(r[0]), reverse=True)
    return rows


def _mount_of(path, table=None):
    path = os.path.abspath(path)
    for dest, fstype, opts in (table or _mount_table()):
        if path == dest or path.startswith(dest.rstrip("/") + "/") or dest == "/":
            return dest, fstype, opts
    return "/", "", ""


def is_own_or_squash_path(path, table=None):
    """True for our AppImage (mount + file), squashfs/AppImage mounts, and our data/quarantine."""
    p = os.path.abspath(os.path.expanduser(str(path)))
    if "/.mount_" in p:
        return True
    for key in ("APPDIR", "APPIMAGE"):
        v = os.environ.get(key)
        if v and under(p, os.path.abspath(v)):
            return True
    for s_ in (str(DATA), str(QUAR_DIR)):
        if under(p, os.path.abspath(s_)):
            return True
    dest, fstype, _opts = _mount_of(p, table)
    if fstype in _SQUASH_FS or "squashfs" in (fstype or ""):
        return True
    if os.path.basename(dest).startswith(".mount_"):
        return True
    return False


def is_readonly_path(path, table=None):
    """True if the file cannot be removed (read-only filesystem, unwritable folder, or someone
    else's file in a sticky folder such as /tmp).

    Fedora Kinoite's OS tree is read-only; scanning it is fine, but we must not try to
    quarantine files we cannot delete. Home and /tmp are normally writable."""
    if is_own_or_squash_path(path, table):
        return True
    dest, fstype, opts = _mount_of(path, table)
    if opts and ("ro" in opts.split(",")):
        return True
    try:
        st = os.statvfs(path)
        if getattr(os, "ST_RDONLY", 0) and (st.f_flag & os.ST_RDONLY):
            return True
    except OSError:
        pass
    parent = os.path.dirname(os.path.abspath(path)) or "/"
    if not os.access(parent, os.W_OK | os.X_OK):
        return True
    try:
        pst = os.stat(parent)
        if pst.st_mode & 0o1000:                       # sticky: only the file's owner may remove it
            fst = os.lstat(path)
            if fst.st_uid != os.getuid() and pst.st_uid != os.getuid():
                return True
    except OSError:
        pass
    return False


def skip_prefixes(extra=None, table=None):
    out = [os.path.abspath(str(DATA)), os.path.abspath(str(QUAR_DIR))]
    for key in ("APPDIR", "APPIMAGE"):
        v = os.environ.get(key)
        if v:
            out.append(os.path.abspath(v))
    for dest, fstype, _opts in (table or _mount_table()):
        if dest == "/" or dest in SKIP_TOP:      # SKIP_TOP is handled separately (it has exceptions)
            continue
        if fstype in _SQUASH_FS or "squashfs" in (fstype or "") or fstype in _VIRTUAL_FS \
                or os.path.basename(dest).startswith(".mount_"):
            out.append(dest)
    for d in extra or []:
        out.append(os.path.abspath(os.path.expanduser(str(d))))
    return out


def collect_files(paths, max_mb=500, skip_dirs=None, notes=None):
    """Expand files/folders into a list of regular files. Returns (files, skipped).
    Symbolic links are never followed (no loops); folders we can't read or that don't exist are
    reported through `notes` (a list) instead of silently ignored. Names containing a line break
    can't be handed to the scanner safely and are skipped."""
    table = _mount_table()
    skip = skip_prefixes(skip_dirs, table)
    limit = max_mb * 1024 * 1024
    files, skipped = [], 0
    notes = notes if notes is not None else []
    private = []                     # root-only system folders we could not open (reported as one line)

    def skipped_path(d):
        d = os.path.abspath(d)
        if any(under(d, s_) for s_ in skip):
            return True
        if any(under(d, t) for t in SKIP_TOP) and not any(under(d, e) for e in SKIP_TOP_EXCEPT):
            return True
        if "/.mount_" in d:
            return True
        return is_own_or_squash_path(d, table)

    def ok_dir(d):
        return not skipped_path(d)

    def walk_error(e):
        name = getattr(e, "filename", "?")
        if is_private_system_dir(name):
            private.append(name)
        else:
            notes.append(f"could not read folder {name}: {getattr(e, 'strerror', e)}")

    for p in paths:
        p = os.path.abspath(os.path.expanduser(str(p)))
        if os.path.islink(p):
            real = os.path.realpath(p)
            if os.path.exists(real):
                p = real
            else:
                notes.append(f"{p}: broken link, skipped")
                continue
        if not os.path.lexists(p):
            notes.append(f"{p}: does not exist, skipped")
            continue
        if os.path.isfile(p):
            try:
                if skipped_path(p):
                    skipped += 1
                elif os.path.getsize(p) <= limit and "\n" not in p:
                    files.append(p)
                else:
                    skipped += 1
            except OSError as e:
                notes.append(f"{p}: {e.strerror}")
            continue
        if not os.path.isdir(p):
            continue
        if not ok_dir(p):
            notes.append(f"{p}: system, virtual or Linux Guard's own folder - not scanned")
            continue
        for root, dirs, names in os.walk(p, onerror=walk_error):
            dirs[:] = [d for d in dirs if ok_dir(os.path.join(root, d)) and not os.path.islink(os.path.join(root, d))]
            for n in names:
                fp = os.path.join(root, n)
                try:
                    st = os.lstat(fp)
                except OSError:
                    continue
                if not stat_mod.S_ISREG(st.st_mode):
                    continue
                if st.st_size > limit or "\n" in fp:
                    skipped += 1
                    continue
                files.append(fp)
    if private:
        notes.append(private_folder_note(len(private)))
    return files, skipped


PRIVATE_TEMP_PREFIXES = ("systemd-private-", "snap-private-tmp", "vbox-", "VMwareDnD", "vmware-")
_TEMP_ROOTS = ("/tmp", "/var/tmp", "/run", "/var/run")


def is_private_system_dir(path):
    """True for a folder in /tmp (or /var/tmp, /run) that belongs to root or another user and that we
    may not open: systemd's private /tmp for services, snap, virtual-machine helpers and the like.
    Such folders hold no user files, so not being able to look inside is normal."""
    try:
        p = os.path.abspath(os.fspath(path))
        if not os.path.isdir(p) or os.path.islink(p):
            return False
        if not any(under(p, t) and p != t for t in _TEMP_ROOTS):
            return False
        st = os.lstat(p)
        if st.st_uid == os.getuid():
            return False
        if os.access(p, os.R_OK | os.X_OK):
            return False
        base = os.path.basename(p)
        return base.startswith(PRIVATE_TEMP_PREFIXES) or os.path.dirname(p) in _TEMP_ROOTS
    except OSError:
        return False


def private_folder_note(n):
    return f"{n} system-private folder{'s' if n != 1 else ''} skipped (normal)"


def _engine_of(threat):
    if threat.endswith(".UNOFFICIAL") and threat.startswith("{"):
        return "Linux Malware Detect"
    return "ClamAV"


_PERFILE_ERR = ("permission denied", "no such file or directory", "is a directory", "input/output error",
                "too many levels of symbolic links", "not a directory", "operation not permitted")


def _real_stderr(err):
    """stderr lines that are not just 'path: Permission denied' style per-file messages."""
    out = []
    for ln in err.splitlines():
        t = ln.strip()
        if not t:
            continue
        low = t.lower()
        if any(low.endswith(": " + e) for e in _PERFILE_ERR):
            continue
        out.append(t)
    return out


def clamscan_files(files, progress=None, max_mb=500, cancel=None, stats=None):
    """Scan an explicit list of files with clamscan. Returns (detections, notes).
    Notes starting with 'ClamAV error' mean the scanner itself failed (result can't be trusted);
    other notes are harmless (e.g. files skipped for lack of permission). `stats` (dict) gets
    'unreadable' (count) and 'fatal' (bool)."""
    dets, errs = [], []
    stats = stats if stats is not None else {}
    stats.setdefault("unreadable", 0)
    stats.setdefault("fatal", False)
    files = [f for f in files if "\n" not in f]
    if not files:
        return dets, errs
    fd, lst_name = tempfile.mkstemp(suffix=".lst", prefix="lg-files-")
    with os.fdopen(fd, "wb") as lst:                  # bytes: odd (non-UTF-8) file names survive
        lst.write(b"\n".join(os.fsencode(f) for f in files) + b"\n")
    errf = tempfile.TemporaryFile()                   # stderr to a file: a full pipe can never stall clamscan
    cmd = [clam_bin("clamscan"), "--no-summary", "--stdout", f"--file-list={lst_name}",
           f"--max-filesize={max_mb}M", f"--max-scansize={max_mb * 2}M", "--max-scantime=120000",
           "-d", str(DB_DIR)]
    if any(LMD_DIR.glob("rfxn.*")):
        cmd += ["-d", str(LMD_DIR)]
    done, total, examples = 0, len(files), []
    if progress:
        progress(0, total, "Loading virus signatures (takes about 10-20 seconds)...")
    try:
        try:
            p = subprocess.Popen(cmd, env=clam_env(), stdout=subprocess.PIPE, stderr=errf)
        except OSError as e:
            stats["fatal"] = True
            errs.append(f"ClamAV error: the scanner could not be started ({e})")
            return dets, errs
        cancelled = False
        for raw in p.stdout:
            if cancel and cancel():
                p.kill()
                cancelled = True
                errs.append("scan cancelled")
                break
            ln = os.fsdecode(raw.rstrip(b"\n"))
            if ": " not in ln:
                continue
            warn = ln.startswith("WARNING: ")
            body = ln[9:] if warn else ln
            path, status = body.rsplit(": ", 1)
            if status.endswith(" FOUND"):
                threat = status[:-6]
                dets.append(Detection(path, threat, _engine_of(threat)))
            elif warn or status in ("Access denied", "Can't open directory.") or status.endswith("ERROR"):
                stats["unreadable"] += 1
                if len(examples) < 3:
                    examples.append(path)
                if warn:
                    continue                           # not a scanned file line
            done += 1
            if progress:
                progress(done, total, path)
        rc = p.wait()
        p.stdout.close()
        errf.seek(0)
        err = errf.read().decode("utf-8", "replace")
        real = _real_stderr(err)
        if rc not in (0, 1, 2) and not cancelled:
            stats["fatal"] = True
            errs.append(f"ClamAV error: scanner stopped unexpectedly (code {rc})" + (f": {real[-1]}" if real else ""))
        elif rc == 2 and not cancelled:
            fatal_lines = [l for l in real if any(k in l for k in ("LibClamAV", "ERROR", "Can't", "Cannot", "Failed",
                                                                  "No supported database", "cl_"))]
            if fatal_lines and not dets and stats["unreadable"] == 0 and done == 0:
                stats["fatal"] = True
                errs.append("ClamAV error: " + fatal_lines[-1][:300])
            elif real:
                errs.append("ClamAV warning: " + real[-1][:300])
        if stats["unreadable"] and not cancelled:
            errs.append(f"{stats['unreadable']} file(s) skipped (no permission or unreadable), e.g. "
                        + ", ".join(examples))
        elif rc == 2 and not cancelled and not real and not stats["fatal"]:
            errs.append("some files were skipped (no permission or unreadable)")
    finally:
        errf.close()
        try:
            os.unlink(lst_name)
        except OSError:
            pass
    return dets, errs


_YARA_RULES = None
_YARA_MTIME = 0


def yara_rules():
    """Compiled rules; reloaded automatically when an update replaced the file (long-running
    watch/GUI processes must not keep using stale rules). None if they can't be loaded."""
    global _YARA_RULES, _YARA_MTIME
    f = YARA_DIR / "core.yarc"
    try:
        mt = f.stat().st_mtime
    except OSError:
        return None
    if _YARA_RULES is None or mt != _YARA_MTIME:
        try:
            import yara
            _YARA_RULES = yara.load(str(f))
            _YARA_MTIME = mt
        except Exception:
            _YARA_RULES = None
            return None
    return _YARA_RULES


def yara_ready():
    return yara_available() and (YARA_DIR / "core.yarc").exists()


def yara_scan_files(files, progress=None, cancel=None, max_bytes=64 * 1024 * 1024):
    dets, errs = [], []
    if not yara_ready():
        return dets, errs
    rules = yara_rules()
    if rules is None:
        return dets, ["YARA rules could not be loaded (run update to fetch them again) - YARA check skipped"]
    for i, fp in enumerate(files, 1):
        if cancel and cancel():
            break
        try:
            if os.path.getsize(fp) <= max_bytes:
                m = rules.match(fp, timeout=20)
                if m:
                    names = ", ".join(sorted({r.rule for r in m})[:3])
                    dets.append(Detection(fp, names, "YARA", kind="suspicious"))
        except Exception as e:
            if "could not open" not in str(e).lower() and "could not map" not in str(e).lower():
                errs.append(f"{fp}: YARA {e}")
        if progress and (i % 25 == 0 or i == len(files)):
            progress(i, len(files), fp)
    return dets, errs


def allowlisted(path):
    al = read_state("allowlist.json", {}) or {}
    if not al:
        return False
    try:
        return sha256_file(path) in al
    except OSError:
        return False


def scan_paths(paths, progress=None, cancel=None, use_yara=None, files=None, skip_dirs=None):
    """Scan files/folders. progress(phase, done, total, current)."""
    cfg = load_config()
    t0 = time.time()
    res = ScanResult()
    if files is None:
        files, res.skipped = collect_files(paths, cfg["max_file_mb"], skip_dirs, notes=res.notes)
    res.scanned = len(files)
    cb = (lambda d, t, c: progress("ClamAV", d, t, c)) if progress else None
    stats = {}
    dets, errs = clamscan_files(files, cb, cfg["max_file_mb"], cancel, stats)
    res.errors += errs
    res.unreadable = stats.get("unreadable", 0)
    res.engine_failed = bool(stats.get("fatal"))
    found = {d.path for d in dets}
    if use_yara is None:
        use_yara = cfg.get("use_yara", True)
    if use_yara and yara_ready() and not (cancel and cancel()):
        res.yara_used = True
        rest = [f for f in files if f not in found]
        cb = (lambda d, t, c: progress("YARA", d, t, c)) if progress else None
        ydets, yerrs = yara_scan_files(rest, cb, cancel)
        dets += ydets
        res.errors += yerrs[:20]
    res.detections = [d for d in dets if not allowlisted(d.path)]
    res.seconds = time.time() - t0
    return res


def eicar_bytes():
    # Assembled at runtime from XOR-encoded integers so neither this source file
    # nor its .pyc ever contains the industry-standard test string (Python would
    # otherwise fold string concatenations into one literal in the bytecode).
    key = 0xA3
    enc = (
        0xFB, 0x96, 0xEC, 0x82, 0xF3, 0x86, 0xE3, 0xE2, 0xF3, 0xF8, 0x97, 0xFF,
        0xF3, 0xF9, 0xFB, 0x96, 0x97, 0x8B, 0xF3, 0xFD, 0x8A, 0x94, 0xE0, 0xE0,
        0x8A, 0x94, 0xDE, 0x87, 0xE6, 0xEA, 0xE0, 0xE2, 0xF1, 0x8E, 0xF0, 0xF7,
        0xE2, 0xED, 0xE7, 0xE2, 0xF1, 0xE7, 0x8E, 0xE2, 0xED, 0xF7, 0xEA, 0xF5,
        0xEA, 0xF1, 0xF6, 0xF0, 0x8E, 0xF7, 0xE6, 0xF0, 0xF7, 0x8E, 0xE5, 0xEA,
        0xEF, 0xE6, 0x82, 0x87, 0xEB, 0x88, 0xEB, 0x89,
    )
    return bytes(b ^ key for b in enc)
