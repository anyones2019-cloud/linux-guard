# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Arch news watch (1.2.2): on Arch-based systems, read the official Arch Linux news feed and
point out posts that need manual intervention or mention a package installed on this computer.

Only active when pacman is installed or /etc/os-release says ID or ID_LIKE is arch (or an Arch
derivative). On other systems every entry point returns quietly and the GUI section stays hidden.
The feed is fetched at most once a day, with a short timeout; offline or broken XML never raises.
"""
import html, json, os, re, shutil, stat, subprocess, time, urllib.request
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from pathlib import Path

from . import __version__
from .common import load_config, read_state, write_state, notify, log_action

FEED_URL = "https://archlinux.org/feeds/news/"
STATE = "arch-news.json"
CHECK_EVERY = 24 * 3600
TIMEOUT = 15
MAX_BYTES = 2 * 1024 * 1024
RECENT = 10
ARCH_IDS = {"arch", "archlinux", "archarm", "endeavouros", "manjaro", "cachyos", "garuda", "artix", "arcolinux"}
MANUAL = re.compile(r"manual(?:ly)?\s+intervention|intervention\s+(?:is\s+)?required|requires?\s+manual|"
                    r"manual\s+(?:steps?|action|upgrade|update)", re.I)
STOP = {"the", "and", "for", "with", "this", "that", "from", "have", "will", "your", "are", "not", "you",
        "all", "any", "new", "now", "use", "can", "has", "was", "been", "into", "when", "which", "their",
        "arch", "linux", "news", "update", "updates", "package", "packages", "users", "user", "please",
        "release", "version", "system", "systems", "file", "files", "more", "also", "only", "after",
        "before", "about", "some", "may", "should", "must", "need", "needs", "see", "one", "two"}


def _os_release(path="/etc/os-release"):
    ids = set()
    try:
        for ln in Path(path).read_text(errors="replace").splitlines():
            if "=" not in ln or ln.lstrip().startswith("#"):
                continue
            k, v = ln.split("=", 1)
            if k.strip() in ("ID", "ID_LIKE"):
                ids.update(x.strip().strip('"').strip("'").lower() for x in v.split())
    except OSError:
        pass
    return ids


def is_arch(os_release="/etc/os-release"):
    """True on Arch Linux and Arch-based systems."""
    if _os_release(os_release) & ARCH_IDS:
        return True
    return bool(shutil.which("pacman"))


def enabled(cfg=None):
    cfg = cfg if cfg is not None else load_config()
    return is_arch() and bool(cfg.get("arch_news", True))


def installed_packages():
    """Names from 'pacman -Qq'. Empty set if pacman is missing or fails."""
    pacman = shutil.which("pacman")
    if not pacman:
        return set()
    try:
        r = subprocess.run([pacman, "-Qq"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.SubprocessError):
        return set()
    if r.returncode != 0:
        return set()
    return {ln.strip() for ln in r.stdout.splitlines() if ln.strip()}


def _text(el):
    if el is None:
        return ""
    return "".join(el.itertext())


def _plain(s):
    s = html.unescape(s or "")
    s = re.sub(r"<[^>]+>", " ", s)
    return re.sub(r"\s+", " ", html.unescape(s)).strip()


def parse_feed(data):
    """RSS bytes/str -> list of dicts (newest first as in the feed). Raises ValueError on bad XML."""
    if isinstance(data, str):
        data = data.encode("utf-8", "replace")
    if not data or len(data) > MAX_BYTES:
        raise ValueError("empty or too large feed")
    if b"<!ENTITY" in data.upper():
        raise ValueError("feed contains an entity declaration")
    try:
        root = ET.fromstring(data)
    except ET.ParseError as e:
        raise ValueError(f"bad XML: {e}") from e
    items = []
    for it in root.iter("item"):
        title = _plain(_text(it.find("title")))
        link = (_text(it.find("link")) or "").strip()
        guid = (_text(it.find("guid")) or link or title).strip()
        desc = _plain(_text(it.find("description")))
        pub = (_text(it.find("pubDate")) or "").strip()
        date = ""
        ts = 0.0
        if pub:
            try:
                dt = parsedate_to_datetime(pub)
                date = dt.strftime("%Y-%m-%d")
                ts = dt.timestamp()
            except (TypeError, ValueError, OverflowError):
                date = pub
        if not title and not guid:
            continue
        items.append({"id": guid, "title": title, "link": link, "summary": desc[:600],
                      "date": date, "ts": ts, "body": (title + " " + desc)})
    return items


def matched_packages(text, installed):
    """Installed package names that appear as whole words in the post."""
    found = []
    low = text or ""
    for pkg in sorted(installed):
        if len(pkg) < 3 or pkg.lower() in STOP:
            continue
        pat = r"(?<![A-Za-z0-9+._-])" + re.escape(pkg) + r"(?![A-Za-z0-9+._-])"
        if re.search(pat, low):
            found.append(pkg)
    return found


def classify(item, installed):
    text = item.get("body") or ((item.get("title") or "") + " " + (item.get("summary") or ""))
    matched = matched_packages(text, installed)
    manual = bool(MANUAL.search(text))
    item = dict(item)
    item["matched"] = matched
    item["manual"] = manual
    item["important"] = manual or bool(matched)
    item.pop("body", None)
    return item


def fetch(url=FEED_URL, timeout=TIMEOUT):
    req = urllib.request.Request(url, headers={"User-Agent": f"linux-guard/{__version__}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("feed too large")
    return data


def _load():
    st = read_state(STATE, {}) or {}
    if not isinstance(st, dict):
        st = {}
    st.setdefault("items", [])
    st.setdefault("seen", [])
    st.setdefault("checked", 0)
    st.setdefault("baseline", False)
    return st


def refresh(force=False, notify_user=True, fetch_fn=None, installed=None, now=None):
    """Fetch the feed if due. Returns the state dict. Never raises."""
    st = _load()
    if not enabled():
        st["active"] = False
        return st
    st["active"] = True
    now = time.time() if now is None else now
    if not force and st.get("checked") and now - float(st.get("checked") or 0) < CHECK_EVERY:
        return _annotate(st, installed)
    try:
        data = (fetch_fn or fetch)()
        items = parse_feed(data)
    except Exception as e:
        st["error"] = f"{type(e).__name__}: {e}"
        return _annotate(st, installed)
    pkgs = installed if installed is not None else installed_packages()
    classified = [classify(it, pkgs) for it in items]
    seen = set(st.get("seen") or [])
    new = []
    if not st.get("baseline"):
        seen.update(it["id"] for it in classified)
        st["baseline"] = True
    else:
        new = [it for it in classified if it["id"] not in seen]
    st["items"] = classified
    st["seen"] = sorted(seen)
    st["checked"] = now
    st.pop("error", None)
    st["new_ids"] = [it["id"] for it in new]
    keys = ("items", "seen", "checked", "baseline", "new_ids")
    write_state(STATE, {k: st[k] for k in keys if k in st})
    if notify_user and new:
        _notify_new(new)
        seen.update(it["id"] for it in new)
        st["seen"] = sorted(seen)
        write_state(STATE, {k: st[k] for k in keys if k in st})
    if new:
        log_action("arch-news", detail=f"{len(new)} new item(s)")
    return st


def _annotate(st, installed=None):
    pkgs = installed if installed is not None else installed_packages()
    out = []
    for it in st.get("items") or []:
        if "important" in it and "matched" in it:
            out.append(it)
        else:
            out.append(classify(it, pkgs))
    st["items"] = out
    return st


def _notify_new(new):
    important = [it for it in new if it.get("important")]
    if important:
        lines = []
        for it in important[:4]:
            extra = ""
            if it.get("matched"):
                extra = " (installed: " + ", ".join(it["matched"][:6]) + ")"
            elif it.get("manual"):
                extra = " (manual intervention)"
            lines.append(it.get("title", "") + extra)
        notify("IMPORTANT: Arch news", "\n".join(lines), urgency="critical")
    others = [it for it in new if not it.get("important")]
    if others:
        notify("Arch news", "\n".join(it.get("title", "") for it in others[:4]))


def mark_seen(ids):
    st = _load()
    seen = set(st.get("seen") or [])
    seen.update(i for i in ids if i)
    st["seen"] = sorted(seen)
    keys = ("items", "seen", "checked", "baseline", "new_ids")
    write_state(STATE, {k: st[k] for k in keys if k in st})


def listing(show_all=False, refresh_first=True):
    """Lines for the CLI. Marks the shown items as seen."""
    if not is_arch():
        return ["Arch news is only checked on Arch Linux and Arch-based systems."]
    cfg = load_config()
    if not cfg.get("arch_news", True):
        return ["Arch news watch is OFF. Turn it on with: linux-guard settings arch-news on"]
    st = refresh(force=False, notify_user=False) if refresh_first else _annotate(_load())
    items = list(st.get("items") or [])
    seen = set(st.get("seen") or [])
    if not show_all:
        items = items[:RECENT]
    lines = ["Arch news" + (" (all cached posts)" if show_all else " (recent posts)")]
    if st.get("error"):
        lines.append("Could not refresh the Arch news feed: " + st["error"])
        if not items:
            return lines
        lines.append("Showing the last saved posts.")
    if not items:
        lines.append("No Arch news saved yet.")
        return lines
    shown = []
    for it in items:
        flag = "IMPORTANT" if it.get("important") else ""
        new = "" if it.get("id") in seen else "NEW"
        bits = [x for x in (it.get("date") or "", flag, new) if x]
        lines.append("  " + "  ".join(bits) + ("  " if bits else "") + (it.get("title") or ""))
        if it.get("matched"):
            lines.append("      installed packages mentioned: " + ", ".join(it["matched"]))
        elif it.get("manual"):
            lines.append("      says manual intervention may be needed")
        if it.get("link"):
            lines.append("      " + it["link"])
        shown.append(it.get("id"))
    mark_seen(shown)
    return lines


def status_line():
    if not is_arch():
        return None
    cfg = load_config()
    if not cfg.get("arch_news", True):
        return "Arch news        : OFF (settings arch-news on)"
    st = _load()
    items = st.get("items") or []
    n_imp = sum(1 for it in items if it.get("important"))
    if not st.get("checked"):
        return "Arch news        : not checked yet"
    when = time.strftime("%Y-%m-%d", time.localtime(st["checked"]))
    return f"Arch news        : {len(items)} saved post(s), {n_imp} important (checked {when})"


PACNEW_STATE = "pacnew.json"
PACNEW_SUFFIXES = (".pacnew", ".pacsave")


def find_pacnew(root="/etc"):
    """Read-only scan for *.pacnew and *.pacsave. Never modifies anything. Tolerates permission errors."""
    found = []
    errors = []

    def onerror(err):
        errors.append(str(err))

    root = str(root)
    if not os.path.isdir(root):
        return found
    for dirpath, dirnames, filenames in os.walk(root, onerror=onerror, followlinks=False):
        for name in filenames:
            if not name.endswith(PACNEW_SUFFIXES):
                continue
            path = os.path.join(dirpath, name)
            try:
                st = os.lstat(path)
            except OSError as e:
                errors.append(f"{path}: {e}")
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            kind = "pacnew" if name.endswith(".pacnew") else "pacsave"
            found.append({
                "path": path,
                "kind": kind,
                "mtime": st.st_mtime,
                "date": time.strftime("%Y-%m-%d %H:%M", time.localtime(st.st_mtime)),
                "size": st.st_size,
            })
    found.sort(key=lambda x: x["path"])
    find_pacnew.errors = errors
    return found


def _pacnew_key(item):
    return f"{item['path']}|{int(item.get('mtime') or 0)}|{item.get('size') or 0}"


def check_pacnew(notify_user=True, root="/etc"):
    """Scan for leftover pacman config files. Returns dict. Never raises, never changes the files."""
    out = {"active": False, "files": [], "new": []}
    if not enabled():
        return out
    out["active"] = True
    try:
        files = find_pacnew(root)
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"
        return out
    out["files"] = files
    st = read_state(PACNEW_STATE, {}) or {}
    if not isinstance(st, dict):
        st = {}
    seen = set(st.get("seen") or [])
    keys = [_pacnew_key(f) for f in files]
    new = [f for f, k in zip(files, keys) if k not in seen]
    out["new"] = new
    # Remember the current set, so a file that disappears and comes back is new again.
    write_state(PACNEW_STATE, {"seen": keys, "checked": time.time()})
    if notify_user and new:
        names = "\n".join(f["path"] for f in new[:6])
        more = "" if len(new) <= 6 else f"\n... and {len(new) - 6} more"
        notify("Arch: new .pacnew / .pacsave files",
               names + more + "\nReview them with: sudo pacdiff  (package: pacman-contrib)",
               urgency="normal")
        log_action("pacnew", detail=f"{len(new)} new file(s)")
    return out


def pacnew_lines(result=None, notify_user=False):
    if not is_arch():
        return ["The .pacnew / .pacsave check is only for Arch Linux and Arch-based systems."]
    if not load_config().get("arch_news", True):
        return [".pacnew / .pacsave check is OFF, because Arch news watch is off (settings arch-news on)."]
    result = result if result is not None else check_pacnew(notify_user=notify_user)
    lines = [".pacnew / .pacsave files under /etc"]
    files = result.get("files") or []
    if result.get("error"):
        lines.append("Could not finish the scan: " + result["error"])
    if not files:
        lines.append("  None found. Nothing to merge.")
        return lines
    for f in files:
        mark = "NEW  " if f in (result.get("new") or []) else ""
        lines.append(f"  {mark}{f['date']}  {f['kind']:7}  {f['path']}")
    lines.append("")
    lines.append("After an update, pacman leaves a new version of an edited config as .pacnew,")
    lines.append("and an old config it no longer manages as .pacsave. It does not overwrite your edits.")
    lines.append("Review and merge them yourself. Linux Guard never changes or deletes these files.")
    lines.append("To compare and merge them, install pacman-contrib if needed, then run:")
    lines.append("  sudo pacdiff")
    return lines

def _read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return default


def _write_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(obj))
    os.replace(tmp, path)


def system_dir():
    return Path(os.environ.get("LG_SYSTEM_DIR", "/var/lib/linux-guard"))


def user_homes():
    """Home folders that have Linux Guard data, plus SUDO_USER. Used by the pacman hooks (root)."""
    homes = []
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root":
        try:
            import pwd
            homes.append(Path(pwd.getpwnam(sudo_user).pw_dir))
        except (KeyError, ImportError):
            pass
    roots = [Path("/home"), Path("/root")]
    for base in roots:
        if base == Path("/root"):
            cands = [base]
        else:
            try:
                cands = [p for p in base.iterdir() if p.is_dir()]
            except OSError:
                cands = []
        for h in cands:
            try:
                known = (h / ".config/linux-guard").exists() or (h / ".local/share/linux-guard").exists()
            except OSError:
                known = False
            if known and h not in homes:
                homes.append(h)
    return homes


def _user_cfg(home):
    cfg = _read_json(Path(home) / ".config/linux-guard/config.json", {}) or {}
    return cfg if isinstance(cfg, dict) else {}


def _user_seen(home):
    st = _read_json(Path(home) / ".local/share/linux-guard/state" / STATE, {}) or {}
    if not isinstance(st, dict):
        return set(), False
    return set(st.get("seen") or []), bool(st.get("baseline"))


def hook_pre(fetch_fn=None, installed=None, feed_file=None):
    """Pacman PreTransaction. Print unread IMPORTANT news. Return 10 only to pause. Never raises."""
    try:
        if not is_arch():
            return 0
        homes = user_homes()
        # If every known user turned Arch news off, do nothing.
        if homes and all(_user_cfg(h).get("arch_news", True) is False for h in homes):
            return 0
        sysdir = system_dir()
        cache_path = sysdir / "arch-news.json"
        cache = _read_json(cache_path, {}) or {}
        if not isinstance(cache, dict):
            cache = {}
        items = []
        error = None
        try:
            if feed_file:
                data = Path(feed_file).read_bytes()
            else:
                data = (fetch_fn or fetch)()
            parsed = parse_feed(data)
            pkgs = installed if installed is not None else installed_packages()
            items = [classify(it, pkgs) for it in parsed]
            cache["items"] = items
            cache["checked"] = time.time()
            if not cache.get("baseline"):
                cache["baseline"] = True
                cache["seen"] = [it["id"] for it in items]
            _write_json(cache_path, cache)
        except Exception as e:
            error = e
            items = cache.get("items") or []
        if error and not items:
            print("Linux Guard: could not check Arch news (offline or feed error). The update continues.")
            return 0

        seen = set(cache.get("seen") or [])
        baselines = [bool(cache.get("baseline"))]
        pause = False
        news_on = True
        user_seen_any = False
        for h in homes:
            cfg = _user_cfg(h)
            if cfg.get("arch_news_pause") is True:
                pause = True
            s, base = _user_seen(h)
            if base:
                user_seen_any = True
                seen.update(s)
                baselines.append(True)
        # First time we have ever looked: remember current posts, do not treat old news as unread.
        if not user_seen_any and not cache.get("reported_baseline"):
            cache["reported_baseline"] = True
            cache["seen"] = sorted(set(cache.get("seen") or []) | {it.get("id") for it in items})
            try:
                _write_json(cache_path, cache)
            except OSError:
                pass
            return 0

        unread = [it for it in items if it.get("important") and it.get("id") not in seen]
        if not unread:
            return 0
        print("Linux Guard: unread IMPORTANT Arch news:")
        for it in unread:
            extra = ""
            if it.get("matched"):
                extra = "  (installed: " + ", ".join(it["matched"]) + ")"
            elif it.get("manual"):
                extra = "  (manual intervention)"
            print(f"  {it.get('date', '')}  {it.get('title', '')}{extra}")
            if it.get("link"):
                print(f"    {it['link']}")
        if pause:
            print("Linux Guard: this update is paused because 'Pause updates when there is unread important Arch news' is on.")
            print("Read the news, then mark it read:  linux-guard arch-news --mark-read")
            print("Or turn the pause off:  linux-guard settings arch-news-pause off")
            return 10
        print("The update continues. Mark these read with: linux-guard arch-news --mark-read")
        return 0
    except Exception as e:
        print(f"Linux Guard: Arch news check skipped ({type(e).__name__}). The update continues.")
        return 0


def mark_read():
    """Mark cached Arch news as read for this user, and for the system hook cache."""
    st = _load()
    ids = [it.get("id") for it in st.get("items") or [] if it.get("id")]
    mark_seen(ids)
    # If sudo, also mark the invoking user's state and the system cache.
    try:
        cache_path = system_dir() / "arch-news.json"
        cache = _read_json(cache_path, {}) or {}
        if isinstance(cache, dict):
            seen = set(cache.get("seen") or [])
            seen.update(it.get("id") for it in cache.get("items") or [] if it.get("id"))
            seen.update(ids)
            cache["seen"] = sorted(seen)
            cache["baseline"] = True
            cache["reported_baseline"] = True
            _write_json(cache_path, cache)
    except OSError:
        pass
    if os.geteuid() == 0:
        for h in user_homes():
            p = Path(h) / ".local/share/linux-guard/state" / STATE
            ust = _read_json(p, {}) or {}
            if not isinstance(ust, dict):
                continue
            seen = set(ust.get("seen") or [])
            seen.update(it.get("id") for it in ust.get("items") or [] if it.get("id"))
            seen.update(ids)
            ust["seen"] = sorted(seen)
            ust["baseline"] = True
            try:
                _write_json(p, ust)
            except OSError:
                pass
    return "Arch news marked as read."


def snapshot_pacnew(root="/etc"):
    try:
        files = find_pacnew(root)
        _write_json(system_dir() / "pacnew-before.json", [_pacnew_key(f) for f in files])
    except Exception:
        pass


def _notify_user(title, body):
    """Best-effort desktop notification for logged-in users."""
    try:
        import pwd
        sessions = []
        loginctl = shutil.which("loginctl")
        if loginctl:
            r = subprocess.run([loginctl, "list-users", "--no-legend"], capture_output=True, text=True, timeout=5)
            for ln in r.stdout.splitlines():
                parts = ln.split()
                if len(parts) >= 2 and parts[1] != "root":
                    sessions.append(parts[1])
        for name in sessions:
            try:
                pw = pwd.getpwnam(name)
            except KeyError:
                continue
            bus = f"/run/user/{pw.pw_uid}/bus"
            if not os.path.exists(bus):
                continue
            env = os.environ.copy()
            env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + bus
            env["HOME"] = pw.pw_dir
            cmd = ["runuser", "-u", name, "--", "notify-send", "-a", "Linux Guard", title, body]
            if not shutil.which("runuser") or not shutil.which("notify-send"):
                continue
            subprocess.run(cmd, env=env, timeout=5, capture_output=True)
    except Exception:
        pass


def hook_post(root="/etc"):
    """Pacman PostTransaction. Report .pacnew/.pacsave files created by this update. Never raises."""
    try:
        before = set(_read_json(system_dir() / "pacnew-before.json", []) or [])
        files = find_pacnew(root)
        new = [f for f in files if _pacnew_key(f) not in before]
        if not new:
            return 0
        print("Linux Guard: this update left new .pacnew / .pacsave files:")
        for f in new:
            print(f"  {f['date']}  {f['kind']:7}  {f['path']}")
        print("Review and merge them yourself. Linux Guard never changes or deletes these files.")
        print("Run:  sudo pacdiff    (from the pacman-contrib package)")
        body = "\n".join(f["path"] for f in new[:6]) + "\nRun: sudo pacdiff"
        _notify_user("Linux Guard: new .pacnew / .pacsave files", body)
        return 0
    except Exception as e:
        print(f"Linux Guard: .pacnew check skipped ({type(e).__name__}).")
        return 0
