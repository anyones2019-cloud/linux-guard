# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Plain-English explanations shared by notifications, the window and the report.
Destination owners are looked up in the background and kept in a local cache."""
import contextlib, fcntl, html, ipaddress, json, os, queue, re, subprocess, sys, threading, time
from pathlib import Path

from . import common, outbound, outbound_apps as A

CATEGORIES = {
    A.UPDATES: "Linux system update", A.GAMES: "Game", A.FLATPAK: "Flatpak app", A.SNAP: "Snap app",
    A.APPIMAGE: "AppImage", A.BROWSERS: "Web browser", A.NATIVE: "Linux app",
    A.SERVICES: "Background service", A.CONTAINERS: "Container program",
    A.CLOUD: "Cloud storage", A.WINE: "Windows program via Wine/Proton", A.UNKNOWN_CAT: "Unknown program",
}
CACHE_SECONDS = 7 * 24 * 3600
RETRY_SECONDS = 10 * 60
PENDING_SECONDS = 5 * 60
MAX_CACHE = 2000


def short(text, n=120):
    s = " ".join(outbound.clean(str(text or "")).split())
    return s if len(s) <= n else s[:n - 1].rstrip() + "…"


def metadata(info):
    info = info if isinstance(info, dict) else {}
    return {k: outbound.clean(str(info[k])) for k in
            ("category", "description", "store", "source", "kind", "app_type")
            if info.get(k)}


def as_event(c):
    return {"program": c.program, "app_id": c.app_id, "pid": c.pid, "user": c.user,
            "proto": c.proto, "remote_ip": c.remote_ip, "remote_port": c.remote_port,
            "destination": c.destination, "hostname": c.hostname, "known_hosts": list(c.known_hosts),
            "flatpak": c.flatpak, "level": c.level, "reason": c.reason, "mode": c.mode,
            "app_info": metadata(c.friendly)}


def info_for(e, inventory=None):
    info = e.get("app_info")
    if not isinstance(info, dict) or not info:
        inv = outbound.load_inventory() if inventory is None else inventory
        key = e.get("app_id") or "app:" + str(e.get("program", ""))
        info = inv.get(key) if isinstance(inv.get(key), dict) else {}
    info = dict(info)
    key = str(e.get("app_id") or "")
    if key.startswith("launcher:") or info.get("kind") == "launcher":
        info["category"] = A.LAUNCHERS
        info["kind"] = "launcher"
    companion = None
    if key.startswith(("flatpak:", "desktop:", "companion:", "local:", "file:", "appimage:", "app:")):
        from . import outbound_games
        companion = outbound_games.companion_info(key)
    if companion:
        info.update(category=A.COMPAT if companion["kind"] == "tool" else A.COMPANIONS, kind=companion["kind"], description=companion["description"])
        if companion["store"]:
            info["store"] = companion["store"]
    proton = None
    if info.get("category") not in (A.UPDATES, A.GAMES, A.LAUNCHERS, A.COMPANIONS, A.COMPAT, A.VR_TOOLS):
        proton = A.proton_ag_info(key, e.get("flatpak"), e.get("program"))
        if proton:
            info["description"] = proton["description"]
    if info.get("category") not in (A.UPDATES, A.GAMES, A.LAUNCHERS, A.COMPANIONS, A.COMPAT, A.VR_TOOLS):
        cloud = A.cloud_info(key, e.get("flatpak"), e.get("program"))
        if cloud and info.get("category") != A.CLOUD:
            info.update(category=cloud["category"], description=cloud["description"])
    if not info.get("category"):
        if e.get("flatpak") or key.startswith("flatpak:"):
            info["category"] = A.FLATPAK
        elif key.startswith("update:"):
            info["category"] = A.UPDATES
        elif key.startswith("snap:"):
            info["category"] = A.SNAP
        elif key.startswith("appimage:"):
            info["category"] = A.APPIMAGE
        else:
            info["category"] = ""
    known = A.builtin_app(key)
    if known and info.get("category") in (A.FLATPAK, A.SNAP, A.NATIVE, A.BROWSERS):
        info["description"] = known[1]
    if info.get("category") in (A.GAMES, A.LAUNCHERS) and not info.get("store"):
        # History and programs saved by earlier builds keep the store in the description.
        m = re.fullmatch(r"(?:Game|Virtual reality game|Game launcher or store program|"
                         r"Virtual reality program or service) \((.+)\)\.", str(info.get("description") or ""))
        if m:
            info["store"] = m.group(1)
    return info


def title(e, inventory=None):
    info = info_for(e, inventory)
    name = short(e.get("program") or "(unknown program)", 80)
    cat = info.get("category") or ""
    if cat not in (A.UPDATES, A.GAMES, A.LAUNCHERS, A.COMPANIONS, A.COMPAT, A.VR_TOOLS):
        proton = A.proton_ag_info(str(e.get("app_id") or ""), e.get("flatpak"), e.get("program"))
        if proton:
            extra = ", Flatpak" if e.get("flatpak") else ""
            return f"{proton['name']} ({proton['label']}{extra})"
    labels = []
    if cat in (A.GAMES, A.LAUNCHERS, A.COMPANIONS, A.COMPAT, A.VR_TOOLS):
        store = info.get("store") or ""
        source = info.get("source") or ""
        if store:
            labels.append(short(store, 60))
        if source and source not in (" / ".join(labels)) and source not in labels:
            labels.append(("via " if store else "") + short(source, 40))
        labels.append({"launcher": "Game launcher", "vr": "Virtual reality", "companion": "Game companion",
                       "tool": "Steam compatibility tool", "vr-tool": "VR tools"}.get(info.get("kind"), "Game"))
        if e.get("flatpak"):
            labels.append("Flatpak")
    elif cat == A.UPDATES:
        suffix = " - " + A.UPDATE_TITLE
        if name.endswith(suffix):
            name = name[:-len(suffix)]
        labels.append(CATEGORIES[cat])
    elif cat in (A.FLATPAK, A.SNAP, A.APPIMAGE):
        label = A.display_category(dict(info, id=str(e.get("app_id") or "")))
        if label and label.endswith(")") and " (" in label:
            kind, pack = label[:-1].rsplit(" (", 1)
            labels.extend([kind, pack])
        else:
            labels.append(label or CATEGORIES.get(cat, short(cat, 60)))
    elif cat:
        labels.append(CATEGORIES.get(cat, short(cat, 60)))
    else:
        labels.append("Unknown program")
    return f"{name} ({', '.join(labels)})"


# ------------------------------------------------------------------ lookup cache
def cache_file():
    return common.STATE_DIR / "outbound-lookup-cache.json"


def read_cache():
    try:
        d = json.loads(cache_file().read_text(encoding="utf-8"))
        if isinstance(d, dict):
            return {k: v for k, v in d.items() if isinstance(v, dict)}
    except (OSError, ValueError):
        pass
    return {}


@contextlib.contextmanager
def _cache_lock():
    for d in (common.DATA, common.STATE_DIR):
        d.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd = os.open(str(common.STATE_DIR / "outbound-lookup-cache.lock"),
                 os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        d = read_cache()
        box = {"data": d}
        yield d
        if len(d) > MAX_CACHE:
            for k in sorted(d, key=lambda x: _time(d[x]))[:len(d) - MAX_CACHE]:
                d.pop(k, None)
        outbound.private_write(cache_file(), json.dumps(box["data"]))
    finally:
        os.close(fd)


def _time(v):
    try:
        return float(v.get("time", 0))
    except (TypeError, ValueError):
        return 0.0


def _address(ip):
    try:
        a = ipaddress.ip_address(str(ip))
        return ipaddress.ip_address(outbound.norm_ip(str(a)))
    except ValueError:
        return None


_lock = threading.Lock()
_queue = queue.Queue(maxsize=200)
_worker = None
_bootstrap = {}


def _active_pending(v):
    return bool(v and v.get("status") == "pending" and time.time() - _time(v) < PENDING_SECONDS)


def _fresh(v):
    if not v:
        return False
    age = time.time() - _time(v)
    if v.get("status") == "ok":
        if not v.get("country") and v.get("rdap_version") != 2:
            try:
                if time.time() - float(v.get("refresh_time", 0)) < PENDING_SECONDS:
                    return True
                if v.get("country_retry"):
                    return time.time() - float(v["country_retry"]) < RETRY_SECONDS
            except (TypeError, ValueError):
                pass
            return False                 # older lookups did not read the owner's address card
        return age < CACHE_SECONDS
    if v.get("status") == "failed":
        return age < RETRY_SECONDS
    return _active_pending(v)


def _store(d, a):
    ip = str(a.get("ip") or "")
    if not ip:
        return
    if a.get("error"):
        old = d.get(ip) or {}
        if old.get("status") == "ok":
            if not old.get("country") and old.get("rdap_version") != 2:
                d[ip] = dict(old, country_retry=time.time())
                d[ip].pop("refresh_time", None)
            return
        d[ip] = {"time": time.time(), "status": "failed"}
        return
    orgs = a.get("organisations") or []
    owner = ", ".join(str(x) for x in orgs) or a.get("network") or a.get("asn_name") or ""
    previous = d.get(ip) or {}
    if not owner and previous.get("status") == "ok" and a.get("country_source") == "RIPEstat":
        owner = previous.get("owner") or ""
    d[ip] = {"time": time.time(), "status": "ok", "owner": short(owner, 100),
             "country": short(a.get("country") or "", 40),
             "reverse_dns": short(a.get("reverse_dns") or previous.get("reverse_dns") or "", 253),
             "rdap_version": 2}
    if a.get("range"):
        d[ip]["range"] = short(a["range"], 120)
    elif previous.get("range"):
        d[ip]["range"] = previous["range"]
    if a.get("asns"):
        d[ip]["asns"] = [short(str(x), 20) for x in a["asns"][:10]]
    elif previous.get("asns"):
        d[ip]["asns"] = previous["asns"]
    if a.get("country") and a.get("country_source") == "RIPEstat":
        d[ip]["country_source"] = "RIPEstat"


def remember(result):
    """Save the result of a lookup the user asked for."""
    try:
        addrs = result.get("addresses") or []
        addrs = [a for a in addrs if (_address(a.get("ip")) is not None and _address(a.get("ip")).is_global)]
        if addrs:
            with _cache_lock() as d:
                for a in addrs:
                    _store(d, a)
    except (OSError, ValueError, AttributeError):
        pass


def resolve_owner(ip):
    from . import outbound_lookup as L

    def get(url):
        if url.startswith("https://data.iana.org/rdap/"):
            hit = _bootstrap.get(url)
            if hit and time.time() - hit[0] < 24 * 3600:
                return hit[1]
            data = L.fetch(url)
            _bootstrap[url] = (time.time(), data)
            return data
        return L.fetch(url)

    def network():
        try:
            import urllib.parse
            d = get("https://stat.ripe.net/data/network-info/data.json?resource=" +
                    urllib.parse.quote(str(ip), safe=""))
            return ["AS" + str(n) for n in (d.get("data") or {}).get("asns", []) if str(n).isdigit()]
        except Exception:
            return []

    failed = False
    try:
        url = L.rdap_url(ip, get)
        data = L.parse_rdap(get(url))
    except Exception:
        failed = True
        nums = network()
        from . import outbound_grouping as og
        known = next((og.ASNS[n[2:]] for n in nums if n[2:] in og.ASNS), "")
        if known or nums:
            data = {"organisations": [known] if known else [], "asns": nums,
                    "asn_name": "AS" + nums[0][2:], "error": ""}
            L.add_country_fallback(data, ip, get)
            return dict(data, ip=ip, error="")
        country = L.ripestat_country(ip, get)
        if country:
            return {"ip": ip, "country": country, "country_source": "RIPEstat", "error": ""}
        return {"ip": ip, "error": "lookup failed"}
    L.add_country_fallback(data, ip, get)
    if not data.get("organisations") and not data.get("asns"):
        data["asns"] = network()
    return dict(data, ip=ip, error="")


def _run():
    while True:
        ip = _queue.get()
        try:
            a = resolve_owner(ip)
            with _cache_lock() as d:
                _store(d, a)
        except Exception:
            try:
                with _cache_lock() as d:
                    d[ip] = {"time": time.time(), "status": "failed"}
            except OSError:
                pass
        finally:
            _queue.task_done()


def automatic_lookups():
    return os.environ.get("LG_OUTBOUND_NO_LOOKUP", "") not in ("1", "true", "yes") and \
        not (common.CONF_DIR / "outbound-no-lookup").exists()


def request_lookups(ips):
    """Queue public addresses for background lookup. Never waits for the network."""
    global _worker
    if not automatic_lookups():
        return []
    todo = []
    try:
        cache = read_cache()
        for ip in ips:
            a = _address(ip)
            if a is None or not a.is_global:
                continue
            ip = str(a)
            if ip not in todo and not _fresh(cache.get(ip)):
                todo.append(ip)
        if not todo:
            return []
        queued = []
        with _lock:
            with _cache_lock() as d:
                for ip in todo:
                    if _active_pending(d.get(ip)) or _queue.full():
                        continue
                    d_old = d.get(ip)
                    # Keep an expired successful answer visible while refreshing it.
                    if d_old and d_old.get("status") == "ok":
                        p = dict(d_old, time=time.time(), status="ok")
                        if not d_old.get("country") and d_old.get("rdap_version") != 2:
                            p["refresh_time"] = time.time()
                        d[ip] = p
                    else:
                        d[ip] = {"time": time.time(), "status": "pending"}
                    _queue.put_nowait(ip)
                    queued.append(ip)
            if queued and (_worker is None or not _worker.is_alive()):
                _worker = threading.Thread(target=_run, daemon=True)
                _worker.start()
        return queued
    except OSError:
        return []


def hostname_of(e):
    h = e.get("hostname") or ""
    if h:
        return short(h, 253)
    return ""


def needs_lookup(e):
    return not hostname_of(e)


def destination(e, cache=None):
    cache = read_cache() if cache is None else cache
    ip = short(e.get("remote_ip") or e.get("destination") or "unknown", 100)
    host = hostname_of(e)
    a = _address(ip)
    c = cache.get(str(a)) if a is not None else None
    c = c or {}
    port = e.get("remote_port")
    where = host or ip
    shared = ""
    if not host and e.get("known_hosts"):
        known = e.get("known_hosts")
        if isinstance(known, list) and known:
            shared = f" (same address as {short(known[0], 100)})"
    text = where + shared
    if port not in (None, ""):
        text += f", port {short(port, 10)}"
    from . import outbound_grouping as og
    if a is not None and og.is_private(str(a)):
        return text + " - " + og.PRIVATE_LABEL
    if a is not None and not a.is_global:
        return text + " - local or private network"
    if c.get("status") == "ok":
        owner = []
        if c.get("owner"):
            owner.append(short(c["owner"], 100))
        if c.get("country"):
            country = short(c["country"], 40)
            country = {"US": "United States", "GB": "United Kingdom", "IE": "Ireland", "DE": "Germany",
                       "FR": "France", "NL": "Netherlands", "AU": "Australia", "CA": "Canada",
                       "JP": "Japan", "CH": "Switzerland", "SE": "Sweden", "LU": "Luxembourg"}.get(
                           country.upper(), country)
            if c.get("country_source") == "RIPEstat":
                country += " - approximate (RIPEstat)"
            owner.append("Country: " + country)
        if owner:
            return text + " - " + ", ".join(owner)
        return text if host else text + " - owner and country not given"
    if host:
        return text
    if c.get("status") == "failed":
        return text + " - owner could not be looked up"
    if _active_pending(c):
        return text + " - looking up…"
    return text + " - owner not looked up yet"


def explain(e, cache=None, inventory=None, brief=False):
    info = info_for(e, inventory)
    desc = info.get("description") or "Linux Guard could not identify this program."
    cache = read_cache() if cache is None else cache
    lines = [title(e, inventory),
             short(desc, 110 if brief else 300),
             "Connects to: " + destination(e, cache)]
    if not brief:
        a = _address(e.get("remote_ip") or e.get("destination") or "")
        c = (cache.get(str(a)) or {}) if a is not None else {}
        from . import outbound_lookup
        hint = outbound_lookup.location_hint(e.get("hostname"), c.get("reverse_dns"))
        if hint:
            lines.append(hint)
    if e.get("level") == "telemetry":
        reason = short(e.get("reason") or "", 160)
        line = "Known telemetry list: this destination collects usage data."
        if reason and not brief:
            line += f" ({reason})"
        lines.append(line)
    return lines


def program_events(row, history=None):
    """Current connections of a program row, or its saved history if it has none now."""
    events = []
    for c in row.get("connections", []):
        e = as_event(c)
        e["app_info"] = metadata(row) or e["app_info"]
        events.append(e)
    if events:
        return events
    hist = outbound.read_history() if history is None else history
    for h in reversed(hist):
        key = h.get("app_id") or "app:" + str(h.get("program", ""))
        if key == row.get("id"):
            e = dict(h)
            e["app_info"] = metadata(row) or h.get("app_info") or {}
            events.append(e)
        if len(events) >= 3:
            break
    return events


# ------------------------------------------------------------------ notification actions
def control_message(st):
    if st.get("installed"):
        return ("Outbound Control is not running, so nothing is being blocked and nothing was changed.\n\n"
                "Open Linux Guard, go to Outbound Watch and check Outbound Control. "
                "You can turn it off with 'linux-guard outbound control off' and then turn it on again with "
                "'linux-guard outbound control on'. Enter your root password to turn on Outbound Control.")
    return ("Outbound Control needs turning on first. Nothing was blocked and nothing was changed.\n\n"
            "Open Linux Guard, go to Outbound Watch and press 'Turn on Outbound Control...', or run "
            "'linux-guard outbound control on'. Enter your root password to turn on Outbound Control.")


def perform(action, e, unlock=None, confirm=None):
    """Carry out a notification choice through the normal mode-setting path.
    Returns (ok, message)."""
    from . import outbound_control as control
    mode = {"grant": "granted", "block": "blocked", "watch": "watch"}.get(action)
    if not mode:
        return False, "Unknown notification action."
    key = str(e.get("app_id") or ("app:" + str(e.get("program") or "")))
    name = str(e.get("program") or key)
    if key == "app:(unknown program)" or name == "(unknown program)":
        return False, "Linux Guard could not identify this program, so nothing was changed."
    try:
        if mode in ("blocked", "watch") and control.protected(key, name):
            return False, control.PROTECTED_MESSAGE
        if mode == "blocked":
            st = control.status()
            if not st.get("enabled"):
                return False, control_message(st)
        if unlock is not None:
            allowed = unlock()
            if isinstance(allowed, tuple):
                ok, msg = allowed
            else:
                ok, msg = bool(allowed), "Nothing was changed."
            if not ok:
                return False, msg or "Nothing was changed."
        else:
            from . import lock
            if lock.is_set():
                return False, "The master password is needed to change this. Nothing was changed."
        warn = control.warning(key, name)
        confirmed = False
        if mode == "blocked" and warn:
            if not confirm or not confirm(warn):
                return False, warn + "\nNothing was changed."
            confirmed = True
        # Control may have stopped while the user was answering.
        if mode == "blocked":
            st = control.status()
            if not st.get("enabled"):
                return False, control_message(st)
        result = control.set_mode(key, mode, confirmed=confirmed, name=name)
    except (RuntimeError, OSError, ValueError) as ex:
        return False, f"Could not change {name}: {outbound.clean(ex)}"
    words = {
        "granted": "Granted. This program may connect out; only telemetry destinations will notify you.",
        "blocked": "Blocked. Outbound Control will stop this program from connecting out.",
        "watch": "Auto / watch. This program may connect out, and Linux Guard will notify you about new destinations.",
    }
    msg = f"{name}: {words[mode]}"
    if result == "saved":
        msg = (f"{name}: your choice ({outbound.MODE_TEXT[mode]}) was saved. "
               "Outbound Control is off, so the choice is not enforced yet.")
    return True, msg


_notifier = None
_notify_lock = threading.Lock()


def launch(action, e):
    """Open a separate small window, so the background watch keeps checking."""
    try:
        root = str(Path(__file__).resolve().parent.parent)
        env = dict(os.environ)
        paths = [root] + [p for p in sys.path if p and p != root and os.path.isabs(p)]
        env["PYTHONPATH"] = os.pathsep.join(dict.fromkeys(paths))
        code = ("import sys; from linuxguard.outbound_explain import main; "
                "sys.exit(main(sys.argv[1:]))")
        p = subprocess.Popen([sys.executable, "-c", code, action], stdin=subprocess.PIPE,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                             env=env, start_new_session=True)
        try:
            p.stdin.write(json.dumps(e).encode("utf-8"))
        finally:
            p.stdin.close()
        threading.Thread(target=p.wait, daemon=True).start()
    except Exception as ex:
        print(f"Linux Guard could not open the notification window: {ex}", file=sys.stderr)


def notify(title_text, body, urgency, event):
    global _notifier
    from . import outbound_notify
    try:
        with _notify_lock:
            if _notifier is None:
                _notifier = outbound_notify.Notifier(launch)
            _notifier.send(title_text, body, urgency, event)
        return True
    except Exception:
        from . import outbound_icons
        icon = outbound_icons.for_event(event)
        from . import outbound_alerts
        return common.notify(title_text, body, urgency=urgency, icon=icon,
                             timeout=outbound_alerts.timeout_ms(urgency))


def _message(text, warning=False):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QMessageBox
    b = QMessageBox()
    b.setWindowTitle("Linux Guard - Outbound Watch")
    b.setIcon(QMessageBox.Warning if warning else QMessageBox.Information)
    b.setTextFormat(Qt.PlainText)
    b.setText(text)
    b.setStandardButtons(QMessageBox.Close)
    b.exec()


def main(argv):
    if len(argv) != 1 or argv[0] not in ("details", "grant", "block", "watch"):
        return 2
    action = argv[0]
    try:
        e = json.loads(sys.stdin.buffer.read(2 * 1024 * 1024).decode("utf-8"))
        if not isinstance(e, dict):
            return 2
    except (ValueError, UnicodeError):
        return 2
    legacy = os.environ.get("LG_TEST_LEGACY_LOCK")
    from . import lock
    if legacy:
        lock.LEGACY_FILE = Path(legacy)
    items = e.get("group_events") if isinstance(e.get("group_events"), list) else [e]
    try:
        from . import qtlibs
        qtlibs.preload_fallback_libs()
        from . import gui
        from PySide6.QtCore import Qt, QTimer
        from PySide6.QtWidgets import QDialog, QDialogButtonBox, QMessageBox, QPlainTextEdit, QVBoxLayout
        gui.setup_qt_env()
        app = gui.make_app()
        gui.apply_palette(app)
    except Exception:
        if action == "details":
            text = "\n".join(explain(items[0], brief=True)) + "\nSee: linux-guard outbound report"
            common.notify("Linux Guard - Outbound Watch", html.escape(text), urgency="normal")
        else:
            # Without a window, fail safely: never change a setting without the usual password checks.
            common.notify("Linux Guard - Outbound Watch",
                          "The window could not open, so nothing was changed. "
                          "Use: linux-guard outbound set PROGRAM granted|blocked|watch", urgency="normal")
        return 1

    if action == "details":
        from . import outbound_alerts
        alert_id = e.get("alert_id")
        if not isinstance(alert_id, str) or outbound_alerts.get(alert_id) is None:
            try:
                saved = outbound_alerts.add("Linux Guard - Outbound Watch",
                                            html.escape("\n".join(explain(items[0], brief=True))),
                                            "normal", items)
                alert_id = saved["id"]
            except OSError:
                alert_id = ""
        return gui.main(alert_id=alert_id or None)

    if isinstance(e.get("group_events"), list):
        _message("This notification covers several connections. Open Details or use Linux Guard's "
                 "Outbound Watch tab to choose a program.", True)
        return 1

    def unlock():
        def ask(prompt):
            dlg = gui.PasswordDialog(None, "Master password", prompt)
            return dlg.password() if dlg.exec() == QDialog.Accepted else None
        return lock.require("outbound-control-set", ask)

    def confirm(warn):
        b = QMessageBox()
        chat = "including your chat with Ada" in warn
        b.setWindowTitle("Block this program?" if chat else "Block this system program?")
        b.setIcon(QMessageBox.Warning)
        b.setTextFormat(Qt.PlainText)
        b.setText(warn if chat else warn + chr(10) + chr(10) + "Block it anyway?")
        b.setStandardButtons(QMessageBox.Yes | QMessageBox.No)
        b.setDefaultButton(QMessageBox.No)
        return b.exec() == QMessageBox.Yes

    ok, msg = perform(action, e, unlock=unlock, confirm=confirm)
    if ok:
        common.notify("Linux Guard - Outbound Control", html.escape(msg), urgency="normal")
    else:
        _message(msg, True)
    return 0 if ok else 1
