# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Outbound Control: saved per-program choices and communication with the optional root helper."""
import base64, hashlib, json, os, pwd, shlex, shutil, socket, time
from pathlib import Path

from . import common

UNIT = "linux-guard-outbound-control.service"
INSTALL = Path("/usr/local/libexec/linux-guard-outbound")
STATE = Path("/var/lib/linux-guard-outbound")
SOCK = Path("/run/linux-guard-outbound/control.sock")
UNIT_FILE = Path("/etc/systemd/system") / UNIT
TABLE = "linux_guard_outbound"
ASK_MESSAGE = ("Always ask is not available in this version, so nothing was changed. "
               "Choose granted, blocked or watch. For interactive Allow / Block questions, use OpenSnitch "
               "(https://github.com/evilsocket/opensnitch).")


def policy_file():
    return common.CONF_DIR / "outbound-policy.json"


def load_policy():
    try:
        data = json.loads(policy_file().read_text())
    except FileNotFoundError:
        return {"default": "watch", "programs": {}}
    except (OSError, ValueError) as e:
        raise RuntimeError(f"cannot read {policy_file()}: {e}")
    if not isinstance(data, dict) or not isinstance(data.get("programs"), dict):
        raise RuntimeError(f"{policy_file()} is damaged; fix or remove that file")
    programs = {k: v for k, v in data["programs"].items()
                if isinstance(k, str) and v in ("granted", "blocked", "watch")}
    if any(k.startswith("desktop:") for k in programs):
        from . import outbound
        aliases = outbound.saved_aliases()
        for old in list(programs):
            if old not in aliases:
                continue
            new = aliases[old]
            seen = {old}
            while new in aliases and new not in seen:
                seen.add(new)
                new = aliases[new]
            if new == old:
                continue
            mode = programs.pop(old)
            # A direct rename keeps its setting. When a duplicate shortcut is merged, preserve a block;
            # do not extend a shortcut's permission to a whole launcher.
            from .outbound_games import desktop_id
            renamed = old.startswith("desktop:") and new == desktop_id(old.split(":", 1)[1])
            if mode == "blocked" or (renamed and new not in programs):
                programs[new] = mode
    if programs:
        from . import outbound_apps
        for k in list(programs):
            if outbound_apps.own_program(k):
                programs[k] = "granted"
    return {"default": "watch", "programs": programs}


PROTECTED_MESSAGE = ("Linux Guard, its updates and ClamAV signature updates are always allowed. "
                     "They cannot be blocked.")

def protected(key, name=""):
    from . import outbound_apps
    return outbound_apps.own_program(key) or (
        str(name).strip().lower() in ("linux guard", "linux-guard", "freshclam", "clamav signature updates"))


def assistant_app(key="", name=""):
    import re
    values = [str(key or ""), str(name or "")]
    for v in values:
        s = v.lower().strip()
        if ":" in s:
            s = s.split(":", 1)[1]
        s = s.rsplit("/", 1)[-1]
        if re.fullmatch(r"(?:cursor|cursor-appimagelauncher|cursor-nightly|cursor-bin|"
                        r"co\.anysphere\.cursor|anysphere\.cursor|"
                        r"grok(?:[ _-]?bot|[ _-]?build|[ _-]?desktop)?|"
                        r"(?:ai|com|org)\.(?:x|xai|grok)\.grok(?:[._-]?bot)?|"
                        r"grok[-_ ]?bot.*)", s):
            return True
        if re.search(r"^(?:grok|cursor)[-_ ].*\.appimage$", s):
            return True
    return False


def chat_warning(key, name=""):
    from . import outbound_grouping
    display = str(name or key)
    is_browser = outbound_grouping.is_browser({"id": key, "name": display})
    if not is_browser:
        # A browser started in another packaging format keeps its friendly name here.
        n = display.lower().strip()
        if n in outbound_grouping.BROWSER_NAMES and str(key).split(":", 1)[0] in (
                "app", "flatpak", "snap", "appimage", "desktop"):
            is_browser = True
    if str(key).startswith(("flatpak:", "snap:", "appimage:")) and not is_browser:
        try:
            from . import outbound
            saved = outbound.load_inventory().get(key)
            if isinstance(saved, dict):
                is_browser = outbound_grouping.is_browser(dict(saved, id=key))
        except (OSError, ValueError):
            pass
    if is_browser or assistant_app(key, display):
        if display == key and ":" in str(key):
            known = {
                "flatpak:com.brave.Browser": "Brave",
                "flatpak:org.mozilla.firefox": "Firefox",
            }
            from . import outbound_apps
            rest = str(key).split(":", 1)[1]
            if key in known:
                display = known[key]
            elif rest in outbound_apps.FLATPAK_DESC:
                display = outbound_apps.FLATPAK_DESC[rest][0]
            elif rest.lower() in outbound_apps.BROWSERS_KNOWN:
                display = outbound_apps.BROWSERS_KNOWN[rest.lower()][0]
            else:
                display = rest
        return (f"Blocking {display} will also cut off web apps you're using in it — "
                "including your chat with Ada. Block anyway?")
    return ""


def mode_for(policy, key, name="", process=""):
    from .outbound_apps import default_mode, own_program
    if own_program(key):
        return "granted"
    progs = policy.get("programs", {})
    for k in (key, name, process):
        if k and k in progs:
            return progs[k]
    return default_mode(key, name, process)


def installed():
    return UNIT_FILE.exists() or INSTALL.exists() or STATE.exists()


def request(req, timeout=5.0, sock=None):
    if req.get("op") in ("apply", "disable"):
        from . import lock
        pw = lock.session_password()
        if pw is not None:
            req = dict(req, master_password=pw)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(str(sock or SOCK))
        s.sendall((json.dumps(req) + "\n").encode())
        buf = bytearray()
        while b"\n" not in buf:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        if not buf:
            raise OSError("the Outbound Control helper closed the connection")
        return json.loads(bytes(buf).split(b"\n", 1)[0].decode())
    finally:
        s.close()


def status():
    try:
        r = request({"op": "status"}, timeout=2)
        if r.get("ok"):
            r["installed"] = True
            return r
        return {"ok": False, "installed": installed(), "enabled": False,
                "error": r.get("error", "unknown error")}
    except (OSError, ValueError) as e:
        if installed():
            return {"ok": False, "installed": True, "enabled": False,
                    "error": f"the helper is installed but not running ({e}); traffic is not blocked by it"}
        return {"ok": False, "installed": False, "enabled": False}


def status_lines(st=None):
    st = st or status()
    if st.get("enabled"):
        n = sum(v == "blocked" for v in st.get("policy", {}).get("programs", {}).values())
        return [f"Outbound Control: ON ({n} program(s) set to Blocked, "
                f"{len(st.get('blocked_processes', []))} running process(es) currently blocked).",
                "If the helper stops, its rules disappear and traffic flows normally."]
    if st.get("installed"):
        return ["Outbound Control: NOT RUNNING - " + st.get("error", ""),
                "Turn it off completely with: linux-guard outbound control off"]
    return ["Outbound Control: OFF. Programs can connect out; your saved choices are not enforced."]


def _catalog_data(refresh=True):
    from . import outbound
    cat = outbound.get_catalog(refresh=refresh)
    outbound.collect(catalog=cat)          # include running games the installed-games scan missed
    return [dict(g) for g in list(cat.games.values())]


def _nft_shell(op):
    from . import outbound_helper
    return " ".join(shlex.quote(x) for x in outbound_helper.nft_lib_args(op))


def rules_script():
    return _nft_shell("list") + chr(10)


def show_rules(gui=False):
    from . import firewall, outbound_helper
    if os.geteuid() == 0:
        r = outbound_helper.run_nft_lib("list")
        return r.returncode, (r.stdout if r.returncode == 0 else (r.stderr or r.stdout))
    return firewall.run_as_root(rules_script(), gui=gui,
                                prompt="Enter your root password to view Linux Guard's outbound firewall rules")


def manual_disable_commands():
    from . import outbound_helper
    delete = f"sudo nft delete table inet {TABLE}"
    if not outbound_helper.nft_bin():
        code = ('import nftables; rc, out, err = nftables.Nftables().cmd("delete table inet ' + TABLE +
                '"); print(err, end=""); raise SystemExit(0 if rc == 0 else 1)')
        delete = "sudo /usr/bin/python3 -I -c " + shlex.quote(code)
    return [f"sudo systemctl disable --now {UNIT}",
            delete,
            f"sudo rm -f {UNIT_FILE}",
            f"sudo rm -rf {INSTALL} {STATE}",
            "sudo systemctl daemon-reload"]


def unit_text(uid, home, nft="/usr/sbin/nft"):
    h = str(home).replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$")
    stop = f"{nft} delete table inet {TABLE}"
    if not nft:
        # Self-contained cleanup: also works after the helper has removed its own files.
        from . import outbound_helper
        encoded = base64.b64encode(outbound_helper.NFT_ROOT_CODE.encode()).decode()
        q = chr(34)
        stop = ("/usr/bin/python3 -I -c " + q +
                f"import base64,sys; sys.argv=['linux-guard','delete']; exec(base64.b64decode('{encoded}'))" + q)
    return f"""[Unit]
Description=Linux Guard - outbound control for programs you chose to block
After=network-pre.target

[Service]
Type=simple
ExecStart=/usr/bin/python3 -I {INSTALL}/outbound_helper.py --uid {int(uid)} --home "{h}"
ExecStopPost=-{stop}
Restart=no
TimeoutStopSec=5
UMask=0077
RuntimeDirectory=linux-guard-outbound
RuntimeDirectoryMode=0755

[Install]
WantedBy=multi-user.target
"""


def install_script(policy, catalog, uid=None, home=None):
    from . import outbound_helper
    uid = os.getuid() if uid is None else int(uid)
    home = str(home or pwd.getpwuid(uid).pw_dir)
    nft = outbound_helper.nft_bin()
    here = Path(__file__).resolve().parent
    files = {
        str(INSTALL / "outbound_games.py"): (here / "outbound_games.py").read_bytes(),
        str(INSTALL / "outbound_apps.py"): (here / "outbound_apps.py").read_bytes(),
        str(INSTALL / "outbound_helper.py"): (here / "outbound_helper.py").read_bytes(),
        str(INSTALL / "outbound_names.py"): (here / "outbound_names.py").read_bytes(),
        str(UNIT_FILE): unit_text(uid, home, nft).encode(),
        str(STATE / "state.json"): json.dumps({"policy": policy, "catalog": catalog}).encode(),
        str(STATE / "owner.json"): json.dumps({"uid": uid}).encode(),
    }
    q = shlex.quote
    n = q(nft) if nft else ""
    owner = q(str(STATE / "owner.json"))
    L = ["#!/bin/bash", "# Linux Guard Outbound Control - install the helper", "set -u",
         "fail() { echo \"$*\"; exit 1; }",
         "[ -x /usr/bin/python3 ] || fail 'The system Python 3 (/usr/bin/python3) was not found; nothing was installed.'",
         (f"[ -x {n} ] || fail 'nftables (nft) was not found. Outbound Control needs nft; nothing was installed.'"
          if nft else
          f"{_nft_shell('probe')} || fail 'Neither nft nor the system Python nftables bindings were found; nothing was installed.'"),
         f"if [ -f {owner} ]; then",
         f"  /usr/bin/python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get(\"uid\") == {uid} else 1)' "
         f"{owner} || fail 'Outbound Control is already installed for another user.'",
         "fi",
         f"if [ -e {q(str(UNIT_FILE))} ]; then systemctl stop {UNIT} || true; fi",
         f"mkdir -p {q(str(INSTALL))} {q(str(STATE))} || fail 'Could not create the helper folders.'",
         f"chown root:root {q(str(INSTALL))} {q(str(STATE))}",
         f"chmod 755 {q(str(INSTALL))}",
         f"chmod 700 {q(str(STATE))}"]
    for path, data in files.items():
        mode = "600" if path.startswith(str(STATE) + "/") else "644"
        enc = base64.b64encode(data).decode("ascii")
        tmp = q(path + ".new")
        L += [f"printf '%s' '{enc}' | base64 -d > {tmp} || fail 'Could not write helper file.'",
              f"chown root:root {tmp}",
              f"chmod {mode} {tmp}",
              f"mv -f {tmp} {q(path)}"]
    L += [f"if command -v restorecon >/dev/null 2>&1; then restorecon -RF {q(str(INSTALL))} {q(str(STATE))} "
          f"{q(str(UNIT_FILE))} || true; fi",
          "systemctl daemon-reload || fail 'systemctl daemon-reload failed.'",
          f"if ! systemctl enable --now {UNIT}; then",
          f"  systemctl disable --now {UNIT} >/dev/null 2>&1 || true",
          (f"  {n} delete table inet {TABLE} >/dev/null 2>&1 || true" if nft else
           f"  {_nft_shell('delete')} || true"),
          f"  rm -rf {q(str(INSTALL))} {q(str(STATE))}",
          f"  rm -f {q(str(UNIT_FILE))}",
          "  systemctl daemon-reload",
          "  fail 'The helper could not start; it was removed and traffic is not blocked.'",
          "fi",
          "exit 0"]
    return "\n".join(L) + "\n"


def remove_script():
    from . import outbound_helper
    q = shlex.quote
    nft = outbound_helper.nft_bin()
    n = q(nft or "/usr/sbin/nft")
    return "\n".join([
        "#!/bin/bash", "# Linux Guard Outbound Control - remove the helper and its rules", "set -u", "ERR=0",
        f"systemctl disable --now {UNIT} >/dev/null 2>&1 || true",
        *((f"if {n} delete table inet {TABLE} 2>/dev/null; then :; fi",
            f"if command -v {n} >/dev/null 2>&1 && {n} list table inet {TABLE} >/dev/null 2>&1; then ERR=1; fi")
           if nft else (f"{_nft_shell('delete')} || ERR=1",)),
        f"rm -f {q(str(UNIT_FILE))} || ERR=1",
        f"rm -rf {q(str(INSTALL))} {q(str(STATE))} || ERR=1",
        "systemctl daemon-reload || ERR=1",
        "exit $ERR", ""])


def enable(gui=False):
    from . import firewall, outbound_helper
    if os.geteuid() == 0:
        raise RuntimeError("turn Outbound Control on as your normal user, without sudo; Linux Guard asks for the password itself")
    if not outbound_helper.nft_available():
        raise RuntimeError("Neither the nft command nor the system Python's nftables bindings were found. "
                           "Outbound monitoring still works without them.")
    if not shutil.which("systemctl"):
        raise RuntimeError("Outbound Control needs systemd.")
    script = install_script(load_policy(), _catalog_data())
    rc, out = firewall.run_as_root(script, gui=gui)
    common.log_action("outbound-control-on", detail="ok" if rc == 0 else f"failed ({rc})")
    if rc != 0:
        return False, (out or "").strip() or f"could not turn Outbound Control off (code {rc})".replace("off", "on")
    for _ in range(20):                # wait until Python has opened the control socket
        if status().get("enabled"):
            return True, ""
        time.sleep(0.2)
    return False, f"The helper was installed but did not answer. Check: systemctl status {UNIT}"


def disable(gui=False):
    """Turn control off and remove the helper, its service and its nftables table."""
    from . import firewall
    if not installed():
        return True, ""
    try:
        r = request({"op": "disable"}, timeout=30)
        if r.get("ok"):
            common.log_action("outbound-control-off")
            return True, ""
        if r.get("locked"):
            return False, r.get("error", "Master password needed to change Outbound Control.")
    except (OSError, ValueError):
        pass
    rc, out = firewall.run_as_root(remove_script(), gui=gui)
    ok = rc == 0 and not installed()
    common.log_action("outbound-control-off", detail="ok" if ok else f"failed ({rc})")
    if ok:
        return True, ""
    return False, (out or "").strip() or f"could not turn Outbound Control off (code {rc})"


def resolve_program(text):
    """Find the stable id for an id, a friendly name or a process name."""
    from . import outbound
    text = text.strip()
    if not text:
        raise RuntimeError("give a program or game name")
    cat = outbound.get_catalog()
    aliases = getattr(cat, "aliases", {}) or {}
    if text in aliases and aliases[text] in cat.games:
        text = aliases[text]
    choices = {g["id"]: [g["name"]] for g in list(cat.games.values())}
    for key, v in outbound.load_inventory().items():
        if isinstance(v, dict) and not (key in aliases and aliases[key] in cat.games):
            choices.setdefault(key, []).append(str(v.get("name", "")))
    for c in outbound.collect(catalog=cat):
        choices.setdefault(c.app_id, []).extend([c.program, c.process])
    if text in choices or text in load_policy()["programs"]:
        return text, (choices.get(text) or [text])[0]
    matches = [k for k, names in choices.items() if any(n and n.lower() == text.lower() for n in names)]
    if len(matches) == 1:
        return matches[0], choices[matches[0]][0]
    if len(matches) > 1:
        raise RuntimeError(f"'{text}' matches more than one program; use one of these ids: " +
                           ", ".join(sorted(matches)))
    if any(not ch.isprintable() for ch in text) or len(text) > 300:
        raise RuntimeError("invalid program name")
    prefixes = ("app:", "update:", "core:", "service:", "flatpak:", "snap:")
    return (text if text.startswith(prefixes) else "app:" + text), text


def warning(key, name):
    if protected(key, name):
        return PROTECTED_MESSAGE
    chat = chat_warning(key, name)
    if chat:
        return chat
    if key.startswith("update:"):
        return (f"WARNING: {name} installs Linux, firmware or app updates. Blocking it can stop security updates. "
                "Leave it Granted unless you are sure.")
    if key.startswith("core:"):
        return f"WARNING: {name} is a core system service. Blocking it can break networking or other basic functions."
    return ""


_last = {"hash": "", "checked": -1000.0}


def _catalog_hash(cat):
    return hashlib.sha256(json.dumps(cat, sort_keys=True).encode()).hexdigest()


def apply_saved(refresh=True):
    if not status().get("enabled"):
        return False, "Outbound Control is not running"
    catalog = _catalog_data(refresh=refresh)
    try:
        r = request({"op": "apply", "policy": load_policy(), "catalog": catalog}, timeout=15)
    except (OSError, ValueError) as e:
        return False, str(e)
    if not r.get("ok"):
        return False, r.get("error", "unknown error")
    _last["hash"] = _catalog_hash(catalog)
    return True, ""


def set_mode(key, mode, confirmed=False, name=""):
    from . import outbound
    from .outbound_helper import validate_policy
    if mode == "ask":
        raise RuntimeError(ASK_MESSAGE)
    if mode not in ("granted", "blocked", "watch", "default"):
        raise RuntimeError("mode must be granted, blocked, watch or default")
    if protected(key, name) and mode in ("blocked", "watch"):
        raise RuntimeError(PROTECTED_MESSAGE)
    w = warning(key, name or key)
    if mode == "blocked" and w and not confirmed:
        raise RuntimeError(w)
    with outbound.locked():
        pol = load_policy()
        before = json.loads(json.dumps(pol))
        if mode == "default":
            pol["programs"].pop(key, None)
        else:
            pol["programs"][key] = mode
        try:
            validate_policy(pol)
        except ValueError as e:
            raise RuntimeError(str(e))
        outbound.private_write(policy_file(), json.dumps(pol, indent=2) + "\n")
    if status().get("enabled"):
        ok, err = apply_saved(refresh=False)
        if not ok:
            with outbound.locked():
                outbound.private_write(policy_file(), json.dumps(before, indent=2) + "\n")
            raise RuntimeError(f"could not apply the change; the previous setting was kept: {err}")
        return "applied"
    return "saved"


def refresh_catalog_if_changed():
    """Background watch: tell a running helper about newly installed or newly seen games."""
    from . import outbound
    if not SOCK.exists():
        return
    now = time.monotonic()
    if now - _last["checked"] < 60:
        return
    _last["checked"] = now
    cat = [dict(g) for g in list(outbound.get_catalog().games.values())]
    h = _catalog_hash(cat)
    if h != _last["hash"]:
        try:
            from . import lock
            if lock.is_set():
                r = request({"op": "catalog", "catalog": cat}, timeout=10)
            else:
                r = request({"op": "apply", "policy": load_policy(), "catalog": cat}, timeout=10)
            if r.get("ok"):
                _last["hash"] = h
        except (OSError, ValueError):
            pass
