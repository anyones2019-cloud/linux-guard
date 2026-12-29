# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Plain-English names and explanations for a program's outbound mode."""
NAMES = {"ask": "Always ask (coming soon)", "granted": "Granted", "blocked": "Blocked",
         "watch": "Auto / watch"}


class Context:
    """Read the saved choices and control status once for a list, and only when needed."""
    def __init__(self, control_status=None, policy=None):
        from . import outbound_control as control
        self.status = control_status
        if policy is None:
            try:
                policy = control.load_policy()
            except RuntimeError:
                policy = {"programs": {}}
        self.policy = policy

    def state(self):
        if self.status is None:
            from . import outbound_control as control
            try:
                self.status = control.status() if control.SOCK.exists() or control.installed() else {
                    "installed": False, "enabled": False}
            except (OSError, RuntimeError, ValueError):
                self.status = {"installed": True, "enabled": False}
        return self.status or {}

    def describe(self, row):
        from . import outbound_apps as A, outbound_grouping as og
        key = str(row.get("id") or row.get("app_id") or "")
        name = str(row.get("name") or row.get("program") or "")
        mode = row.get("mode") or A.default_mode(key)
        if A.own_program(key):
            mode = "granted"
        if mode not in NAMES:
            return {"mode": mode, "label": f"Unknown mode ({mode})",
                    "detail": "Mode: unknown — Linux Guard could not tell which setting this program uses."}

        progs = self.policy.get("programs", {})
        process = str(row.get("process") or "")
        chosen = any(k and k in progs for k in (key, name, process))
        browser = og.is_browser(row)
        notes = []
        if A.own_program(key):
            notes.append("Linux Guard itself, can't be blocked")
            meaning = ("allowed online so Linux Guard can update itself and check addresses, "
                       "and this can't be blocked")
        elif mode == "watch":
            if browser:
                notes.append("quiet: browser")
                meaning = ("allowed online; new destinations are logged; as a browser you're only alerted "
                           "about known tracking servers")
            elif not chosen:
                notes.append("default")
                meaning = ("allowed online by default; new destinations are logged and you're alerted "
                           "about them")
            else:
                meaning = "allowed online; new destinations are logged and you're alerted about them"
        elif mode == "granted":
            if key.startswith("update:"):
                notes.append("system updater")
                meaning = ("allowed online because this program installs Linux, firmware or app updates; "
                           "only known tracking servers raise alerts")
            elif key.startswith("core:"):
                notes.append("core service")
                meaning = ("allowed online because this core service provides networking, website-name lookups "
                           "or the correct time; only known tracking servers raise alerts")
            elif not chosen:
                notes.append("default")
                meaning = "allowed online by default; connections are logged and only known tracking servers raise alerts"
            else:
                meaning = "allowed online; connections are logged and only known tracking servers raise alerts"
        elif mode == "blocked":
            st = self.state()
            if st.get("enabled"):
                notes.append("enforced")
                meaning = "outgoing connections are refused immediately while Outbound Control is on"
            elif st.get("installed"):
                notes.append("not enforced — Outbound Control is not running")
                meaning = ("the block is saved but not enforced because Outbound Control is not running, "
                           "so this program can still connect online")
            else:
                notes.append("not enforced — Outbound Control is off")
                meaning = ("the block is saved but not enforced because Outbound Control is off, "
                           "so this program can still connect online")
        elif mode == "ask":
            meaning = "asking before each connection is not available yet"

        label = NAMES[mode]
        if notes:
            label += " (" + "; ".join(notes) + ")"
        if chosen and mode in ("watch", "granted") and not A.own_program(key) and (
                key.startswith(("update:", "core:")) or browser):
            meaning += "; you chose this mode yourself"
        elif not chosen and mode == "watch" and browser:
            meaning += "; this is the default for browsers"
        return {"mode": mode, "label": label, "detail": f"Mode: {label} — {meaning}."}


def for_connection(c):
    return dict(c.friendly or {}, id=c.app_id, name=c.program, process=c.process,
                flatpak=c.flatpak, mode=c.mode)


def for_game(r):
    g = r["game"]
    return {"id": g["id"], "name": g["name"], "mode": r["mode"], "kind": g.get("kind", "")}


def for_event(e):
    from . import outbound_control as control
    info = e.get("app_info") if isinstance(e.get("app_info"), dict) else {}
    key = str(e.get("app_id") or "")
    row = dict(info, id=key, name=str(e.get("program") or ""), mode=e.get("mode") or "watch")
    if e.get("flatpak"):
        row["flatpak"] = e["flatpak"]
    ctx = Context()
    if key:
        row["mode"] = control.mode_for(ctx.policy, key, row["name"])
    return ctx.describe(row)
