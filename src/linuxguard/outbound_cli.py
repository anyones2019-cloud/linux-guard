# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Command line for Outbound Watch and Outbound Control."""
import json, os, subprocess, sys

from . import outbound, outbound_apps, outbound_control as control

ACTIONS = ["list", "watch", "report", "on", "off", "status", "games", "programs", "add-game", "remove-game",
           "set", "allow", "lists", "lookup", "control"]


def add_parser(sub):
    p = sub.add_parser("outbound", help="show outgoing connections of all programs, games, and control which may connect")
    p.add_argument("action", nargs="?", default="list", choices=ACTIONS)
    p.add_argument("args", nargs="*", help="depends on the action; see docs/OUTBOUND-WATCH.md")
    p.add_argument("--no-dns", action="store_true", help="don't look up names; show numeric addresses")
    p.add_argument("--include-local", action="store_true",
                   help="also show connections within this computer (127.0.0.1, ::1)")
    p.add_argument("--json", action="store_true", help="print machine-readable output")
    p.add_argument("--recent", action="store_true", help="report: show the last 50 notifications")
    p.add_argument("--interval", type=float, default=5.0, help="watch: seconds between checks (default 5)")
    p.add_argument("--count", type=int, default=0, help="watch: stop after this many checks")
    p.add_argument("--category", help="filter by category, for example games, browsers, containers")
    p.add_argument("--search", help="show only programs whose name or description contains this text")
    p.add_argument("--name", help="add-game: friendly name for the game")
    p.add_argument("--yes", action="store_true", help="confirm blocking a web browser, assistant app, system update or core service")
    return p


def category_filter(text):
    if not text:
        return lambda _c: True
    t = text.lower().strip()
    cats = [c for c in outbound_apps.CATEGORIES if t == c.lower()]
    if not cats:
        cats = [c for c in outbound_apps.CATEGORIES if t in c.lower()]
    if not cats:
        raise RuntimeError(f"unknown category '{text}'. Categories: " + ", ".join(outbound_apps.CATEGORIES))
    return lambda c: c in cats


def matches_search(info, text):
    if not text:
        return True
    blob = " ".join(str(info.get(k, "")) for k in ("id", "name", "description", "category", "detail")).lower()
    return text.lower() in blob


def _need(args, n, usage):
    if len(args) != n:
        raise RuntimeError("use: linux-guard outbound " + usage)


def hierarchy(rows, ident, parent, is_parent, is_child):
    """Return (row, nested) pairs, placing each child directly after its parent."""
    by_id = {ident(r): r for r in rows}
    children, roots = {}, []
    for r in rows:
        p = by_id.get(parent(r))
        if p is not None and p is not r and is_parent(p) and is_child(r):
            children.setdefault(ident(p), []).append(r)
        else:
            roots.append(r)
    out = []
    for r in roots:
        out.append((r, False))
        out.extend((c, True) for c in children.get(ident(r), []))
    return out


def games_lines(rows, cat):
    from .outbound_games import labels, game_description
    lines = ["Outbound Watch - games, launchers and VR"]
    if not rows:
        lines.append("No games found. Add one with:  linux-guard outbound add-game /path/to/game")
    ordered = hierarchy(
        rows, lambda r: r["game"]["id"], lambda r: r["game"].get("launcher", ""),
        lambda r: r["game"].get("kind") in ("launcher", "vr"),
        lambda r: r["game"].get("kind") in ("game", "vr-tool") or
        (r["game"].get("kind") == "vr" and str(r["game"].get("launcher", "")).startswith("launcher:")))
    # Put launchers that have games first, keeping the remaining order stable.
    blocks, current = [], []
    for item in ordered:
        if not item[1] and current:
            blocks.append(current)
            current = []
        current.append(item)
    if current:
        blocks.append(current)
    companions = [b for b in blocks if b[0][0]["game"].get("kind") in ("companion", "tool")]
    blocks = [b for b in blocks if b[0][0]["game"].get("kind") not in ("companion", "tool")]
    blocks.sort(key=lambda b: 0 if b[0][0]["game"].get("kind") == "launcher" and len(b) > 1 else 1)

    from . import outbound_modes
    modes = outbound_modes.Context()

    def emit(r, nested):
        g = r["game"]
        ind = "    " if nested else ""
        kind = g.get("kind")
        tags = list(labels(g))
        tag = {"launcher": "Game launcher", "vr-tool": "VR tools", "companion": "Game companion",
               "tool": "Steam compatibility tool"}.get(kind)
        if tag:
            tags.insert(0, tag)
        lines.extend(["", f"{ind}{g['name']}  [{', '.join(tags)}]  - {modes.describe(outbound_modes.for_game(r))['label']}  (id: {g['id']})"])
        if kind in ("companion", "tool"):
            lines.append(ind + "  " + game_description(g))
            if g.get("companion_for") == "rsi:starcitizen":
                lines.append(ind + "  For: Star Citizen")
        if r["launcher"]:
            lines.append(ind + ("  Used with: " if kind == "vr-tool" else "  Launcher: ") + r["launcher"])
        if g.get("started_by"):
            other = cat.games.get(g["started_by"])
            if other:
                lines.append(ind + f"  Started by: {other['name']}")
        cs = r["connections"]
        if not cs:
            lines.append(ind + "  No outgoing connections right now.")
        for c in cs:
            lines.append(ind + outbound.conn_line(c))

    for block in blocks:
        for r, nested in block:
            emit(r, nested)
    if companions:
        lines += ["", "== Game companions & tools =="]
        for block in companions:
            for r, nested in block:
                emit(r, True)
    lines += ["", f"Result: {len(rows)} game(s), launcher(s), companion(s) and VR tool(s)."]
    return lines


def programs_lines(rows):
    from . import outbound_modes
    modes = outbound_modes.Context()
    lines = ["Outbound Watch - all programs"]
    ordered = hierarchy(
        rows, lambda r: r["id"], lambda r: r.get("launcher", ""),
        lambda r: r.get("category") == outbound_apps.LAUNCHERS or r.get("kind") == "vr",
        lambda r: r.get("category") in (outbound_apps.GAMES, outbound_apps.VR_TOOLS))
    # Keep category sections together: move nested entries into the parent's section only once.
    current = None

    def emit(r, nested):
        ind = "    " if nested else ""
        badge = "  [NEW / never seen before]" if r.get("never_seen") else ""
        mode_text = modes.describe(r)["label"]
        lines.append(f"{ind}{r['name']}  - {mode_text}  (id: {r['id']}){badge}")
        lines.append(f"{ind}  {r['description']}")
        for c in r["connections"]:
            lines.append(ind + outbound.conn_line(c))
        if not r["connections"]:
            lines.append(ind + "  No outgoing connections right now.")

    for r, nested in ordered:
        if not nested and r["category"] != current:
            current = r["category"]
            lines += ["", f"== {current} =="]
        emit(r, nested)
    lines += ["", f"Result: {len(rows)} program(s)."]
    return lines


def _sync(say):
    if control.installed() and control.status().get("enabled"):
        ok, err = control.apply_saved()
        if not ok:
            say(f"Could not update the running Outbound Control helper: {err}")


def report_lookup_wait(timeout=3.0):
    """Fill in a few missing owner details for the report, waiting only briefly."""
    import time
    from . import outbound_explain as ex
    hist = outbound.read_history()
    cache = ex.read_cache()
    ips = []
    for e in reversed(hist):
        if ex.needs_lookup(e) and len(ips) < 20:
            ip = e.get("remote_ip")
            if ip and ip not in ips:
                ips.append(ip)
    ex.request_lookups(ips)
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        cache = ex.read_cache()
        if not any(ex._active_pending(cache.get(str(ex._address(ip)))) for ip in ips):
            break
        time.sleep(0.1)


def run(a, say=print):
    from . import cli
    act, args = a.action, list(a.args)
    cf = category_filter(a.category)

    def dump(obj):
        say(json.dumps(obj, indent=2, ensure_ascii=False))

    if act == "list":
        _need(args, 0, "list")
        conns, warnings = outbound.snapshot(a.include_local, not a.no_dns)
        if a.category and cf(outbound_apps.LAUNCHERS):
            parents = {c.app_id for c in conns if cf(c.friendly.get("category"))}
            conns = [c for c in conns if (cf(c.friendly.get("category")) or
                     (c.friendly.get("category") == outbound_apps.GAMES and
                      c.friendly.get("launcher") in parents)) and
                     matches_search(c.friendly, a.search)]
        else:
            conns = [c for c in conns if cf(c.friendly.get("category")) and matches_search(c.friendly, a.search)]
        if a.json:
            dump(outbound.as_dicts(conns))
        else:
            for ln in outbound.list_lines(conns, warnings):
                say(ln)
        return 0
    if act == "watch":
        _need(args, 0, "watch [--interval 5] [--count N]")
        if not (1 <= a.interval <= 3600) or a.count < 0:
            raise RuntimeError("use an interval from 1 to 3600 seconds and a count of 0 or more")
        return outbound.run_watch(say, a.interval, a.count, a.include_local, not a.no_dns)
    if getattr(a, "recent", False):
        if act != "report":
            raise RuntimeError("--recent is used with: linux-guard outbound report --recent")
        from . import outbound_alerts
        _need(args, 0, "report --recent")
        alerts = outbound_alerts.recent()
        if a.json:
            dump(alerts)
        else:
            for line in outbound_alerts.lines(alerts):
                say(line)
        return 0
    if act == "report":
        _need(args, 0, "report")
        if a.json:
            dump(outbound.read_history())
            return 0
        if not a.no_dns:
            report_lookup_wait()
        for ln in outbound.report_lines():
            say(ln)
        return 0
    if act in ("games", "programs"):
        _need(args, 0, act)
        cat = outbound.get_catalog(refresh=True)
        conns, warnings = outbound.snapshot(a.include_local, not a.no_dns, catalog=cat)
        rows = outbound.all_programs(conns, cat)
        meta = {r["id"]: r for r in rows}
        if act == "games":
            gr = [r for r in outbound.game_rows(conns, cat)
                  if (not a.category or cf(meta.get(r["game"]["id"], {}).get("category")))
                  and matches_search(meta.get(r["game"]["id"], {}), a.search)]
            if a.json:
                dump([{"id": r["game"]["id"], "name": r["game"]["name"], "source": r["game"]["source"],
                       "store": r["game"]["store"], "kind": r["game"]["kind"], "vr": r["game"]["vr"],
                       "launcher": r["launcher"], "mode": r["mode"],
                       "connections": outbound.as_dicts(r["connections"])} for r in gr])
            else:
                for ln in games_lines(gr, cat):
                    say(ln)
        else:
            rows = [r for r in rows if cf(r["category"]) and matches_search(r, a.search)]
            if a.json:
                dump([dict(r, connections=outbound.as_dicts(r["connections"])) for r in rows])
            else:
                for ln in programs_lines(rows):
                    say(ln)
        if not a.json:
            for w in warnings:
                say(w)
            if os.geteuid() != 0:
                say("Without administrator rights you see only your own programs' connections.")
        return 0
    if act == "lookup":
        _need(args, 1, "lookup ADDRESS")
        from . import outbound_lookup
        r = outbound_lookup.lookup(args[0])
        from . import outbound_explain
        outbound_explain.remember(r)
        if a.json:
            dump(r)
        else:
            for ln in outbound_lookup.lines(r):
                say(ln)
        return 0
    if act == "lists":
        _need(args, 0, "lists")
        allow, tele, warnings = outbound.load_lists()
        say(f"Allow-list ({outbound.allow_file()})" +
            ("" if outbound.allow_file().exists() else " - built-in list; the file is created when watching starts"))
        for p, d in allow:
            say(f"  {p}  ->  {d}")
        say(f"Known telemetry ({outbound.telemetry_file()})")
        for h, why in tele:
            say(f"  {h}  - {why}")
        for w in warnings:
            say(w)
        return 0
    if act == "status":
        _need(args, 0, "status")
        state, detail = outbound.service_status()
        say(f"Outbound Watch background service: {state} ({detail})")
        say(f"Log: {outbound.log_file()}")
        for ln in control.status_lines():
            say(ln)
        return 0

    # ---- actions that change something
    if act == "add-game":
        _need(args, 1, "add-game /path/to/program [--name NAME]")
        if control.installed() and control.status().get("enabled") and not cli.unlock("settings"):
            return 1
        g = outbound.add_manual(args[0], a.name)
        say(f"Added {g['name']} (id: {g['id']}).")
        _sync(say)
        return 0
    if act == "remove-game":
        _need(args, 1, "remove-game ID")
        if control.installed() and control.status().get("enabled") and not cli.unlock("settings"):
            return 1
        outbound.remove_manual(args[0])
        say("Removed the game you added. Its saved connection setting is kept.")
        _sync(say)
        return 0
    if act == "allow":
        _need(args, 2, "allow PROGRAM DESTINATION")
        added = outbound.add_allow(args[0], args[1])
        say(("Added to the allow-list: " if added else "Already on the allow-list: ") + f"{args[0]} -> {args[1]}")
        say("This only stops notifications. To change blocking, use: linux-guard outbound set PROGRAM MODE")
        return 0
    if act == "on":
        _need(args, 0, "on")
        ok, msg = outbound.service_on()
        say("Outbound Watch is ON. You get a notification when a program connects to a new destination."
            if ok else f"Outbound Watch is NOT on: {msg}")
        return 0 if ok else 1
    if act == "off":
        _need(args, 0, "off")
        if not cli.unlock("outbound-watch-off"):
            return 1
        ok, msg = outbound.service_off()
        say("Outbound Watch is OFF. Its recorded history is kept." if ok else f"Could not turn it off: {msg}")
        return 0 if ok else 1
    if act == "set":
        _need(args, 2, "set PROGRAM granted|blocked|watch|default")
        program, mode = args
        mode = {"auto": "watch", "allow": "granted", "block": "blocked",
                "always-ask": "ask"}.get(mode.lower(), mode.lower())
        if mode == "ask":
            raise RuntimeError(control.ASK_MESSAGE)
        key, name = control.resolve_program(program)
        if control.protected(key, name) and mode in ("blocked", "watch"):
            say(control.PROTECTED_MESSAGE)
            return 1
        warn = control.warning(key, name)
        confirmed = a.yes
        chat = mode == "blocked" and warn == control.chat_warning(key, name) and bool(warn)
        if chat and not confirmed:
            if not sys.stdin.isatty():
                say(warn)
                say("Nothing was changed. To block it anyway, add --yes.")
                return 1
            try:
                confirmed = input(warn + " [y/N]: ").strip().lower() in ("y", "yes")
            except (EOFError, KeyboardInterrupt):
                confirmed = False
            if not confirmed:
                say("Nothing was changed.")
                return 1
        if not cli.unlock("outbound-control-set"):
            return 1
        if mode == "blocked" and warn and not confirmed and sys.stdin.isatty():
            say(warn)
            confirmed = input("Block it anyway? [y/N]: ").strip().lower() in ("y", "yes")
            if not confirmed:
                say("Nothing was changed.")
                return 1
        try:
            result = control.set_mode(key, mode, confirmed=confirmed, name=name)
        except RuntimeError as e:
            if warn and str(e) == warn:
                say(warn)
                say("Nothing was changed. To block it anyway, add --yes.")
                return 1
            raise
        current = control.mode_for(control.load_policy(), key, name)
        from . import outbound_modes
        say(f"{name}: " + outbound_modes.Context().describe(
            {"id": key, "name": name, "mode": current})["label"] + ".")
        if result == "saved":
            say("Saved. Outbound Control is off, so this is not enforced yet. Turn it on with: "
                "linux-guard outbound control on")
        return 0
    if act == "control":
        sub = args[0] if args else "status"
        if len(args) > 1 or sub not in ("on", "off", "status", "rules"):
            raise RuntimeError("use: linux-guard outbound control on|off|status|rules")
        if sub == "rules":
            if os.geteuid() != 0:
                print("Enter your root password to view Linux Guard's outbound firewall rules. "
                      "This only reads the rules.", file=sys.stderr, flush=True)
            try:
                rc, out = control.show_rules()
            except (OSError, subprocess.SubprocessError) as e:
                raise RuntimeError(str(e))
            if a.json and rc == 0:
                dump({"table": "inet " + control.TABLE, "rules": out.strip()})
            elif out:
                say(out.rstrip())
            if rc:
                say("Could not read the Outbound Control firewall rules.")
            return 0 if rc == 0 else 1
        if sub == "on" or sub == "off":
            if not cli.unlock("outbound-control-" + sub):
                return 1
            if sub == "on":
                say("Turning on Outbound Control asks for your administrator password once.")
                ok, msg = control.enable()
            else:
                ok, msg = control.disable()
            if ok:
                say("Outbound Control is ON." if sub == "on" else
                    "Outbound Control is OFF. Its helper and firewall rules were removed; your saved choices are kept.")
                return 0
            say(f"Could not turn Outbound Control {sub}: {msg}")
            if sub == "off":
                say("You can remove it by hand with:")
                for c in control.manual_disable_commands():
                    say("  " + c)
            return 1
        if sub == "status":
            for ln in control.status_lines():
                say(ln)
            return 0
        raise RuntimeError("use: linux-guard outbound control on|off|status")
    raise RuntimeError(f"unknown action: {act}")
