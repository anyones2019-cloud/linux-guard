# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Desktop notifications about connections that Outbound Control actually rejected."""
import datetime as dt, fcntl, html, ipaddress, json, os, time

from . import common


def state_file():
    return common.STATE_DIR / "outbound-blocked-notifications.json"


class Notifier:
    def __init__(self, send=None):
        self.send = send

    def poll(self, dns=True):
        from . import outbound_control as control
        events = []
        try:
            if control.SOCK.exists():
                r = control.request({"op": "blocked-events"}, timeout=1)
                if r.get("ok") and isinstance(r.get("events"), list):
                    boot = str(r.get("boot") or "")
                    events = [e for e in r["events"] if isinstance(e, dict)]
                    return self.process(boot, events, dns=dns)
            if not state_file().exists():
                return []
            return self.process("", [], dns=dns, enabled=False)
        except (OSError, ValueError, RuntimeError):
            return []

    def process(self, boot, events, dns=True, enabled=True):
        from . import outbound, outbound_alerts, outbound_control as control
        from . import outbound_explain as ex, outbound_grouping as og
        path = state_file()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        outgoing = []
        fd = os.open(str(path.with_suffix(".lock")), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                state = json.loads(path.read_text())
                if not isinstance(state, dict):
                    raise ValueError()
            except (FileNotFoundError, ValueError):
                state = {}
            before = json.dumps(state, sort_keys=True)
            programs = state.setdefault("programs", {})
            announced = state.setdefault("announced", {})
            if boot and state.get("boot") != boot:
                state["boot"] = boot
                state["seq"] = 0
            fresh = []
            for e in events:
                try:
                    seq = int(e.get("seq", 0))
                except (ValueError, TypeError):
                    continue
                if seq > int(state.get("seq", 0)):
                    fresh.append(e)
            if fresh:
                state["seq"] = max(int(e["seq"]) for e in fresh)
            try:
                policy = control.load_policy()
            except RuntimeError:
                policy = {"programs": {}}

            def still_blocked(e):
                if not enabled:
                    return False
                return control.mode_for(policy, str(e.get("app_id") or ""),
                                        str(e.get("program") or "")) == "blocked"

            cache = ex.read_cache() if fresh else {}
            ranges = og.Ranges(cache)
            hosts = {}
            if fresh and dns:
                try:
                    res = outbound.lookups([("rev", str(e.get("remote_ip") or "")) for e in fresh[:30]], timeout=1)
                    hosts = {k[1]: v for k, v in res.items() if v}
                except (OSError, ValueError):
                    pass
            now = time.time()
            lookups = []
            for raw in fresh:
                try:
                    ip = str(ipaddress.ip_address(str(raw.get("remote_ip") or "")))
                except ValueError:
                    continue
                e = {"time": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
                     "program": outbound.clean(str(raw.get("program") or "A program")),
                     "app_id": outbound.clean(str(raw.get("app_id") or "")),
                     "remote_ip": ip, "hostname": outbound.clean(str(hosts.get(ip) or "")),
                     "destination": outbound.clean(str(hosts.get(ip) or ip)), "level": "blocked",
                     "mode": "blocked", "user": "", "pid": 0, "proto": "", "remote_port": ""}
                info = og.identify(ip, e["hostname"], e["destination"], cache, ranges)
                label = og.label(info, e["hostname"])
                e["organisation"] = info["key"]
                e["organisation_label"] = label
                key = e["app_id"] or e["program"]
                state.setdefault("names", {})[key] = e["program"]
                previous = announced.setdefault(key, [])
                if info["key"] in previous:
                    continue
                previous.append(info["key"])
                del previous[:-100]
                if not e["hostname"] and dns and ex.automatic_lookups() and ipaddress.ip_address(ip).is_global:
                    lookups.append(ip)
                    e["waiting_since"] = now
                slot = programs.setdefault(key, {"last": None, "pending": []})
                slot["pending"].append(e)
                slot["pending"] = slot["pending"][-100:]
            if lookups:
                ex.request_lookups(lookups)

            for key in list(announced):
                if not enabled or not any(v == "blocked" and (k == key or str(k).lower() == key.lower())
                                          for k, v in policy.get("programs", {}).items()):
                    # Saved policy can identify a program by its friendly name.
                    names = [e.get("program") for e in programs.get(key, {}).get("pending", [])]
                    if state.get("names", {}).get(key):
                        names.append(state["names"][key])
                    if not enabled or not any(policy["programs"].get(n) == "blocked" for n in names):
                        announced.pop(key, None)

            cache2 = ex.read_cache() if programs else cache
            for key in list(programs):
                slot = programs[key]
                pending = [e for e in slot.get("pending", []) if still_blocked(e)]
                slot["pending"] = pending
                last = slot.get("last")
                ready = not isinstance(last, (int, float)) or now - last >= 60 or now < last
                if pending:
                    waiting = []
                    for e in pending:
                        since = e.get("waiting_since")
                        c = cache2.get(e["remote_ip"]) or {}
                        if since and c.get("status") == "ok":
                            info = og.identify(e["remote_ip"], e.get("hostname", ""), e["destination"], cache2)
                            e["organisation"] = info["key"]
                            e["organisation_label"] = og.label(info, e.get("hostname", ""))
                            e.pop("waiting_since", None)
                        elif since and (c.get("status") == "failed" or now - float(since) >= 10):
                            e.pop("waiting_since", None)
                        waiting.append(bool(e.get("waiting_since")))
                    if ready and not any(waiting):
                        unique, seen = [], set()
                        for e in pending:
                            if e["organisation"] not in seen:
                                unique.append(e)
                                seen.add(e["organisation"])
                        outgoing.append(unique)
                        slot["pending"] = []
                        slot["last"] = now
                elif ready:
                    del programs[key]
            if json.dumps(state, sort_keys=True) != before:
                outbound.private_write(path, json.dumps(state))
        finally:
            os.close(fd)

        inv = outbound.load_inventory() if outgoing else {}
        for items in outgoing:
            for e in items:
                info = inv.get(e["app_id"])
                if isinstance(info, dict):
                    e["app_info"] = ex.metadata(info)
            first = items[0]
            name = first["program"]
            if len(items) == 1:
                title = f"Linux Guard blocked {name} from connecting to {first['organisation_label']}"
                body = f"Destination: {ex.destination(first)}{chr(10)}Change this program's setting in Outbound Watch if you want to allow it."
                event = first
            else:
                title = f"Linux Guard blocked {name} from connecting to {len(items)} destinations"
                body = chr(10).join(e["organisation_label"] for e in items[:5])
                if len(items) > 5:
                    body += chr(10) + f"and {len(items) - 5} more."
                event = {"group_events": items}
            from . import outbound_modes
            mode_detail = outbound_modes.for_event(first)["detail"]
            body += chr(10) + mode_detail
            body = html.escape(body)
            try:
                alert = outbound_alerts.add(title, body, "normal", items)
                event = dict(event, alert_id=alert["id"])
            except OSError:
                pass
            if self.send:
                self.send(title, body, "normal", event)
            else:
                ex.notify(title, body, "normal", event)
        return outgoing
