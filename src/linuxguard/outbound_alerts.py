# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""The last 50 Outbound Watch notifications, and how long notifications stay on screen."""
import datetime as dt, fcntl, html, json, os, uuid

from . import common

LIMIT = 50


def path():
    return common.STATE_DIR / "outbound-alerts.json"


def recent():
    try:
        data = json.loads(path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [x for x in data if isinstance(x, dict)][-LIMIT:][::-1]


def add(title, body, urgency, events):
    from . import outbound
    p = path()
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    alert = {"id": uuid.uuid4().hex,
             "time": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
             "title": str(title), "body": html.unescape(str(body)), "urgency": urgency,
             "events": [dict(e) for e in events[:200] if isinstance(e, dict)]}
    fd = os.open(str(p.with_suffix(".lock")), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        items = list(reversed(recent()))
        items.append(alert)
        outbound.private_write(p, json.dumps(items[-LIMIT:], ensure_ascii=False))
    finally:
        os.close(fd)
    return alert


def get(alert_id):
    return next((a for a in recent() if a.get("id") == alert_id), None)


def local_time(alert):
    value = str(alert.get("time") or "")
    try:
        return dt.datetime.fromisoformat(value).astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")
    except ValueError:
        return value


def lines(items=None):
    from . import outbound
    items = recent() if items is None else items
    if not items:
        return ["Recent alerts: no notifications saved yet."]
    out = [f"Recent alerts - last {len(items)} notification(s), newest first"]
    for a in items:
        out += ["", f"{local_time(a)}  {outbound.clean(str(a.get('title', '')))}"]
        out += ["  " + outbound.clean(line) for line in str(a.get("body", "")).splitlines()]
    return out


def seconds():
    try:
        value = int(common.load_config().get("outbound_notification_seconds", 15))
    except (TypeError, ValueError):
        return 15
    return min(300, max(0, value))


def timeout_ms(urgency):
    if urgency == "critical":
        return 0                       # never expires; remains until dismissed
    return seconds() * 1000
