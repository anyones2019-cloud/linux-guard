# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Small standard-library D-Bus client for desktop notifications with buttons.
Uses the user's session bus only; no extra libraries are needed inside the AppImage."""
import os, socket, struct, threading, time, urllib.parse

from . import common

PATH = "/org/freedesktop/Notifications"
IFACE = "org.freedesktop.Notifications"


def _align(buf, n):
    buf.extend(b"\0" * (-len(buf) % n))


def _split_sig(sig):
    """Split a signature into complete types."""
    out, i = [], 0

    def one():
        nonlocal i
        c = sig[i]
        i += 1
        if c == "a":
            return "a" + one()
        if c in "({":
            end = ")" if c == "(" else "}"
            parts = []
            while sig[i] != end:
                parts.append(one())
            i += 1
            return c + "".join(parts) + end
        return c

    while i < len(sig):
        out.append(one())
    return out


def _alignment(t):
    c = t[0]
    if c in "yv g":
        return 1 if c != "v" else 1
    if c in "nq":
        return 2
    if c in "biusog" or c == "a":
        return 4
    if c in "xtd({":
        return 8
    return 1


def encode(buf, t, v):
    if t == "y":
        buf.extend(bytes([v]))
    elif t == "b":
        _align(buf, 4); buf.extend(struct.pack("<I", int(bool(v))))
    elif t in "ui":
        _align(buf, 4); buf.extend(struct.pack("<I" if t == "u" else "<i", v))
    elif t in "xtd":
        _align(buf, 8); buf.extend(struct.pack({"x": "<q", "t": "<Q", "d": "<d"}[t], v))
    elif t in "nq":
        _align(buf, 2); buf.extend(struct.pack("<h" if t == "n" else "<H", v))
    elif t in "so":
        b = str(v).replace("\0", "").encode("utf-8")
        _align(buf, 4); buf.extend(struct.pack("<I", len(b))); buf.extend(b + b"\0")
    elif t == "g":
        b = v.encode()
        buf.extend(bytes([len(b)]) + b + b"\0")
    elif t == "v":
        vt, val = v
        encode(buf, "g", vt)
        encode(buf, vt, val)
    elif t[0] == "a":
        _align(buf, 4)
        pos = len(buf)
        buf.extend(b"\0" * 4)
        _align(buf, _alignment(t[1:]))
        start = len(buf)
        for item in v:
            encode(buf, t[1:], item)
        struct.pack_into("<I", buf, pos, len(buf) - start)
    elif t[0] in "({":
        _align(buf, 8)
        for st, val in zip(_split_sig(t[1:-1]), v):
            encode(buf, st, val)
    else:
        raise ValueError(f"unsupported D-Bus type {t}")


class Reader:
    def __init__(self, data):
        self.d = data
        self.i = 0

    def take(self, n, align=1):
        self.i += (-self.i) % align
        if self.i + n > len(self.d):
            raise ValueError("truncated D-Bus message")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def read(self, t):
        if t == "y":
            return self.take(1)[0]
        if t == "b":
            return bool(struct.unpack("<I", self.take(4, 4))[0])
        if t in "ui":
            return struct.unpack("<I" if t == "u" else "<i", self.take(4, 4))[0]
        if t in "xtd":
            return struct.unpack({"x": "<q", "t": "<Q", "d": "<d"}[t], self.take(8, 8))[0]
        if t in "nq":
            return struct.unpack("<h" if t == "n" else "<H", self.take(2, 2))[0]
        if t in "so":
            n = struct.unpack("<I", self.take(4, 4))[0]
            b = self.take(n)
            self.take(1)
            return b.decode("utf-8", "replace")
        if t == "g":
            n = self.take(1)[0]
            b = self.take(n)
            self.take(1)
            return b.decode()
        if t == "v":
            return self.read(self.read("g"))
        if t[0] == "a":
            n = struct.unpack("<I", self.take(4, 4))[0]
            self.take(0, _alignment(t[1:]))
            end = self.i + n
            out = []
            while self.i < end:
                out.append(self.read(t[1:]))
            return out
        if t[0] in "({":
            self.take(0, 8)
            vals = [self.read(x) for x in _split_sig(t[1:-1])]
            return tuple(vals)
        raise ValueError(f"unsupported D-Bus type {t}")


def addresses():
    env = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    out = []
    for addr in env.split(";"):
        if not addr.startswith("unix:"):
            continue
        for part in addr[5:].split(","):
            k, _, v = part.partition("=")
            v = urllib.parse.unquote(v)
            if k == "path":
                out.append(v)
            elif k == "abstract":
                out.append("\0" + v)
    if not out:
        rd = os.environ.get("XDG_RUNTIME_DIR")
        if rd:
            out.append(os.path.join(rd, "bus"))
    return out


class Bus:
    def __init__(self):
        self.sock = None
        last = None
        for a in addresses():
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                s.settimeout(5)
                s.connect(a)
                self.sock = s
                break
            except OSError as e:
                last = e
                s.close()
        if self.sock is None:
            raise OSError(f"no desktop session bus ({last})")
        self.serial = 0
        self.send_lock = threading.Lock()
        self.pending = {}
        self.cond = threading.Condition()
        self.on_signal = None
        self.closed = False
        try:
            uid = str(os.getuid()).encode().hex()
            self.sock.sendall(b"\0AUTH EXTERNAL " + uid.encode() + b"\r\n")
            line = b""
            while not line.endswith(b"\r\n"):
                c = self.sock.recv(1)
                if not c:
                    raise OSError("desktop session bus closed the connection")
                line += c
            if not line.startswith(b"OK "):
                raise OSError("desktop session bus refused the connection")
            self.sock.sendall(b"BEGIN\r\n")
            self.sock.settimeout(None)
            threading.Thread(target=self._loop, daemon=True).start()
            self.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello", "", [])
            self.call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "AddMatch", "s",
                      [f"type='signal',interface='{IFACE}',path='{PATH}'"])
        except Exception:
            self.close()
            raise

    def close(self):
        self.closed = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass

    def _exact(self, n):
        b = bytearray()
        while len(b) < n:
            c = self.sock.recv(n - len(b))
            if not c:
                raise OSError("desktop session bus closed")
            b.extend(c)
        return bytes(b)

    def _loop(self):
        try:
            while not self.closed:
                head = self._exact(16)
                if head[0] != ord("l"):
                    raise OSError("unsupported D-Bus byte order")
                typ = head[1]
                body_len, serial, fields_len = struct.unpack("<III", head[4:16])
                total = 16 + fields_len
                total += (-total) % 8
                rest = self._exact(total - 16 + body_len)
                msg = head + rest
                r = Reader(msg)
                r.i = 12
                fields = {k: v for k, v in r.read("a(yv)")}
                br = Reader(msg[total:])
                values = [br.read(t) for t in _split_sig(fields.get(8, ""))]
                if typ in (2, 3):
                    with self.cond:
                        reply = fields.get(5)
                        self.pending[reply] = (typ, fields, values)
                        self.cond.notify_all()
                elif typ == 4 and self.on_signal:
                    try:
                        self.on_signal(fields, values)
                    except Exception:
                        pass
        except (OSError, ValueError, IndexError, struct.error):
            pass
        finally:
            self.closed = True
            with self.cond:
                self.cond.notify_all()

    def call(self, dest, path, iface, member, sig, values, timeout=8):
        body = bytearray()
        for t, v in zip(_split_sig(sig), values):
            encode(body, t, v)
        with self.send_lock:
            self.serial += 1
            serial = self.serial
            fields = [(1, ("o", path)), (2, ("s", iface)), (3, ("s", member)), (6, ("s", dest))]
            if sig:
                fields.append((8, ("g", sig)))
            msg = bytearray(b"l" + bytes([1, 0, 1]) + struct.pack("<III", len(body), serial, 0))
            # The header array length overlaps the 16-byte fixed header.
            msg = msg[:12]
            encode(msg, "a(yv)", fields)
            _align(msg, 8)
            self.sock.sendall(bytes(msg) + bytes(body))
        end = time.monotonic() + timeout
        with self.cond:
            while serial not in self.pending:
                left = end - time.monotonic()
                if left <= 0 or self.closed:
                    raise OSError("desktop notification service did not answer")
                self.cond.wait(left)
            typ, fields, vals = self.pending.pop(serial)
        if typ == 3:
            raise OSError(str(vals[0]) if vals else str(fields.get(4, "D-Bus error")))
        return vals


class Notifier:
    """Keeps one connection open so that button clicks reach this process."""

    def __init__(self, handler):
        self.handler = handler
        self.bus = None
        self.items = {}
        self.lock = threading.Lock()
        self.owner = ""

    def _connect(self):
        if self.bus is None or self.bus.closed:
            with self.lock:
                self.items.clear()
            bus = Bus()
            self.bus = bus
            bus.on_signal = self._signal
            try:
                self.owner = bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                      "org.freedesktop.DBus", "GetNameOwner", "s", [IFACE])[0]
            except OSError:
                self.owner = ""

    def send(self, title, body, urgency, event):
        self._connect_once()
        bus = self.bus
        try:
            caps = bus.call(IFACE, PATH, IFACE, "GetCapabilities", "", [])[0]
        except OSError:
            caps = []
        actions = []
        if "actions" in caps:
            actions = ["default", "Open Outbound Watch",
                       "details", "Details", "grant", "Grant", "block", "Block", "watch", "Keep watching"]
            if isinstance(event, dict) and "group_events" in event:
                actions = ["default", "Open Outbound Watch", "details", "Details"]       # several programs: do not change them all with one click
        from . import outbound_icons
        icon = outbound_icons.for_event(event)
        from . import outbound_alerts
        events = []
        if isinstance(event, dict):
            events = event.get("group_events") if isinstance(event.get("group_events"), list) else [event]
        if urgency == "critical" or any(isinstance(e, dict) and e.get("level") == "telemetry" for e in events):
            urgency = "critical"
        hints = [("desktop-entry", ("s", common.APP_ID)),
                 ("urgency", ("y", 2 if urgency == "critical" else 1)),
                 ("transient", ("b", False))]       # keep in the desktop's notification history
        if os.path.isabs(icon):
            hints.append(("image-path", ("s", icon)))
        nid = bus.call(IFACE, PATH, IFACE, "Notify", "susssasa{sv}i",
                       [common.APP_NAME, 0, icon, title, body, actions, hints, outbound_alerts.timeout_ms(urgency)])[0]
        with self.lock:
            self.items[nid] = event
            while len(self.items) > 100:
                self.items.pop(next(iter(self.items)))
        if not self.owner:
            try:
                self.owner = bus.call("org.freedesktop.DBus", "/org/freedesktop/DBus",
                                      "org.freedesktop.DBus", "GetNameOwner", "s", [IFACE])[0]
            except OSError:
                pass
        return nid

    def _connect_once(self):
        if self.bus is None or self.bus.closed:
            self._connect()

    def _signal(self, fields, values):
        if fields.get(2) != IFACE or len(values) < 2:
            return
        sender = fields.get(7, "")
        if self.owner and sender not in (self.owner, IFACE):
            return
        member = fields.get(3)
        nid = values[0]
        if member == "ActionInvoked":
            with self.lock:
                event = self.items.pop(nid, None)
            action = values[1]
            if action == "default":
                action = "details"
            if event is not None and action in ("details", "grant", "block", "watch"):
                threading.Thread(target=self.handler, args=(action, event), daemon=True).start()
        # Keep items when a notification closes: some desktops still offer its buttons in notification history.
