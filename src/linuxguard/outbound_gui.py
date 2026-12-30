# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Outbound Watch tab: every program and every game, with its connections and outbound setting."""
import os, time

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QBrush, QColor, QIcon, QPainter, QPalette, QPixmap
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QComboBox, QLineEdit,
                               QTabWidget, QTreeWidget, QTreeWidgetItem, QFileDialog, QMessageBox,
                               QPlainTextEdit, QDialog, QDialogButtonBox, QAbstractItemView, QHeaderView)

from . import outbound, outbound_apps, outbound_control as control, outbound_lookup


class _Job(QThread):
    result = Signal(object)
    failed = Signal(str)

    def __init__(self, fn, parent=None):
        super().__init__(parent)
        self.fn = fn

    def run(self):
        try:
            self.result.emit(self.fn())
        except Exception as e:
            self.failed.emit(str(e))


def time_now():
    return time.time()


def _icon(name):
    if not name:
        return QIcon()
    if os.path.isabs(name):
        return QIcon(name) if os.path.isfile(name) else QIcon()
    return QIcon.fromTheme(name)


MODE_COLORS = {"granted": "#2e9d4f", "watch": "#2878d0", "blocked": "#d64545", "ask": "#7a7a7a"}
MODE_OPTIONS = (
    ("Granted - always allowed", "granted"),
    ("Blocked", "blocked"),
    ("Auto / watch - allow and notify", "watch"),
    ("Always ask (coming soon)", "ask"),
)


def _mode_color(mode, widget):
    from . import theme
    bg = widget.palette().color(QPalette.Base)
    fg = theme.parse_color(MODE_COLORS.get(mode, MODE_COLORS["ask"]))
    return QColor(theme.hexc(theme.readable(fg, (bg.red(), bg.green(), bg.blue()))))


def _mode_icon(mode, widget):
    px = QPixmap(12, 12)
    px.fill(Qt.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.Antialiasing)
    p.setPen(Qt.NoPen)
    p.setBrush(_mode_color(mode, widget))
    p.drawEllipse(1, 1, 10, 10)
    p.end()
    return QIcon(px)


def _show_mode(it, d, widget):
    it.setText(2, d["label"])
    it.setToolTip(2, d["detail"])
    it.setForeground(2, QBrush(_mode_color(d["mode"], widget)))
    it.setIcon(2, _mode_icon(d["mode"], widget))


def _tree():
    t = QTreeWidget()
    t.setHeaderLabels(["Program / destination", "Category / details", "Mode", "Badge"])
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setTextElideMode(Qt.ElideMiddle)
    t.setUniformRowHeights(True)
    h = t.header()
    h.setStretchLastSection(True)
    h.setSectionResizeMode(0, QHeaderView.Interactive)
    h.setSectionResizeMode(1, QHeaderView.Interactive)
    h.setSectionResizeMode(2, QHeaderView.Interactive)
    t.setColumnWidth(0, 230)
    t.setColumnWidth(1, 260)
    t.setColumnWidth(2, 220)
    return t


class OutboundPanel(QWidget):
    def __init__(self, main):
        super().__init__()
        self.main = main
        self.job = None
        self.loaded = False
        self.data = None
        lay = QVBoxLayout(self)
        info = QLabel("See which programs connect to other computers. Without administrator rights, Linux Guard "
                      "shows only your own programs. Blocking works only when Outbound Control is turned on. "
                      "Turning it off removes all of its rules; if its helper stops, connections work normally.")
        info.setWordWrap(True)
        lay.addWidget(info)

        watch_row = QHBoxLayout()
        self.watch_label = QLabel("")
        self.watch_label.setWordWrap(True)
        self.watch_label.setTextFormat(Qt.PlainText)
        self.b_watch = QPushButton("")
        self.b_watch.clicked.connect(self.toggle_watch)
        watch_row.addWidget(self.watch_label, 1)
        watch_row.addWidget(self.b_watch)
        lay.addLayout(watch_row)
        self.watch_toggle_allowed = True
        try:
            self.show_watch(outbound.service_status())
        except (RuntimeError, OSError):
            self.show_watch(("OFF", "could not check the service"))

        filters = QHBoxLayout()
        self.category = QComboBox()
        self.category.addItem("All categories", "")
        for c in outbound_apps.CATEGORIES:
            self.category.addItem(c, c)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search programs or games")
        self.search.setClearButtonEnabled(True)
        filters.addWidget(self.category)
        filters.addWidget(self.search, 1)
        self.b_refresh = QPushButton("Refresh")
        self.b_refresh.clicked.connect(self.refresh)
        filters.addWidget(self.b_refresh)
        lay.addLayout(filters)

        self.views = QTabWidget()
        self.all_tree = _tree()
        self.game_tree = _tree()
        self.game_tree.setHeaderLabels(["Game / launcher / destination", "Store / details", "Mode", "Badge"])
        self.views.addTab(self.all_tree, "All programs")
        self.views.addTab(self.game_tree, "Games")
        self.alerts_tree = QTreeWidget()
        self.alerts_tree.setHeaderLabels(["Time", "Alert", "Details"])
        self.alerts_tree.setRootIsDecorated(False)
        self.alerts_tree.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.alerts_tree.setColumnWidth(0, 190)
        self.alerts_tree.setColumnWidth(1, 280)
        self.alerts_tree.setToolTip("The last 50 notifications. Click an alert to open that program and destination.")
        self.views.addTab(self.alerts_tree, "Recent alerts")
        self.pending_alert = None
        lay.addWidget(self.views, 1)

        self.details = QLabel("Press Refresh to see current connections.")
        self.details.setWordWrap(True)
        self.details.setTextFormat(Qt.PlainText)
        self.details_icon = QLabel()
        self.details_icon.setFixedSize(48, 48)
        self.details_icon.setAlignment(Qt.AlignCenter)
        self.details_icon.hide()
        detail_row = QHBoxLayout()
        detail_row.addWidget(self.details_icon, 0, Qt.AlignTop)
        detail_row.addWidget(self.details, 1)
        lay.addLayout(detail_row)
        from PySide6.QtCore import QTimer
        self.detail_timer = QTimer(self)
        self.detail_timer.setInterval(1500)
        self.detail_timer.timeout.connect(self._update_details)

        row = QHBoxLayout()
        self.mode = QComboBox()
        for text, value in MODE_OPTIONS:
            self.mode.addItem(_mode_icon(value, self), text, value)
        item = self.mode.model().item(self.mode.count() - 1)
        if item is not None:
            item.setEnabled(False)
        self.mode.setPlaceholderText("Select a program to see its mode")
        self.mode.setCurrentIndex(-1)
        self.b_set = QPushButton("Set mode")
        self.b_default = QPushButton("Use default")
        self.b_lookup = QPushButton("Look up IP address...")
        row.addWidget(self.mode)
        row.addWidget(self.b_set)
        row.addWidget(self.b_default)
        row.addStretch(1)
        row.addWidget(self.b_lookup)
        lay.addLayout(row)

        row2 = QHBoxLayout()
        self.b_add = QPushButton("Add game…")
        self.b_add.setToolTip("Choose a game's program, for example a game you installed by hand")
        self.b_remove = QPushButton("Remove added game")
        self.b_on = QPushButton("Turn on Outbound Control...")
        self.b_off = QPushButton("Turn off Outbound Control")
        self.b_off.setToolTip("Remove all Outbound Control rules and its administrator helper")
        for b in (self.b_add, self.b_remove):
            row2.addWidget(b)
        row2.addStretch(1)
        row2.addWidget(self.b_on)
        row2.addWidget(self.b_off)
        self.b_identify = QPushButton("Identify system connections...")
        self.b_identify.setToolTip("Ask for the administrator password once, so Linux Guard can name short-lived and system connections. This does not turn blocking on.")
        row2.addWidget(self.b_identify)
        lay.addLayout(row2)
        self.control_label = QLabel("Outbound Control: not checked yet.")
        self.control_label.setWordWrap(True)
        lay.addWidget(self.control_label)

        self.alerts_tree.itemClicked.connect(self._alert_clicked)
        self.alerts_tree.itemActivated.connect(self._alert_clicked)
        self.alert_timer = QTimer(self)
        self.alert_timer.setInterval(3000)
        self.alert_timer.timeout.connect(self.refresh_alerts)
        self.alert_timer.start()
        self.refresh_alerts()
        self.category.currentIndexChanged.connect(self.render)
        self.search.textChanged.connect(self.render)
        self.views.currentChanged.connect(self._selection)
        self.all_tree.itemSelectionChanged.connect(self._selection)
        self.game_tree.itemSelectionChanged.connect(self._selection)
        self.b_set.clicked.connect(lambda: self.set_mode(self.mode.currentData()))
        self.b_identify.clicked.connect(self.start_identify)
        self.b_default.clicked.connect(lambda: self.set_mode("default"))
        self.b_lookup.clicked.connect(self.lookup)
        self.b_add.clicked.connect(self.add_game)
        self.b_remove.clicked.connect(self.remove_game)
        self.b_on.clicked.connect(self.control_on)
        self.b_off.clicked.connect(self.control_off)

    # ---------------------------------------------------------- background watch
    def show_watch(self, status):
        self.watch_on = status[0] == "ON"
        detail = status[1]
        if self.watch_on:
            text = "Background watch: ON - checks every 5 seconds and notifies you about new destinations. Monitor only."
        else:
            text = "Background watch: OFF - new connections are not recorded in the background."
            if detail not in ("not installed",) and "enabled" in detail and "disabled" not in detail:
                text += f" ({detail})"
        if not self.watch_toggle_allowed:
            text += " This test window does not install or change the background service."
        self.watch_label.setText(text)
        self.b_watch.setText("Turn background watch off" if self.watch_on else "Turn background watch on")
        self.b_watch.setEnabled(self.watch_toggle_allowed)

    def toggle_watch(self):
        if not self.watch_toggle_allowed:
            return
        turn_off = self.watch_on
        if turn_off and not self._unlock("outbound-watch-off"):
            return
        fn = outbound.service_off if turn_off else outbound.service_on
        self._change(fn, "")

    # ---------------------------------------------------------- background work
    def _run(self, fn, done=None):
        if self.job is not None and self.job.isRunning():
            self.details.setText("Please wait: Outbound Watch is still working.")
            return False
        self.job = _Job(fn, self)
        if done:
            self.job.result.connect(done)
        self.job.failed.connect(self._failed)
        self.job.start()
        return True

    def _failed(self, text):
        self.details.setText("Error: " + text)

    def refresh(self):
        def work():
            from . import outbound_icons
            cat = outbound.get_catalog(refresh=True)
            conns, warnings = outbound.snapshot(catalog=cat)
            return {"all": outbound_icons.decorate(outbound.all_programs(conns, cat), cat),
                    "games": outbound.game_rows(conns, cat),
                    "warnings": warnings, "control": control.status(),
                    "watch": outbound.service_status(), "history": outbound.read_history()}
        ok = self._run(work, self.show_data)
        if ok:
            self.loaded = True

    def show_data(self, data):
        self.data = data
        if "watch" in data:
            self.show_watch(data["watch"])
        self.refresh_alerts()
        st = data.get("control") or {}
        self.control_label.setText(" ".join(control.status_lines(st)))
        self.b_on.setEnabled(not st.get("enabled"))
        self.b_off.setEnabled(bool(st.get("enabled") or st.get("installed")))
        self.render()
        n = sum(len(r["connections"]) for r in data["all"])
        text = f"{n} current outgoing connection(s)."
        if data.get("warnings"):
            text += "  " + " ".join(data["warnings"])
        if self.selected():
            if data.get("warnings"):
                self.details.setText(self.details.text() + chr(10) + " ".join(data["warnings"]))
                self._detail_text = self.details.text()
        else:
            self.details.setText(text)
        if self.pending_alert is not None:
            alert, self.pending_alert = self.pending_alert, None
            self._show_alert(alert, loaded=True)

    def _passes(self, r):
        from .outbound_cli import matches_search
        cat = self.category.currentData()
        return (not cat or r.get("category") == cat) and matches_search(r, self.search.text())

    def _add_connections(self, parent, row):
        from . import theme  # noqa: F401
        from .gui import RED
        for c in row.get("connections", []):
            names = c.hostname
            extra = [h for h in c.known_hosts if h != c.hostname]
            if extra:
                names += (" " if not extra or not names else " ") + "[same address as: " + ", ".join(extra) + "]"
            badge = ""
            if c.level == "telemetry":
                badge = "WARNING: telemetry"
            elif c.level == "allowed":
                badge = "On allow-list"
            up = outbound.update_destination(c)
            if up:
                badge = (badge + "; " if badge else "") + "Linux system update/upgrade"
            from . import outbound_grouping as og
            if og.is_private(c.remote_ip):
                names = (names + "  " if names else "") + "(" + og.PRIVATE_LABEL + ")"
            child = QTreeWidgetItem([c.remote, f"{c.proto.upper()}  {names}".strip(), "", badge])
            tip = f"Full address: {c.remote}\n" + outbound.conn_line(c).strip()
            for i in range(4):
                child.setToolTip(i, tip)
                if c.level == "telemetry":
                    child.setForeground(i, QColor(RED()))
            from . import outbound_explain
            child.setData(0, Qt.UserRole, {"row": row, "ip": c.remote_ip,
                                          "event": outbound_explain.as_event(c)})
            parent.addChild(child)

    def _included(self, r):
        if self._passes(r):
            return True
        # Filtering by launchers also shows the games under the matching launchers.
        from .outbound_cli import matches_search
        if self.data and self.category.currentData() in (outbound_apps.LAUNCHERS, outbound_apps.VR_TOOLS):
            parent = next((x for x in self.data["all"] if x.get("id") == r.get("launcher")), None)
            if parent and self._passes(parent):
                q = self.search.text()
                return not q or matches_search(parent, q) or matches_search(r, q)
        return False

    def _mode_context(self):
        from . import outbound_modes
        ctx = getattr(self, "_modes", None)
        if ctx is None:
            ctx = self._modes = outbound_modes.Context((self.data or {}).get("control"))
        return ctx

    def render(self, *_):
        if self.data is None:
            return
        from PySide6.QtWidgets import QTreeWidgetItemIterator
        saved = []
        previous = self.selected()
        pending = self.mode.currentData()
        previous_mode = self._mode_context().describe(previous["row"])["mode"] if previous else None
        for tree in (self.all_tree, self.game_tree):
            selected = tree.selectedItems()
            data = selected[0].data(0, Qt.UserRole) if selected else None
            if isinstance(data, dict) and data.get("row", {}).get("id"):
                saved.append((tree, dict(data), tree.verticalScrollBar().value()))
        self._rendering = True
        try:
            self._render()
            for tree, data, scroll in saved:
                key = data["row"]["id"]
                parent = child = None
                it = QTreeWidgetItemIterator(tree)
                while it.value():
                    item = it.value()
                    d = item.data(0, Qt.UserRole)
                    if isinstance(d, dict) and d.get("row", {}).get("id") == key:
                        if not d.get("ip") and not d.get("event"):
                            parent = item
                        elif data.get("ip") and d.get("ip") == data.get("ip"):
                            child = item
                    it += 1
                target = child or parent
                if target is not None:
                    if target is parent and (data.get("event") or data.get("events")):
                        keep = dict(parent.data(0, Qt.UserRole))
                        for k in ("ip", "event", "events"):
                            if k in data:
                                keep[k] = data[k]
                        parent.setData(0, Qt.UserRole, keep)
                    tree.setCurrentItem(target)
                    target.setSelected(True)
                    tree.verticalScrollBar().setValue(scroll)
        finally:
            self._rendering = False
        current = self.selected()
        if current:
            self._selection()
            # Keep a choice the user has picked but not applied yet, unless the program's mode changed.
            if previous and previous["row"]["id"] == current["row"]["id"] and pending is not None:
                if self._mode_context().describe(current["row"])["mode"] == previous_mode:
                    self.mode.setCurrentIndex(self.mode.findData(pending))
        else:
            self._selection()

    def _render(self):
        if not self.data.get("_icons_resolved"):
            from . import outbound_icons
            # Use a separate index only when this panel's background refresh has not already resolved icons.
            resolver = None
            try:
                cached = outbound._catalog.get("obj")
                resolver = outbound_icons.get_resolver(cached) if cached is not None else None
                if resolver is None:
                    resolver = outbound_icons.get_resolver(outbound.get_catalog())
                for row in self.data.get("all", []):
                    row["icon"] = resolver.resolve(row)
            except (OSError, ValueError, RuntimeError):
                pass
            self.data["_icons_resolved"] = True
        from .outbound_games import labels
        from . import outbound_games, outbound_modes
        self._modes = outbound_modes.Context(self.data.get("control"))
        self.all_tree.clear()
        self.game_tree.clear()
        groups = {}
        items = {}
        visible = [r for r in self.data["all"] if self._included(r)]
        for r in visible:
            cat = r["category"]
            if cat not in groups:
                g = QTreeWidgetItem([cat, "", "", ""])
                g.setIcon(0, _icon(outbound_apps.CAT_ICON.get(cat, "")))
                self.all_tree.addTopLevelItem(g)
                g.setExpanded(True)
                groups[cat] = g
            badge = "NEW / never seen before" if r.get("never_seen") else ""
            if any(c.level == "telemetry" for c in r["connections"]):
                badge = (badge + "; " if badge else "") + "WARNING: telemetry"
            label = outbound_apps.display_category(r)
            description = r["description"]
            if label:
                redundant = description.rstrip(".").lower() == label.rsplit(" (", 1)[0].lower()
                description = label if redundant or not description else f"{label} - {description}"
            it = QTreeWidgetItem([r["name"], description, "", badge])
            it.setIcon(0, _icon(r.get("icon", "")))
            for i in range(4):
                it.setToolTip(i, it.text(i))
            _show_mode(it, self._mode_context().describe(r), self.all_tree)
            it.setData(0, Qt.UserRole, {"row": r, "ip": ""})
            items[r["id"]] = it
            self._add_connections(it, r)
            if r["connections"]:
                it.setExpanded(True)

        parents = {}
        for r in visible:
            parent_id = r.get("launcher", "")
            parent = items.get(parent_id)
            if parent is not None and parent_id != r["id"]:
                pdata = parent.data(0, Qt.UserRole)["row"]
                if (pdata.get("category") == outbound_apps.LAUNCHERS and
                        r.get("category") == outbound_apps.GAMES) or (
                        r.get("category") == outbound_apps.VR_TOOLS and pdata.get("kind") == "vr"):
                    parents[r["id"]] = parent
        for r in visible:
            it = items[r["id"]]
            parent = parents.get(r["id"])
            if parent is not None:
                parent.addChild(it)
                parent.setExpanded(True)
            else:
                groups[r["category"]].addChild(it)
        for cat, group in list(groups.items()):
            if group.childCount() == 0:
                idx = self.all_tree.indexOfTopLevelItem(group)
                if idx >= 0:
                    self.all_tree.takeTopLevelItem(idx)

        meta = {r["id"]: r for r in self.data["all"]}
        game_items = {}
        entries = []
        for g in self.data["games"]:
            game = g["game"]
            r = meta.get(game["id"])
            if r is None or not self._included(r):
                continue
            detail = ", ".join(labels(game))
            kind = game.get("kind")
            if kind == "launcher":
                detail = "Game launcher - " + detail
            elif kind == "companion":
                detail = "Game companion - " + detail
            elif kind == "tool":
                detail = "Steam compatibility tool - " + detail
            elif kind == "vr-tool":
                detail = "VR tools - " + detail
            if game.get("companion_for") == "rsi:starcitizen":
                detail += " - for Star Citizen"
            if g["launcher"]:
                detail += (" - used with: " if kind == "vr-tool" else " - launcher: ") + g["launcher"]
            badge = "NEW / never seen before" if r.get("never_seen") else ""
            it = QTreeWidgetItem([game["name"], detail, "", badge])
            it.setIcon(0, _icon(r.get("icon", "")))
            for i in range(4):
                it.setToolTip(i, it.text(i))
            _show_mode(it, self._mode_context().describe(r), self.game_tree)
            it.setData(0, Qt.UserRole, {"row": r, "ip": "", "source": game.get("source", "")})
            game_items[game["id"]] = it
            self._add_connections(it, r)
            it.setExpanded(bool(r["connections"]))
            entries.append(game)

        children = {}
        roots = []
        for game in entries:
            parent_id = game.get("launcher", "")
            parent = game_items.get(parent_id)
            pg = next((x for x in entries if x["id"] == parent_id), None) if parent is not None else None
            if pg and parent_id != game["id"] and (
                    (pg.get("kind") == "launcher" and game.get("kind") in ("game", "vr")) or
                    (pg.get("kind") == "vr" and game.get("kind") == "vr-tool")):
                children.setdefault(parent_id, []).append(game)
            else:
                roots.append(game)
        roots.sort(key=lambda x: (0 if x.get("kind") == "launcher" and x["id"] in children else
                                  2 if x.get("kind") in ("companion", "tool") else 1))
        companion_group = None
        compat_group = None
        for game in roots:
            it = game_items[game["id"]]
            if game.get("kind") in ("companion", "tool"):
                if companion_group is None:
                    companion_group = QTreeWidgetItem(["Game companions & tools", "", "", ""])
                    companion_group.setIcon(0, _icon(outbound_apps.CAT_ICON.get(outbound_apps.COMPANIONS, "")))
                    self.game_tree.addTopLevelItem(companion_group)
                    companion_group.setExpanded(True)
                if game.get("kind") == "tool":
                    if compat_group is None:
                        compat_group = QTreeWidgetItem([outbound_apps.COMPAT, "", "", ""])
                        compat_group.setIcon(0, _icon(outbound_apps.CAT_ICON.get(outbound_apps.COMPAT, "")))
                        companion_group.addChild(compat_group)
                        compat_group.setExpanded(True)
                    compat_group.addChild(it)
                else:
                    companion_group.addChild(it)
            else:
                self.game_tree.addTopLevelItem(it)
            for child in children.get(game["id"], []):
                it.addChild(game_items[child["id"]])
            if children.get(game["id"]):
                it.setExpanded(True)

    def selected(self):
        widget = self.views.currentWidget()
        if widget is self.alerts_tree:
            return None
        t = self.all_tree if widget is self.all_tree else self.game_tree
        items = t.selectedItems()
        return items[0].data(0, Qt.UserRole) if items else None

    def _update_details(self):
        if self.details.text() != getattr(self, "_detail_text", None) or not self.selected():
            self.detail_timer.stop()
            return
        self._detail_ticks += 1
        text = self._details_text(self._detail_row)
        if text != self._detail_text:
            self.details.setText(text)
            self._detail_text = text
        if self._detail_ticks >= 120 or "looking up…" not in text:
            self.detail_timer.stop()

    def refresh_alerts(self):
        from . import outbound_alerts as alerts
        if hasattr(self, "alert_timer") and self.sender() is self.alert_timer and not self.isVisible():
            return
        items = alerts.recent()
        ids = [a.get("id") for a in items]
        if ids == getattr(self, "_alert_ids", None):
            return
        self._alert_ids = ids
        self.alerts_tree.clear()
        for a in items:
            body = str(a.get("body", ""))
            it = QTreeWidgetItem([alerts.local_time(a), str(a.get("title", "")),
                                  " | ".join(body.splitlines())])
            it.setData(0, Qt.UserRole, a.get("id"))
            from html import escape
            tip = "<qt>" + escape(str(a.get("title", "")) + "\n" + body).replace("\n", "<br>") + "</qt>"
            for i in range(3):
                it.setToolTip(i, tip)
            self.alerts_tree.addTopLevelItem(it)
        self.views.setTabText(2, f"Recent alerts ({len(items)})" if items else "Recent alerts")

    def _alert_clicked(self, item, *_):
        if item is not None:
            self.open_alert(item.data(0, Qt.UserRole))

    def open_alert(self, alert_id):
        from . import outbound_alerts
        a = outbound_alerts.get(alert_id)
        if a is not None:
            self.refresh_alerts()
            self._show_alert(a)

    def _show_alert(self, alert, loaded=False):
        events = [e for e in (alert.get("events") or []) if isinstance(e, dict)]
        if not events:
            return
        e = events[0]
        key = e.get("app_id") or ""
        self.views.setCurrentWidget(self.all_tree)
        if self.data is None:
            self.pending_alert = alert
            self.refresh()
            from . import outbound_explain as ex
            self.details.setText(str(alert.get("title", "")) + "\n" + str(alert.get("body", "")))
            return
        self.category.blockSignals(True)
        self.search.blockSignals(True)
        self.category.setCurrentIndex(0)
        self.search.clear()
        self.category.blockSignals(False)
        self.search.blockSignals(False)
        row = next((r for r in self.data.get("all", []) if r.get("id") == key), None)
        if row is None and not loaded:
            self.pending_alert = alert
            self.refresh()
            self.details.setText(str(alert.get("title", "")) + "\n" + str(alert.get("body", "")))
            return
        self.render()
        from PySide6.QtWidgets import QTreeWidgetItemIterator
        program = connection = None
        it = QTreeWidgetItemIterator(self.all_tree)
        while it.value():
            item = it.value()
            data = item.data(0, Qt.UserRole)
            if isinstance(data, dict) and data.get("row", {}).get("id") == key:
                event = data.get("event")
                if event:
                    if event.get("remote_ip") == e.get("remote_ip"):
                        connection = item
                else:
                    program = item
            it += 1
        target = connection or program
        if target is not None:
            # Closed connections are still shown exactly as they were when the alert happened.
            data = dict(target.data(0, Qt.UserRole))
            if len(events) > 1:
                data["events"] = events
            elif connection is None:
                data["event"] = e
                data["ip"] = e.get("remote_ip", "")
                target.setData(0, Qt.UserRole, data)
            parent = target.parent()
            while parent is not None:
                parent.setExpanded(True)
                parent = parent.parent()
            self.all_tree.clearSelection()
            self.all_tree.setCurrentItem(target)
            target.setSelected(True)
            self.all_tree.scrollToItem(target)
            self._selection()
        else:
            self.details.setText(str(alert.get("title", "")) + "\n" + str(alert.get("body", "")))

    def _events_for(self, s):
        from . import outbound_explain as ex
        r = s["row"]
        if s.get("events"):
            return list(s["events"])
        if s.get("event"):
            e = dict(s["event"])
            e["app_info"] = ex.metadata(r) or e.get("app_info") or {}
            return [e]
        return ex.program_events(r, self.data.get("history") if self.data else None)

    def _details_text(self, r):
        from . import outbound_explain as ex
        cache = ex.read_cache() if self._detail_events else {}
        events = self._detail_events
        if events:
            first = ex.explain(events[0], cache=cache, brief=True)
            lines = first[:2]
            if self._detail_history:
                lines.append("Earlier connections:")
            for i, e in enumerate(events[:3]):
                part = first if i == 0 else ex.explain(e, cache=cache, brief=True)
                lines += part[2:]
                ip = outbound.clean(str(e.get("remote_ip") or ""))
                if not ip and ex._address(e.get("destination")) is not None:
                    ip = str(ex._address(e.get("destination")))
                if ip:
                    addr = ex._address(ip)
                    cached = (cache.get(str(addr)) or {}) if addr is not None else {}
                    hint = outbound_lookup.location_hint(e.get("hostname"), cached.get("reverse_dns"))
                    if hint:
                        lines.append(hint)
                    if cached.get("refresh_time") and time_now() - float(cached["refresh_time"]) < ex.PENDING_SECONDS:
                        lines.append("Looking up country: looking up…")
                    address = outbound.endpoint(ip, e.get("remote_port")) if e.get("remote_port") not in (None, "") else ip
                    lines.append(("IPv6 address: " if ":" in ip else "IP address: ") + address)
            if len(events) > 3:
                lines.append(f"{len(events) - 3} more connection(s). Select one in the list to see it.")
        else:
            pseudo = {"program": r.get("name", ""), "app_id": r.get("id", ""), "app_info": ex.metadata(r)}
            lines = [ex.title(pseudo), ex.short(r.get("description") or "", 300)]
            lines.append("No outgoing connections recorded.")
        lines.insert(1, self._mode_context().describe(r)["detail"])
        if r.get("detail"):
            lines.append("Details: " + ex.short(r["detail"], 160))
        w = control.warning(r["id"], r["name"])
        if w:
            lines.append(w)
        return chr(10).join(lines)

    def _selection(self, *_):
        if getattr(self, "_rendering", False):
            return
        s = self.selected()
        if not s:
            self.detail_timer.stop()
            for index, (text, value) in enumerate(MODE_OPTIONS):
                self.mode.setItemText(index, text)
            self.mode.setCurrentIndex(-1)
            self.mode.setToolTip("Select a program to see its current mode.")
            return
        r = s["row"]
        from . import outbound_explain as ex
        self._detail_events = self._events_for(s)
        self._detail_history = not r.get("connections") and bool(self._detail_events)
        if self.isVisible():
            ex.request_lookups([e.get("remote_ip") for e in self._detail_events[:3] if ex.needs_lookup(e)])
        text = self._details_text(r)
        self.details.setText(text)
        self._detail_text = text
        icon = _icon(r.get("icon", ""))
        self.details_icon.setPixmap(icon.pixmap(48, 48) if not icon.isNull() else QPixmap())
        self.details_icon.setVisible(not icon.isNull())
        self.details_icon.setToolTip(str(r.get("name", "")))
        self._detail_row = r
        if any(ex.needs_lookup(e) for e in self._detail_events):
            self._detail_ticks = 0
            self.detail_timer.start()
        else:
            self.detail_timer.stop()

        d = self._mode_context().describe(r)
        for index, (text, value) in enumerate(MODE_OPTIONS):
            self.mode.setItemText(index, d["label"] + " — current" if value == d["mode"] else text)
        i = self.mode.findData(d["mode"])
        self.mode.setCurrentIndex(i)
        self.mode.setToolTip(d["detail"])

    # ---------------------------------------------------------- actions
    def _unlock(self, action):
        fn = getattr(self.main, "unlock", None)
        return fn(action) if fn else True

    def _change(self, fn, ok_text):
        def done(res):
            if isinstance(res, tuple) and res and res[0] is False:
                QMessageBox.warning(self, "Outbound Control", str(res[1]))
            elif isinstance(res, str) and res == "saved":
                QMessageBox.information(self, "Outbound Control",
                                        "Your choice was saved. It is not enforced until you turn on Outbound Control.")
            # refresh after the current job has finished
            from PySide6.QtCore import QTimer
            QTimer.singleShot(100, self._refresh_later)
        return self._run(fn, done)

    def _refresh_later(self):
        if self.job is not None and self.job.isRunning():
            from PySide6.QtCore import QTimer
            QTimer.singleShot(100, self._refresh_later)
            return
        self.refresh()

    def start_identify(self):
        from PySide6.QtWidgets import QMessageBox
        from . import outbound_names
        ans = QMessageBox.question(
            self, "Identify system connections?",
            "Linux Guard can remember which program opened a connection, including short-lived programs and system services.\n\n"
            "This asks for the administrator password once. It does not turn blocking on, and it does not block system services.\n\n"
            "Start this?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans != QMessageBox.Yes:
            return
        ok, msg = outbound_names.enable_identify(gui=True)
        QMessageBox.information(self, "Identify system connections", msg)
        self.refresh()

    def set_mode(self, mode):
        s = self.selected()
        if not s:
            QMessageBox.information(self, "Outbound Control", "Select a program or game first.")
            return
        r = s["row"]
        if mode == "ask":
            QMessageBox.information(self, "Outbound Control", control.ASK_MESSAGE)
            return
        if mode in ("blocked", "watch") and control.protected(r["id"], r.get("name", "")):
            QMessageBox.information(self, "Outbound Control", control.PROTECTED_MESSAGE)
            return
        w = control.warning(r["id"], r["name"]) if mode == "blocked" else ""
        if w and "including your chat with Ada" in w:
            ans = QMessageBox.warning(self, "Block this program?", w,
                                      QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if ans != QMessageBox.Yes:
                return
        if not self._unlock("outbound-control-set"):
            return
        w = control.warning(r["id"], r["name"])
        confirmed = bool(mode == "blocked" and w and "including your chat with Ada" in w)
        if mode == "blocked" and w and not confirmed:
            ans = QMessageBox.warning(self, "Block this system program?", w + "\n\nBlock it anyway?",
                                      QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if ans != QMessageBox.Yes:
                return
            confirmed = True
        self._change(lambda: control.set_mode(r["id"], mode, confirmed=confirmed, name=r["name"]), "")

    def add_game(self):
        path, _ = QFileDialog.getOpenFileName(self, "Add game - choose the game's program",
                                              str(outbound.common.HOME))
        if path:
            if control.status().get("enabled") and not self._unlock("settings"):
                return
            self._change(lambda: self._add_and_sync(path), "")

    @staticmethod
    def _add_and_sync(path):
        g = outbound.add_manual(path)
        if control.status().get("enabled"):
            control.apply_saved()
        return g["id"]

    def remove_game(self):
        s = self.selected()
        if not s or not s["row"]["id"].startswith("manual:"):
            QMessageBox.information(self, "Outbound Watch", "Select a game that you added with 'Add game…'.")
            return
        key = s["row"]["id"]
        if control.status().get("enabled") and not self._unlock("settings"):
            return

        def work():
            outbound.remove_manual(key)
            if control.status().get("enabled"):
                control.apply_saved()
            return key
        self._change(work, "")

    def control_on(self):
        if not self._unlock("outbound-control-on"):
            return
        ans = QMessageBox.question(
            self, "Turn on Outbound Control?",
            "Linux Guard will install a small administrator helper and ask for your password once.\n\n"
            "Only programs you set to Blocked are stopped. If the helper stops, traffic flows normally.\n\n"
            "Turn it on?", QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if ans == QMessageBox.Yes:
            self._change(lambda: control.enable(gui=True), "")

    def control_off(self):
        if not self._unlock("outbound-control-off"):
            return
        self._change(lambda: control.disable(gui=True), "")

    def lookup(self):
        from PySide6.QtWidgets import QInputDialog
        s = self.selected()
        initial = ""
        if s:
            initial = s.get("ip") or ""
            if not initial and s["row"]["connections"]:
                initial = s["row"]["connections"][0].remote_ip
        target, ok = QInputDialog.getText(
            self, "Look up IP address",
            "IP address or host name:\nThe address is sent to public internet registries (no account needed).",
            text=initial)
        if not ok or not target.strip():
            return

        def done(r):
            d = QDialog(self)
            d.setWindowTitle("IP address lookup")
            d.resize(620, 380)
            lay = QVBoxLayout(d)
            t = QPlainTextEdit("\n".join(outbound_lookup.lines(r)))
            t.setReadOnly(True)
            lay.addWidget(t)
            b = QDialogButtonBox(QDialogButtonBox.Close)
            b.rejected.connect(d.reject)
            lay.addWidget(b)
            d.exec()
        def work():
            from . import outbound_explain
            result = outbound_lookup.lookup(target.strip())
            outbound_explain.remember(result)
            return result
        self._run(work, done)

    def stop(self):
        self.detail_timer.stop()
        self.alert_timer.stop()
        if self.job is not None and self.job.isRunning():
            self.job.wait(8000)
