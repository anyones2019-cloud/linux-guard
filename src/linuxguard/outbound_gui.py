# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Outbound Watch tab: every program and every game, with its connections and outbound setting."""
import os

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QIcon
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


def _icon(name):
    if not name:
        return QIcon()
    if os.path.isabs(name):
        return QIcon(name) if os.path.isfile(name) else QIcon()
    return QIcon.fromTheme(name)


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
    t.setColumnWidth(0, 260)
    t.setColumnWidth(1, 310)
    t.setColumnWidth(2, 105)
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
        lay.addWidget(self.views, 1)

        self.details = QLabel("Press Refresh to see current connections.")
        self.details.setWordWrap(True)
        self.details.setTextFormat(Qt.PlainText)
        lay.addWidget(self.details)
        from PySide6.QtCore import QTimer
        self.detail_timer = QTimer(self)
        self.detail_timer.setInterval(1500)
        self.detail_timer.timeout.connect(self._update_details)

        row = QHBoxLayout()
        self.mode = QComboBox()
        self.mode.addItem("Granted - always allowed", "granted")
        self.mode.addItem("Blocked", "blocked")
        self.mode.addItem("Auto / watch - allow and notify", "watch")
        self.mode.addItem("Always ask - not available yet", "ask")
        item = self.mode.model().item(self.mode.count() - 1)
        if item is not None:
            item.setEnabled(False)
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
        lay.addLayout(row2)
        self.control_label = QLabel("Outbound Control: not checked yet.")
        self.control_label.setWordWrap(True)
        lay.addWidget(self.control_label)

        self.category.currentIndexChanged.connect(self.render)
        self.search.textChanged.connect(self.render)
        self.views.currentChanged.connect(self._selection)
        self.all_tree.itemSelectionChanged.connect(self._selection)
        self.game_tree.itemSelectionChanged.connect(self._selection)
        self.b_set.clicked.connect(lambda: self.set_mode(self.mode.currentData()))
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
            cat = outbound.get_catalog(refresh=True)
            conns, warnings = outbound.snapshot(catalog=cat)
            return {"all": outbound.all_programs(conns, cat),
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
        st = data.get("control") or {}
        self.control_label.setText(" ".join(control.status_lines(st)))
        self.b_on.setEnabled(not st.get("enabled"))
        self.b_off.setEnabled(bool(st.get("enabled") or st.get("installed")))
        self.render()
        n = sum(len(r["connections"]) for r in data["all"])
        text = f"{n} current outgoing connection(s)."
        if data.get("warnings"):
            text += "  " + " ".join(data["warnings"])
        self.details.setText(text)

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
            child = QTreeWidgetItem([c.remote, f"{c.proto.upper()}  {names}".strip(), "", badge])
            tip = outbound.conn_line(c).strip()
            for i in range(4):
                child.setToolTip(i, tip)
                if c.level == "telemetry":
                    child.setForeground(i, QColor(RED()))
            from . import outbound_explain
            child.setData(0, Qt.UserRole, {"row": row, "ip": c.remote_ip,
                                          "event": outbound_explain.as_event(c)})
            parent.addChild(child)

    def render(self, *_):
        if self.data is None:
            return
        from .outbound_games import labels
        self.all_tree.clear()
        self.game_tree.clear()
        groups = {}
        for r in self.data["all"]:
            if not self._passes(r):
                continue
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
            it = QTreeWidgetItem([r["name"], r["description"], outbound.MODE_TEXT.get(r["mode"], r["mode"]), badge])
            it.setIcon(0, _icon(r.get("icon", "")))
            for i in range(4):
                it.setToolTip(i, it.text(i))
            it.setData(0, Qt.UserRole, {"row": r, "ip": ""})
            groups[cat].addChild(it)
            self._add_connections(it, r)
            if r["connections"]:
                it.setExpanded(True)

        meta = {r["id"]: r for r in self.data["all"]}
        for g in self.data["games"]:
            game = g["game"]
            r = meta.get(game["id"])
            if r is None or not self._passes(r):
                continue
            detail = ", ".join(labels(game))
            if g["launcher"]:
                detail += " - launcher: " + g["launcher"]
            badge = "NEW / never seen before" if r.get("never_seen") else ""
            it = QTreeWidgetItem([game["name"], detail, outbound.MODE_TEXT.get(g["mode"], g["mode"]), badge])
            it.setIcon(0, _icon(r.get("icon", "")))
            for i in range(4):
                it.setToolTip(i, it.text(i))
            it.setData(0, Qt.UserRole, {"row": r, "ip": "", "source": game.get("source", "")})
            self.game_tree.addTopLevelItem(it)
            self._add_connections(it, r)
            it.setExpanded(bool(r["connections"]))

    def selected(self):
        t = self.all_tree if self.views.currentIndex() == 0 else self.game_tree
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

    def _events_for(self, s):
        from . import outbound_explain as ex
        r = s["row"]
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
            if len(events) > 3:
                lines.append(f"{len(events) - 3} more connection(s). Select one in the list to see it.")
        else:
            pseudo = {"program": r.get("name", ""), "app_id": r.get("id", ""), "app_info": ex.metadata(r)}
            lines = [ex.title(pseudo), ex.short(r.get("description") or "", 300)]
            lines.append("No outgoing connections recorded.")
        if r.get("detail"):
            lines.append("Details: " + ex.short(r["detail"], 160))
        w = control.warning(r["id"], r["name"])
        if w:
            lines.append(w)
        return chr(10).join(lines)

    def _selection(self, *_):
        s = self.selected()
        if not s:
            self.detail_timer.stop()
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
        self._detail_row = r
        if any(ex.needs_lookup(e) for e in self._detail_events):
            self._detail_ticks = 0
            self.detail_timer.start()
        else:
            self.detail_timer.stop()

        i = self.mode.findData(r["mode"])
        if i >= 0:
            self.mode.setCurrentIndex(i)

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

    def set_mode(self, mode):
        s = self.selected()
        if not s:
            QMessageBox.information(self, "Outbound Control", "Select a program or game first.")
            return
        r = s["row"]
        if mode == "ask":
            QMessageBox.information(self, "Outbound Control", control.ASK_MESSAGE)
            return
        if not self._unlock("outbound-control-set"):
            return
        w = control.warning(r["id"], r["name"])
        confirmed = False
        if mode == "blocked" and w:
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
        if self.job is not None and self.job.isRunning():
            self.job.wait(8000)
