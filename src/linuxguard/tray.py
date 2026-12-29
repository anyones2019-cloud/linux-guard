# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""System tray icon (1.0.7): the knight penguin in the panel with a small coloured dot for the state,
a tooltip, a menu, and "closing the window keeps Linux Guard in the tray".

QSystemTrayIcon talks to the desktop in two ways, and Qt picks the one that exists:
  - StatusNotifierItem (D-Bus; KDE, Cinnamon, XFCE, MATE, waybar on Sway/Hyprland, GNOME with the
    AppIndicator extension), also on X11 when a StatusNotifierWatcher is running;
  - the old XEmbed tray on X11 (i3bar, tint2, trayer, stalonetray, lxpanel).
When neither exists (plain GNOME), isSystemTrayAvailable() is False and everything here is skipped quietly.
"""
import os, time

from PySide6.QtCore import QObject, QTimer, Qt
from PySide6.QtGui import QAction, QColor, QIcon, QPainter, QPixmap
from PySide6.QtWidgets import QApplication, QMenu, QSystemTrayIcon

from . import APP_NAME, __version__, engine, lock, checkup, watch
from .common import read_state, write_state, load_config, donate_links

LEVELS = ("ok", "update", "sigs", "threat")            # least to most important
DOT = {"ok": "#2e9d4f", "update": "#3b82f6", "sigs": "#d9822b", "threat": "#d64545"}
WORDS = {"ok": "Protected", "update": "Update available", "sigs": "Signatures out of date",
         "threat": "Threat found"}


def tray_state(st, upd=None):
    """(level, tooltip) from the window's status dict `st` (StatusWorker) and the newer release (or None).
    Pure function, no Qt: the unit tests use it."""
    st = st or {}
    lines, level = [], "ok"

    def bump(l):
        nonlocal level
        if LEVELS.index(l) > LEVELS.index(level):
            level = l
    n = st.get("quarantine") or 0
    if n:
        bump("threat")
        lines.append(f"{n} item{'s' if n != 1 else ''} in quarantine - open Linux Guard to look")
    info = st.get("info") or {}
    if info.get("clamav"):
        age = (time.time() - (info.get("clamav_mtime") or time.time())) / 86400
        if age >= 3:
            bump("sigs")
            lines.append(f"Virus signatures are {age:.0f} days old")
    elif info:
        bump("sigs")
        lines.append("No virus signatures yet - press Update signatures")
    if upd:
        bump("update")
        lines.append(f"Linux Guard {upd['version']} is out")
    if st and not st.get("watch"):
        lines.append("Downloads watch is OFF")
    head = f"{APP_NAME} {__version__} - {WORDS[level]}"
    return level, "\n".join([head] + lines)


def icon_with_dot(base, level):
    """The penguin with a coloured dot in the lower right corner (green = protected, blue = update available,
    orange = signatures out of date, red = threat found), so the state shows at a glance."""
    out = QIcon()
    for size in (16, 22, 24, 32, 48, 64):
        pm = base.pixmap(size, size)
        if pm.isNull():
            continue
        pm = pm.copy()
        p = QPainter(pm)
        p.setRenderHint(QPainter.Antialiasing)
        d = max(5, round(size * 0.36))
        x, y = pm.width() - d - 1, pm.height() - d - 1
        p.setPen(QColor("white"))
        p.setBrush(QColor(DOT[level]))
        p.drawEllipse(x, y, d, d)
        p.end()
        out.addPixmap(pm)
    return out if not out.isNull() else base


def available():
    """True when the desktop has a system tray (or a StatusNotifier host). Never raises."""
    try:
        return bool(QSystemTrayIcon.isSystemTrayAvailable())
    except Exception:
        return False


class TrayIcon(QObject):
    """The tray icon of one Main window."""
    RETRIES = 12            # a panel that starts after us (login): look again every 10 s for two minutes
    RETRY_MS = 10000

    def __init__(self, main, base_icon):
        super().__init__(main)
        self.main, self.base = main, base_icon
        self.level, self.upd, self.active = "ok", None, False
        self.tray = QSystemTrayIcon(icon_with_dot(base_icon, "ok"), self)
        self.tray.setToolTip(f"{APP_NAME} {__version__}")
        self.menu = QMenu()
        self.a_open = self.menu.addAction("Open Linux Guard")
        self.menu.addSeparator()
        self.a_quick = self.menu.addAction("Quick scan")
        self.a_update = self.menu.addAction("Update signatures")
        self.a_watch = self.menu.addAction("Downloads watch: ...")
        self.a_outbound = self.menu.addAction("Outbound Watch")
        self.a_new = self.menu.addAction("Update available")
        self.a_new.setVisible(False)
        self.menu.addSeparator()
        self.menu.addSeparator()
        self.a_donate = self.menu.addAction("Donate ♥")
        self.a_donate.setVisible(bool(donate_links()))
        self.a_donate.triggered.connect(self.open_donate)
        self.a_quit = self.menu.addAction("Quit tray")
        self.a_open.triggered.connect(self.open_window)
        self.a_quick.triggered.connect(lambda: self._with_window(
            lambda: self.main.start_scan(checkup.quick_targets(), "Quick scan")))
        self.a_update.triggered.connect(lambda: self._with_window(self.main.on_update))
        self.a_watch.triggered.connect(self.main.on_watch)
        self.a_outbound.triggered.connect(lambda: self._with_window(self.main.show_outbound))          # asks for the master password when needed
        self.a_new.triggered.connect(lambda: self._with_window(self.main.on_update_now))
        self.a_quit.triggered.connect(self.main.quit_app)
        self.tray.setContextMenu(self.menu)
        self.tray.activated.connect(self._activated)
        self._tries = 0
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._try)

    # ---- show / hide
    def start(self):
        """Show the icon now if the desktop has a tray, else keep looking for a while. Returns True if shown."""
        if self._try():
            return True
        self._tries = 0
        self._timer.start(self.RETRY_MS)
        return False

    def _try(self):
        self._tries += 1
        if available():
            self._timer.stop()
            self.tray.show()
            self.active = True
            self.main.on_tray_ready(True)
            return True
        if self._tries >= self.RETRIES:
            self._timer.stop()
            self.main.on_tray_ready(False)
        return False

    def stop(self):
        self._timer.stop()
        self.active = False
        self.tray.hide()

    # ---- state
    def refresh(self, st, upd):
        self.upd = upd
        level, tip = tray_state(st, upd)
        if level != self.level:
            self.level = level
            self.tray.setIcon(icon_with_dot(self.base, level))
        self.tray.setToolTip(tip)
        watching = bool((st or {}).get("watch"))
        self.a_watch.setText("Downloads watch: ON (turn off)" if watching else "Downloads watch: OFF (turn on)")
        self.a_new.setVisible(bool(upd))
        if upd:
            self.a_new.setText(f"Update available: Linux Guard {upd['version']} (Update now)")

    # ---- actions
    def _activated(self, reason):
        if reason in (QSystemTrayIcon.Trigger, QSystemTrayIcon.DoubleClick):
            w = self.main
            if w.isVisible() and w.isActiveWindow():
                w.hide()
            else:
                self.open_window()

    def open_donate(self):
        from PySide6.QtGui import QDesktopServices
        from PySide6.QtCore import QUrl
        links = donate_links()
        if len(links) == 1:
            QDesktopServices.openUrl(QUrl(links[0][1]))
        elif links:
            self._with_window(lambda: self.main.show_donate())

    def open_window(self):
        w = self.main
        w.show()
        if w.isMinimized():
            w.showNormal()
        w.raise_()
        w.activateWindow()

    def _with_window(self, fn):
        self.open_window()
        fn()

    def note_hidden_once(self):
        """The first time the window is closed into the tray, say where it went."""
        if read_state("tray_hint.json"):
            return
        write_state("tray_hint.json", {"done": True})
        self.tray.showMessage(APP_NAME, "Linux Guard keeps watching from the tray icon. Click it to open the window; "
                              "right-click for the menu. (Turn this off in Settings.)", QSystemTrayIcon.Information, 8000)
