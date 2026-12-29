# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Linux Guard desktop window (Qt 6 / PySide6; native on Wayland, falls back to X11)."""
import contextlib, html, io, os, sys, threading, time, traceback
from pathlib import Path

from . import qtlibs
qtlibs.preload_fallback_libs()        # before Qt: small X11 helper libraries a minimal system may lack

from PySide6.QtCore import Qt, QThread, Signal, QTimer, QSize, QTime, QUrl
from PySide6.QtGui import QIcon, QPalette, QColor, QFont, QGuiApplication, QDesktopServices
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
                               QLabel, QPushButton, QFrame, QTabWidget, QTableWidget, QTableWidgetItem,
                               QHeaderView, QProgressBar, QPlainTextEdit, QFileDialog, QMessageBox, QComboBox,
                               QCheckBox, QFormLayout, QAbstractItemView, QSpinBox, QDialog, QLineEdit,
                               QDialogButtonBox, QGroupBox, QTimeEdit, QScrollArea, QListWidget, QStackedWidget,
                               QSizePolicy)

from . import __version__, APP_NAME, display_name, version_title, version_text
from .common import (ensure_dirs, load_config, save_config, DELETE_CHOICES, delete_label, read_log, read_state, write_state,
                     downloads_dir, watch_dirs, log_action, HOME, WEEKDAYS, donate_links)
from . import engine, quarantine, theme, firewall, watch, emailscan, checkup, cli, killer, desktop, lock, media, updater, gnometray, pkgscan, arch_news

_STATUS = {"good": "#2e9d4f", "warn": "#d9822b", "bad": "#d64545", "muted": "#7a7a7a"}
CURRENT_THEME = None


def GREEN():
    return _STATUS["good"]


def ORANGE():
    return _STATUS["warn"]


def RED():
    return _STATUS["bad"]


def GREY():
    return _STATUS["muted"]


def _card_bg():
    return theme.hexc(CURRENT_THEME.bg) if CURRENT_THEME else "#f6f5f4"


class Worker(QThread):
    progress = Signal(str, int, int, str)
    text = Signal(str)
    done = Signal(object)

    def __init__(self, fn, *args):
        super().__init__()
        self.fn, self.args = fn, args
        self.cancelled = False

    def run(self):
        out = _Emitter(self.text.emit)
        try:
            with contextlib.redirect_stdout(out):
                res = self.fn(self, *self.args)
        except Exception as e:
            self.text.emit("Error: " + str(e))
            self.text.emit(traceback.format_exc(limit=3))
            res = None
        out.flush()
        self.done.emit(res)

    def say(self, msg):
        self.text.emit(str(msg))

    def prog(self, phase, done, total, cur):
        self.progress.emit(phase, done, total, cur)

    def is_cancelled(self):
        return self.cancelled


class _Emitter(io.TextIOBase):
    def __init__(self, emit):
        self.emit, self.buf = emit, ""

    def write(self, s):
        self.buf += s.replace("\r", "\n")
        while "\n" in self.buf:
            line, self.buf = self.buf.split("\n", 1)
            if line.strip():
                self.emit(line)
        return len(s)

    def flush(self):
        if self.buf.strip():
            self.emit(self.buf)
        self.buf = ""


class StatusWorker(QThread):
    ready = Signal(dict)

    def run(self):
        cfg = load_config()
        info = engine.signature_info()
        st = {}
        try:
            st["fw"] = firewall.status()
        except Exception:
            st["fw"] = {"available": False, "running": False}
        st.update(info=info, watch=watch.watch_is_on(), timer=watch.timer_is_on(), media=watch.media_is_on(),
                  schedule=watch.schedule_is_on(), locked=lock.is_set(),
                  quarantine=len(quarantine.list_items()), cfg=cfg, last_update=read_state("last_update.json"))
        self.ready.emit(st)


class PasswordDialog(QDialog):
    """Asks for a password (and, for a new one, asks twice)."""
    def __init__(self, parent, title, text, new=False):
        super().__init__(parent)
        self.setWindowTitle(title)
        lay = QVBoxLayout(self)
        lab = QLabel(text)
        lab.setTextFormat(Qt.PlainText)
        lab.setWordWrap(True)
        lay.addWidget(lab)
        form = QFormLayout()
        self.p1 = QLineEdit()
        self.p1.setEchoMode(QLineEdit.Password)
        form.addRow("New master password:" if new else "Master password:", self.p1)
        self.p2 = None
        if new:
            self.p2 = QLineEdit()
            self.p2.setEchoMode(QLineEdit.Password)
            form.addRow("Type it again:", self.p2)
        lay.addLayout(form)
        self.err = QLabel("")
        self.err.setStyleSheet(f"color: {RED()};")
        lay.addWidget(self.err)
        self.forgot = None
        self.was_reset = False
        if not new and lock.is_set():
            self.forgot = QLabel('(Forgot it? Run: <a href="#reset">linux-guard lock reset</a>'
                                 ' — this asks for your root password)')
            self.forgot.setWordWrap(True)
            self.forgot.setTextInteractionFlags(Qt.TextBrowserInteraction)
            self.forgot.linkActivated.connect(self._forgot)
            lay.addWidget(self.forgot)
            self.forgot.setVisible(lock.had_wrong_password())
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self._ok)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.p1.setFocus()

    def show_forgot(self):
        if self.forgot is not None:
            self.forgot.setVisible(True)

    def _forgot(self, *_):
        text = (lock.root_message("reset the master password") + ".\n\n"
                "The master password will be removed. You do not need the old master password.\n"
                "On Fedora and Bazzite, the root password is usually the same password you use for sudo.")
        if QMessageBox.question(self, "Forgot master password?", text,
                                QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
            return
        ok, msg = lock.reset_with_admin(gui=True)
        if ok:
            self.was_reset = True
            QMessageBox.information(self, APP_NAME, msg + "\n\nRepeat the action you wanted to do.")
            parent = self.parent()
            if hasattr(parent, "_update_lock_widgets"):
                try:
                    parent._update_lock_widgets()
                except AttributeError:
                    pass
            self.reject()
        else:
            self.err.setText(msg)

    def _ok(self):
        if self.p2 is not None:
            why = lock.check_strength(self.p1.text())
            if why:
                self.err.setText(why)
                return
            if self.p1.text() != self.p2.text():
                self.err.setText("The two passwords are not the same.")
                return
        self.accept()

    def password(self):
        return self.p1.text()


class Card(QFrame):
    def __init__(self, title):
        super().__init__()
        self.setFrameShape(QFrame.StyledPanel)
        self.setObjectName("card")
        lay = QVBoxLayout(self)
        t = QLabel(title)
        t.setStyleSheet("font-weight: 600;")
        self.value = QLabel("...")
        f = self.value.font()
        f.setPointSizeF(f.pointSizeF() * 1.45)
        f.setBold(True)
        self.value.setFont(f)
        self.detail = QLabel("")
        self.detail.setWordWrap(True)
        self.detail.setStyleSheet(f"color: {GREY()};")
        lay.addWidget(t)
        lay.addWidget(self.value)
        lay.addWidget(self.detail)
        lay.addStretch(1)

    def set(self, value, color, detail=""):
        self.value.setText(value)
        self.value.setStyleSheet(f"color: {color};")
        self.detail.setText(detail)


def big_button(text, icon=None, tip=""):
    b = QPushButton(text)
    b.setMinimumHeight(54)
    if icon:
        ic = QIcon.fromTheme(icon)
        if not ic.isNull():
            b.setIcon(ic)
            b.setIconSize(QSize(24, 24))
    f = b.font()
    f.setPointSizeF(f.pointSizeF() * 1.1)
    b.setFont(f)
    if tip:
        b.setToolTip(tip)
    return b


def table(headers):
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().setVisible(False)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setWordWrap(False)
    h = t.horizontalHeader()
    for i in range(len(headers) - 1):
        h.setSectionResizeMode(i, QHeaderView.Interactive)
    h.resizeSection(0, 420)
    h.setStretchLastSection(True)
    t.setTextElideMode(Qt.ElideMiddle)     # long paths in the results never widen the table
    t.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
    return t


def add_row(t, values, color=None):
    r = t.rowCount()
    t.insertRow(r)
    for c, v in enumerate(values):
        it = QTableWidgetItem(str(v))
        it.setToolTip(str(v))
        if color:
            it.setForeground(QColor(color))
        t.setItem(r, c, it)
    return r


class ElidedLabel(QLabel):
    """A one-line label that never asks the layout for the width of its text. A long file path shown during a
    scan used to make the whole content wider than the window (a horizontal scroll bar appeared and the
    content jumped sideways: the window looked like it was shaking). The text is shortened in the middle
    ("/home/david/.../file.bin") to the width the layout gives it, and the full text is the tooltip."""

    def __init__(self, text="", parent=None):
        super().__init__(parent)
        self._full = ""
        self.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        self.setMinimumWidth(0)
        self.setAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        self.setTextFormat(Qt.PlainText)
        self.setText(text)

    def setText(self, text):
        self._full = str(text)
        self.setToolTip(self._full if len(self._full) > 60 else "")
        self._elide()

    def fullText(self):
        return self._full

    def _elide(self):
        w = max(0, self.contentsRect().width() - 2)
        super().setText(self.fontMetrics().elidedText(self._full, Qt.ElideMiddle, w))

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._elide()

    def minimumSizeHint(self):
        return QSize(0, super().minimumSizeHint().height())

    def sizeHint(self):
        h = super().sizeHint()
        return QSize(min(h.width(), 200), h.height())


class Main(QMainWindow):
    update_found = Signal(object)      # a newer release (dict) or None, from the check thread
    instance_cmd = Signal(str)         # "show" from a second start of the program
    gnome_status = Signal(str)         # result of the GNOME tray-extension check (1.0.9)
    arch_ready = Signal()

    def __init__(self, tray_only=False):
        super().__init__()
        self.tray = None
        self.tray_only = tray_only      # started by the login entry: tray icon first, window only on request
        self._quitting = False
        self._upd = None
        self.setWindowTitle(version_title())
        icon = app_qicon()
        if not icon.isNull():
            self.setWindowIcon(icon)
        self.resize(1040, 760)
        self.worker = None
        self.status_worker = None
        self.state = {}
        self._prog_interval = 0.1          # seconds between progress-text updates
        self._prog_timer = QTimer(self)
        self._prog_timer.setSingleShot(True)
        self._prog_timer.timeout.connect(self._flush_progress)
        self._unlocked_until = 0.0

        # Everything sits in a scroll area: a tiling window manager (i3, Sway, Hyprland) or a small screen at
        # scale 2 may give the window less room than it needs, and Qt would then draw the parts on top of
        # each other (blank buttons, the tabs over the button grid). Now a scroll bar appears instead.
        root = QWidget()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidget(root)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)   # nothing inside may scroll sideways
        self.setCentralWidget(scroll)
        self.setMinimumSize(640, 420)
        v = QVBoxLayout(root)

        head = QHBoxLayout()
        branding = QVBoxLayout()
        branding.setContentsMargins(0, 0, 0, 0)
        branding.setSpacing(0)
        self.header_name = QLabel(f"<span style='font-size:20pt; font-weight:700'>{html.escape(display_name())}</span>")
        self.header_version = QLabel(f"<span style='font-size:9pt; color:{GREY()}'>{html.escape(version_text())}</span>")
        branding.addWidget(self.header_name)
        branding.addWidget(self.header_version)
        head.addLayout(branding)
        head.addSpacing(12)
        description = QLabel(f"<span style='color:{GREY()}'>malware scanner, Downloads watch, email check, firewall</span>")
        head.addWidget(description, 0, Qt.AlignTop)
        head.addStretch(1)
        v.addLayout(head)

        # "Linux Guard X is out" banner: shown only when an earlier check found a newer release
        self.banner = QFrame()
        self.banner.setFrameShape(QFrame.StyledPanel)
        bl = QHBoxLayout(self.banner)
        self.banner_text = QLabel("")
        self.banner_text.setWordWrap(True)
        self.b_banner_go = QPushButton("Update now")
        self.b_banner_news = QPushButton("What's new")
        self.b_banner_hide = QPushButton("Later")
        bl.addWidget(self.banner_text, 1)
        for b in (self.b_banner_go, self.b_banner_news, self.b_banner_hide):
            bl.addWidget(b)
        self.b_banner_go.clicked.connect(self.on_update_now)
        self.b_banner_news.clicked.connect(lambda: QDesktopServices.openUrl(QUrl(
            (self._upd or {}).get("url") or updater.RELEASES_PAGE)))
        self.b_banner_hide.clicked.connect(self.banner.hide)
        self.banner.hide()
        restyle_banner(self.banner)
        v.addWidget(self.banner)

        # GNOME hides tray icons unless the AppIndicator extension is installed: one button fixes that (1.0.9)
        self.gnome_banner = QFrame()
        self.gnome_banner.setFrameShape(QFrame.StyledPanel)
        gl = QHBoxLayout(self.gnome_banner)
        self.gnome_text = QLabel("<b>GNOME hides top-bar tray icons by default.</b> One click adds the missing piece "
                                 "(the usual password window appears; no terminal needed).")
        self.gnome_text.setWordWrap(True)
        self.b_gnome_go = QPushButton("Enable top-bar tray icon")
        self.b_gnome_no = QPushButton("Not now")
        gl.addWidget(self.gnome_text, 1)
        gl.addWidget(self.b_gnome_go)
        gl.addWidget(self.b_gnome_no)
        self.b_gnome_go.clicked.connect(self.on_gnome_tray)
        self.b_gnome_no.clicked.connect(self.dismiss_gnome_banner)
        self.gnome_banner.hide()
        restyle_banner(self.gnome_banner)
        v.addWidget(self.gnome_banner)

        cards = QHBoxLayout()
        self.c_sig, self.c_watch = Card("Virus signatures"), Card("Downloads watch")
        self.c_fw, self.c_q = Card("Firewall"), Card("Quarantine")
        for c in (self.c_sig, self.c_watch, self.c_fw, self.c_q):
            cards.addWidget(c, 1)
        v.addLayout(cards)

        grid = QGridLayout()
        self.b_file = big_button("Scan a file…", "document-open", "Pick one or more files to scan")
        self.b_folder = big_button("Scan a folder…", "folder-open", "Pick a folder to scan (everything inside it)")
        self.b_quick = big_button("Quick scan", "security-high", "Downloads + the places malware hides to start itself")
        self.b_full = big_button("Full scan (home folder)", "drive-harddisk",
                                 "Everything in your home folder except caches and game libraries (slow)")
        self.b_update = big_button("Update signatures", "view-refresh", "Download the newest virus signatures")
        self.b_watch = big_button("Downloads watch: …", "view-visible")
        self.b_email = big_button("Scan email", "mail-message", "Check attachments in email stored on this computer")
        self.b_fw = big_button("Harden firewall", "security-medium", "Drop unsolicited incoming traffic (asks for your password)")
        self.b_check = big_button("Security check-up", "checkmark", "Health report + scan of startup places")
        self.b_test = big_button("Self-test (EICAR)", "tools-check-spelling",
                                 "Prove detection works with the harmless EICAR test file")
        self.b_uninst = big_button("Uninstall...", "edit-delete", "Remove Linux Guard from this computer")
        self.b_pkg = big_button("Package Guard", "system-software-install",
                                "Screen cached AUR build recipes (PKGBUILD) and audit Flatpak and Snap permissions")
        self.b_bug = big_button("Report a bug...", "tools-report-bug",
                                "Open the bug report form on GitHub and copy the details it needs")
        btns = [self.b_file, self.b_folder, self.b_quick, self.b_full, self.b_update, self.b_watch, self.b_email,
                self.b_fw, self.b_check, self.b_test, self.b_pkg, self.b_bug, self.b_uninst]
        for i, b in enumerate(btns):
            grid.addWidget(b, i // 4, i % 4)
        for b in btns:
            b.setMinimumHeight(40)
        v.addLayout(grid)
        self.action_buttons = btns

        # Scheduled scans, right on the main page so they are easy to find
        srow = QHBoxLayout()
        self.l_sched = ElidedLabel("")
        self.b_sched = QPushButton("Schedule...")
        self.b_sched.setToolTip("Choose when Linux Guard scans by itself (quick scan and full scan separately)")
        self.b_sched.clicked.connect(self.open_schedule_settings)
        srow.addWidget(QLabel("<b>Scheduled scans:</b>"))
        srow.addWidget(self.l_sched, 1)
        srow.addWidget(self.b_sched)
        v.addLayout(srow)

        self.tabs = QTabWidget()
        self.tabs.setMinimumHeight(240)
        # the tabs take whatever room is left instead of asking for the height of their tallest page, so the
        # window content never grows taller than the window (no outer scroll bar, no "shaking")
        self.tabs.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Ignored)
        v.addWidget(self.tabs, 1)
        self._build_scan_tab()
        self._build_quarantine_tab()
        self._build_log_tab()
        self._build_packages_tab()
        self._build_arch_tab()
        from .outbound_gui import OutboundPanel
        self.outbound_panel = OutboundPanel(self)
        self.tabs.addTab(self.outbound_panel, "Outbound Watch")
        self.tabs.setUsesScrollButtons(True)
        self.tabs.currentChanged.connect(self._outbound_tab_changed)
        self._build_settings_tab()
        self.statusBar().showMessage(version_title())

        self.b_file.clicked.connect(self.on_scan_file)
        self.b_folder.clicked.connect(self.on_scan_folder)
        self.b_quick.clicked.connect(lambda: self.start_scan(checkup.quick_targets(), "Quick scan"))
        self.b_full.clicked.connect(lambda: self.start_scan([str(HOME)], "Full scan", full=True))
        self.b_update.clicked.connect(self.on_update)
        self.b_watch.clicked.connect(self.on_watch)
        self.b_email.clicked.connect(self.on_email)
        self.b_fw.clicked.connect(self.on_firewall)
        self.b_check.clicked.connect(self.on_checkup)
        self.b_test.clicked.connect(self.on_test)
        self.b_uninst.clicked.connect(self.on_uninstall)
        self.b_bug.clicked.connect(self.on_report_bug)
        self.b_pkg.clicked.connect(self.on_packages)

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_status)
        self.timer.start(30000)
        self.run_task("Getting ready", self._t_prepare)
        self.update_found.connect(self.show_update)
        self.gnome_status.connect(self._on_gnome_status)
        self.arch_ready.connect(self._fill_arch_tab)
        self.instance_cmd.connect(self._on_instance_cmd)
        QTimer.singleShot(0, self._boot)

    # ------------------------------------------------------------ update notice, tray
    def _boot(self):
        """After the window exists (it never waits for this): tray icon, saved update notice, then the daily check."""
        self.show_update(updater.available())
        self._init_tray()
        QTimer.singleShot(4000, self._start_update_check)
        QTimer.singleShot(5000, self._start_arch_news)

    def _start_update_check(self):
        def run():
            try:
                self.update_found.emit(updater.check(notify_user=True))
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()      # daemon: never holds the program back at exit

    def _on_instance_cmd(self, cmd):
        if cmd.startswith("alert:"):
            self.tabs.setCurrentWidget(self.outbound_panel)
            self.outbound_panel.open_alert(cmd[6:])
            self._on_instance_cmd("show")
            return
        if cmd == "show":
            if self.tray:
                self.tray.open_window()
            else:
                self.show()
                self.raise_()
                self.activateWindow()

    def show_update(self, upd):
        self._upd = upd
        if upd:
            self.banner_text.setText(f"<b>Linux Guard {upd['version']} is out.</b> You have {__version__}. "
                                     "Update now downloads it, checks it and installs it; your settings and quarantine stay.")
            self.banner.show()
        else:
            self.banner.hide()
        if self.tray:
            self.tray.refresh(self.state, upd)

    def on_update_now(self):
        upd = self._upd or updater.available()
        if not upd:
            QMessageBox.information(self, APP_NAME, f"{APP_NAME} {__version__} is the newest version.")
            return
        if not self.unlock("self-update"):
            return
        if QMessageBox.question(self, APP_NAME, f"Download Linux Guard {upd['version']}, check it against SHA256SUMS and "
                                "install it?\n\nYour settings, signatures and quarantine are kept. Open Linux Guard "
                                "again afterwards.") != QMessageBox.Yes:
            return
        self.run_task("Updating Linux Guard", self._t_selfupdate, after=self._after_selfupdate)

    def _t_selfupdate(self, w):
        ok, msg = updater.self_update(out=w.say, progress=lambda ph, d, t: w.prog(ph, d, t, "Linux-Guard-x86_64.AppImage"))
        self._selfupdate_ok = ok
        return msg

    def _after_selfupdate(self):
        if getattr(self, "_selfupdate_ok", False):
            QMessageBox.information(self, APP_NAME, "The new version is installed. Close Linux Guard and open it again "
                                    "to use it (menu entry or: linux-guard).")
            self.show_update(None)

    def _init_tray(self):
        if os.environ.get("LG_NO_TRAY") or self.tray:
            if self.tray_only:
                QApplication.quit()
            return
        try:
            from . import tray
            self.tray = tray.TrayIcon(self, self.windowIcon() if not self.windowIcon().isNull() else app_qicon())
            self.tray.start()
        except Exception:
            self.tray = None
            self.on_tray_ready(False)

    def on_tray_ready(self, ok):
        """The tray icon is shown (ok) or the desktop has none (not ok: skipped quietly)."""
        QApplication.setQuitOnLastWindowClosed(not ok)
        if ok:
            self.tray.refresh(self.state, self._upd)
        else:
            self.tray = None
            if self.tray_only:               # nothing to show and no window wanted: exit without a word
                if gnometray.is_gnome() and not os.environ.get("LG_NO_TRAY"):
                    try:
                        gnometray.auto_enable()      # the login-time tray start: just switch the extension on
                    except Exception:
                        pass
                QApplication.quit()
            else:
                self._gnome_check()

    # ---- GNOME top-bar tray (1.0.9)
    def _gnome_check(self):
        """No tray on GNOME: switch the AppIndicator extension on if it is installed but off, else offer to install it."""
        if os.environ.get("LG_NO_TRAY") or not gnometray.is_gnome():
            return
        def run():
            try:
                self.gnome_status.emit(gnometray.auto_enable())
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()

    def _on_gnome_status(self, st):
        if st == "missing" and not self.tray_only and not read_state("gnome_tray.json", {}).get("dismissed"):
            self.gnome_banner.show()
        elif st == "enabled":
            self.gnome_banner.hide()

    def dismiss_gnome_banner(self):
        write_state("gnome_tray.json", {"dismissed": True})
        self.gnome_banner.hide()

    def on_gnome_tray(self):
        if QMessageBox.question(self, APP_NAME, "Add the \"AppIndicator\" extension so Linux Guard's icon shows in the "
                                "GNOME top bar?\n\nA password window will appear (the system's own, no terminal).") != QMessageBox.Yes:
            return
        self.run_task("Adding the top-bar tray icon", self._t_gnome_tray, after=self._after_gnome_tray)

    def _t_gnome_tray(self, w):
        w.say("Asking for permission to install " + gnometray.PACKAGE + " ...")
        ok, msg = gnometray.install_extension()
        self._gnome_ok, self._gnome_msg = ok, msg
        return msg

    def _after_gnome_tray(self):
        ok, msg = getattr(self, "_gnome_ok", False), getattr(self, "_gnome_msg", "")
        QMessageBox.information(self, APP_NAME, msg)
        if ok:
            self.gnome_banner.hide()

    def quit_app(self):
        self._quitting = True
        self.close()
        QApplication.quit()

    # ------------------------------------------------------------ tabs
    def _build_scan_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        top = QHBoxLayout()
        self.p_label = ElidedLabel("Ready.")
        self.p_bar = QProgressBar()
        self.p_bar.setRange(0, 1)
        self.p_bar.setValue(0)
        self.b_cancel = QPushButton("Stop")
        self.b_cancel.setEnabled(False)
        self.b_cancel.clicked.connect(self.on_cancel)
        top.addWidget(self.p_bar, 1)
        top.addWidget(self.b_cancel)
        lay.addWidget(self.p_label)
        lay.addLayout(top)
        self.results = table(["File / email", "Threat", "Found by", "What was done"])
        lay.addWidget(self.results, 2)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumBlockCount(5000)
        lay.addWidget(self.output, 1)
        self.tabs.addTab(w, "Scan results")

    def _build_quarantine_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        qlab = QLabel("Files here are locked and scrambled so they can't run. Restore only if you are sure "
                      "it was a false alarm. Items are deleted automatically when their time is up.")
        qlab.setWordWrap(True)                         # (unwrapped it made the whole window 900 px wide)
        lay.addWidget(qlab)
        self.qtable = table(["When", "Threat", "Status", "Deleted", "Original location", "id"])
        self.qtable.setColumnHidden(5, True)
        lay.addWidget(self.qtable, 1)
        row = QHBoxLayout()
        b_res, b_del, b_all, b_ref = (QPushButton("Restore (false alarm)"), QPushButton("Delete now"),
                                      QPushButton("Delete all"), QPushButton("Refresh"))
        b_res.clicked.connect(self.on_restore)
        b_del.clicked.connect(self.on_qdelete)
        b_all.clicked.connect(self.on_qdelete_all)
        b_ref.clicked.connect(self.refresh_quarantine)
        for b in (b_res, b_del, b_all):
            row.addWidget(b)
        row.addStretch(1)
        row.addWidget(b_ref)
        lay.addLayout(row)
        self.tabs.addTab(w, "Quarantine")

    def _build_log_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        self.ltable = table(["Time", "Action", "File", "Details"])
        lay.addWidget(self.ltable, 1)
        b = QPushButton("Refresh")
        b.clicked.connect(self.refresh_log)
        r = QHBoxLayout()
        r.addStretch(1)
        r.addWidget(b)
        lay.addLayout(r)
        self.tabs.addTab(w, "Activity log")

    def _build_packages_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        info = QLabel("Package Guard reads AUR build recipes (PKGBUILD / .install) in the yay, paru, pikaur, aura and "
                      "trizen caches, and the permissions of installed Flatpak apps and Snap packages. It never builds, "
                      "installs or changes anything. A warning is a reason to look closely, not proof of malware.")
        info.setWordWrap(True)                         # wrapped, so it never widens the window
        lay.addWidget(info)
        self.pkg_summary = ElidedLabel("Not checked yet. Press 'Package Guard', or screen one recipe below.")
        lay.addWidget(self.pkg_summary)
        self.pkg_table = table(["Level", "Check", "Where", "Why it matters"])
        self.pkg_table.horizontalHeader().resizeSection(0, 70)
        self.pkg_table.horizontalHeader().resizeSection(1, 150)
        self.pkg_table.horizontalHeader().resizeSection(2, 300)
        lay.addWidget(self.pkg_table, 1)
        row = QHBoxLayout()
        self.b_pkg_file = QPushButton("Screen a PKGBUILD...")
        self.b_pkg_file.setToolTip("Pick a PKGBUILD or .install file to screen before building it")
        self.b_pkg_file.clicked.connect(self.on_scan_pkg_file)
        self.b_pkg_folder = QPushButton("Screen a recipe folder...")
        self.b_pkg_folder.setToolTip("Pick a folder with an AUR recipe (PKGBUILD and .install files)")
        self.b_pkg_folder.clicked.connect(self.on_scan_pkg_folder)
        row.addWidget(self.b_pkg_file)
        row.addWidget(self.b_pkg_folder)
        row.addStretch(1)
        lay.addLayout(row)
        self._pkg_rep = None
        self.tabs.addTab(w, "Package Guard")

    def _show_pkg_report(self, title):
        rep = self._pkg_rep
        if rep is None:
            return
        self.pkg_table.setRowCount(0)
        order = {pkgscan.HIGH: 0, pkgscan.MEDIUM: 1, pkgscan.INFO: 2}
        colors = {pkgscan.HIGH: RED(), pkgscan.MEDIUM: ORANGE(), pkgscan.INFO: GREY()}
        for f in sorted(rep.findings, key=lambda f: order.get(f.severity, 3)):
            where = f.where + (f":{f.line}" if f.line else "")
            r = add_row(self.pkg_table, [f.severity.upper(), f.category, where, f.why], colors.get(f.severity))
            if f.text:
                self.pkg_table.item(r, 3).setToolTip(f.why + "\n\n" + f.text)
        hi, me = len(rep.high), len(rep.medium)
        msg = (f"{title}: nothing suspicious found ({len(rep.checked)} item(s) checked)." if not hi and not me else
               f"{title}: {hi} high and {me} medium warning(s) in {len(rep.checked)} item(s) checked.")
        if rep.notes:
            msg += "  " + " ".join(rep.notes)
        self.pkg_summary.setText(msg)
        self.tabs.setCurrentWidget(self.pkg_table.parentWidget())

    def _outbound_tab_changed(self, index):
        if self.tabs.widget(index) is self.outbound_panel and not self.outbound_panel.loaded:
            self.outbound_panel.refresh()

    def show_outbound(self):
        self.tabs.setCurrentWidget(self.outbound_panel)
        if self.outbound_panel.loaded:
            self.outbound_panel.refresh()

    def _build_settings_tab(self):
        w = QWidget()
        outer = QVBoxLayout(w)
        cfg = load_config()
        split = QHBoxLayout()
        self.settings_list = QListWidget()
        self.settings_list.setFixedWidth(170)
        self.settings_stack = QStackedWidget()
        split.addWidget(self.settings_list)
        split.addWidget(self.settings_stack, 1)
        outer.addLayout(split, 1)
        self.settings_pages = {}

        def page(name):
            pw = QWidget()
            pl = QVBoxLayout(pw)
            self.settings_list.addItem(name)
            self.settings_stack.addWidget(pw)
            self.settings_pages[name] = self.settings_stack.count() - 1
            return pl

        p_scan = page("Scanning")
        p_sched = page("Scheduled scans")
        cards = QHBoxLayout()
        cards.setSpacing(14)
        self.sched_widgets = {}
        for kind, title, sub in (("quick", "Quick scan", "Downloads and the places malware hides to start itself"),
                                 ("full", "Full scan", "Your whole home folder (slow)")):
            k_how, k_time, k_day = watch._sched_keys(kind)
            k_md, k_date = watch._sched_extra_keys(kind)
            card = QGroupBox()
            card.setObjectName("schedcard")
            cl = QVBoxLayout(card)
            cl.setSpacing(10)
            head = QHBoxLayout()
            t = QLabel(f"<b style='font-size:12pt'>{title}</b><br><span style='color:{GREY()}'>{sub}</span>")
            on = QCheckBox("On")
            on.setChecked(cfg.get(k_how, "off") != "off")
            head.addWidget(t, 1)
            head.addWidget(on, 0, Qt.AlignTop)
            cl.addLayout(head)

            row = QHBoxLayout()
            row.setSpacing(6)
            row.addWidget(QLabel("Every"))
            freq = QComboBox()
            for k, label in (("daily", "day"), ("weekly", "week"), ("monthly", "month"), ("yearly", "year")):
                freq.addItem(label, k)
            cur_how = cfg.get(k_how, "off")
            freq.setCurrentIndex(max(0, freq.findData(cur_how if cur_how != "off" else "weekly")))
            row.addWidget(freq)
            l_on = QLabel("on")
            row.addWidget(l_on)
            weekday = QComboBox()
            for d, full in zip(WEEKDAYS, ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")):
                weekday.addItem(full, d)
            weekday.setCurrentIndex(max(0, weekday.findData(cfg.get(k_day, "Mon"))))
            row.addWidget(weekday)
            monthday = QComboBox()
            for d in range(1, 29):
                suf = "th" if 10 <= d % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(d % 10, "th")
                monthday.addItem(f"the {d}{suf}", d)
            monthday.setCurrentIndex(max(0, monthday.findData(int(cfg.get(k_md, 1)))))
            row.addWidget(monthday)
            date = QComboBox()
            months = ("January", "February", "March", "April", "May", "June", "July", "August", "September",
                      "October", "November", "December")
            cmo, cdd = (int(x) for x in str(cfg.get(k_date, "01-01")).split("-"))
            for mo in range(1, 13):
                for d in range(1, 29):
                    date.addItem(f"{d} {months[mo - 1]}", f"{mo:02d}-{d:02d}")
            date.setCurrentIndex(max(0, date.findData(f"{cmo:02d}-{cdd:02d}")))
            row.addWidget(date)
            row.addWidget(QLabel("at"))
            tm = QTimeEdit()
            tm.setDisplayFormat("HH:mm")
            hh, mm = (cfg.get(k_time) or "12:30").split(":")
            tm.setTime(QTime(int(hh), int(mm)))
            row.addWidget(tm)
            row.addStretch(1)
            cl.addLayout(row)
            nxt = QLabel("")
            cl.addWidget(nxt)
            cl.addStretch(1)
            cards.addWidget(card, 1)
            self.sched_widgets[kind] = {"on": on, "freq": freq, "weekday": weekday, "monthday": monthday,
                                        "date": date, "time": tm, "label_on": l_on, "next": nxt}
            for wdg in (freq, weekday, monthday, date):
                wdg.currentIndexChanged.connect(lambda *_a, k=kind: self._sched_refresh(k))
            tm.timeChanged.connect(lambda *_a, k=kind: self._sched_refresh(k))
            on.toggled.connect(lambda *_a, k=kind: self._sched_refresh(k))
        p_sched.addLayout(cards)
        note = QLabel("The two schedules are separate, for example a daily quick scan and a weekly full scan. "
                      "If the computer is off at that time, a missed scan runs when it next starts. "
                      "Press <b>Save settings</b> to apply.")
        note.setWordWrap(True)
        p_sched.addWidget(note)
        p_sched.addStretch(1)
        for kind in ("quick", "full"):
            self._sched_refresh(kind)

        form = QFormLayout()
        self.s_delete = QComboBox()
        for d, label in DELETE_CHOICES:
            self.s_delete.addItem(label, d)
        self.s_delete.setCurrentIndex(max(0, [d for d, _ in DELETE_CHOICES].index(cfg["auto_delete_days"])
                                          if cfg["auto_delete_days"] in [d for d, _ in DELETE_CHOICES] else 2))
        form.addRow("Delete threats that can't be cured:", self.s_delete)
        self.s_yara = QComboBox()
        self.s_yara.addItem("Warn only (leave the file)", "warn")
        self.s_yara.addItem("Quarantine (never auto-deleted)", "quarantine")
        self.s_yara.addItem("Off", "off")
        self.s_yara.setCurrentIndex(2 if not cfg.get("use_yara", True) else (1 if cfg["yara_action"] == "quarantine" else 0))
        form.addRow("YARA rule matches (suspicious):", self.s_yara)
        self.s_mail = QComboBox()
        for k, label in (("auto", "Find automatically"), ("thunderbird", "Thunderbird"), ("kmail", "KMail"),
                         ("evolution", "Evolution"), ("none", "None / webmail (Gmail in browser)")):
            self.s_mail.addItem(label, k)
        self.s_mail.setCurrentIndex(max(0, self.s_mail.findData(cfg["email_client"])))
        form.addRow("Email program:", self.s_mail)
        p_scan.addLayout(form)
        p_scan.addStretch(1)

        p_prot = page("Protection")
        prot = QFormLayout()
        self.s_steam = QCheckBox("Allow Steam Remote Play / in-home streaming through the firewall")
        self.s_steam.setChecked(bool(cfg.get("steam_lan")))
        prot.addRow("Firewall:", self.s_steam)
        p_upd = page("Updates")
        upd = QFormLayout()
        self.s_upd = QCheckBox("Fetch the newest virus signatures before each scan (if older than the time below)")
        self.s_upd.setChecked(bool(cfg.get("update_before_scan", True)))
        upd.addRow("Signatures:", self.s_upd)
        self.s_int = QSpinBox()
        self.s_int.setRange(1, 1440)
        self.s_int.setSuffix(" minutes")
        self.s_int.setValue(int(cfg.get("update_interval_min", 60)))
        upd.addRow("Don't refresh more often than:", self.s_int)
        self.s_auto = QCheckBox("Update the virus signatures automatically every 6 hours")
        self.s_auto.setChecked(watch.timer_is_on())
        upd.addRow("", self.s_auto)
        self.s_ucheck = QCheckBox("Once a day, check whether a newer Linux Guard is out (only asks GitHub; never installs by itself)")
        self.s_ucheck.setChecked(bool(cfg.get("update_check", True)))
        upd.addRow("Program updates:", self.s_ucheck)
        self.s_archnews = QCheckBox("On Arch Linux, check Arch news and look for .pacnew / .pacsave files (once a day)")
        self.s_archnews.setChecked(bool(cfg.get("arch_news", True)))
        self.s_archpause = QCheckBox("Pause updates when there's unread important Arch news (off by default)")
        self.s_archpause.setChecked(bool(cfg.get("arch_news_pause", False)))
        if arch_news.is_arch():
            upd.addRow("Arch news:", self.s_archnews)
            upd.addRow("", self.s_archpause)
        p_upd.addLayout(upd)
        p_upd.addStretch(1)

        p_tray = page("Tray & startup")
        tray = QFormLayout()
        self.s_tmin = QCheckBox("Closing the window keeps Linux Guard in the system tray (if the desktop has one)")
        self.s_tmin.setChecked(bool(cfg.get("tray_minimize", True)))
        tray.addRow("Tray icon:", self.s_tmin)
        self.s_tauto = QCheckBox("Start the tray icon when I log in")
        self.s_tauto.setChecked(bool(cfg.get("tray_autostart", True)))
        tray.addRow("", self.s_tauto)
        tnote = QLabel("No tray icon on GNOME? GNOME hides tray icons unless the \"AppIndicator\" extension is on. Linux Guard "
                       "switches it on if it is installed, or shows an \"Enable top-bar tray icon\" button on the main page "
                       "if it is missing. Without a tray Linux Guard simply works without the icon.")
        tnote.setWordWrap(True)
        tnote.setStyleSheet(f"color: {GREY()}")
        tray.addRow("", tnote)
        p_tray.addLayout(tray)
        p_tray.addStretch(1)

        p_app = page("Appearance")
        appear = QFormLayout()
        self.s_appear = QComboBox()
        for k, label in (("system", "System (follow the desktop's light or dark mode)"), ("light", "Light"),
                         ("dark", "Dark")):
            self.s_appear.addItem(label, k)
        self.s_appear.setCurrentIndex(max(0, self.s_appear.findData(str(cfg.get("appearance", "system")))))
        appear.addRow("Colours:", self.s_appear)
        self.s_accent = QComboBox()
        for k in theme.ACCENT_CHOICES:
            self.s_accent.addItem("System (the desktop's accent colour)" if k == "system" else k.replace("-", " ").capitalize(), k)
        cur_acc = str(cfg.get("accent", "system")).lower()
        if self.s_accent.findData(cur_acc) < 0:
            self.s_accent.addItem(cur_acc, cur_acc)
        self.s_accent.setCurrentIndex(max(0, self.s_accent.findData(cur_acc)))
        appear.addRow("Accent colour:", self.s_accent)
        p_app.addLayout(appear)
        p_app.addStretch(1)


        g = QGroupBox("USB drives and discs")
        gf = QFormLayout(g)
        self.s_usb = QCheckBox("Scan USB drives (USB-A and USB-C) and memory cards when they are opened")
        self.s_usb.setChecked(bool(cfg.get("media_usb")))
        self.s_opt = QCheckBox("Scan CDs and DVDs when they are opened")
        self.s_opt.setChecked(bool(cfg.get("media_optical")))
        self.s_mtype = QComboBox()
        self.s_mtype.addItem("Quick (top folders, up to 20,000 files)", "quick")
        self.s_mtype.addItem("Full (everything on the drive)", "full")
        self.s_mtype.setCurrentIndex(max(0, self.s_mtype.findData(cfg["media_scan_type"])))
        gf.addRow(self.s_usb)
        gf.addRow(self.s_opt)
        gf.addRow("Scan:", self.s_mtype)
        p_prot.addLayout(prot)
        p_prot.addWidget(g)
        p_prot.addStretch(1)

        p_sec = page("Security")
        g = QGroupBox("Master password")
        gl = QHBoxLayout(g)
        self.l_lock = QLabel("")
        self.l_lock.setWordWrap(True)
        self.b_lock_set = QPushButton("Set...")
        self.b_lock_off = QPushButton("Turn off...")
        self.b_lock_reset = QPushButton("Forgot it...")
        self.b_lock_set.clicked.connect(self.on_lock_set)
        self.b_lock_off.clicked.connect(self.on_lock_off)
        self.b_lock_reset.clicked.connect(self.on_lock_reset)
        gl.addWidget(self.l_lock, 1)
        for b in (self.b_lock_set, self.b_lock_off, self.b_lock_reset):
            gl.addWidget(b)
        p_sec.addWidget(g)
        p_sec.addStretch(1)
        self._update_lock_widgets()

        p_about = page("About")
        about = QLabel(
            f"<b>{html.escape(version_title())}</b> - malware scanner, Downloads watch, email check, firewall.<br><br>"
            "<b>Engines:</b> ClamAV, Linux Malware Detect and YARA Forge signatures, refreshed before scans when online.<br>"
            "<b>Your files are safe:</b> scanning only reads files. Only a detected file is acted on: "
            "<b>Kill</b> (stop it if it runs), <b>Quarantine</b> (locked, scrambled store), "
            "<b>Cure</b> (cleaned copy of an email or archive), <b>Delete</b> (after the grace period you chose).<br>"
            "<b>Outbound Watch:</b> the Outbound Watch tab shows <b>All programs</b> and <b>Games</b> with their "
            "outgoing connections. Use <b>Add game…</b> for a game that was not found, and <b>Look up IP address…</b> "
            "to see who owns an address.<br>"
            "Modes: <b>Granted</b> always allows, <b>Blocked</b> stops outgoing connections, and <b>Auto / watch</b> "
            "(the default for new programs) allows connections and tells you about new destinations. "
            "Always ask is not available yet. System updates and core services are Granted by default.<br>"
            "The Mode column puts extra details in brackets, such as <b>Auto / watch (quiet: browser)</b>. "
            "Select a program for an explanation; the dropdown shows its current mode.<br>"
            "To enforce blocking, press <b>Turn on Outbound Control...</b>. <b>Turn off Outbound Control</b> removes "
            "all of its rules. If the control helper stops, connections work normally. "
            "For pop-up questions about each connection, use OpenSnitch.<br>"
            "<b>Master password:</b> it is kept in protected storage that only the administrator can change. "
            "Enter your root password to set, change, turn off or reset the master password. "
            "If you forget it, click <b>Forgot master password?</b> in the password window.<br>"
            "<b>Honest limits:</b> no scanner catches everything. A firewall cannot stop a DDoS attack that "
            "fills your internet line.")
        about.setWordWrap(True)
        about.setTextFormat(Qt.RichText)
        p_about.addWidget(about)
        # Donate: hidden until DONATE_URLS (common.py) has a link
        self.donate_row = QWidget()
        dl = QHBoxLayout(self.donate_row)
        dl.setContentsMargins(0, 0, 0, 0)
        self.b_donate = QPushButton("Donate ♥")
        self.b_donate.clicked.connect(self.show_donate)
        dl.addWidget(self.b_donate)
        dl.addStretch(1)
        self.donate_row.setVisible(bool(donate_links()))
        p_about.addWidget(self.donate_row)
        p_about.addStretch(1)

        p_notify = page("Notifications")
        nf = QFormLayout()
        self.s_outbound_notify = QSpinBox()
        self.s_outbound_notify.setRange(0, 300)
        self.s_outbound_notify.setSuffix(" seconds")
        self.s_outbound_notify.setSpecialValueText("Until I dismiss it")
        self.s_outbound_notify.setValue(int(cfg.get("outbound_notification_seconds", 15)))
        nf.addRow("Show Outbound Watch notifications for:", self.s_outbound_notify)
        p_notify.addLayout(nf)
        note = QLabel("Normal notifications stay for 15 seconds unless you change this. "
                      "Telemetry warnings always stay until you dismiss them. "
                      "Missed notifications are listed under Outbound Watch > Recent alerts.")
        note.setWordWrap(True)
        p_notify.addWidget(note)
        p_notify.addStretch(1)

        b = QPushButton("Save settings")
        b.clicked.connect(self.on_save_settings)
        r = QHBoxLayout()
        r.addWidget(b)
        r.addStretch(1)
        outer.addLayout(r)
        self.settings_list.currentRowChanged.connect(self.settings_stack.setCurrentIndex)
        self.settings_list.setCurrentRow(0)
        self.tabs.addTab(w, "Settings && help")

    def show_donate(self):
        links = donate_links()
        if not links:
            return
        if len(links) == 1:
            QDesktopServices.openUrl(QUrl(links[0][1]))
            return
        box = QMessageBox(self)
        box.setWindowTitle(APP_NAME)
        box.setText("Support Linux Guard:")
        buttons = {box.addButton(label, QMessageBox.AcceptRole): url for label, url in links}
        box.addButton("Close", QMessageBox.RejectRole)
        box.exec()
        url = buttons.get(box.clickedButton())
        if url:
            QDesktopServices.openUrl(QUrl(url))

    # ------------------------------------------------------------ master password
    UNLOCK_SECS = 300            # after the right password, don't ask again for 5 minutes

    def unlock(self, action):
        """True if the action may go ahead. Asks for the master password when one is set."""
        if not lock.is_set() or (time.time() < self._unlocked_until and
                                 (not action.startswith("outbound-control") or lock.session_password() is not None)):
            return True

        def ask(prompt):
            d = PasswordDialog(self, "Master password", prompt)
            return d.password() if d.exec() == QDialog.Accepted else None
        ok, msg = lock.require(action, ask)
        if ok:
            self._unlocked_until = time.time() + self.UNLOCK_SECS
        elif msg and not msg.startswith("Cancelled"):
            QMessageBox.warning(self, APP_NAME, msg)
        return ok

    def _update_lock_widgets(self):
        on = lock.is_set()
        self.l_lock.setText("Set. It is asked before protection is switched off, settings change, a file is restored "
                            "from quarantine or Linux Guard is uninstalled." if on else
                            "Not set. Anyone using this computer can switch Linux Guard off.")
        self.b_lock_set.setText("Change..." if on else "Set...")
        self.b_lock_off.setEnabled(on)
        self.b_lock_reset.setEnabled(on)

    def on_lock_set(self):
        cur = None
        if lock.is_set():
            d = PasswordDialog(self, "Master password",
                               "Current Linux Guard master password (to change the master password):")
            if d.exec() != QDialog.Accepted:
                return
            cur = d.password()
            if not lock.verify(cur):
                d.err.setText("The current master password is wrong." +
                              (f" Wait {lock.paused_for()} s." if lock.paused_for() else ""))
                d.show_forgot()
                QMessageBox.warning(self, APP_NAME, "The current master password is wrong." +
                                    (f" Wait {lock.paused_for()} s." if lock.paused_for() else "") +
                                    chr(10) + lock.FORGOT_HINT)
                return
        d = PasswordDialog(self, "Master password",
                           "Choose a master password. It is asked before anyone switches Linux Guard's protection off, "
                           f"changes its settings or uninstalls it. At least {lock.MIN_LEN} characters.\n\n"
                           "If you forget it, enter your root password to reset the master password.\n\n"
                           + lock.root_message("change the master password" if lock.is_set() else
                                               "set the master password") + " when you press OK.",
                           new=True)
        if d.exec() != QDialog.Accepted:
            return
        ok, msg = lock.set_password(d.password(), cur, gui=True)
        QMessageBox.information(self, APP_NAME, msg) if ok else QMessageBox.warning(self, APP_NAME, msg)
        self._update_lock_widgets()
        self.refresh_log()

    def on_lock_off(self):
        d = PasswordDialog(self, "Master password",
                           "Linux Guard master password (to turn off the master password):")
        if d.exec() != QDialog.Accepted:
            return
        ok, msg = lock.remove(d.password(), gui=True)
        QMessageBox.information(self, APP_NAME, msg) if ok else QMessageBox.warning(self, APP_NAME, msg)
        self._update_lock_widgets()
        self.refresh_log()

    def on_lock_reset(self):
        if QMessageBox.question(self, APP_NAME, "Forgot the master password? "
                                "Enter your root password to reset the master password (a password window appears).\n"
                                "On Fedora and Bazzite, this is usually the same password you use for sudo.") != QMessageBox.Yes:
            return
        ok, msg = lock.reset_with_admin(gui=True)
        QMessageBox.information(self, APP_NAME, msg) if ok else QMessageBox.warning(self, APP_NAME, msg)
        self._update_lock_widgets()
        self.refresh_log()

    def offer_master_password(self):
        """Once, after protection is switched on: suggest a master password."""
        cfg = load_config()
        if lock.is_set() or not cfg.get("offer_master_password", True):
            return
        box = QMessageBox(self)
        box.setWindowTitle(APP_NAME)
        box.setText("Set a master password now? Then nobody else using this computer can switch Linux Guard off "
                    "or change its settings.")
        b_yes = box.addButton("Set password...", QMessageBox.AcceptRole)
        box.addButton("Not now", QMessageBox.RejectRole)
        b_never = box.addButton("Don't ask again", QMessageBox.DestructiveRole)
        box.exec()
        if box.clickedButton() is b_yes:
            self.on_lock_set()
        elif box.clickedButton() is b_never:
            cfg["offer_master_password"] = False
            save_config(cfg)

    # ------------------------------------------------------------ task plumbing
    def run_task(self, label, fn, *args, after=None):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self, APP_NAME, "Please wait until the current task finishes (or press Stop).")
            return False
        self.tabs.setCurrentIndex(0)
        self.p_label.setText(label + "...")
        self.p_bar.setRange(0, 0)
        self.p_bar.setTextVisible(True)
        self.output.appendPlainText(f"--- {time.strftime('%H:%M:%S')} {label}")
        for b in self.action_buttons:
            b.setEnabled(False)
        self.b_cancel.setEnabled(True)
        self.worker = Worker(fn, *args)
        self.worker.progress.connect(self.on_progress)
        self.worker.text.connect(self.output.appendPlainText)
        self.worker.done.connect(lambda res: self.on_done(label, res))
        if after:                       # connected BEFORE start: a quick task can't finish unnoticed
            self.worker.done.connect(lambda _res: after())
        self.worker.start()
        return True

    def on_progress(self, phase, done, total, cur):
        # show at most ~10 progress texts a second; the newest one is always shown (trailing update)
        self._prog_pending = (phase, done, total, cur)
        now = time.monotonic()
        wait = self._prog_interval - (now - getattr(self, "_prog_shown", 0.0))
        if wait <= 0:
            self._flush_progress()
        elif not self._prog_timer.isActive():
            self._prog_timer.start(int(wait * 1000) + 1)

    def _flush_progress(self):
        p = getattr(self, "_prog_pending", None)
        if p is None:
            return
        self._prog_pending = None
        self._prog_shown = time.monotonic()
        phase, done, total, cur = p
        if total:
            self.p_bar.setRange(0, total)
            self.p_bar.setValue(done)
        self.p_label.setText(f"{phase}: {done} of {total} - {cur}" if total else phase)

    def on_done(self, label, res):
        self.p_bar.setRange(0, 1)
        self.p_bar.setValue(1)
        self.p_bar.setTextVisible(False)
        for b in self.action_buttons:
            b.setEnabled(True)
        self.b_cancel.setEnabled(False)
        msg = res if isinstance(res, str) else f"{label}: finished."
        self._prog_pending = None
        self._prog_timer.stop()
        self.p_label.setText(msg)
        self.statusBar().showMessage(msg, 15000)
        self.refresh_status()
        self.refresh_quarantine()
        self.refresh_log()
        QTimer.singleShot(300, self.ask_startup)

    def ask_startup(self):
        """Startup entries that would run a found threat again: disable only after you agree."""
        pend = killer.take_pending()
        entries = [e for p in pend for e in p["entries"]]
        if not entries:
            return
        files = "\n".join(sorted({p["path"] for p in pend}))
        txt = "\n".join("  - " + e["label"] for e in entries)
        if QMessageBox.question(self, APP_NAME, f"These startup entries would run the threat again:\n\n{txt}\n\n"
                                f"Threat file(s):\n{files}\n\nDisable them now? (They are renamed, not deleted, "
                                "so this can be undone.)") == QMessageBox.Yes:
            for m in killer.disable_autostart(entries):
                self.output.appendPlainText(m)
            self.refresh_log()
        else:
            killer.write_state("pending_autostart.json", pend)

    def on_cancel(self):
        if self.worker:
            self.worker.cancelled = True
            self.p_label.setText("Stopping...")

    def show_detections(self, dets):
        for d in dets:
            add_row(self.results, [d.path, d.threat, d.engine, d.action], RED() if d.kind == "malware" else ORANGE())

    # ------------------------------------------------------------ tasks (run in the worker thread)
    def _t_prepare(self, w):
        ensure_dirs()
        if not engine.have_signatures():
            w.say("Installing the virus signatures that come with the app (works offline)...")
            engine.seed_from_bundle()
        n = quarantine.drop_self_false_positives()
        if n:
            w.say(f"Removed {n} false alarm(s) from quarantine (our own AppImage files, fixed in 1.0.1).")
        n = quarantine.purge_due()
        if n:
            w.say(f"Deleted {n} quarantined item(s) whose grace period ended.")
        return "Ready."

    def _refresh_sigs(self, w):
        """Newer signatures before a scan; never blocks the scan (offline / rate limit -> keep current ones)."""
        w.prog("Checking for newer virus signatures", 0, 0, "")
        status, msg = engine.refresh_if_needed(out=w.say)
        w.say("Signatures: " + msg)
        for ln in engine.signature_summary():
            w.say("  " + ln)
        return status

    def _t_scan(self, w, paths, full=False):
        self._refresh_sigs(w)
        if not engine.have_signatures():
            return "No virus signatures yet - connect to the internet and press 'Update signatures'."
        w.say("Scanning: " + ", ".join(paths))
        res = engine.scan_paths(paths, progress=w.prog, cancel=w.is_cancelled,
                                skip_dirs=(load_config().get("scan_exclude") or []) if full else None)
        if res.detections:
            w.prog("Dealing with threats (quarantine / cure)", 0, 0, "")
            quarantine.apply_policy_all(res.detections, source="scan")
        for e in list(res.notes[:10]) + res.errors[:10]:
            w.say("note: " + e)
        self._last_dets = res.detections
        if res.engine_failed and not res.detections:
            return "The virus scanner failed - this scan could NOT check your files (see messages below)."
        if not res.yara_used and load_config().get("use_yara", True):
            w.say("YARA rules not installed yet - press 'Update signatures' once.")
        n = len(res.detections)
        return (f"Scanned {res.scanned} files in {res.seconds:.0f} s - " +
                ("no threats found." if not n else f"{n} threat(s) found and dealt with (see list).") +
                (f" {res.unreadable} unreadable file(s) skipped." if res.unreadable else ""))

    def _t_update(self, w):
        engine.seed_from_bundle()
        ok, msgs = engine.update_all(out=w.say)
        for ln in engine.signature_summary():
            w.say("  " + ln)
        return "Signatures updated." if ok else "Update had problems - see messages below."

    def _t_watch(self, w, on):
        ok, msg = watch.watch_on() if on else watch.watch_off()
        if on and ok:
            watch.timer_on()
            if watch.media_wanted():
                mok, mmsg = watch.media_on()
                w.say("USB drives and discs are scanned when they are opened." if mok else
                      "USB / disc scanning could not be turned on: " + mmsg)
        if msg:
            w.say(msg)
        return (f"Downloads watch is {'ON' if on else 'OFF'}." if ok else "Could not change the Downloads watch: " + msg)

    def _t_email(self, w):
        cfg = load_config()
        srcs = emailscan.find_sources(cfg)
        if not srcs:
            w.say("No email stored on this computer was found. If you use Gmail in a web browser, your mail stays on "
                  "Google's servers; attachments you save go to Downloads, which the Downloads watch scans.")
            return "No local email found."
        for s in srcs:
            w.say(f"{s.client}: {s.path}" + ("" if s.curable else " (server copy - report only)"))
        self._refresh_sigs(w)
        findings, stats = emailscan.scan_email(progress=w.prog, cancel=w.is_cancelled, cfg=cfg)
        for e in stats["errors"][:10]:
            w.say("note: " + e)
        self._last_mail = findings
        return f"Checked {stats['messages']} new email(s): " + (f"{len(findings)} infected." if findings else "all clean.")

    def _t_fw(self, w, harden):
        if harden:
            ok, msg = firewall.harden(gui=True, out=w.say)
            if ok:
                w.say("Checking that games and stores can still be reached:")
                firewall.check_outbound(w.say)
        else:
            ok, msg = firewall.undo(gui=True, out=w.say)
        return msg

    def _t_checkup(self, w):
        self._refresh_sigs(w)
        dets = checkup.run_checkup(out=w.say, progress=w.prog)
        if dets:
            quarantine.apply_policy_all(dets, source="checkup")
        self._last_dets = dets
        return "Check-up finished" + (f" - {len(dets)} threat(s) dealt with." if dets else ".")

    def _t_test(self, w):
        rc = cli.cmd_test()
        self._last_dets = cli.LAST_TEST_DETS
        return "Self-test PASSED." if rc == 0 else "Self-test FAILED - see messages."

    # ------------------------------------------------------------ button handlers
    def start_scan(self, paths, label="Scan", full=False):
        self._last_dets = []
        self.run_task(label, self._t_scan, paths, full, after=lambda: self.show_detections(self._last_dets))

    def on_scan_file(self):
        files, _ = QFileDialog.getOpenFileNames(self, "Choose file(s) to scan", str(downloads_dir()))
        if files:
            self.start_scan(files, "Scanning file(s)")

    def on_scan_folder(self):
        d = QFileDialog.getExistingDirectory(self, "Choose a folder to scan", str(HOME))
        if d:
            self.start_scan([d], "Scanning folder")

    def on_update(self):
        self.run_task("Updating virus signatures", self._t_update)

    def on_watch(self):
        on = not self.state.get("watch")
        if not on and not self.unlock("watch-off"):
            return
        self.run_task("Changing Downloads watch", self._t_watch, on,
                      after=(lambda: QTimer.singleShot(500, self.offer_master_password)) if on else None)

    def on_email(self):
        self._last_mail = []
        self.run_task("Scanning email", self._t_email, after=lambda: [
            add_row(self.results, [f"{f.client}: {f.subject or '(no subject)'} - from {f.sender}",
                                   f.threat, "ClamAV", f.action], RED()) for f in self._last_mail])

    def on_firewall(self):
        fw = self.state.get("fw", {})
        if not fw.get("available"):
            QMessageBox.information(self, APP_NAME, "No firewall program (firewalld or ufw) is installed.\n\n"
                                    "Install one in a terminal, then come back:\n    " +
                                    (fw.get("install_hint") or firewall.install_hint()))
            return
        hardened = firewall.undo_possible(fw)
        if fw.get("hardened") and not hardened:
            QMessageBox.information(self, APP_NAME, "ufw is already active and hardened: uninvited incoming "
                                    "connections are denied and outgoing traffic is allowed. Nothing to do.")
            return
        if hardened:
            q = "Put the firewall back to how it was before? (one password window)"
        else:
            q = ("Harden the firewall? Uninvited incoming connections will be dropped; web, Steam and games keep "
                 "working. One password window will appear.")
        if hardened and not self.unlock("firewall-undo"):
            return
        if QMessageBox.question(self, APP_NAME, q) == QMessageBox.Yes:
            self.run_task("Undoing firewall changes" if hardened else "Hardening the firewall", self._t_fw, not hardened)

    def on_checkup(self):
        self._last_dets = []
        self.run_task("Security check-up", self._t_checkup, after=lambda: self.show_detections(self._last_dets))

    def on_test(self):
        self._last_dets = []
        self.run_task("Self-test with EICAR", self._t_test, after=lambda: self.show_detections(self._last_dets))

    def _t_packages(self, w):
        self._pkg_rep = pkgscan.audit_all()
        for ln in pkgscan.report_lines(self._pkg_rep, "Package Guard"):
            w.say(ln)
        rep = self._pkg_rep
        return f"Package Guard: {len(rep.high)} high, {len(rep.medium)} medium warning(s)."

    def _t_scan_pkg(self, w, path):
        self._pkg_rep = pkgscan.scan_pkgbuild_file(path)
        for ln in pkgscan.report_lines(self._pkg_rep, f"Package Guard: {path}"):
            w.say(ln)
        rep = self._pkg_rep
        return f"Package Guard: {len(rep.high)} high, {len(rep.medium)} medium warning(s) in {path}"

    def on_packages(self):
        self._pkg_rep = None
        self.run_task("Package Guard", self._t_packages, after=lambda: self._show_pkg_report("Package Guard"))

    def on_scan_pkg_file(self):
        f, _ = QFileDialog.getOpenFileName(self, "Choose a PKGBUILD or .install file", str(HOME), "Recipes (PKGBUILD *.install);;All files (*)")
        if f:
            self._pkg_rep = None
            self.run_task("Screening a package recipe", self._t_scan_pkg, f,
                          after=lambda: self._show_pkg_report("Recipe screen"))

    def on_scan_pkg_folder(self):
        d = QFileDialog.getExistingDirectory(self, "Choose a folder with an AUR recipe", str(HOME))
        if d:
            self._pkg_rep = None
            self.run_task("Screening a package recipe", self._t_scan_pkg, d,
                          after=lambda: self._show_pkg_report("Recipe screen"))

    def on_report_bug(self):
        txt = cli.bug_report_text()
        QGuiApplication.clipboard().setText(txt)
        opened = cli.open_url(cli.BUG_URL)
        box = QMessageBox(self)
        box.setWindowTitle("Report a bug")
        box.setText(("The bug report form is opening in your web browser (you need a GitHub account).\n\n" if opened else
                     f"Open this page to write the report:\n{cli.BUG_URL}\n\n") +
                    "The details below are already copied: paste them into the 'Status output' box of the form. "
                    "Home folder paths are shown as ~.\n\nSecurity problems: please report them privately "
                    "(see SECURITY.md), not as a public bug.")
        box.setDetailedText(txt)
        box.exec()

    def _t_uninstall(self, w, purge, remove_app):
        todo = desktop.uninstall(w.say, purge=purge, remove_app=remove_app, gui=True)
        for t in todo:
            w.say("STILL TO DO: " + t)
        return "Uninstall finished." if not todo else "Uninstall finished, but something needs doing by hand (see messages)."

    def on_uninstall(self):
        if not self.unlock("uninstall"):
            return
        box = QMessageBox(self)
        box.setWindowTitle("Uninstall Linux Guard")
        box.setIcon(QMessageBox.Warning)
        box.setText("Remove Linux Guard from this computer?\n\n"
                    "This stops the Downloads watch and the automatic updates, removes the menu entry and, if you "
                    "hardened the firewall, puts it back to how it was (a password window appears).")
        cb_data = QCheckBox("Also delete signatures, settings, the log and the quarantine\n"
                            "(files in quarantine are deleted with them)")
        cb_app = QCheckBox("Also delete the Linux Guard app file itself")
        box.setCheckBox(cb_data)
        lay = box.layout()
        lay.addWidget(cb_app, lay.rowCount(), 0, 1, lay.columnCount())
        box.setStandardButtons(QMessageBox.Yes | QMessageBox.Cancel)
        box.setDefaultButton(QMessageBox.Cancel)
        if box.exec() == QMessageBox.Yes:
            self.run_task("Uninstalling", self._t_uninstall, cb_data.isChecked(), cb_app.isChecked())

    def _selected_qid(self):
        r = self.qtable.currentRow()
        return self.qtable.item(r, 5).text() if r >= 0 and self.qtable.item(r, 5) else None

    def on_restore(self):
        qid = self._selected_qid()
        if not qid:
            return
        m = quarantine.get_item(qid) or {}
        if not self.unlock("restore"):
            return
        if QMessageBox.warning(self, APP_NAME, f"Restore this file?\n\n{m.get('original_path')}\nDetected as: "
                               f"{m.get('threat')}\n\nOnly do this if you are sure it is a false alarm.",
                               QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes:
            path, msg = quarantine.restore(qid)
            QMessageBox.information(self, APP_NAME, f"Restored to {path}" if path else msg)
            self.refresh_quarantine()
            self.refresh_log()

    def on_qdelete(self):
        qid = self._selected_qid()
        if qid and QMessageBox.question(self, APP_NAME, "Delete this item for good?") == QMessageBox.Yes:
            quarantine.delete_item(qid)
            self.refresh_quarantine()
            self.refresh_log()

    def on_qdelete_all(self):
        items = quarantine.list_items()
        if items and not self.unlock("quarantine-delete-all"):
            return
        if items and QMessageBox.question(self, APP_NAME, f"Delete all {len(items)} quarantined items for good?") == QMessageBox.Yes:
            for m in items:
                quarantine.delete_item(m["id"])
            self.refresh_quarantine()
            self.refresh_log()

    def settings_from_widgets(self, cfg):
        """The settings as shown in the Settings tab (applied to a copy of cfg)."""
        new = dict(cfg)
        if hasattr(self, "s_outbound_notify"):
            new["outbound_notification_seconds"] = int(self.s_outbound_notify.value())
        new["auto_delete_days"] = int(self.s_delete.currentData())
        y = self.s_yara.currentData()
        new["use_yara"] = y != "off"
        if y != "off":
            new["yara_action"] = y
        new["email_client"] = self.s_mail.currentData()
        new["steam_lan"] = self.s_steam.isChecked()
        new["update_before_scan"] = self.s_upd.isChecked()
        new["update_interval_min"] = int(self.s_int.value())
        for kind, sw in self.sched_widgets.items():
            k_how, k_time, k_day = watch._sched_keys(kind)
            k_md, k_date = watch._sched_extra_keys(kind)
            new[k_how] = sw["freq"].currentData() if sw["on"].isChecked() else "off"
            new[k_time] = sw["time"].time().toString("HH:mm")
            new[k_day] = sw["weekday"].currentData()
            new[k_md] = int(sw["monthday"].currentData())
            new[k_date] = sw["date"].currentData()
        new["media_usb"] = self.s_usb.isChecked()
        new["media_optical"] = self.s_opt.isChecked()
        new["media_scan_type"] = self.s_mtype.currentData()
        new["update_check"] = self.s_ucheck.isChecked()
        new["arch_news"] = self.s_archnews.isChecked()
        new["arch_news_pause"] = self.s_archpause.isChecked()
        new["tray_minimize"] = self.s_tmin.isChecked()
        new["tray_autostart"] = self.s_tauto.isChecked()
        new["appearance"] = self.s_appear.currentData()
        new["accent"] = self.s_accent.currentData()
        return new

    def on_save_settings(self):
        cfg = load_config()
        new = self.settings_from_widgets(cfg)
        timer_was = bool(self.state.get("timer")) if "timer" in self.state else watch.timer_is_on()
        timer_now = self.s_auto.isChecked()
        changed = {k for k in new if new[k] != cfg.get(k)}
        if not changed and timer_was == timer_now:
            self.statusBar().showMessage("Nothing to save - no setting was changed.", 8000)
            return
        if not self.unlock("settings"):
            return
        save_config(new)
        if "tray_autostart" in changed:
            desktop.tray_autostart_apply(new)
        if changed & {"appearance", "accent"}:
            apply_palette(QApplication.instance())
            restyle_banner(self.banner)
            restyle_banner(self.gnome_banner)
            self.refresh_status()
            self.refresh_log()
        log_action("settings", detail=", ".join(f"{k}={new[k]}" for k in sorted(changed)) +
                   (f" auto_update={timer_now}" if timer_was != timer_now else ""))
        sched = changed & {"schedule", "schedule_type", "schedule_time", "schedule_weekday",
                            "schedule_full", "schedule_full_time", "schedule_full_weekday"}
        med = changed & {"media_usb", "media_optical", "media_scan_type"}
        turned_on = (sched and (new["schedule"] != "off" or new.get("schedule_full", "off") != "off")) or (med and watch.media_wanted(new))
        if sched or med or timer_was != timer_now:
            self.run_task("Applying settings", self._t_apply, bool(sched), bool(med),
                          timer_now if timer_was != timer_now else None,
                          after=(lambda: QTimer.singleShot(500, self.offer_master_password)) if turned_on else None)
        self.statusBar().showMessage("Settings saved." + (" Press 'Harden firewall' again to apply the Steam setting."
                                                          if self.state.get("fw", {}).get("hardened") and
                                                          "steam_lan" in changed else ""), 10000)
        self.refresh_status()

    def _t_apply(self, w, sched, med, timer):
        msgs = []
        try:
            if sched:
                ok, m = watch.schedule_apply()
                st = watch.schedule_text()
                msgs.append(("Scheduled scan: " + ("off" if st == "off" else st)) if ok else
                            "Scheduled scan could not be changed: " + m)
            if med:
                ok, m = watch.media_apply()
                msgs.append(("USB / disc scanning: " + ("on" if watch.media_wanted() else "off")) if ok else
                            "USB / disc scanning could not be changed: " + m)
            if timer is not None:
                ok, m = watch.timer_on() if timer else watch.timer_off()
                msgs.append(("Automatic updates: " + ("on" if timer else "off")) if ok else
                            "Automatic updates could not be changed: " + m)
        except RuntimeError as e:          # not running from the AppImage
            msgs.append(f"Settings saved, but the background service could not be changed: {e}")
        for m in msgs:
            w.say(m)
        return "; ".join(msgs) or "Settings saved."

    # ------------------------------------------------------------ refresh
    def refresh_status(self):
        if self.status_worker and self.status_worker.isRunning():
            return
        self.status_worker = StatusWorker()
        self.status_worker.ready.connect(self.apply_status)
        self.status_worker.start()

    def open_schedule_settings(self):
        """Jump straight to the Scheduled scans page of Settings."""
        for i in range(self.tabs.count()):
            if self.tabs.tabText(i).startswith("Settings"):
                self.tabs.setCurrentIndex(i)
                break
        self.settings_list.setCurrentRow(self.settings_pages["Scheduled scans"])
        self.settings_list.setFocus()

    def _sched_refresh(self, kind):
        """Show only the fields that fit the chosen repeat, and the next-run line."""
        sw = self.sched_widgets[kind]
        f = sw["freq"].currentData()
        on = sw["on"].isChecked()
        sw["label_on"].setVisible(f != "daily")
        sw["weekday"].setVisible(f == "weekly")
        sw["monthday"].setVisible(f == "monthly")
        sw["date"].setVisible(f == "yearly")
        for key in ("freq", "weekday", "monthday", "date", "time"):
            sw[key].setEnabled(on)
        if not on:
            sw["next"].setText("Off")
            return
        cfg = dict(load_config())
        k_how, k_time, k_day = watch._sched_keys(kind)
        k_md, k_date = watch._sched_extra_keys(kind)
        cfg[k_how] = f
        cfg[k_time] = sw["time"].time().toString("HH:mm")
        cfg[k_day] = sw["weekday"].currentData()
        cfg[k_md] = int(sw["monthday"].currentData())
        cfg[k_date] = sw["date"].currentData()
        try:
            n = watch.next_run(cfg, kind, use_timer=False)
            sw["next"].setText("" if n is None else "Next run: " + n.strftime("%a %d %b, %H:%M"))
        except Exception:
            sw["next"].setText("")

    def refresh_schedule_label(self):
        try:
            self.l_sched.setText(watch.schedule_summary())
        except Exception:
            pass

    def apply_status(self, st):
        self.state = st
        self.refresh_schedule_label()
        if self.tray:
            self.tray.refresh(st, self._upd)
        info = st["info"]
        c = info["clamav"]
        if c:
            m = info.get("clamav_mtime") or 0
            age = (time.time() - m) / 86400
            d = c.get("daily", {})
            extra = []
            if info.get("lmd"):
                extra.append("LMD")
            if info.get("yara"):
                extra.append(f"YARA ({info['yara'].get('rules', '?')} rules)")
            built = info.get("daily_built")
            when = engine._ago(built) if built else (d.get("date", "")[:11])
            self.c_sig.set("Up to date" if age < 3 else f"{age:.0f} days old", GREEN() if age < 3 else ORANGE(),
                           f"ClamAV {sum(h['sigs'] for h in c.values()) / 1e6:.2f} M signatures, daily v{d.get('version')}"
                           f" ({when})" + (" + " + " + ".join(extra) if extra else "")
                           + ("\nAuto-update: on" if st["timer"] else "\nAuto-update: off")
                           + f"\nLast refresh: {engine._ago(info['last_ok']) if info.get('last_ok') else 'not yet'}")
        else:
            self.c_sig.set("Missing", RED(), "Press 'Update signatures'")
        cfg = st["cfg"]
        sched = watch.schedule_text(cfg)
        kinds = [x for x, on in (("USB", cfg.get("media_usb")), ("discs", cfg.get("media_optical"))) if on]
        self.c_watch.set("ON" if st["watch"] else "OFF", GREEN() if st["watch"] else ORANGE(),
                         ", ".join(map(str, watch_dirs(cfg))) +
                         "\nUSB / disc scan: " + (("on" if st.get("media") else "off") +
                                                  (f" ({' + '.join(kinds)})" if kinds and st.get("media") else "")
                                                  if kinds else "off") +
                         "\nScheduled: " + (sched if sched != "off" else "off") +
                         ("" if sched == "off" or st.get("schedule") else " (timer not running)") +
                         ("\nMaster password: set" if st.get("locked") else ""))
        self.b_watch.setText("Downloads watch: ON (turn off)" if st["watch"] else "Downloads watch: OFF (turn on)")
        fw = st["fw"]
        be = fw.get("backend")
        if not fw.get("available"):
            self.c_fw.set("Not installed", GREY(), "No firewall program found. Install one:\n" +
                          (fw.get("install_hint") or firewall.install_hint()))
        elif be == "ufw":
            u = fw.get("ufw") or {}
            if not fw.get("running"):
                self.c_fw.set("ufw off", RED(), "ufw is installed but switched off - press 'Harden firewall'")
            elif fw.get("hardened"):
                self.c_fw.set("Hardened", GREEN(), "ufw active and hardened\n" + u.get("defaults", ""))
            else:
                self.c_fw.set("Standard", ORANGE(), "ufw active, not hardened\n" + u.get("defaults", ""))
        elif not fw.get("running"):
            self.c_fw.set("Not running", RED(), "firewalld is not running - press 'Harden firewall'")
        elif fw.get("need_admin"):
            self.c_fw.set("Hardened" if fw.get("hardened") else "Running", GREEN(),
                          "firewalld running (details need admin)")
        elif fw.get("hardened"):
            self.c_fw.set("Hardened", GREEN(), "Uninvited incoming traffic is dropped")
        else:
            self.c_fw.set("Standard", ORANGE(), f"firewalld zone '{fw.get('default_zone')}' - press 'Harden firewall'")
        self.b_fw.setText("Undo firewall hardening" if firewall.undo_possible(fw) else
                          "Firewall already hardened" if fw.get("hardened") else "Harden firewall")
        n = st["quarantine"]
        self.c_q.set(f"{n} item{'s' if n != 1 else ''}", GREEN() if n == 0 else ORANGE(),
                     "Can't-cure threats deleted: " + delete_label(st["cfg"]["auto_delete_days"]).lower())

    def refresh_quarantine(self):
        self.qtable.setRowCount(0)
        for m in quarantine.list_items():
            da = m.get("delete_after")
            when = "never (you decide)" if not da else time.strftime("%Y-%m-%d %H:%M", time.localtime(da))
            add_row(self.qtable, [m["when"], m["threat"], m["status"] + (" - " + m["cure"] if m.get("cure") else ""),
                                  when, m["original_path"], m["id"]])

    def refresh_log(self):
        self.ltable.setRowCount(0)
        for r in reversed(read_log(500)):
            a = r.get("action", "")
            color = RED() if a in ("quarantined", "email-threat", "not-curable") else (
                GREEN() if a in ("cured", "email-cured", "update", "selftest") else None)
            shown, detail = lock.friendly_log(r)
            add_row(self.ltable, [r.get("time", ""), shown, r.get("path", ""), detail], color)

    def closeEvent(self, e):
        if (self.tray and self.tray.active and not self._quitting and
                (self.tray_only or load_config().get("tray_minimize", True))):
            e.ignore()                       # keep running in the tray; "Quit tray" really quits
            self.hide()
            self.tray.note_hidden_once()
            return
        if self.tray:
            self.tray.stop()
        if hasattr(self, "outbound_panel"):
            self.outbound_panel.stop()
        for wk in (self.worker, self.status_worker):
            if wk and wk.isRunning():
                if hasattr(wk, "cancelled"):
                    wk.cancelled = True
                wk.wait(8000)
        super().closeEvent(e)

    def showEvent(self, e):
        super().showEvent(e)
        self.refresh_status()
        self.refresh_quarantine()
        self.refresh_log()
        QTimer.singleShot(1500, self.ask_startup)


    def _build_arch_tab(self):
        """Arch news and .pacnew / .pacsave files. Hidden unless this is an Arch-based system."""
        self.arch_tab = QWidget()
        lay = QVBoxLayout(self.arch_tab)
        info = QLabel("Arch news reads the official Arch Linux news feed. A post is marked IMPORTANT when it "
                      "asks for manual intervention or mentions a package installed on this computer. "
                      "Below that are .pacnew and .pacsave files left by pacman after an update: review them "
                      "yourself with sudo pacdiff (from pacman-contrib). Linux Guard never changes or deletes them.")
        info.setWordWrap(True)
        lay.addWidget(info)
        self.arch_summary = QLabel("Not checked yet.")
        self.arch_summary.setWordWrap(True)
        lay.addWidget(self.arch_summary)
        self.arch_table = table(["Date", "Title", "Flag", "Installed packages"])
        self.arch_table.horizontalHeader().resizeSection(0, 110)
        self.arch_table.horizontalHeader().resizeSection(1, 460)
        self.arch_table.horizontalHeader().resizeSection(2, 110)
        lay.addWidget(self.arch_table, 1)
        row = QHBoxLayout()
        self.b_arch_open = QPushButton("Open link")
        self.b_arch_open.clicked.connect(self.on_arch_open)
        self.b_arch_refresh = QPushButton("Check now")
        self.b_arch_refresh.clicked.connect(self.on_arch_refresh)
        row.addWidget(self.b_arch_open)
        row.addWidget(self.b_arch_refresh)
        row.addStretch(1)
        lay.addLayout(row)
        lay.addWidget(QLabel(".pacnew / .pacsave files under /etc"))
        self.pacnew_table = table(["Date", "Kind", "Path"])
        self.pacnew_table.horizontalHeader().resizeSection(0, 150)
        self.pacnew_table.horizontalHeader().resizeSection(1, 90)
        self.pacnew_table.cellDoubleClicked.connect(self.on_pacnew_open)
        self.pacnew_table.setToolTip("Double-click a file to compare it with your current settings")
        lay.addWidget(self.pacnew_table, 1)
        self._arch_items = []
        self.tabs.addTab(self.arch_tab, "Arch news")
        if not arch_news.is_arch():
            self.tabs.setTabVisible(self.tabs.indexOf(self.arch_tab), False)

    def _start_arch_news(self):
        if not arch_news.enabled():
            return
        def run():
            try:
                arch_news.refresh(notify_user=True)
                arch_news.check_pacnew(notify_user=True)
                self.arch_ready.emit()
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()

    def _fill_arch_tab(self):
        if not hasattr(self, "arch_table") or not arch_news.is_arch():
            return
        st = arch_news._annotate(arch_news._load())
        items = list(st.get("items") or [])
        self._arch_items = items
        self.arch_table.setRowCount(0)
        for it in items:
            r = self.arch_table.rowCount()
            self.arch_table.insertRow(r)
            vals = [it.get("date") or "", it.get("title") or "",
                    "IMPORTANT" if it.get("important") else "",
                    ", ".join(it.get("matched") or [])]
            for c, v in enumerate(vals):
                self.arch_table.setItem(r, c, QTableWidgetItem(v))
        pn = arch_news.check_pacnew(notify_user=False) if arch_news.enabled() else {"files": []}
        self.pacnew_table.setRowCount(0)
        for f in pn.get("files") or []:
            r = self.pacnew_table.rowCount()
            self.pacnew_table.insertRow(r)
            for c, v in enumerate([f.get("date") or "", f.get("kind") or "", f.get("path") or ""]):
                self.pacnew_table.setItem(r, c, QTableWidgetItem(v))
        n_imp = sum(1 for it in items if it.get("important"))
        if not arch_news.enabled():
            self.arch_summary.setText("Arch news watch is OFF. Turn it on in Settings.")
        elif st.get("error"):
            self.arch_summary.setText("Could not refresh Arch news: " + str(st.get("error")))
        else:
            self.arch_summary.setText(f"{len(items)} saved post(s), {n_imp} important. "
                                      f"{self.pacnew_table.rowCount()} .pacnew / .pacsave file(s).")

    def on_arch_refresh(self):
        if not arch_news.enabled():
            self._fill_arch_tab()
            return
        def run():
            try:
                arch_news.refresh(force=True, notify_user=False)
                arch_news.check_pacnew(notify_user=False)
            except Exception:
                pass
            self.arch_ready.emit()
        threading.Thread(target=run, daemon=True).start()

    def on_pacnew_open(self, row, _col=0):
        item = self.pacnew_table.item(row, 2)
        if item is None:
            return
        from .pacnew_gui import CompareDialog
        dlg = CompareDialog(item.text(), self)
        dlg.exec()
        self._fill_arch_tab()

    def on_arch_open(self):
        row = self.arch_table.currentRow()
        if row < 0 or row >= len(self._arch_items):
            self.statusBar().showMessage("Select an Arch news post first.", 6000)
            return
        link = self._arch_items[row].get("link") or ""
        if link.startswith("https://"):
            QDesktopServices.openUrl(QUrl(link))


def app_qicon():
    """The penguin as a QIcon with every size the AppImage carries (LG_ICON_DIR/<size>/apps/APP_ID.png),
    so X11 window managers get _NET_WM_ICON and Wayland docks a sharp picture. Falls back to the user's
    installed icon, the icon theme (QIcon.fromTheme(APP_ID)) and the single LG_ICON file."""
    icon = QIcon()
    dirs = [os.environ.get("LG_ICON_DIR"), str(HOME / ".local/share/icons/hicolor"),
            str(Path(__file__).resolve().parents[2] / "packaging" / "icons")]
    for base in dirs:
        if not base or not os.path.isdir(base):
            continue
        for f in sorted(Path(base).glob(f"*/apps/{desktop.APP_ID}.png")) + sorted(Path(base).glob("linux-guard-*.png")):
            try:
                real = str(f.resolve())
            except OSError:
                continue
            if os.path.isfile(real):
                icon.addFile(real)
        if not icon.isNull():
            return icon
    icon = QIcon.fromTheme(desktop.APP_ID)
    if icon.isNull():
        f = os.environ.get("LG_ICON")
        if f and os.path.exists(f):
            icon = QIcon(str(Path(f).resolve()))
    return icon


def shipped_platform_themes():
    """Platform theme plugins that came with our Qt (e.g. {'xdgdesktopportal', 'gtk3'})."""
    import PySide6
    d = Path(PySide6.__file__).parent / "Qt" / "plugins" / "platformthemes"
    try:
        return {f.name[4:].split(".so")[0] for f in d.iterdir() if f.name.startswith("libq") and ".so" in f.name}
    except OSError:
        return set()


def _have_system_lib(name):
    import ctypes
    try:
        ctypes.CDLL(name)
        return True
    except OSError:
        return False


PORTAL = "org.freedesktop.portal.Desktop"


def portal_available():
    """True only if the desktop portal really answers on the session bus. Being listed as 'activatable' is
    not enough (i3, Sway and minimal systems list it but it fails to start, and Qt then prints qt.qpa portal
    warnings). The portal's Settings 'version' property is read; that also starts a portal that can start."""
    if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and not os.path.exists(f"/run/user/{os.getuid()}/bus"):
        return False
    import shutil
    if shutil.which("gdbus"):
        out = _run_quiet(["gdbus", "call", "--session", "--timeout", "4", "--dest", PORTAL,
                          "--object-path", "/org/freedesktop/portal/desktop", "--method",
                          "org.freedesktop.DBus.Properties.Get", "org.freedesktop.portal.Settings", "version"], 6)
        return "uint32" in out
    if shutil.which("dbus-send"):
        out = _run_quiet(["dbus-send", "--session", "--print-reply", "--reply-timeout=4000", f"--dest={PORTAL}",
                          "/org/freedesktop/portal/desktop", "org.freedesktop.DBus.Properties.Get",
                          "string:org.freedesktop.portal.Settings", "string:version"], 6)
        return "uint32" in out
    if shutil.which("busctl"):
        out = _run_quiet(["busctl", "--user", "--timeout=4", "get-property", PORTAL, "/org/freedesktop/portal/desktop",
                          "org.freedesktop.portal.Settings", "version"], 6)
        return out.strip().startswith("u ")
    return False                                       # can't ask: don't risk the warnings


def choose_platform_theme(wanted, shipped, desktop="", have_gtk3=None, portal=None):
    """The QT_QPA_PLATFORMTHEME to use. A theme we ship is kept; gtk3 is used on GNOME-like desktops when
    GTK 3 is installed; everything else (kvantum, qt5ct, qt6ct, kde, gnome, breeze...) becomes
    xdgdesktopportal, or nothing if that is missing too. Never a name Qt can't load."""
    wanted = (wanted or "").strip().lower()
    if wanted == "xdgdesktopportal" and not (portal if portal is not None else portal_available()):
        wanted = ""                                    # the portal does not answer: it would only print warnings
    if wanted in shipped and (wanted != "gtk3" or (have_gtk3 if have_gtk3 is not None
                                                  else _have_system_lib("libgtk-3.so.0"))):
        return wanted
    gnome_like = any(x in desktop.lower() for x in ("gnome", "unity", "cinnamon", "mate", "xfce", "budgie", "pantheon"))
    if gnome_like and "gtk3" in shipped and (have_gtk3 if have_gtk3 is not None else _have_system_lib("libgtk-3.so.0")):
        return "gtk3"
    if "xdgdesktopportal" in shipped and (portal if portal is not None else portal_available()):
        return "xdgdesktopportal"
    return ""


def setup_qt_env():
    """Before QApplication: drop style / theme names Qt would warn about, pick a platform theme we ship."""
    orig_theme = os.environ.get("LG_ORIG_QPA_THEME", os.environ.get("QT_QPA_PLATFORMTHEME", ""))
    os.environ.pop("QT_STYLE_OVERRIDE", None)          # we always use Fusion; avoids "invalid style override"
    theme = choose_platform_theme(orig_theme, shipped_platform_themes(), os.environ.get("XDG_CURRENT_DESKTOP", ""))
    rules = os.environ.get("QT_LOGGING_RULES", "")
    quiet = ("qt.qpa.theme.gnome.warning=false;qt.qpa.theme.dbus.warning=false;qt.qpa.services.warning=false;"
             "qt.qpa.portalfiletransfer.warning=false")
    os.environ["QT_LOGGING_RULES"] = f"{rules};{quiet}" if rules else quiet
    if theme:
        os.environ["QT_QPA_PLATFORMTHEME"] = theme
    else:
        os.environ.pop("QT_QPA_PLATFORMTHEME", None)
    return theme


def _run_quiet(cmd, timeout=3):
    import subprocess
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.SubprocessError):
        return ""



def dark_mode(app=None):
    """True if the desktop prefers dark colours. Asked in this order: LG_DARK=1/0, Qt's own answer from the
    platform theme, the desktop portal, GNOME's setting, GTK_THEME, KDE's colour scheme, a dark style name."""
    v = os.environ.get("LG_DARK")
    if v in ("0", "1"):
        return v == "1"
    try:
        cs = (app or QGuiApplication.instance()).styleHints().colorScheme()
        if cs == Qt.ColorScheme.Dark:
            return True
        if cs == Qt.ColorScheme.Light:
            return False
    except Exception:
        pass
    out = _run_quiet(["gdbus", "call", "--session", "--timeout", "2", "--dest", "org.freedesktop.portal.Desktop",
                      "--object-path", "/org/freedesktop/portal/desktop", "--method",
                      "org.freedesktop.portal.Settings.ReadOne", "org.freedesktop.appearance", "color-scheme"])
    if "uint32 1" in out:
        return True
    if "uint32 2" in out:
        return False
    out = _run_quiet(["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"])
    if "prefer-dark" in out:
        return True
    if "default" in out or "prefer-light" in out:
        gtk = _run_quiet(["gsettings", "get", "org.gnome.desktop.interface", "gtk-theme"]).lower()
        if "dark" in gtk:
            return True
    gt = os.environ.get("GTK_THEME", "").lower()
    if gt.endswith(":dark") or "-dark" in gt:
        return True
    try:
        txt = (HOME / ".config/kdeglobals").read_text(errors="ignore")
        for ln in txt.splitlines():
            if ln.startswith("ColorScheme=") or ln.startswith("LookAndFeelPackage="):
                if "dark" in ln.lower():
                    return True
    except OSError:
        pass
    style = (os.environ.get("LG_ORIG_STYLE") or "").lower()
    return "dark" in style


def _qt_scheme(app):
    try:
        cs = (app or QGuiApplication.instance()).styleHints().colorScheme()
        if cs == Qt.ColorScheme.Dark:
            return "dark"
        if cs == Qt.ColorScheme.Light:
            return "light"
    except Exception:
        pass
    return None


def apply_palette(app):
    """Fusion style with a palette built from the desktop's colours (see theme.py). Returns True for dark."""
    global CURRENT_THEME
    plat = None
    try:                                               # the palette the platform theme gave Qt (portal / GTK / KDE)
        pp = app.palette()
        plat = {"window": pp.color(QPalette.Window).getRgb()[:3], "window_fg": pp.color(QPalette.WindowText).getRgb()[:3],
                "base": pp.color(QPalette.Base).getRgb()[:3], "base_fg": pp.color(QPalette.Text).getRgb()[:3],
                "button": pp.color(QPalette.Button).getRgb()[:3], "accent": pp.color(QPalette.Highlight).getRgb()[:3]}
    except Exception:
        plat = None
    app.setStyle("Fusion")                             # built into Qt, always there: same look on every desktop
    t = theme.detect(qt_scheme=_qt_scheme(app), platform_palette=plat)
    CURRENT_THEME = t
    for k in _STATUS:
        _STATUS[k] = theme.hexc(t.status[k])
    p = QPalette()
    c = lambda x: QColor(*x)
    alt = theme.mix(t.base, t.fg, 0.06)
    mid = theme.mix(t.bg, t.fg, 0.35)
    disabled = theme.mix(t.fg, t.bg, 0.55)
    for role, col in ((QPalette.Window, t.bg), (QPalette.WindowText, t.fg), (QPalette.Base, t.base),
                      (QPalette.AlternateBase, alt), (QPalette.Text, t.base_fg), (QPalette.Button, t.button),
                      (QPalette.ButtonText, t.fg), (QPalette.ToolTipBase, t.base), (QPalette.ToolTipText, t.base_fg),
                      (QPalette.Highlight, t.accent), (QPalette.HighlightedText, t.accent_text()),
                      (QPalette.Mid, mid), (QPalette.Dark, theme.mix(t.bg, (0, 0, 0), 0.25)),
                      (QPalette.Light, theme.mix(t.bg, (255, 255, 255), 0.25)),
                      (QPalette.PlaceholderText, theme.mix(t.base_fg, t.base, 0.45))):
        p.setColor(role, c(col))
    for role in (QPalette.ButtonText, QPalette.WindowText, QPalette.Text):
        p.setColor(QPalette.Disabled, role, c(disabled))
    p.setColor(QPalette.Link, c(theme.readable(t.accent, t.bg, 4.5)))
    app.setPalette(p)
    return t.dark


def restyle_banner(banner):
    """The 'Linux Guard X is out' banner in the accent colour, with readable text."""
    t = CURRENT_THEME
    if t is None or banner is None:
        return
    bg = theme.mix(t.bg, t.accent, 0.22 if not t.dark else 0.30)
    fg = theme.readable(t.fg, bg, 4.5)
    border = theme.readable(t.accent, t.bg, 3.0)
    banner.setStyleSheet(f"QFrame {{ background: {theme.hexc(bg)}; border: 1px solid {theme.hexc(border)};"
                         " border-radius: 6px; }"
                         f"QLabel {{ color: {theme.hexc(fg)}; border: none; background: transparent; }}")


def make_app():
    """QApplication with our name, Wayland app id (= desktop file name, so the dock finds the icon) and the
    penguin window icon (every window and dialog; _NET_WM_ICON on X11)."""
    QGuiApplication.setDesktopFileName(desktop.APP_ID)
    app = QApplication.instance() or QApplication(sys.argv[:1])
    QGuiApplication.setDesktopFileName(desktop.APP_ID)
    app.setApplicationName("linux-guard")
    app.setApplicationDisplayName(APP_NAME)
    if not QIcon.themeName():
        QIcon.setThemeName("breeze")
    icon = app_qicon()
    if not icon.isNull():
        app.setWindowIcon(icon)
    return app


def _instance_path():
    base = os.environ.get("XDG_RUNTIME_DIR") or "/tmp"
    return os.path.join(base, f"linux-guard-{os.getuid()}.sock")


def _already_running(command=b"show\n"):
    """If another Linux Guard window/tray process is running, tell it to show its window and return True."""
    import socket
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        s.connect(_instance_path())
        s.sendall(command)
        return True
    except OSError:
        return False
    finally:
        s.close()


def _serve_instance(w):
    """Listen for 'show' from a second start, so there is one window and one tray icon (plain unix socket in
    a daemon thread: QtNetwork is not part of the AppImage)."""
    import socket, atexit
    path = _instance_path()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        try:
            os.unlink(path)                              # a stale file from a crash
        except OSError:
            pass
        srv.bind(path)
        os.chmod(path, 0o600)
        srv.listen(4)
    except OSError:
        srv.close()
        return None

    def loop():
        while True:
            try:
                c, _ = srv.accept()
                c.settimeout(1)
                data = b""
                try:
                    while b"\n" not in data and len(data) < 128:
                        chunk = c.recv(128 - len(data))
                        if not chunk:
                            break
                        data += chunk
                except socket.timeout:
                    pass
                finally:
                    c.close()
            except OSError:
                return
            w.instance_cmd.emit(data.decode("ascii", "ignore").strip())
    threading.Thread(target=loop, daemon=True).start()
    atexit.register(lambda: os.path.exists(path) and os.unlink(path))
    return srv


def main(tray_only=False, alert_id=None):
    setup_qt_env()
    app = make_app()
    import re
    if alert_id and not re.fullmatch(r"[0-9a-f]{32}", str(alert_id)):
        alert_id = None
    command = ("alert:" + alert_id + "\n").encode("ascii") if alert_id else (
        b"tray\n" if tray_only else b"show\n")
    if _already_running(command):
        return 0                                       # the running one shows its window; nothing else to do
    apply_palette(app)
    try:                                               # follow a dark/light switch while the window is open
        def _scheme_changed(*_a):
            apply_palette(app)
            restyle_banner(w.banner)
            restyle_banner(w.gnome_banner)
            w.refresh_status()
            w.refresh_log()
        app.styleHints().colorSchemeChanged.connect(_scheme_changed)
    except AttributeError:
        pass
    if lock.state()[0] == "legacy":
        QMessageBox.information(None, APP_NAME,
                                "Linux Guard will now move your master password to protected storage.\n\n"
                                + lock.root_message("move the master password to protected storage") + ".")
        ok, msg = lock.migrate(gui=True, automatic=True)
        if not ok and msg:
            QMessageBox.warning(None, APP_NAME, msg)
    w = Main(tray_only=tray_only)
    w._instance_server = _serve_instance(w)
    if not tray_only:
        w.show()
    if alert_id:
        w.tabs.setCurrentWidget(w.outbound_panel)
        w.outbound_panel.open_alert(alert_id)
    return app.exec()
