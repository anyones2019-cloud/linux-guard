# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Linux Guard desktop window (Qt 6 / PySide6; native on Wayland, falls back to X11)."""
import contextlib, io, os, sys, threading, time, traceback
from pathlib import Path

from . import qtlibs
qtlibs.preload_fallback_libs()        # before Qt: small X11 helper libraries a minimal system may lack

from PySide6.QtCore import Qt, QThread, Signal, QTimer, QSize, QTime, QUrl
from PySide6.QtGui import QIcon, QPalette, QColor, QFont, QGuiApplication, QDesktopServices
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
                               QLabel, QPushButton, QFrame, QTabWidget, QTableWidget, QTableWidgetItem,
                               QHeaderView, QProgressBar, QPlainTextEdit, QFileDialog, QMessageBox, QComboBox,
                               QCheckBox, QFormLayout, QAbstractItemView, QSpinBox, QDialog, QLineEdit,
                               QDialogButtonBox, QGroupBox, QTimeEdit, QScrollArea)

from . import __version__, APP_NAME
from .common import (ensure_dirs, load_config, save_config, DELETE_CHOICES, delete_label, read_log, read_state,
                     downloads_dir, watch_dirs, log_action, HOME, WEEKDAYS)
from . import engine, quarantine, firewall, watch, emailscan, checkup, cli, killer, desktop, lock, media, updater

GREEN, ORANGE, RED, GREY = "#2e9d4f", "#d9822b", "#d64545", "#7a7a7a"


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
        lab.setWordWrap(True)
        lay.addWidget(lab)
        form = QFormLayout()
        self.p1 = QLineEdit()
        self.p1.setEchoMode(QLineEdit.Password)
        form.addRow("New password:" if new else "Password:", self.p1)
        self.p2 = None
        if new:
            self.p2 = QLineEdit()
            self.p2.setEchoMode(QLineEdit.Password)
            form.addRow("Type it again:", self.p2)
        lay.addLayout(form)
        self.err = QLabel("")
        self.err.setStyleSheet(f"color: {RED};")
        lay.addWidget(self.err)
        bb = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        bb.accepted.connect(self._ok)
        bb.rejected.connect(self.reject)
        lay.addWidget(bb)
        self.p1.setFocus()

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
        self.detail.setStyleSheet("color: gray;")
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
        h.setSectionResizeMode(i, QHeaderView.ResizeToContents)
    h.setStretchLastSection(True)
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


class Main(QMainWindow):
    update_found = Signal(object)      # a newer release (dict) or None, from the check thread
    instance_cmd = Signal(str)         # "show" from a second start of the program

    def __init__(self, tray_only=False):
        super().__init__()
        self.tray = None
        self.tray_only = tray_only      # started by the login entry: tray icon first, window only on request
        self._quitting = False
        self._upd = None
        self.setWindowTitle(f"{APP_NAME}")
        icon = app_qicon()
        if not icon.isNull():
            self.setWindowIcon(icon)
        self.resize(1040, 760)
        self.worker = None
        self.status_worker = None
        self.state = {}
        self._unlocked_until = 0.0

        # Everything sits in a scroll area: a tiling window manager (i3, Sway, Hyprland) or a small screen at
        # scale 2 may give the window less room than it needs, and Qt would then draw the parts on top of
        # each other (blank buttons, the tabs over the button grid). Now a scroll bar appears instead.
        root = QWidget()
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)
        scroll.setWidget(root)
        self.setCentralWidget(scroll)
        self.setMinimumSize(640, 420)
        v = QVBoxLayout(root)

        head = QHBoxLayout()
        title = QLabel(f"<span style='font-size:20pt; font-weight:700'>{APP_NAME}</span>"
                       f"&nbsp;&nbsp;<span style='color:gray'>malware scanner, Downloads watch, email check, firewall</span>")
        head.addWidget(title)
        head.addStretch(1)
        v.addLayout(head)

        # "Linux Guard X is out" banner: shown only when an earlier check found a newer release
        self.banner = QFrame()
        self.banner.setFrameShape(QFrame.StyledPanel)
        self.banner.setStyleSheet("QFrame { background: #e8f1ff; border: 1px solid #3b82f6; border-radius: 6px; }"
                                  "QLabel { color: #10305f; border: none; background: transparent; }")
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
        v.addWidget(self.banner)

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
        self.b_bug = big_button("Report a bug...", "tools-report-bug",
                                "Open the bug report form on GitHub and copy the details it needs")
        btns = [self.b_file, self.b_folder, self.b_quick, self.b_full, self.b_update, self.b_watch, self.b_email,
                self.b_fw, self.b_check, self.b_test, self.b_bug, self.b_uninst]
        for i, b in enumerate(btns):
            grid.addWidget(b, i // 3, i % 3)
        v.addLayout(grid)
        self.action_buttons = btns

        self.tabs = QTabWidget()
        self.tabs.setMinimumHeight(260)
        v.addWidget(self.tabs, 1)
        self._build_scan_tab()
        self._build_quarantine_tab()
        self._build_log_tab()
        self._build_settings_tab()
        self.statusBar().showMessage(f"{APP_NAME} {__version__}")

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

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_status)
        self.timer.start(30000)
        self.run_task("Getting ready", self._t_prepare)
        self.update_found.connect(self.show_update)
        self.instance_cmd.connect(self._on_instance_cmd)
        QTimer.singleShot(0, self._boot)

    # ------------------------------------------------------------ update notice, tray
    def _boot(self):
        """After the window exists (it never waits for this): tray icon, saved update notice, then the daily check."""
        self.show_update(updater.available())
        self._init_tray()
        QTimer.singleShot(4000, self._start_update_check)

    def _start_update_check(self):
        def run():
            try:
                self.update_found.emit(updater.check(notify_user=True))
            except Exception:
                pass
        threading.Thread(target=run, daemon=True).start()      # daemon: never holds the program back at exit

    def _on_instance_cmd(self, cmd):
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
                QApplication.quit()

    def quit_app(self):
        self._quitting = True
        self.close()
        QApplication.quit()

    # ------------------------------------------------------------ tabs
    def _build_scan_tab(self):
        w = QWidget()
        lay = QVBoxLayout(w)
        top = QHBoxLayout()
        self.p_label = QLabel("Ready.")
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

    def _build_settings_tab(self):
        w = QWidget()
        outer = QVBoxLayout(w)
        form = QFormLayout()
        cfg = load_config()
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
        self.s_steam = QCheckBox("Allow Steam Remote Play / in-home streaming through the firewall")
        self.s_steam.setChecked(bool(cfg.get("steam_lan")))
        form.addRow("Firewall:", self.s_steam)
        self.s_upd = QCheckBox("Fetch the newest virus signatures before each scan (if older than the time below)")
        self.s_upd.setChecked(bool(cfg.get("update_before_scan", True)))
        form.addRow("Signatures:", self.s_upd)
        self.s_int = QSpinBox()
        self.s_int.setRange(1, 1440)
        self.s_int.setSuffix(" minutes")
        self.s_int.setValue(int(cfg.get("update_interval_min", 60)))
        form.addRow("Don't refresh more often than:", self.s_int)
        self.s_auto = QCheckBox("Update the virus signatures automatically every 6 hours")
        self.s_auto.setChecked(watch.timer_is_on())
        form.addRow("", self.s_auto)
        self.s_ucheck = QCheckBox("Once a day, check whether a newer Linux Guard is out (only asks GitHub; never installs by itself)")
        self.s_ucheck.setChecked(bool(cfg.get("update_check", True)))
        form.addRow("Program updates:", self.s_ucheck)
        self.s_tmin = QCheckBox("Closing the window keeps Linux Guard in the system tray (if the desktop has one)")
        self.s_tmin.setChecked(bool(cfg.get("tray_minimize", True)))
        form.addRow("Tray icon:", self.s_tmin)
        self.s_tauto = QCheckBox("Start the tray icon when I log in")
        self.s_tauto.setChecked(bool(cfg.get("tray_autostart", True)))
        form.addRow("", self.s_tauto)
        tnote = QLabel("No tray icon on GNOME? GNOME has no system tray of its own. Install the \"AppIndicator and "
                       "KStatusNotifierItem Support\" extension (Ubuntu has it on already; Fedora: sudo dnf install "
                       "gnome-shell-extension-appindicator, then enable it in Extensions). Without a tray Linux Guard "
                       "simply works without the icon.")
        tnote.setWordWrap(True)
        tnote.setStyleSheet("color: gray")
        form.addRow("", tnote)
        outer.addLayout(form)

        g = QGroupBox("Scheduled scan")
        gf = QFormLayout(g)
        self.s_sched = QComboBox()
        for k, label in (("off", "Off"), ("daily", "Every day"), ("weekly", "Every week"),
                         ("monthly", "Every month (on the 1st)"), ("yearly", "Every year (1 January)")):
            self.s_sched.addItem(label, k)
        self.s_sched.setCurrentIndex(max(0, self.s_sched.findData(cfg["schedule"])))
        gf.addRow("How often:", self.s_sched)
        self.s_stype = QComboBox()
        self.s_stype.addItem("Quick scan (Downloads + places malware hides)", "quick")
        self.s_stype.addItem("Full scan (whole home folder, slow)", "full")
        self.s_stype.setCurrentIndex(max(0, self.s_stype.findData(cfg["schedule_type"])))
        gf.addRow("Scan:", self.s_stype)
        self.s_time = QTimeEdit()
        self.s_time.setDisplayFormat("HH:mm")
        hh, mm = cfg["schedule_time"].split(":")
        self.s_time.setTime(QTime(int(hh), int(mm)))
        gf.addRow("At:", self.s_time)
        self.s_day = QComboBox()
        for d in WEEKDAYS:
            self.s_day.addItem(d, d)
        self.s_day.setCurrentIndex(max(0, self.s_day.findData(cfg["schedule_weekday"])))
        gf.addRow("Day (weekly):", self.s_day)
        gf.addRow(QLabel("If the laptop is off at that time, the scan runs soon after it starts."))
        outer.addWidget(g)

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
        outer.addWidget(g)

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
        outer.addWidget(g)
        self._update_lock_widgets()
        b = QPushButton("Save settings")
        b.clicked.connect(self.on_save_settings)
        r = QHBoxLayout()
        r.addWidget(b)
        r.addStretch(1)
        outer.addLayout(r)
        about = QLabel(
            "<b>How it protects you</b><br>"
            "Engines: ClamAV with official signatures, Linux Malware Detect signatures, YARA Forge core rules - "
            "refreshed automatically before scans when you are online (and every 6 hours if auto-update is on). "
            "Offline, scans simply use the signatures you already have.<br>"
            "<b>Your files are safe:</b> scanning only reads files. Clean files are never changed, moved or "
            "re-saved. Only a file that is detected is acted on:<br>"
            "1. <b>Kill</b> - if the threat is running, your programs using it are stopped (programs running as "
            "another user, e.g. the system, are only reported). If something would start it again at login "
            "(autostart, background service, scheduled task) you are asked before it is switched off.<br>"
            "2. <b>Quarantine</b> - the file is moved into a locked, scrambled store where it can't run.<br>"
            "3. <b>Cure</b> - emails and zip/tar archives get a cleaned copy with only the infected attachment/file "
            "removed. The copy is scanned again and only put back if it is clean; the original stays in quarantine.<br>"
            "4. <b>Delete</b> - ordinary infected files (programs, scripts, documents) can't be disinfected by any "
            "Linux scanner, so they stay in quarantine and are deleted after the time chosen above. Until then you "
            "can restore a false alarm from the Quarantine tab. YARA 'suspicious' matches are never auto-deleted.<br><br>"
            "<b>Honest limits</b><br>"
            "No scanner catches everything, especially brand-new malware. Scans are on demand, scheduled, the "
            "Downloads watch and USB drives / discs when they are opened - files elsewhere are checked when you scan "
            "them. The master password stops other people switching Linux Guard off through the app; it can't stop "
            "someone who is already logged in as you from deleting its settings in a terminal. A big DDoS attack fills your internet line "
            "before it reaches this laptop; only your internet provider can stop that. The firewall makes the laptop "
            "ignore uninvited connections and port scans, and your games/Steam keep working because outgoing "
            "connections are never blocked.")
        about.setWordWrap(True)
        about.setTextFormat(Qt.RichText)
        outer.addWidget(about)
        outer.addStretch(1)
        sa = QScrollArea()
        sa.setWidgetResizable(True)
        sa.setFrameShape(QFrame.NoFrame)
        sa.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        sa.setWidget(w)
        self.tabs.addTab(sa, "Settings && help")

    # ------------------------------------------------------------ master password
    UNLOCK_SECS = 300            # after the right password, don't ask again for 5 minutes

    def unlock(self, action):
        """True if the action may go ahead. Asks for the master password when one is set."""
        if not lock.is_set() or time.time() < self._unlocked_until:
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
            d = PasswordDialog(self, "Master password", "Type the current master password:")
            if d.exec() != QDialog.Accepted:
                return
            cur = d.password()
            if not lock.verify(cur):
                QMessageBox.warning(self, APP_NAME, "The current master password is wrong." +
                                    (f" Wait {lock.paused_for()} s." if lock.paused_for() else ""))
                return
        d = PasswordDialog(self, "Master password",
                           "Choose a master password. It is asked before anyone switches Linux Guard's protection off, "
                           f"changes its settings or uninstalls it. At least {lock.MIN_LEN} characters.\n\n"
                           "If you forget it, 'Forgot it...' removes it after the computer's administrator password.",
                           new=True)
        if d.exec() != QDialog.Accepted:
            return
        ok, msg = lock.set_password(d.password(), cur)
        QMessageBox.information(self, APP_NAME, msg) if ok else QMessageBox.warning(self, APP_NAME, msg)
        self._update_lock_widgets()
        self.refresh_log()

    def on_lock_off(self):
        d = PasswordDialog(self, "Master password", "Type the master password to turn it off:")
        if d.exec() != QDialog.Accepted:
            return
        ok, msg = lock.remove(d.password())
        QMessageBox.information(self, APP_NAME, msg) if ok else QMessageBox.warning(self, APP_NAME, msg)
        self._update_lock_widgets()
        self.refresh_log()

    def on_lock_reset(self):
        if QMessageBox.question(self, APP_NAME, "Forgot the master password? It can be removed with the computer's "
                                "administrator password (a password window appears).") != QMessageBox.Yes:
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
            add_row(self.results, [d.path, d.threat, d.engine, d.action], RED if d.kind == "malware" else ORANGE)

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
                                   f.threat, "ClamAV", f.action], RED) for f in self._last_mail])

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
        new["auto_delete_days"] = int(self.s_delete.currentData())
        y = self.s_yara.currentData()
        new["use_yara"] = y != "off"
        if y != "off":
            new["yara_action"] = y
        new["email_client"] = self.s_mail.currentData()
        new["steam_lan"] = self.s_steam.isChecked()
        new["update_before_scan"] = self.s_upd.isChecked()
        new["update_interval_min"] = int(self.s_int.value())
        new["schedule"] = self.s_sched.currentData()
        new["schedule_type"] = self.s_stype.currentData()
        new["schedule_time"] = self.s_time.time().toString("HH:mm")
        new["schedule_weekday"] = self.s_day.currentData()
        new["media_usb"] = self.s_usb.isChecked()
        new["media_optical"] = self.s_opt.isChecked()
        new["media_scan_type"] = self.s_mtype.currentData()
        new["update_check"] = self.s_ucheck.isChecked()
        new["tray_minimize"] = self.s_tmin.isChecked()
        new["tray_autostart"] = self.s_tauto.isChecked()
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
        log_action("settings", detail=", ".join(f"{k}={new[k]}" for k in sorted(changed)) +
                   (f" auto_update={timer_now}" if timer_was != timer_now else ""))
        sched = changed & {"schedule", "schedule_type", "schedule_time", "schedule_weekday"}
        med = changed & {"media_usb", "media_optical", "media_scan_type"}
        turned_on = (sched and new["schedule"] != "off") or (med and watch.media_wanted(new))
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

    def apply_status(self, st):
        self.state = st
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
            self.c_sig.set("Up to date" if age < 3 else f"{age:.0f} days old", GREEN if age < 3 else ORANGE,
                           f"ClamAV {sum(h['sigs'] for h in c.values()) / 1e6:.2f} M signatures, daily v{d.get('version')}"
                           f" ({when})" + (" + " + " + ".join(extra) if extra else "")
                           + ("\nAuto-update: on" if st["timer"] else "\nAuto-update: off")
                           + (f"\nLast refresh: {engine._ago(info['last_ok'])}" if info.get("last_ok") else ""))
        else:
            self.c_sig.set("Missing", RED, "Press 'Update signatures'")
        cfg = st["cfg"]
        sched = watch.schedule_text(cfg)
        kinds = [x for x, on in (("USB", cfg.get("media_usb")), ("discs", cfg.get("media_optical"))) if on]
        self.c_watch.set("ON" if st["watch"] else "OFF", GREEN if st["watch"] else ORANGE,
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
            self.c_fw.set("Not installed", GREY, "No firewall program found. Install one:\n" +
                          (fw.get("install_hint") or firewall.install_hint()))
        elif be == "ufw":
            u = fw.get("ufw") or {}
            if not fw.get("running"):
                self.c_fw.set("ufw off", RED, "ufw is installed but switched off - press 'Harden firewall'")
            elif fw.get("hardened"):
                self.c_fw.set("Hardened", GREEN, "ufw active and hardened\n" + u.get("defaults", ""))
            else:
                self.c_fw.set("Standard", ORANGE, "ufw active, not hardened\n" + u.get("defaults", ""))
        elif not fw.get("running"):
            self.c_fw.set("Not running", RED, "firewalld is not running - press 'Harden firewall'")
        elif fw.get("need_admin"):
            self.c_fw.set("Hardened" if fw.get("hardened") else "Running", GREEN,
                          "firewalld running (details need admin)")
        elif fw.get("hardened"):
            self.c_fw.set("Hardened", GREEN, "Uninvited incoming traffic is dropped")
        else:
            self.c_fw.set("Standard", ORANGE, f"firewalld zone '{fw.get('default_zone')}' - press 'Harden firewall'")
        self.b_fw.setText("Undo firewall hardening" if firewall.undo_possible(fw) else
                          "Firewall already hardened" if fw.get("hardened") else "Harden firewall")
        n = st["quarantine"]
        self.c_q.set(f"{n} item{'s' if n != 1 else ''}", GREEN if n == 0 else ORANGE,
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
            color = RED if a in ("quarantined", "email-threat", "not-curable") else (
                GREEN if a in ("cured", "email-cured", "update", "selftest") else None)
            add_row(self.ltable, [r.get("time", ""), a, r.get("path", ""), r.get("detail", "")], color)

    def closeEvent(self, e):
        if (self.tray and self.tray.active and not self._quitting and
                (self.tray_only or load_config().get("tray_minimize", True))):
            e.ignore()                       # keep running in the tray; "Quit tray" really quits
            self.hide()
            self.tray.note_hidden_once()
            return
        if self.tray:
            self.tray.stop()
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


def apply_palette(app):
    app.setStyle("Fusion")                             # built into Qt, always there: same look on every desktop
    if not dark_mode(app):
        app.setPalette(app.style().standardPalette())  # Fusion's own light colours, whatever the theme says
        return False
    p = QPalette()
    base, win, text = QColor(35, 38, 41), QColor(42, 46, 50), QColor(230, 230, 230)
    for role, col in ((QPalette.Window, win), (QPalette.WindowText, text), (QPalette.Base, base),
                      (QPalette.AlternateBase, win), (QPalette.Text, text), (QPalette.Button, win),
                      (QPalette.ButtonText, text), (QPalette.ToolTipBase, base), (QPalette.ToolTipText, text),
                      (QPalette.Highlight, QColor(61, 174, 233)), (QPalette.HighlightedText, QColor(0, 0, 0)),
                      (QPalette.Mid, QColor(150, 150, 150))):
        p.setColor(role, col)
    for role in (QPalette.ButtonText, QPalette.WindowText, QPalette.Text):
        p.setColor(QPalette.Disabled, role, QColor(120, 120, 120))
    p.setColor(QPalette.Link, QColor(61, 174, 233))
    app.setPalette(p)
    return True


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
                data = c.recv(16)
                c.close()
            except OSError:
                return
            w.instance_cmd.emit(data.decode("ascii", "ignore").strip())
    threading.Thread(target=loop, daemon=True).start()
    atexit.register(lambda: os.path.exists(path) and os.unlink(path))
    return srv


def main(tray_only=False):
    setup_qt_env()
    app = make_app()
    if _already_running(b"tray\n" if tray_only else b"show\n"):
        return 0                                       # the running one shows its window; nothing else to do
    apply_palette(app)
    try:                                               # follow a dark/light switch while the window is open
        app.styleHints().colorSchemeChanged.connect(lambda *_a: apply_palette(app))
    except AttributeError:
        pass
    w = Main(tray_only=tray_only)
    w._instance_server = _serve_instance(w)
    if not tray_only:
        w.show()
    return app.exec()
