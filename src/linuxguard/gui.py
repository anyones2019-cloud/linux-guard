# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Linux Guard desktop window (Qt 6 / PySide6; native on Wayland, falls back to X11)."""
import contextlib, io, os, sys, time, traceback
from pathlib import Path

from PySide6.QtCore import Qt, QThread, Signal, QTimer, QSize
from PySide6.QtGui import QIcon, QPalette, QColor, QFont, QGuiApplication
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
                               QLabel, QPushButton, QFrame, QTabWidget, QTableWidget, QTableWidgetItem,
                               QHeaderView, QProgressBar, QPlainTextEdit, QFileDialog, QMessageBox, QComboBox,
                               QCheckBox, QFormLayout, QAbstractItemView, QSpinBox)

from . import __version__, APP_NAME
from .common import (ensure_dirs, load_config, save_config, DELETE_CHOICES, delete_label, read_log, read_state,
                     downloads_dir, watch_dirs, log_action, HOME)
from . import engine, quarantine, firewall, watch, emailscan, checkup, cli, killer, desktop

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
        st.update(info=info, watch=watch.watch_is_on(), timer=watch.timer_is_on(),
                  quarantine=len(quarantine.list_items()), cfg=cfg, last_update=read_state("last_update.json"))
        self.ready.emit(st)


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
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME}")
        icon = os.environ.get("LG_ICON")
        if icon and os.path.exists(icon):
            self.setWindowIcon(QIcon(icon))
        self.resize(1040, 760)
        self.worker = None
        self.status_worker = None
        self.state = {}

        root = QWidget()
        self.setCentralWidget(root)
        v = QVBoxLayout(root)

        head = QHBoxLayout()
        title = QLabel(f"<span style='font-size:20pt; font-weight:700'>{APP_NAME}</span>"
                       f"&nbsp;&nbsp;<span style='color:gray'>malware scanner, Downloads watch, email check, firewall</span>")
        head.addWidget(title)
        head.addStretch(1)
        v.addLayout(head)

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
        btns = [self.b_file, self.b_folder, self.b_quick, self.b_full, self.b_update, self.b_watch, self.b_email,
                self.b_fw, self.b_check, self.b_test, self.b_uninst]
        for i, b in enumerate(btns):
            grid.addWidget(b, i // 3, i % 3)
        v.addLayout(grid)
        self.action_buttons = btns

        self.tabs = QTabWidget()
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

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh_status)
        self.timer.start(30000)
        self.run_task("Getting ready", self._t_prepare)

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
        lay.addWidget(QLabel("Files here are locked and scrambled so they can't run. Restore only if you are sure "
                             "it was a false alarm. Items are deleted automatically when their time is up."))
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
        outer.addLayout(form)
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
            "No scanner catches everything, especially brand-new malware. Scans are on demand plus the Downloads "
            "watch - files elsewhere are checked when you scan them. A big DDoS attack fills your internet line "
            "before it reaches this laptop; only your internet provider can stop that. The firewall makes the laptop "
            "ignore uninvited connections and port scans, and your games/Steam keep working because outgoing "
            "connections are never blocked.")
        about.setWordWrap(True)
        about.setTextFormat(Qt.RichText)
        outer.addWidget(about)
        outer.addStretch(1)
        self.tabs.addTab(w, "Settings && help")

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
        self.run_task("Changing Downloads watch", self._t_watch, not self.state.get("watch"))

    def on_email(self):
        self._last_mail = []
        self.run_task("Scanning email", self._t_email, after=lambda: [
            add_row(self.results, [f"{f.client}: {f.subject or '(no subject)'} - from {f.sender}",
                                   f.threat, "ClamAV", f.action], RED) for f in self._last_mail])

    def on_firewall(self):
        hardened = self.state.get("fw", {}).get("hardened")
        if hardened:
            q = "Put the firewall back to how it was before? (asks for your password)"
        else:
            q = ("Harden the firewall? Uninvited incoming connections will be dropped; web, Steam and games keep "
                 "working. A password window will appear.")
        if QMessageBox.question(self, APP_NAME, q) == QMessageBox.Yes:
            self.run_task("Undoing firewall changes" if hardened else "Hardening the firewall", self._t_fw, not hardened)

    def on_checkup(self):
        self._last_dets = []
        self.run_task("Security check-up", self._t_checkup, after=lambda: self.show_detections(self._last_dets))

    def on_test(self):
        self._last_dets = []
        self.run_task("Self-test with EICAR", self._t_test, after=lambda: self.show_detections(self._last_dets))

    def _t_uninstall(self, w, purge, remove_app):
        todo = desktop.uninstall(w.say, purge=purge, remove_app=remove_app, gui=True)
        for t in todo:
            w.say("STILL TO DO: " + t)
        return "Uninstall finished." if not todo else "Uninstall finished, but something needs doing by hand (see messages)."

    def on_uninstall(self):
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
        if items and QMessageBox.question(self, APP_NAME, f"Delete all {len(items)} quarantined items for good?") == QMessageBox.Yes:
            for m in items:
                quarantine.delete_item(m["id"])
            self.refresh_quarantine()
            self.refresh_log()

    def on_save_settings(self):
        cfg = load_config()
        cfg["auto_delete_days"] = int(self.s_delete.currentData())
        y = self.s_yara.currentData()
        cfg["use_yara"] = y != "off"
        if y != "off":
            cfg["yara_action"] = y
        cfg["email_client"] = self.s_mail.currentData()
        cfg["steam_lan"] = self.s_steam.isChecked()
        cfg["update_before_scan"] = self.s_upd.isChecked()
        cfg["update_interval_min"] = int(self.s_int.value())
        save_config(cfg)
        log_action("settings", detail=f"auto-delete={cfg['auto_delete_days']} yara={y} email={cfg['email_client']} "
                                      f"steam_lan={cfg['steam_lan']}")
        self.statusBar().showMessage("Settings saved." + (" Press 'Harden firewall' again to apply the Steam setting."
                                                          if self.state.get("fw", {}).get("hardened") else ""), 10000)
        self.refresh_status()

    # ------------------------------------------------------------ refresh
    def refresh_status(self):
        if self.status_worker and self.status_worker.isRunning():
            return
        self.status_worker = StatusWorker()
        self.status_worker.ready.connect(self.apply_status)
        self.status_worker.start()

    def apply_status(self, st):
        self.state = st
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
        self.c_watch.set("ON" if st["watch"] else "OFF", GREEN if st["watch"] else ORANGE,
                         ", ".join(map(str, watch_dirs(st["cfg"]))))
        self.b_watch.setText("Downloads watch: ON (turn off)" if st["watch"] else "Downloads watch: OFF (turn on)")
        fw = st["fw"]
        if not fw.get("available"):
            self.c_fw.set("Not found", GREY, "firewalld is not installed")
        elif not fw.get("running"):
            self.c_fw.set("Not running", RED, "Press 'Harden firewall'")
        elif fw.get("hardened"):
            self.c_fw.set("Hardened", GREEN, "Uninvited incoming traffic is dropped")
        else:
            self.c_fw.set("Standard", ORANGE, f"Zone '{fw.get('default_zone')}' - press 'Harden firewall'")
        self.b_fw.setText("Undo firewall hardening" if fw.get("hardened") else "Harden firewall")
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


def dark_mode():
    try:
        txt = (HOME / ".config/kdeglobals").read_text(errors="ignore")
        for ln in txt.splitlines():
            if ln.startswith("ColorScheme=") or ln.startswith("LookAndFeelPackage="):
                if "dark" in ln.lower():
                    return True
    except OSError:
        pass
    return False


def apply_palette(app):
    app.setStyle("Fusion")
    if not dark_mode():
        return
    p = QPalette()
    base, win, text = QColor(35, 38, 41), QColor(42, 46, 50), QColor(230, 230, 230)
    for role, col in ((QPalette.Window, win), (QPalette.WindowText, text), (QPalette.Base, base),
                      (QPalette.AlternateBase, win), (QPalette.Text, text), (QPalette.Button, win),
                      (QPalette.ButtonText, text), (QPalette.ToolTipBase, base), (QPalette.ToolTipText, text),
                      (QPalette.Highlight, QColor(61, 174, 233)), (QPalette.HighlightedText, QColor(0, 0, 0)),
                      (QPalette.Mid, QColor(150, 150, 150))):
        p.setColor(role, col)
    p.setColor(QPalette.Disabled, QPalette.ButtonText, QColor(120, 120, 120))
    app.setPalette(p)


def main():
    QGuiApplication.setDesktopFileName(desktop.APP_ID)   # Wayland app id -> taskbar icon (matches the .desktop file name)
    app = QApplication(sys.argv[:1])
    app.setApplicationName("linux-guard")
    app.setApplicationDisplayName(APP_NAME)
    if not QIcon.themeName():
        QIcon.setThemeName("breeze")
    apply_palette(app)
    w = Main()
    w.show()
    return app.exec()
