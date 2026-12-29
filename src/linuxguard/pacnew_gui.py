# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Side-by-side viewer for a .pacnew or .pacsave file. Read-only until the user confirms an action."""
import os
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QTextCharFormat, QTextCursor
from PySide6.QtWidgets import (QDialog, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QPlainTextEdit,
                               QCheckBox, QMessageBox, QWidget)

from . import pacnew_view
from . import firewall

COLORS = {
    "changed": QColor("#ffe08a"),
    "removed": QColor("#f4b4b4"),
    "added": QColor("#b7e4b0"),
}


class CompareDialog(QDialog):
    def __init__(self, side_path, parent=None):
        super().__init__(parent)
        self.side_path = str(side_path)
        self.current, self.side, self.kind = pacnew_view.pair_paths(self.side_path)
        self.setWindowTitle("Linux Guard - compare settings")
        self.resize(1000, 640)
        lay = QVBoxLayout(self)
        heads = QHBoxLayout()
        heads.addWidget(QLabel("<b>Your current settings</b>"), 1)
        right_title = "New settings from the update" if self.kind == "pacnew" else "Saved old settings (.pacsave)"
        heads.addWidget(QLabel(f"<b>{right_title}</b>"), 1)
        lay.addLayout(heads)
        paths = QHBoxLayout()
        self.left_path = QLabel(str(self.current))
        self.right_path = QLabel(str(self.side))
        paths.addWidget(self.left_path, 1)
        paths.addWidget(self.right_path, 1)
        lay.addLayout(paths)
        panes = QHBoxLayout()
        font = QFont("monospace")
        font.setStyleHint(QFont.Monospace)
        self.left = QPlainTextEdit()
        self.right = QPlainTextEdit()
        for pane in (self.left, self.right):
            pane.setReadOnly(True)
            pane.setFont(font)
            pane.setLineWrapMode(QPlainTextEdit.NoWrap)
        panes.addWidget(self.left, 1)
        panes.addWidget(self.right, 1)
        lay.addLayout(panes, 1)
        self.only_diff = QCheckBox("Show only differences")
        self.only_diff.toggled.connect(self.reload)
        lay.addWidget(self.only_diff)
        self.b_read = QPushButton("Read with administrator rights")
        self.b_read.clicked.connect(self.on_read_root)
        self.b_read.hide()
        lay.addWidget(self.b_read)
        self._root_text = {}
        note = QLabel("Nothing is changed until you press a button and confirm. "
                      "A timestamped backup is kept first. "
                      "To merge by hand, use pacdiff.")
        note.setWordWrap(True)
        lay.addWidget(note)
        buttons = QHBoxLayout()
        self.b_keep = QPushButton("Keep mine")
        self.b_use = QPushButton("Use new")
        self.b_merge = QPushButton("Merge with pacdiff")
        self.b_close = QPushButton("Close")
        self.b_keep.clicked.connect(self.on_keep)
        self.b_use.clicked.connect(self.on_use)
        self.b_merge.clicked.connect(self.on_merge)
        self.b_close.clicked.connect(self.reject)
        for b in (self.b_keep, self.b_use, self.b_merge):
            buttons.addWidget(b)
        buttons.addStretch(1)
        buttons.addWidget(self.b_close)
        lay.addLayout(buttons)
        self.left.verticalScrollBar().valueChanged.connect(self.right.verticalScrollBar().setValue)
        self.right.verticalScrollBar().valueChanged.connect(self.left.verticalScrollBar().setValue)
        self.left.horizontalScrollBar().valueChanged.connect(self.right.horizontalScrollBar().setValue)
        self.right.horizontalScrollBar().valueChanged.connect(self.left.horizontalScrollBar().setValue)
        self.reload()

    def _read(self, path):
        if str(path) in self._root_text:
            return self._root_text[str(path)], ""
        text, err = pacnew_view.read_text(path)
        if err == "denied":
            return "", "This file is not readable without administrator rights."
        if err == "missing":
            return "", "(this file does not exist)"
        if err:
            return "", err
        return text, ""

    def reload(self):
        left, lerr = self._read(self.current)
        right, rerr = self._read(self.side)
        rows = pacnew_view.diff_lines(left, right)
        if self.only_diff.isChecked():
            rows = [r for r in rows if r[4] != "equal"]
        self._fill(self.left, [(r[0], r[1], r[4]) for r in rows], lerr)
        self._fill(self.right, [(r[2], r[3], r[4]) for r in rows], rerr)
        denied = "administrator" in (lerr + rerr)
        self.b_read.setVisible(denied)

    def _fill(self, pane, rows, err):
        pane.clear()
        if err:
            pane.setPlainText(err)
            return
        cursor = pane.textCursor()
        first = True
        for no, text, tag in rows:
            if not first:
                cursor.insertText("\n")
            first = False
            num = f"{no:4d} " if no else "     "
            fmt = QTextCharFormat()
            if tag in COLORS and (no is not None or text):
                fmt.setBackground(COLORS[tag])
            cursor.insertText(num + text, fmt)
        pane.moveCursor(QTextCursor.Start)


    def on_read_root(self):
        import shlex
        parts = []
        for path in (self.current, self.side):
            q = shlex.quote(str(path))
            parts.append(f"echo '-----LGFILE {path}-----'")
            parts.append(f"if [ -r {q} ]; then cat -- {q}; else echo '-----LGDENIED-----'; fi")
        script = "#!/bin/bash\n" + "\n".join(parts) + "\n"
        rc, out = firewall.run_as_root(script, gui=True)
        if rc != 0:
            QMessageBox.warning(self, "Read settings", out or "The files could not be read.")
            return
        chunks = out.split("-----LGFILE ")
        for chunk in chunks[1:]:
            header, _, body = chunk.partition("-----\n")
            path = header.replace("-----", "").strip()
            if "-----LGDENIED-----" in body:
                continue
            self._root_text[path] = body
        self.reload()

    def _confirm(self, title, text):
        return QMessageBox.question(self, title, text, QMessageBox.Yes | QMessageBox.No, QMessageBox.No) == QMessageBox.Yes

    def _privileged(self, action):
        script = pacnew_view.root_script(action, self.side_path)
        return firewall.run_as_root(script, gui=True)

    def _needs_root(self):
        import os
        side = self.side
        parent = side.parent
        return not os.access(side, os.W_OK) or not os.access(parent, os.W_OK)

    def on_keep(self):
        if not self._confirm("Keep mine",
                             f"Remove {self.side.name} and keep your current settings?\n\n"
                             f"A timestamped backup of {self.side.name} is saved first."):
            return
        try:
            if self._needs_root():
                rc, out = self._privileged("keep-mine")
                if rc != 0:
                    QMessageBox.warning(self, "Keep mine", out or "The change was not made.")
                    return
            else:
                pacnew_view.keep_mine(self.side_path)
        except OSError as e:
            QMessageBox.warning(self, "Keep mine", str(e))
            return
        QMessageBox.information(self, "Keep mine", "Your settings were kept. The extra file was removed, and a backup was saved.")
        self.accept()

    def on_use(self):
        if not self._confirm("Use new",
                             f"Replace {self.current.name} with {self.side.name}?\n\n"
                             "A timestamped backup of your current settings is saved first."):
            return
        try:
            if self._needs_root() or not os.access(self.current.parent, os.W_OK):
                rc, out = self._privileged("use-new")
                if rc != 0:
                    QMessageBox.warning(self, "Use new", out or "The change was not made.")
                    return
            else:
                pacnew_view.use_new(self.side_path)
        except OSError as e:
            QMessageBox.warning(self, "Use new", str(e))
            return
        QMessageBox.information(self, "Use new", "The new settings are now in place. A backup of the old settings was saved.")
        self.accept()

    def on_merge(self):
        QMessageBox.information(
            self, "Merge with pacdiff",
            "Linux Guard does not merge these files for you.\n\n"
            "To compare and merge them yourself, open a terminal and run:\n\n"
            f"    {pacnew_view.pacdiff_command()}\n\n"
            "pacdiff comes from the pacman-contrib package.")
