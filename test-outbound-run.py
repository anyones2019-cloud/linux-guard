#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Try Outbound Watch from this source checkout without changing an installed Linux Guard.
Games are read from your real home folder. Test settings and logs go to ~/linux-guard-outbound-test-data.
"""
import os, shutil, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    if os.geteuid() == 0:
        print("Run this test launcher as your normal user, without sudo.", file=sys.stderr)
        return 2
    args = sys.argv[1:]
    if not args:
        args = ["gui"]
    if args[0] not in ("gui", "outbound", "lock"):
        print("Use: ./test-outbound-run.sh [gui | outbound ... | lock ...]", file=sys.stderr)
        return 2
    if args[:2] in (["outbound", "on"], ["outbound", "off"]):
        print("The test launcher does not install a background user service. "
              "Use './test-outbound-run.sh outbound watch' to watch in this terminal.", file=sys.stderr)
        return 2

    home = Path.home()
    test = Path(os.environ.get("LG_OUTBOUND_TEST_DIR") or home / "linux-guard-outbound-test-data")
    runtime = test / "squashfs-root"
    bundled = runtime / "usr/python/bin/python3"
    original_conf = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config") / "linux-guard"
    test.mkdir(parents=True, exist_ok=True, mode=0o700)

    if args[0] == "gui":
        imported = False
        try:
            import importlib.util
            imported = os.environ.get("LG_TEST_USE_APPIMAGE") != "1" and importlib.util.find_spec("PySide6") is not None
        except (ImportError, ValueError):
            pass
        if not imported or (bundled.exists() and sys.executable != str(bundled)):
            if not bundled.exists():
                image = Path(os.environ.get("LG_TEST_APPIMAGE") or "")
                if not os.environ.get("LG_TEST_APPIMAGE"):
                    candidates = [home / "Applications/Linux-Guard-x86_64.AppImage"]
                    for c in candidates:
                        if c.is_file():
                            image = c
                if not os.environ.get("LG_TEST_APPIMAGE") and not image.is_file():
                    found = shutil.which("linux-guard")
                    if found:
                        image = Path(found).resolve()
                if not image.is_file():
                    print("The window needs PySide6. No installed Linux Guard AppImage was found.\n"
                          "Set LG_TEST_APPIMAGE=/path/to/Linux-Guard-x86_64.AppImage and try again.\n"
                          "Terminal commands work without it: ./test-outbound-run.sh outbound list",
                          file=sys.stderr)
                    return 2
                print("Unpacking a separate copy of your installed AppImage to reuse its window libraries...",
                      flush=True)
                unpack = test / "unpack"
                shutil.rmtree(unpack, ignore_errors=True)
                unpack.mkdir()
                r = subprocess.run([str(image), "--appimage-extract"], cwd=unpack,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
                if r.returncode != 0 or not (unpack / "squashfs-root/usr/python/bin/python3").exists():
                    print("Could not reuse that AppImage: " + (r.stderr or "unexpected contents").strip(),
                          file=sys.stderr)
                    return 2
                shutil.rmtree(runtime, ignore_errors=True)
                (unpack / "squashfs-root").rename(runtime)
                unpack.rmdir()
            env = dict(os.environ)
            env["PYTHONPATH"] = str(ROOT / "src") + os.pathsep + str(runtime / "usr/share/linux-guard/app")
            env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1",
                       LG_FALLBACK_LIBS=str(runtime / "usr/lib/fallback"),
                       LG_ICON_DIR=str(runtime / "usr/share/icons/hicolor"),
                       LG_CLAM_DIR=str(runtime / "usr/clamav"),
                       LG_BUNDLED_DB=str(runtime / "usr/share/linux-guard/db"))
            env.pop("PYTHONHOME", None)
            if env.get("WAYLAND_DISPLAY") and not env.get("QT_QPA_PLATFORM"):
                env["QT_QPA_PLATFORM"] = "wayland;xcb"
            os.execve(str(bundled), [str(bundled), str(Path(__file__).resolve()), *args], env)

    # Keep the real HOME so installed games are found; separate only Linux Guard's own storage.
    original_lock = original_conf / "master-password.json"
    os.environ["XDG_DATA_HOME"] = str(test / "data")
    os.environ["XDG_CONFIG_HOME"] = str(test / "config")
    os.environ["LG_NO_UPDATE_CHECK"] = "1"
    os.environ["LG_NO_TRAY"] = "1"
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(ROOT / "src"))
    for k in ("APPIMAGE", "APPDIR"):
        os.environ.pop(k, None)

    from linuxguard import desktop, lock
    desktop.reconcile = lambda *args, **kwargs: None
    # Respect the master password of the installed copy, without changing it.
    lock.LEGACY_FILE = original_lock
    os.environ["LG_TEST_LEGACY_LOCK"] = str(original_lock)

    if args[0] == "outbound":
        from linuxguard import cli
        return cli.main(args)

    if args[0] == "lock":
        from linuxguard import cli
        if original_lock.exists() and args[1:] != ["status"]:
            print("Your installed Linux Guard already has a master password in its old user folder. "
                  "The test launcher leaves it unchanged so that the installed version keeps working.",
                  file=sys.stderr)
            return 2
        cmd = args[1] if len(args) > 1 else "status"
        if cmd not in ("status", "set", "change", "off", "reset") or len(args) > 2:
            print("Use: ./test-outbound-run.sh lock status|set|change|off|reset", file=sys.stderr)
            return 2
        return cli.cmd_lock(cmd)

    from linuxguard import qtlibs
    qtlibs.preload_fallback_libs()
    from linuxguard.gui import RED  # noqa: F401  (also loads the app theme)
    from PySide6.QtWidgets import QApplication, QInputDialog, QLineEdit, QMessageBox
    from linuxguard.outbound_gui import OutboundPanel

    if lock.state()[0] == "legacy":
        QMessageBox.information(None, "Linux Guard",
                                "Your installed Linux Guard has a master password in its old user folder. "
                                "This test window uses it without moving it. The installed new version moves it "
                                "to protected storage on its first start.")

    def outbound_status():
        from linuxguard import outbound
        return outbound.service_status()

    class Window(OutboundPanel):
        def __init__(self):
            self.unlocked_until = 0
            super().__init__(self)
            self.setWindowTitle("Linux Guard - Outbound Watch (test branch)")
            self.watch_toggle_allowed = False
            self.show_watch(outbound_status())
            self.resize(1100, 720)

        def unlock(self, action):
            if not lock.is_set() or (time.time() < self.unlocked_until and lock.session_password() is not None):
                return True

            def ask(prompt):
                from linuxguard.gui import PasswordDialog, QDialog
                d = PasswordDialog(self, "Master password", prompt)
                return d.password() if d.exec() == QDialog.Accepted else None
            ok, msg = lock.require(action, ask)
            if ok:
                self.unlocked_until = time.time() + 300
            elif msg and not msg.startswith("Cancelled"):
                QMessageBox.warning(self, "Linux Guard", msg)
            return ok

        def closeEvent(self, event):
            self.stop()
            event.accept()

    app = QApplication(sys.argv[:1])
    w = Window()
    w.show()
    w.refresh()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
