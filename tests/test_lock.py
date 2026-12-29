# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Protected master password tests. No real administrator password or /etc file is used."""
import contextlib, io, json, os, shutil, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

TMP = tempfile.mkdtemp(prefix="lg-lock-home-")
os.environ["HOME"] = TMP
for v in ("XDG_DATA_HOME", "XDG_CONFIG_HOME"):
    os.environ.pop(v, None)
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(W, "src"))
sys.path.insert(0, os.path.join(W, "tests"))
os.environ.update(LG_NO_UPDATE_CHECK="1", LG_NO_TRAY="1", QT_QPA_PLATFORM="offscreen")

from linuxguard import common, firewall, lock, cli, outbound_helper as H, outbound_control as C  # noqa: E402
import lock_support  # noqa: E402


class ProtectedLock(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(Path(TMP) / "etc-linux-guard", ignore_errors=True)
        lock_support.install(TMP)
        lock_support.clear()
        lock_support.calls.clear()
        lock._migrated = False
        lock._session.update(password=None, until=0.0, record=None)
        common.write_state("lock.json", {"fails": 0})
        p = mock.patch.object(firewall, "run_as_root", side_effect=lock_support.fake_root)
        self.root = p.start()
        self.addCleanup(p.stop)
        self.err = contextlib.redirect_stderr(io.StringIO())
        self.stderr = self.err.__enter__()
        self.addCleanup(self.err.__exit__, None, None, None)

    def tearDown(self):
        lock_support.clear()

    def denied(self):
        return mock.patch.object(firewall, "run_as_root", return_value=(126, ""))

    def test_default_location_is_system_owned(self):
        import subprocess
        r = subprocess.run([sys.executable, "-c",
                            "from linuxguard import lock; print(lock.LOCK_FILE); print(lock.ROOT_UID)"],
                           env=dict(os.environ, PYTHONPATH=os.path.join(W, "src")),
                           capture_output=True, text=True, check=True)
        self.assertEqual(r.stdout.splitlines(), [f"/etc/linux-guard/{os.getuid()}/master-password.json", "0"])

    def test_every_change_requires_root_and_uses_requested_wording(self):
        self.assertTrue(lock.set_password("secret99")[0])
        self.assertEqual(oct(lock.LOCK_FILE.stat().st_mode & 0o777), "0o644")
        self.assertTrue(lock.marker_file().exists())
        self.assertFalse(lock.LEGACY_FILE.exists())
        before = lock.LOCK_FILE.read_bytes()
        with self.denied() as d:
            self.assertFalse(lock.set_password("another99", "secret99")[0])
            self.assertFalse(lock.remove("secret99")[0])
            self.assertFalse(lock.reset_with_admin()[0])
            self.assertEqual(d.call_count, 3)
        self.assertEqual(before, lock.LOCK_FILE.read_bytes())
        self.assertTrue(lock.set_password("another99", "secret99", gui=True)[0])
        self.assertTrue(lock.remove("another99")[0])
        self.assertTrue(lock.set_password("secret99")[0])
        self.assertTrue(lock.reset_with_admin()[0])
        self.assertEqual([c["prompt"] for c in lock_support.calls], [
            "Enter your root password to set the master password",
            "Enter your root password to change the master password",
            "Enter your root password to turn off the master password",
            "Enter your root password to set the master password",
            "Enter your root password to reset the master password",
        ])
        self.assertFalse(lock.is_set())
        self.assertNotIn("secret99", json.dumps(lock_support.calls))

    def test_initial_set_cancelled(self):
        with self.denied():
            self.assertFalse(lock.set_password("secret99")[0])
        self.assertFalse(lock.is_set())

    def test_wrong_master_password_does_not_ask_for_root_and_pauses(self):
        lock.set_password("secret99")
        lock_support.calls.clear()
        self.assertFalse(lock.set_password("another99", "wrong")[0])
        for _ in range(lock.MAX_TRIES - 1):
            self.assertFalse(lock.remove("wrong")[0])
        self.assertGreater(lock.paused_for(), 0)
        self.assertFalse(lock.verify("secret99"))
        self.assertEqual(lock_support.calls, [])

    def test_deleting_user_config_does_not_unlock(self):
        lock.set_password("secret99")
        shutil.rmtree(common.CONF_DIR, ignore_errors=True)
        shutil.rmtree(common.STATE_DIR, ignore_errors=True)
        self.assertTrue(lock.is_set())
        self.assertFalse(lock.require("settings", lambda _: "wrong")[0])
        with self.denied() as d:
            self.assertTrue(lock.verify("secret99"))       # verification is read-only
            d.assert_not_called()

    def test_missing_or_damaged_protected_record_fails_closed(self):
        lock.set_password("secret99")
        lock.LOCK_FILE.unlink()
        self.assertEqual(lock.state()[0], "broken")
        self.assertFalse(lock.require("uninstall", lambda _: "secret99")[0])
        self.assertFalse(lock.set_password("another99")[0])
        lock.LOCK_FILE.write_text("broken")
        self.assertFalse(lock.verify("secret99"))
        self.assertTrue(lock.is_set())
        self.assertTrue(lock.reset_with_admin()[0])
        self.assertFalse(lock.is_set())

    def test_user_writable_record_is_not_trusted(self):
        lock.set_password("secret99")
        lock.LOCK_FILE.chmod(0o666)
        self.assertEqual(lock.state()[0], "broken")

    def make_legacy(self):
        salt = b"0123456789abcdef"
        kdf = {"algo": "pbkdf2", "iterations": 1000}
        rec = {"version": 1, "kdf": kdf, "salt": salt.hex(),
               "hash": lock._derive("oldpass1", salt, kdf).hex()}
        lock.LEGACY_FILE.parent.mkdir(parents=True, exist_ok=True)
        lock.LEGACY_FILE.write_text(json.dumps(rec))
        return rec

    def test_first_run_migrates_legacy_password_once(self):
        rec = self.make_legacy()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["lock", "status"]), 0)
            self.assertEqual(cli.main(["lock", "status"]), 0)
        self.assertEqual(len(lock_support.calls), 1)
        self.assertEqual(lock.state(), ("protected", rec))
        self.assertFalse(lock.LEGACY_FILE.exists())
        self.assertTrue(lock.verify("oldpass1"))

    def test_cancelled_migration_keeps_legacy_lock(self):
        self.make_legacy()
        with self.denied():
            ok, _ = lock.migrate(automatic=True)
        self.assertFalse(ok)
        self.assertEqual(lock.state()[0], "legacy")
        self.assertTrue(lock.verify("oldpass1"))

    def test_cli_prompt_mentions_reset(self):
        lock.set_password("secret99")
        self.stderr.seek(0)
        self.stderr.truncate(0)
        with mock.patch.object(sys.stdin, "isatty", return_value=True), \
             mock.patch.object(cli.getpass, "getpass", return_value="x") as ask:
            self.assertEqual(cli.ask_password("Linux Guard master password (to change settings):"), "x")
            self.assertNotIn("lock reset", self.stderr.getvalue())
            ok, msg = lock.require("settings", cli.ask_password)
            self.assertFalse(ok)
            self.assertIn(lock.FORGOT_HINT, msg)
            self.assertEqual(ask.call_args[0][0], "Linux Guard master password (to change settings): ")
        self.assertTrue(lock.had_wrong_password())
        self.assertTrue(lock.verify("secret99"))
        self.assertFalse(lock.had_wrong_password())

    def test_outbound_helper_checks_master_password(self):
        lock.set_password("secret99")
        state = Path(TMP) / "helper-state"
        with mock.patch.object(H, "LOCK_ROOT", lock.SYSTEM_DIR.parent), \
             mock.patch.object(H, "STATE", state), mock.patch.object(H, "run_nft"):
            # check_master requires root ownership, like the real installation.
            real_lstat = Path.lstat

            def lstat(path):
                st = real_lstat(path)
                if path == lock.LOCK_FILE:
                    vals = list(st)
                    vals[4] = 0
                    return os.stat_result(vals)
                return st

            with mock.patch.object(Path, "lstat", lstat):
                d = H.Daemon(os.getuid(), TMP)
                d.planner.proc = Path(TMP) / "no-proc"
                apply = {"op": "apply", "policy": {"programs": {}}, "catalog": []}
                self.assertTrue(d.handle(apply).get("locked"))
                self.assertTrue(d.handle(dict(apply, master_password="wrong")).get("locked"))
                self.assertTrue(d.handle(dict(apply, master_password="secret99"))["ok"])
                self.assertTrue(d.handle({"op": "disable"}).get("locked"))
                self.assertTrue(d.handle({"op": "status"})["ok"])
                lock.LOCK_FILE.unlink()
                self.assertTrue(d.handle(dict(apply, master_password="secret99")).get("locked"))

    def test_gui_forgot_link_resets_with_root_only(self):
        try:
            from PySide6.QtWidgets import QApplication, QMessageBox
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        lock.set_password("secret99")
        d = gui.PasswordDialog(None, "Master password", "Type the master password:")
        self.assertIn("linux-guard lock reset", d.forgot.text())
        self.assertTrue(d.forgot.isHidden())
        with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.Yes) as q, \
             mock.patch.object(QMessageBox, "information"):
            d.forgot.linkActivated.emit("#reset")
        self.assertIn("Enter your root password to reset the master password", q.call_args[0][2])
        self.assertTrue(d.was_reset)
        self.assertFalse(lock.is_set())
        self.assertTrue(lock_support.calls[-1]["gui"])
        app.processEvents()


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
