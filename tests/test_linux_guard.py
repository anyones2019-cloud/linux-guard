# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Linux Guard tests. Real ClamAV engine + real signatures; the only "malware" used is the
harmless EICAR test string. Run:  tests/run-tests.sh"""
import os, sys, tempfile, shutil, time, json, zipfile, tarfile, subprocess, threading, unittest, mailbox
from pathlib import Path
from email.message import EmailMessage

TMP_HOME = tempfile.mkdtemp(prefix="lg-test-home-")
os.environ["HOME"] = TMP_HOME
for v in ("XDG_DATA_HOME", "XDG_CONFIG_HOME"):
    os.environ.pop(v, None)
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("LG_CLAM_DIR", os.path.join(W, "work/clamav"))
os.environ.setdefault("LG_BUNDLED_DB", os.path.join(W, "work/bundled-db"))
sys.path.insert(0, os.path.join(W, "src"))

from linuxguard import common, engine, quarantine, emailscan, firewall, watch, killer, cli  # noqa: E402

def _cleanup_home():
    for r, dirs, files in os.walk(TMP_HOME):
        for n in dirs + files:
            try:
                os.chmod(os.path.join(r, n), 0o700)
            except OSError:
                pass
    shutil.rmtree(TMP_HOME, ignore_errors=True)


import atexit  # noqa: E402
atexit.register(_cleanup_home)

EICAR = engine.eicar_bytes()
CLEAN = b"just a normal file\n"


def set_cfg(**kw):
    c = dict(common.DEFAULTS)
    c.update(kw)
    common.save_config(c)


def reset():
    for d in (common.QUAR_DIR, common.STATE_DIR):
        if d.exists():
            for p in d.rglob("*"):
                try:
                    os.chmod(p, 0o700)
                except OSError:
                    pass
            shutil.rmtree(d)
    if common.LOG_FILE.exists():
        common.LOG_FILE.unlink()
    common.ensure_dirs()
    set_cfg()


def mail(subject, attach=None, name="file.bin"):
    m = EmailMessage()
    m["From"] = "Alice <alice@example.com>"
    m["To"] = "david@example.com"
    m["Subject"] = subject
    m["Date"] = "Sun, 06 Dec 2026 10:00:00 +0000"
    m.set_content("Hello David,\nFrom here on the body has a From line.\n")
    if attach is not None:
        m.add_attachment(attach, maintype="application", subtype="octet-stream", filename=name)
    return m.as_bytes()


class T00Setup(unittest.TestCase):
    def test_seed_from_bundle(self):
        common.ensure_dirs()
        engine.seed_from_bundle()
        self.assertTrue(engine.have_signatures())
        self.assertFalse((common.DB_DIR / "freshclam.dat").exists(), "update ID must never be shipped")
        self.assertTrue(any(common.LMD_DIR.glob("rfxn.*")))
        info = engine.signature_info()
        self.assertIn("daily", info["clamav"])


class T10Scan(unittest.TestCase):
    def setUp(self):
        reset()
        engine.seed_from_bundle()
        self.d = tempfile.mkdtemp(dir=TMP_HOME)

    def test_clean_files_untouched_and_eicar_found(self):
        clean = os.path.join(self.d, "clean.txt")
        open(clean, "wb").write(CLEAN)
        os.utime(clean, (1_000_000_000, 1_000_000_000))
        bad = os.path.join(self.d, "eicar.com")
        open(bad, "wb").write(EICAR)
        res = engine.scan_paths([self.d])
        self.assertEqual(res.scanned, 2)
        self.assertEqual([os.path.basename(d.path) for d in res.detections], ["eicar.com"])
        self.assertEqual(open(clean, "rb").read(), CLEAN)
        self.assertEqual(os.stat(clean).st_mtime, 1_000_000_000, "scanning must not modify clean files")
        self.assertTrue(os.path.exists(bad), "scan alone must not move anything")

    def test_policy_quarantine_scrambled_locked_then_delete_later(self):
        bad = os.path.join(self.d, "eicar.com")
        open(bad, "wb").write(EICAR)
        res = engine.scan_paths([bad])
        quarantine.apply_policy_all(res.detections)
        self.assertFalse(os.path.exists(bad))
        items = quarantine.list_items()
        self.assertEqual(len(items), 1)
        m = items[0]
        data = common.QUAR_DIR / m["id"] / "data"
        self.assertEqual(os.stat(data).st_mode & 0o777, 0)
        os.chmod(data, 0o600)
        self.assertNotIn(b"EICAR", data.read_bytes(), "quarantined copy must be scrambled")
        os.chmod(data, 0)
        self.assertGreater(m["delete_after"], time.time() + 6 * 86400)
        self.assertEqual(quarantine.purge_due(), 0)
        self.assertEqual(quarantine.purge_due(now=time.time() + 8 * 86400), 1)
        self.assertEqual(quarantine.list_items(), [])

    def test_delete_immediately_setting(self):
        set_cfg(auto_delete_days=0)
        bad = os.path.join(self.d, "eicar.com")
        open(bad, "wb").write(EICAR)
        res = engine.scan_paths([bad])
        quarantine.apply_policy_all(res.detections)
        self.assertFalse(os.path.exists(bad))
        self.assertEqual(quarantine.list_items(), [])
        self.assertIn("deleted", [r["action"] for r in common.read_log()])

    def test_restore_false_alarm_and_allowlist(self):
        bad = os.path.join(self.d, "eicar.com")
        open(bad, "wb").write(EICAR)
        os.chmod(bad, 0o640)
        res = engine.scan_paths([bad])
        quarantine.apply_policy_all(res.detections)
        qid = quarantine.list_items()[0]["id"]
        path, _ = quarantine.restore(qid)
        self.assertEqual(path, bad)
        self.assertEqual(open(bad, "rb").read(), EICAR)
        self.assertEqual(os.stat(bad).st_mode & 0o777, 0o640)
        self.assertEqual(engine.scan_paths([bad]).detections, [], "restored file is remembered as a false alarm")

    def test_zip_cure_keeps_clean_members(self):
        z = os.path.join(self.d, "pack.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("eicar.com", EICAR)
            zf.writestr("docs/readme.txt", "keep me\n")
        res = engine.scan_paths([z])
        self.assertEqual(len(res.detections), 1)
        quarantine.apply_policy_all(res.detections)
        with zipfile.ZipFile(z) as zf:
            self.assertEqual(zf.namelist(), ["docs/readme.txt"])
            self.assertEqual(zf.read("docs/readme.txt"), b"keep me\n")
        m = quarantine.list_items()[0]
        self.assertEqual(m["status"], "cured")
        self.assertEqual(engine.scan_paths([z]).detections, [])

    def test_targz_cure(self):
        t = os.path.join(self.d, "pack.tar.gz")
        src = os.path.join(self.d, "src")
        os.mkdir(src)
        open(os.path.join(src, "eicar.com"), "wb").write(EICAR)
        open(os.path.join(src, "ok.txt"), "wb").write(CLEAN)
        with tarfile.open(t, "w:gz") as tf:
            tf.add(src, arcname="src")
        shutil.rmtree(src)
        res = engine.scan_paths([t])
        quarantine.apply_policy_all(res.detections)
        with tarfile.open(t) as tf:
            names = tf.getnames()
        self.assertIn("src/ok.txt", names)
        self.assertNotIn("src/eicar.com", names)

    def test_zip_with_only_virus_is_not_curable(self):
        z = os.path.join(self.d, "only.zip")
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("eicar.com", EICAR)
        res = engine.scan_paths([z])
        quarantine.apply_policy_all(res.detections)
        self.assertFalse(os.path.exists(z))
        self.assertEqual(quarantine.list_items()[0]["status"], "quarantined")

    def test_eml_cure(self):
        e = os.path.join(self.d, "invoice.eml")
        open(e, "wb").write(mail("Invoice", EICAR, "invoice.exe"))
        res = engine.scan_paths([e])
        quarantine.apply_policy_all(res.detections)
        txt = open(e, "rb").read()
        self.assertIn(b"Linux Guard removed this attachment", txt)
        self.assertIn(b"Hello David", txt)
        self.assertNotIn(b"EICAR", txt)

    def test_kill_running_copy_and_find_autostart(self):
        script = os.path.join(self.d, "trojan.sh")
        open(script, "wb").write(b"#!/bin/sh\nsleep 300\nexit 0\n# " + EICAR + b"\n")
        os.chmod(script, 0o755)
        p = subprocess.Popen(["/bin/sh", script])
        time.sleep(0.5)
        killer.AUTOSTART_DIR.mkdir(parents=True, exist_ok=True)
        ad = killer.AUTOSTART_DIR / "evil.desktop"
        ad.write_text(f"[Desktop Entry]\nType=Application\nExec={script}\n")
        res = engine.scan_paths([script])
        self.assertEqual(len(res.detections), 1)
        quarantine.apply_policy_all(res.detections)
        p.wait(timeout=10)
        self.assertIsNotNone(p.returncode, "running copy must be stopped")
        d = res.detections[0]
        self.assertTrue(any("stopped" in s for s in d.stopped))
        self.assertEqual([e["type"] for e in d.autostart], ["autostart"])
        self.assertTrue(ad.exists(), "autostart is only disabled after the user confirms")
        pend = killer.take_pending()
        msgs = killer.disable_autostart([e for x in pend for e in x["entries"]])
        self.assertFalse(ad.exists())
        self.assertTrue((killer.AUTOSTART_DIR / ("evil.desktop" + killer.DISABLED_SUFFIX)).exists())

    @unittest.skipUnless(engine.yara_available(), "yara-python not installed")
    def test_yara_suspicious_warn_and_quarantine(self):
        import yara
        common.YARA_DIR.mkdir(parents=True, exist_ok=True)
        yara.compile(source='rule TEST_MARKER { strings: $a = "LINUX-GUARD-YARA-TEST-MARKER" condition: $a }').save(
            str(common.YARA_DIR / "core.yarc"))
        engine._YARA_RULES = None
        f = os.path.join(self.d, "odd.bin")
        open(f, "wb").write(b"xx LINUX-GUARD-YARA-TEST-MARKER yy")
        res = engine.scan_paths([f])
        self.assertEqual([(d.engine, d.kind) for d in res.detections], [("YARA", "suspicious")])
        quarantine.apply_policy_all(res.detections)
        self.assertTrue(os.path.exists(f), "default: YARA hit is a warning only")
        set_cfg(yara_action="quarantine")
        res = engine.scan_paths([f])
        quarantine.apply_policy_all(res.detections)
        self.assertFalse(os.path.exists(f))
        self.assertIsNone(quarantine.list_items()[0]["delete_after"], "YARA-only hits are never auto-deleted")
        os.unlink(common.YARA_DIR / "core.yarc")
        engine._YARA_RULES = None


class T20Email(unittest.TestCase):
    def setUp(self):
        reset()
        engine.seed_from_bundle()
        for p in (".thunderbird", ".local/share/local-mail"):
            shutil.rmtree(os.path.join(TMP_HOME, p), ignore_errors=True)

    def _tb_profile(self):
        prof = os.path.join(TMP_HOME, ".thunderbird", "abc.default-release")
        os.makedirs(os.path.join(prof, "Mail", "Local Folders"))
        os.makedirs(os.path.join(prof, "ImapMail", "imap.example.com"))
        open(os.path.join(prof, "prefs.js"), "w").write("// prefs\n")
        return prof

    def test_mbox_splitter(self):
        f = os.path.join(TMP_HOME, "t.mbox")
        mb = mailbox.mbox(f)
        for i in range(3):
            mb.add(mail(f"m{i}"))
        mb.flush()
        mb.close()
        self.assertEqual(len(list(emailscan.mbox_messages(f))), 3)

    def test_thunderbird_mbox_clean_attachment_and_incremental(self):
        prof = self._tb_profile()
        inbox = os.path.join(prof, "Mail", "Local Folders", "Inbox")
        mb = mailbox.mbox(inbox)
        mb.add(mail("Clean one"))
        mb.add(mail("Your invoice", EICAR, "invoice.pdf.exe"))
        mb.add(mail("Photos", b"\x89PNG fake image", "cat.png"))
        mb.flush()
        mb.close()
        open(inbox + ".msf", "w").write("index")
        imap = os.path.join(prof, "ImapMail", "imap.example.com", "INBOX")
        mb = mailbox.mbox(imap)
        mb.add(mail("Server copy", EICAR, "bad.exe"))
        mb.flush()
        mb.close()
        imap_before = open(imap, "rb").read()
        srcs = emailscan.find_sources()
        self.assertEqual(sorted((s.client, s.curable) for s in srcs),
                         [("Thunderbird", True), ("Thunderbird (IMAP copy)", False)])
        findings, stats = emailscan.scan_email()
        self.assertEqual(stats["messages"], 4)
        self.assertEqual(len(findings), 2)
        subjects = [m["subject"] for m in mailbox.mbox(inbox)]
        self.assertEqual(subjects, ["Clean one", "Your invoice", "Photos"])
        body = open(inbox, "rb").read()
        self.assertNotIn(b"EICAR", body)
        self.assertIn(b"Linux Guard removed this attachment", body)
        self.assertIn(b"cat.png", body)
        self.assertFalse(os.path.exists(inbox + ".msf"), "Thunderbird index removed so it rebuilds")
        self.assertEqual(open(imap, "rb").read(), imap_before, "server copies are report-only")
        self.assertTrue(any("mail program" in f.action for f in findings))
        self.assertEqual(len(quarantine.list_items()), 1)
        # incremental: unchanged Local Folders mbox is skipped; the IMAP one stays (not cleaned)
        findings2, stats2 = emailscan.scan_email()
        self.assertLessEqual(stats2["messages"], 1)

    def test_kmail_maildir(self):
        md = os.path.join(TMP_HOME, ".local/share/local-mail/inbox")
        os.makedirs(os.path.dirname(md), exist_ok=True)
        box = mailbox.Maildir(md, create=True)
        k1 = box.add(mail("hi"))
        k2 = box.add(mail("bad", EICAR, "x.exe"))
        set_cfg(email_client="kmail")
        findings, stats = emailscan.scan_email()
        self.assertEqual(len(findings), 1)
        box = mailbox.Maildir(md)
        self.assertEqual(len(box), 2)
        self.assertNotIn(b"EICAR", box.get_bytes(k2))
        self.assertIn(b"removed", box.get_bytes(k2))

    def test_no_mail_found(self):
        set_cfg(email_client="auto")
        self.assertEqual(emailscan.scan_email()[0], [])


class T30Firewall(unittest.TestCase):
    def test_scripts_are_valid_and_reversible(self):
        nm = [{"uuid": "u-1", "device": "wlp2s0", "name": "Dave's \"wifi\" $(x)", "zone": "home"}]
        h = firewall.harden_script("FedoraWorkstation", "off", nm, True, False, {"net.ipv4.tcp_syncookies": "1"})
        u = firewall.undo_script({"prev_zone": "FedoraWorkstation", "prev_log": "off", "nm": nm,
                                  "prev_sysctl": {"net.ipv4.tcp_syncookies": "1"}})
        for s in (h, u):
            r = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("--set-target=DROP", h)
        self.assertIn("--add-service=kdeconnect", h)
        self.assertNotIn("$(x)", h)
        self.assertIn("--remove-service=steam-streaming", h)
        self.assertIn('--set-default-zone="$TARGET"', u)
        self.assertIn("'FedoraWorkstation' FedoraWorkstation public", u)
        self.assertIn("connection.zone 'home'", u)
        self.assertIn("--delete-zone", u)
        self.assertIn("rm -f /etc/sysctl.d/90-linux-guard.conf", u)



class T40Watch(unittest.TestCase):
    def setUp(self):
        reset()
        engine.seed_from_bundle()

    def test_watch_detects_download_after_rename(self):
        dl = os.path.join(TMP_HOME, "Downloads")
        os.makedirs(dl, exist_ok=True)
        stop = threading.Event()
        logs = []
        t = threading.Thread(target=watch.run_watch, kwargs={"dirs": [dl], "log": logs.append, "stop": stop.is_set})
        t.start()
        time.sleep(1)
        part = os.path.join(dl, "setup.exe.part")
        open(part, "wb").write(EICAR)
        os.rename(part, os.path.join(dl, "setup.exe"))
        open(os.path.join(dl, "notes.txt"), "wb").write(CLEAN)
        deadline = time.time() + 60
        while time.time() < deadline and os.path.exists(os.path.join(dl, "setup.exe")):
            time.sleep(0.5)
        stop.set()
        t.join(10)
        self.assertFalse(os.path.exists(os.path.join(dl, "setup.exe")), logs)
        self.assertEqual(open(os.path.join(dl, "notes.txt"), "rb").read(), CLEAN)
        self.assertTrue(any("FOUND" in l for l in logs), logs)


class T50Cli(unittest.TestCase):
    def test_status_settings_selftest(self):
        reset()
        self.assertEqual(cli.main(["settings", "auto-delete", "30"]), 0)
        self.assertEqual(common.load_config()["auto_delete_days"], 30)
        self.assertEqual(cli.main(["status"]), 0)
        self.assertEqual(cli.main(["test"]), 0)
        self.assertEqual(quarantine.list_items(), [], "self-test cleans up after itself")


class T60Gui(unittest.TestCase):
    def test_window_builds_offscreen(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        w = gui.Main()
        w.show()
        deadline = time.time() + 30
        while w.worker and w.worker.isRunning() and time.time() < deadline:
            app.processEvents()
            time.sleep(0.05)
        app.processEvents()
        self.assertEqual(w.tabs.count(), 4)
        self.assertTrue(w.b_fw.text())
        deadline = time.time() + 30
        while w.status_worker and w.status_worker.isRunning() and time.time() < deadline:
            app.processEvents()
            time.sleep(0.05)
        w.timer.stop()
        w.close()



class T70SelfHitFix(unittest.TestCase):
    def setUp(self):
        reset()
        engine.seed_from_bundle()
        self.d = tempfile.mkdtemp(dir=TMP_HOME)

    def test_eicar_bytes_correct_and_absent_from_shipped_files(self):
        official = engine.eicar_bytes()
        self.assertEqual(len(official), 68)
        self.assertTrue(official.startswith(b"X5O!P"))
        self.assertTrue(official.endswith(b"H+H*"))
        # neither source nor compiled bytecode of the app may contain the test string
        src_root = Path(__file__).resolve().parents[1] / "src" / "linuxguard"
        for f in src_root.rglob("*"):
            if f.suffix in (".py", ".pyc") and f.is_file():
                self.assertNotIn(official, f.read_bytes(), f"test string leaked into {f}")
        import py_compile, tempfile as tf
        for src in src_root.glob("*.py"):
            with tf.TemporaryDirectory() as td:
                dest = Path(td) / (src.name + "c")
                py_compile.compile(str(src), cfile=str(dest), doraise=True)
                self.assertNotIn(official, dest.read_bytes(), f"test string leaked into {src.name} bytecode")

    def test_scan_skips_appimage_mount_paths_and_our_data(self):
        fake = Path(self.d) / "tmp" / ".mount_Linux-nJfdKL" / "usr" / "share" / "linux-guard" / "app" / "linuxguard" / "__pycache__"
        fake.mkdir(parents=True)
        bad = fake / "engine.cpython-312.pyc"
        bad.write_bytes(engine.eicar_bytes())
        clean = Path(self.d) / "tmp" / "notes.txt"
        clean.write_bytes(CLEAN)
        files, skipped = engine.collect_files([str(Path(self.d) / "tmp")])
        self.assertNotIn(str(bad), files)
        self.assertIn(str(clean), files)
        res = engine.scan_paths([str(Path(self.d) / "tmp")])
        self.assertEqual(res.detections, [])
        self.assertTrue(bad.exists())

    def test_readonly_is_reported_not_copied(self):
        ro = Path(self.d) / "rodir"
        ro.mkdir()
        bad = ro / "eicar.com"
        bad.write_bytes(engine.eicar_bytes())
        os.chmod(ro, 0o555)
        self.addCleanup(lambda: (os.chmod(ro, 0o755), None))
        self.assertTrue(engine.is_readonly_path(str(bad)))
        res = engine.scan_paths([str(bad)])
        self.assertEqual(len(res.detections), 1)
        quarantine.apply_policy_all(res.detections)
        self.assertTrue(bad.exists(), "read-only file must be left in place")
        self.assertEqual(res.detections[0].qid, "")
        self.assertIn("read-only", res.detections[0].action)
        self.assertEqual(quarantine.list_items(), [])

    def test_clear_false_drops_mount_eicar_only(self):
        # a real (simulated) user file in quarantine should be kept
        keep = Path(self.d) / "real.com"
        keep.write_bytes(engine.eicar_bytes())
        res = engine.scan_paths([str(keep)])
        quarantine.apply_policy_all(res.detections)
        self.assertEqual(len(quarantine.list_items()), 1)
        keep_id = quarantine.list_items()[0]["id"]
        # fake the 1.0.0 self-hit entries
        for name in ("nJfdKL", "cehimi"):
            qid = "20261206-fake-" + name
            d = common.QUAR_DIR / qid
            d.mkdir()
            meta = {"id": qid, "time": time.time(), "when": "2026-12-06 15:00",
                    "original_path": f"/tmp/.mount_Linux-{name}/usr/share/linux-guard/app/linuxguard/__pycache__/engine.cpython-312.pyc",
                    "threat": "{HEX}test.test.eicar.1040.UNOFFICIAL", "engine": "Linux Malware Detect",
                    "kind": "malware", "source": "scan", "status": "copied", "delete_after": None, "cure": ""}
            (d / "meta.json").write_text(json.dumps(meta))
            (d / "data").write_bytes(b"x")
        self.assertEqual(len(quarantine.list_items()), 3)
        n = quarantine.drop_self_false_positives()
        self.assertEqual(n, 2)
        left = quarantine.list_items()
        self.assertEqual([m["id"] for m in left], [keep_id])


class T80Refresh(unittest.TestCase):
    """Scan-time signature refresh: never blocks a scan, never hammers the mirror."""

    def setUp(self):
        reset()
        engine.seed_from_bundle()
        self.calls = 0
        self._ua, self._on = engine.update_all, engine.online
        engine.update_all = self.fake_update
        engine.online = lambda *a, **k: True
        self.result = (True, ["ok"])

    def tearDown(self):
        engine.update_all, engine.online = self._ua, self._on

    def fake_update(self, out=print, quick=False, wait=300):
        self.calls += 1
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    def state(self, **kw):
        common.write_state("last_update.json", kw)

    def test_recent_update_is_skipped(self):
        self.state(time=time.time(), ok=True, ok_time=time.time() - 600, backoff_until=0)
        st, msg = engine.refresh_if_needed(out=lambda *a: None)
        self.assertEqual(st, "recent")
        self.assertEqual(self.calls, 0)

    def test_old_update_refreshes(self):
        self.state(time=time.time() - 7200, ok=True, ok_time=time.time() - 7200, backoff_until=0)
        st, _ = engine.refresh_if_needed(out=lambda *a: None)
        self.assertEqual((st, self.calls), ("updated", 1))

    def test_interval_is_configurable(self):
        set_cfg(update_interval_min=5)
        self.state(time=time.time(), ok=True, ok_time=time.time() - 600, backoff_until=0)
        self.assertEqual(engine.refresh_if_needed(out=lambda *a: None)[0], "updated")

    def test_switched_off(self):
        set_cfg(update_before_scan=False)
        self.assertEqual(engine.refresh_if_needed(out=lambda *a: None)[0], "disabled")
        self.assertEqual(self.calls, 0)
        self.assertEqual(engine.refresh_if_needed(out=lambda *a: None, scheduled=True)[0], "updated")

    def test_offline_never_raises_and_backs_off(self):
        engine.online = lambda *a, **k: False
        st, msg = engine.refresh_if_needed(out=lambda *a: None)
        self.assertEqual(st, "offline")
        self.assertIn("signatures we have", msg)
        engine.online = lambda *a, **k: True
        st, _ = engine.refresh_if_needed(out=lambda *a: None)
        self.assertEqual(st, "backoff")
        self.assertEqual(self.calls, 0)
        st, _ = engine.refresh_if_needed(out=lambda *a: None, force=True)
        self.assertEqual(st, "updated")

    def test_failure_is_reported_not_raised(self):
        self.result = (False, ["ClamAV: update FAILED - boom"])
        st, msg = engine.refresh_if_needed(out=lambda *a: None)
        self.assertEqual(st, "failed")
        self.result = RuntimeError("disk exploded")
        st, msg = engine.refresh_if_needed(out=lambda *a: None, force=True)
        self.assertEqual(st, "failed")
        self.assertIn("disk exploded", msg)

    def test_update_all_records_backoff_after_rate_limit(self):
        engine.update_all = self._ua
        orig = (engine.update_clamav, engine.update_lmd, engine.update_yara)
        try:
            engine.update_clamav = lambda out, quick=False: (False, "ERROR: Received 429 from mirror, blocked")
            engine.update_lmd = lambda out, quick=False: (True, "up to date")
            engine.update_yara = lambda out, force=False, quick=False: (True, "up to date")
            ok, msgs = engine.update_all(out=lambda *a: None)
        finally:
            engine.update_clamav, engine.update_lmd, engine.update_yara = orig
        self.assertFalse(ok)
        st = common.read_state("last_update.json")
        self.assertTrue(st["rate_limited"])
        self.assertGreater(st["backoff_until"], time.time() + 3600)
        self.assertTrue(any("wait" in m for m in msgs))

    def test_update_lock_is_exclusive(self):
        a = engine.UpdateLock(0).__enter__()
        try:
            with self.assertRaises(BlockingIOError):
                engine.UpdateLock(0).__enter__()
        finally:
            a.__exit__()
        engine.UpdateLock(0).__enter__().__exit__()

    def test_signature_summary_lines(self):
        lines = engine.signature_summary()
        self.assertEqual(len(lines), 3)
        self.assertIn("ClamAV", lines[0])

    def test_cli_no_update_and_scan_shows_signatures(self):
        d = tempfile.mkdtemp()
        Path(d, "a.txt").write_text("hi\n")
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["scan", "--no-update", d])
        self.assertEqual(rc, 0)
        self.assertIn("skipped (--no-update)", buf.getvalue())
        self.assertIn("million signatures", buf.getvalue())
        self.assertEqual(self.calls, 0)
        shutil.rmtree(d)

    def test_cli_auto_update_goes_through_refresh(self):
        import io, contextlib
        self.state(time=time.time(), ok=True, ok_time=time.time() - 60, backoff_until=0)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["update", "--quiet", "--auto"]), 0)
        self.assertEqual(self.calls, 0)

    def test_seed_copy_is_atomic(self):
        d = Path(tempfile.mkdtemp())
        with self.assertRaises(OSError):
            engine._copy_atomic(d / "missing", d / "dst")
        self.assertEqual(list(d.iterdir()), [])
        shutil.rmtree(d)

    def test_summary_without_signatures_says_so(self):
        info = {"clamav": {}, "lmd": None, "yara": None, "last_ok": None, "last_try": None}
        lines = engine.signature_summary(info)
        self.assertIn("No signatures downloaded yet", lines[2])

    def test_freshclam_conf_is_gentle_and_rootless(self):
        txt = engine.freshclam_conf(quick=True).read_text()
        self.assertIn("MaxAttempts 1", txt)
        self.assertIn("DatabaseOwner ", txt)
        self.assertIn(str(common.DB_DIR), txt)
        self.assertIn("ConnectTimeout 10", txt)

    def test_version_compare(self):
        self.assertTrue(engine._ver_gt("2026120790478", "2026120690478"))
        self.assertFalse(engine._ver_gt("abc", "1"))
        self.assertTrue(engine._ver_gt("5", "abc"))


class T81ScanEdges(unittest.TestCase):
    def setUp(self):
        reset()
        engine.seed_from_bundle()
        self.d = Path(tempfile.mkdtemp(prefix="lg-edge-"))

    def tearDown(self):
        for p in self.d.rglob("*"):
            try:
                os.chmod(p, 0o700)
            except OSError:
                pass
        shutil.rmtree(self.d, ignore_errors=True)

    @unittest.skipIf(os.getuid() == 0, "root can read everything")
    def test_unreadable_files_are_not_an_engine_error(self):
        (self.d / "ok.txt").write_text("fine\n")
        locked = self.d / "locked.txt"
        locked.write_text("secret\n")
        os.chmod(locked, 0)
        sub = self.d / "sub"
        sub.mkdir()
        (sub / "x").write_text("x\n")
        os.chmod(sub, 0)
        res = engine.scan_paths([str(self.d)], use_yara=False)
        self.assertFalse(res.engine_failed)
        self.assertGreaterEqual(res.unreadable, 1)
        self.assertFalse(any(e.startswith("ClamAV error") for e in res.errors), res.errors)
        self.assertTrue(any("skipped" in e for e in res.errors + res.notes))
        self.assertEqual(res.detections, [])

    def test_unicode_space_and_odd_names(self):
        a = self.d / "caf\u00e9 d\u00f6s" / "a b.com"
        a.parent.mkdir()
        a.write_bytes(EICAR)
        odd = os.path.join(os.fsencode(str(self.d)), b"bad-\xff\xfe-name.com")
        with open(odd, "wb") as f:
            f.write(EICAR)
        nl = self.d / "line\nbreak.com"
        nl.write_bytes(EICAR)
        res = engine.scan_paths([str(self.d)], use_yara=False)
        found = {os.path.basename(x.path) for x in res.detections}
        self.assertIn("a b.com", found)
        self.assertIn(os.fsdecode(b"bad-\xff\xfe-name.com"), found)
        self.assertNotIn("line\nbreak.com", found)
        self.assertGreaterEqual(res.skipped, 1)

    def test_symlink_loop_and_broken_link(self):
        (self.d / "real.txt").write_text("x\n")
        os.symlink(str(self.d), str(self.d / "loop"))
        os.symlink("/nonexistent/target", str(self.d / "broken"))
        notes = []
        files, _ = engine.collect_files([str(self.d)], notes=notes)
        self.assertEqual([os.path.basename(f) for f in files], ["real.txt"])
        files, _ = engine.collect_files([str(self.d / "broken")], notes=notes)
        self.assertEqual(files, [])
        self.assertTrue(any("broken link" in n for n in notes))

    def test_missing_path_is_reported(self):
        res = engine.scan_paths([str(self.d / "nope")], use_yara=False)
        self.assertTrue(any("does not exist" in n for n in res.notes))

    def test_under_has_directory_boundary(self):
        self.assertTrue(engine.under("/sys/kernel", "/sys"))
        self.assertTrue(engine.under("/sys", "/sys"))
        self.assertFalse(engine.under("/sysroot/ostree", "/sys"))
        self.assertFalse(engine.under("/runner/x", "/run"))

    def test_usb_and_ramdisk_paths_are_not_skipped(self):
        self.assertTrue(any(engine.under("/run/media/u/USB", e) for e in engine.SKIP_TOP_EXCEPT))
        self.assertTrue(any(engine.under("/dev/shm/x", e) for e in engine.SKIP_TOP_EXCEPT))
        if os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
            f = Path("/dev/shm") / f"lg-test-{os.getpid()}.txt"
            f.write_text("x\n")
            try:
                notes = []
                files, _ = engine.collect_files(["/dev/shm"], notes=notes)
                self.assertIn(str(f), files)
                self.assertFalse(any("not scanned" in n for n in notes), notes)
            finally:
                f.unlink()

    def test_scan_exclude_for_full_scan(self):
        (self.d / "cache").mkdir()
        (self.d / "cache" / "c.txt").write_text("c\n")
        (self.d / "keep.txt").write_text("k\n")
        files, _ = engine.collect_files([str(self.d)], skip_dirs=[str(self.d / "cache")])
        self.assertEqual([os.path.basename(f) for f in files], ["keep.txt"])

    def test_scanner_missing_is_a_clear_error(self):
        (self.d / "a.txt").write_text("a\n")
        old = os.environ.get("LG_CLAM_DIR")
        os.environ["LG_CLAM_DIR"] = "/nonexistent-clam"
        try:
            res = engine.scan_paths([str(self.d)], use_yara=False)
        finally:
            os.environ["LG_CLAM_DIR"] = old
        self.assertTrue(res.engine_failed)
        self.assertTrue(any(e.startswith("ClamAV error") for e in res.errors), res.errors)

    def test_own_file_is_not_readonly(self):
        mine = self.d / "m.txt"
        mine.write_text("m\n")
        self.assertFalse(engine.is_readonly_path(str(mine)))

    def test_yara_reload_after_rule_file_change(self):
        if not engine.yara_ready():
            self.skipTest("no yara rules")
        self.assertIsNotNone(engine.yara_rules())
        f = common.YARA_DIR / "core.yarc"
        st = f.stat()
        os.utime(f, (st.st_atime, st.st_mtime + 5))
        self.assertIsNotNone(engine.yara_rules())


class T82CommonRobust(unittest.TestCase):
    def setUp(self):
        reset()

    def test_bad_config_values_fall_back(self):
        common.CONF_FILE.write_text(json.dumps({"auto_delete_days": "banana", "update_interval_min": -5,
                                                 "update_before_scan": "yes", "yara_action": "explode",
                                                 "email_client": "bogus", "watch_dirs": 5}))
        c = common.load_config()
        self.assertEqual(c["auto_delete_days"], common.DEFAULTS["auto_delete_days"])
        self.assertGreaterEqual(c["update_interval_min"], 1)
        self.assertIn(c["yara_action"], ("warn", "quarantine"))
        self.assertIn(c["email_client"], ("auto", "thunderbird", "kmail", "evolution", "none"))
        common.CONF_FILE.write_text("[1, 2, 3]")
        self.assertEqual(common.load_config()["update_interval_min"], common.DEFAULTS["update_interval_min"])
        common.CONF_FILE.write_text("{ not json")
        self.assertIn("auto_delete_days", common.load_config())

    def test_log_rotates_and_never_raises(self):
        old = common.LOG_MAX
        common.LOG_MAX = 2000
        try:
            for i in range(80):
                common.log_action("t", "/x", "y" * 50)
        finally:
            common.LOG_MAX = old
        self.assertTrue(common.LOG_FILE.with_suffix(".jsonl.1").exists())
        self.assertTrue(common.read_log(5))
        saved = common.LOG_FILE
        common.LOG_FILE = Path("/proc/nope/actions.jsonl")
        try:
            common.log_action("t", object(), object())
        finally:
            common.LOG_FILE = saved

    def test_run_handles_missing_tool_and_timeout(self):
        r = common.run(["/nonexistent/tool"])
        self.assertEqual(r.returncode, 127)
        r = common.run(["sleep", "5"], timeout=1)
        self.assertEqual(r.returncode, 124)


class T83Misc(unittest.TestCase):
    def setUp(self):
        reset()

    def test_email_restore_goes_to_downloads(self):
        raw = mail("Invoice", b"data")
        meta = quarantine.quarantine_file("/home/x/.mbox [email: Invoice]", "Test.Threat", "ClamAV",
                                          source="email", data_bytes=raw)
        target, msg = quarantine.restore(meta["id"])
        self.assertIsNotNone(target, msg)
        self.assertEqual(Path(target).parent, common.downloads_dir())
        self.assertTrue(str(target).endswith(".eml"))
        self.assertEqual(Path(target).read_bytes(), raw)

    def test_restore_failure_leaves_item_and_no_partial(self):
        meta = quarantine.quarantine_file("/proc/nope/file.bin", "Test.Threat", "ClamAV", data_bytes=b"abc")
        target, msg = quarantine.restore(meta["id"])
        self.assertIsNone(target)
        self.assertIn("still safe", msg)
        self.assertIsNotNone(quarantine.get_item(meta["id"]))

    def test_tar_cure_keeps_hardlinks(self):
        engine.seed_from_bundle()
        d = Path(tempfile.mkdtemp())
        (d / "a.txt").write_text("same\n")
        os.link(d / "a.txt", d / "b.txt")
        (d / "evil.com").write_bytes(EICAR)
        tp = d / "t.tar"
        with tarfile.open(tp, "w") as t:
            for n in ("a.txt", "b.txt", "evil.com"):
                t.add(d / n, arcname=n)
        meta = quarantine.quarantine_file(str(tp), "Test", "ClamAV", data_bytes=tp.read_bytes())
        work = tempfile.mkdtemp()
        new, removed, note = quarantine.strip_archive(tp, "ClamAV", workdir=work)
        self.assertTrue(new, note)
        with tarfile.open(new) as t:
            names = t.getnames()
        shutil.rmtree(work)
        self.assertIn("a.txt", names)
        self.assertIn("b.txt", names)
        self.assertNotIn("evil.com", names)
        shutil.rmtree(d)

    def test_purge_ignores_broken_entry(self):
        qid = "20260101-000000-bad000"
        d = common.QUAR_DIR / qid
        d.mkdir()
        (d / "meta.json").write_text(json.dumps({"id": qid, "delete_after": "soon"}))
        self.assertEqual(quarantine.purge_due(), 0)

    def test_email_batches_split_by_size(self):
        todo = [(None, "/x", 0, 200 * 1024 * 1024)] * 3
        self.assertEqual([len(b) for b in emailscan._batches(todo)], [1, 1, 1])
        self.assertEqual([len(b) for b in emailscan._batches([(None, "/x", 0, 10)] * 5)], [5])

    def test_firewall_runner_without_pkexec_or_sudo(self):
        old = firewall.shutil.which
        firewall.shutil.which = lambda *a, **k: None
        try:
            rc, msg = firewall.run_as_root("echo hi", gui=True)
        finally:
            firewall.shutil.which = old
        self.assertEqual(rc, 127)

    def test_install_desktop_needs_appimage(self):
        old = os.environ.pop("APPIMAGE", None)
        try:
            from linuxguard import desktop as dk
            with self.assertRaises(RuntimeError):
                dk.install_desktop()
        finally:
            if old:
                os.environ["APPIMAGE"] = old

    def test_say_survives_bad_characters(self):
        import io
        old = sys.stdout
        sys.stdout = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
        try:
            cli.say("caf\u00e9 \udcff")
        finally:
            sys.stdout = old

    def test_settings_validation(self):
        import io, contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["settings", "update-interval", "abc"]), 2)
            self.assertEqual(cli.main(["settings", "update-interval", "0"]), 2)
            self.assertEqual(cli.main(["settings", "auto-delete", "x"]), 2)
            self.assertEqual(cli.main(["settings", "update-interval", "30"]), 0)
            self.assertEqual(cli.main(["settings", "scan-update", "off"]), 0)
        c = common.load_config()
        self.assertEqual(c["update_interval_min"], 30)
        self.assertFalse(c["update_before_scan"])

    def test_status_reports_version(self):
        import linuxguard
        self.assertEqual(linuxguard.__version__, "1.0.4")
        lines = cli.status_lines()
        self.assertIn("1.0.4", lines[0])
        self.assertTrue(any("Signature refresh" in l for l in lines))

    def test_watch_recent_files_and_overflow_event(self):
        import struct
        d = Path(tempfile.mkdtemp())
        f = d / "new.bin"
        f.write_bytes(CLEAN)
        self.assertEqual(watch._recent_files([d], time.time() - 60), [str(f)])
        self.assertEqual(watch._recent_files([d], time.time() + 60), [])
        ino = watch.Inotify()
        real_fd = ino.fd
        r, w = os.pipe()
        os.write(w, struct.pack("iIII", -1, watch.IN_Q_OVERFLOW, 0, 0))
        ino.fd = r
        try:
            out = ino.read(0.5)
        finally:
            os.close(r)
            os.close(w)
            os.close(real_fd)
        self.assertEqual(out, [(watch.IN_Q_OVERFLOW, "")])
        shutil.rmtree(d)

    def test_timer_unit_uses_auto_update(self):
        import inspect
        self.assertIn("update --quiet --auto", inspect.getsource(watch))


class T84InstallUninstall(unittest.TestCase):
    def setUp(self):
        reset()
        from linuxguard import desktop
        self.desktop = desktop
        self.home = common.HOME
        self.calls = []
        self._sc = watch.systemctl
        watch.systemctl = lambda *a: (self.calls.append(a), common.run(["true"]))[1]
        self._env = os.environ.get("APPIMAGE")
        for d in (desktop.APPS_DIR, watch.UNIT_DIR):
            d.mkdir(parents=True, exist_ok=True)
        self.gl_dir = self.home / "AppImages"
        self.gl_dir.mkdir(exist_ok=True)
        self.app = self.gl_dir / "linux_guard.appimage"
        self.app.write_bytes(b"x")
        self.gl_desktop = desktop.APPS_DIR / "linux_guard.desktop"

    def tearDown(self):
        watch.systemctl = self._sc
        if self._env is None:
            os.environ.pop("APPIMAGE", None)
        else:
            os.environ["APPIMAGE"] = self._env
        for f in (self.app, self.gl_desktop, self.desktop.DESKTOP_FILE, watch.INSTALL_PATH):
            if f.exists():
                f.unlink()
        for u in (watch.WATCH_UNIT, watch.UPD_SERVICE, watch.UPD_TIMER):
            (watch.UNIT_DIR / u).unlink(missing_ok=True)

    def make_gl_entry(self):
        self.gl_desktop.write_text(f"[Desktop Entry]\nName=Linux Guard\nExec={self.app} gui\nTryExec={self.app}\n"
                                   "Type=Application\nX-AppImage-Version=1.0.3\n")

    def test_units_are_conditional_and_escaped(self):
        exe = self.home / "App 100%$x" / "Linux-Guard.AppImage"
        watch._write_units(exe)
        w = (watch.UNIT_DIR / watch.WATCH_UNIT).read_text()
        u = (watch.UNIT_DIR / watch.UPD_SERVICE).read_text()
        for txt in (w, u):
            self.assertIn("ConditionPathExists=", txt)
            self.assertIn("100%%$$x", txt)
        self.assertEqual(watch.unit_exe(), str(exe))
        self.assertIn("update --quiet --auto", u)

    def test_gearlever_detection(self):
        self.assertTrue(watch.is_gearlever_managed(self.app))          # in ~/AppImages
        other = self.home / "elsewhere.AppImage"
        other.write_bytes(b"x")
        self.assertFalse(watch.is_gearlever_managed(other))
        self.make_gl_entry()
        self.assertEqual(watch.gearlever_desktop_for(self.app), self.gl_desktop)
        self.assertIsNone(watch.gearlever_desktop_for(other))
        other.unlink()

    def test_install_desktop_leaves_menu_to_gearlever(self):
        self.make_gl_entry()
        self.desktop.DESKTOP_FILE.write_text("[Desktop Entry]\n")
        self.assertEqual(self.desktop.install_desktop(self.app), [])
        self.assertFalse(self.desktop.DESKTOP_FILE.exists())
        self.assertTrue(self.gl_desktop.exists())

    def test_install_does_not_copy_a_gearlever_file(self):
        os.environ["APPIMAGE"] = str(self.app)
        self.make_gl_entry()
        dst = self.desktop.install(out=lambda *a: None)
        self.assertEqual(dst, self.app)
        self.assertFalse(watch.INSTALL_PATH.exists())
        self.assertEqual(watch.unit_exe(), str(self.app))
        self.assertFalse(self.desktop.DESKTOP_FILE.exists())

    def test_reconcile_repoints_units_after_a_rename(self):
        watch._write_units(self.home / "AppImages" / "old-name.appimage")      # file does not exist
        os.environ["APPIMAGE"] = str(self.app)
        self.desktop.reconcile()
        self.assertEqual(watch.unit_exe(), str(self.app))
        # a file elsewhere (e.g. Downloads) must not hijack healthy units
        other = self.home / "Downloads" / "Linux-Guard.AppImage"
        other.parent.mkdir(exist_ok=True)
        other.write_bytes(b"x")
        os.environ["APPIMAGE"] = str(other)
        watch._write_units(self.app)
        self.desktop.reconcile()
        self.assertEqual(watch.unit_exe(), str(self.app))
        other.unlink()

    def test_reconcile_removes_our_duplicate_menu_entry(self):
        os.environ["APPIMAGE"] = str(self.app)
        self.make_gl_entry()
        self.desktop.DESKTOP_FILE.write_text("[Desktop Entry]\n")
        self.desktop.reconcile()
        self.assertFalse(self.desktop.DESKTOP_FILE.exists())

    def fake_fw(self, undo_ok=True, needed=True):
        self._fw = (self.desktop.firewall_needs_restore, firewall.undo)
        self.undo_called = []
        self.desktop.firewall_needs_restore = lambda: needed
        firewall.undo = lambda gui=False, out=print: (self.undo_called.append(gui), (undo_ok, "msg"))[1]

    def restore_fw(self):
        self.desktop.firewall_needs_restore, firewall.undo = self._fw

    def test_uninstall_restores_firewall_and_keeps_data(self):
        watch._write_units(self.app)
        self.fake_fw()
        try:
            msgs = []
            todo = self.desktop.uninstall(msgs.append)
        finally:
            self.restore_fw()
        self.assertEqual(todo, [])
        self.assertEqual(len(self.undo_called), 1)
        self.assertFalse((watch.UNIT_DIR / watch.WATCH_UNIT).exists())
        self.assertTrue(common.DATA.exists())
        self.assertTrue(any("--purge" in m for m in msgs))
        self.assertTrue(any("--remove-app" in m for m in msgs))

    def test_uninstall_prints_manual_commands_when_no_permission(self):
        self.fake_fw(undo_ok=False)
        try:
            todo = self.desktop.uninstall(lambda *a: None)
        finally:
            self.restore_fw()
        self.assertEqual(len(todo), 1)
        self.assertIn("firewall-cmd --set-default-zone=", todo[0])
        self.assertIn("--delete-zone=linux-guard", todo[0])

    def test_uninstall_no_firewall_work_when_nothing_to_undo(self):
        self.fake_fw(needed=False)
        try:
            self.desktop.uninstall(lambda *a: None)
        finally:
            self.restore_fw()
        self.assertEqual(self.undo_called, [])

    def test_uninstall_remove_app_and_purge(self):
        os.environ["APPIMAGE"] = str(self.app)
        watch.INSTALL_PATH.parent.mkdir(parents=True, exist_ok=True)
        watch.INSTALL_PATH.write_bytes(b"x")
        fake_data, fake_conf = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        (fake_data / "quarantine").mkdir()
        (fake_data / "quarantine" / "item").write_bytes(b"x")
        os.chmod(fake_data / "quarantine", 0o500)
        old = (self.desktop.DATA, self.desktop.CONF_DIR)
        self.desktop.DATA, self.desktop.CONF_DIR = fake_data, fake_conf
        self.fake_fw(needed=False)
        try:
            msgs = []
            self.desktop.uninstall(msgs.append, purge=True, remove_app=True)
        finally:
            self.restore_fw()
            self.desktop.DATA, self.desktop.CONF_DIR = old
        self.assertFalse(fake_data.exists())
        self.assertFalse(fake_conf.exists())
        self.assertFalse(watch.INSTALL_PATH.exists())
        self.assertFalse(self.app.exists())
        self.assertTrue(any("quarantine" in m and "deleted" in m for m in msgs))

    def test_undo_script_falls_back_when_zone_unknown(self):
        for st in ({}, {"prev_zone": None}, {"prev_zone": "linux-guard"}, {"prev_zone": "work"}):
            sc = firewall.undo_script(dict(st, nm=[], prev_sysctl={}))
            r = subprocess.run(["bash", "-n"], input=sc, text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("FedoraWorkstation public", sc)
            self.assertIn("--delete-zone", sc)
        self.assertIn("'work' FedoraWorkstation public", firewall.undo_script({"prev_zone": "work"}))
        self.assertIn("set-default-zone=FedoraWorkstation", " ".join(firewall.manual_undo_commands({"prev_zone": "linux-guard"})))

    def test_cli_uninstall_needs_confirmation_without_a_terminal(self):
        import io, contextlib
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc = cli.main(["uninstall"])
        self.assertEqual(rc, 2)
        self.assertIn("--yes", buf.getvalue())



class T90PrivateFolderNotes(unittest.TestCase):
    """Root-only system folders in /tmp are reported once, as one line."""

    def setUp(self):
        reset()
        engine.seed_from_bundle()
        self.d = Path(tempfile.mkdtemp(prefix="lg-priv-"))
        self.saved = []

    def tearDown(self):
        for p in self.d.iterdir():
            try:
                os.chmod(p, 0o700)
            except OSError:
                pass
        shutil.rmtree(self.d, ignore_errors=True)

    def fake_owner(self, uid):
        """Pretend the folders below belong to another user (we are not root and cannot chown)."""
        real = os.lstat
        base = str(self.d)

        class St:
            def __init__(self, st, uid):
                self._st, self.st_uid = st, uid
            def __getattr__(self, n):
                return getattr(self._st, n)

        def lstat(path, *a, **k):
            st = real(path, *a, **k)
            if os.path.dirname(os.path.abspath(os.fspath(path))) == base and os.path.basename(os.fspath(path)).startswith(
                    ("systemd-private-", "snap-private-tmp", "mine-locked")):
                return St(st, uid)
            return st
        self._real = real
        engine.os.lstat = lstat

    def restore(self):
        engine.os.lstat = self._real

    @unittest.skipIf(os.getuid() == 0, "root can read everything")
    def test_private_folders_collapse_into_one_note(self):
        for n in ("systemd-private-1-a.service-x", "systemd-private-2-b.service-y", "snap-private-tmp"):
            d = self.d / n
            d.mkdir(mode=0o700)
            os.chmod(d, 0)
        other = self.d / "mine-locked"          # belongs to us -> a real note, not collapsed
        other.mkdir()
        os.chmod(other, 0)
        self.fake_owner(os.getuid() + 1)
        try:
            notes = []
            engine.collect_files([str(self.d)], notes=notes)
        finally:
            self.restore()
            for p in self.d.iterdir():
                os.chmod(p, 0o700)
        joined = "\n".join(notes)
        self.assertIn("3 system-private folders skipped (normal)", joined)
        self.assertNotIn("systemd-private-1", joined)
        self.assertIn("mine-locked", joined)
        self.assertEqual(sum(1 for n in notes if "system-private" in n), 1)

    def test_own_private_looking_folder_is_not_collapsed(self):
        d = self.d / "systemd-private-mine"
        d.mkdir()
        self.assertFalse(engine.is_private_system_dir(str(d)))
        self.assertEqual(engine.private_folder_note(1), "1 system-private folder skipped (normal)")
        self.assertEqual(engine.private_folder_note(10), "10 system-private folders skipped (normal)")


class T91OpenSSL(unittest.TestCase):
    """The YARA module must use the current OpenSSL 3.x, not the end-of-life 1.1.1."""

    def module(self):
        import yara
        return Path(yara.__file__)

    def test_yara_module_needs_no_separate_openssl_library(self):
        m = self.module()
        r = subprocess.run(["readelf", "-d", str(m)], capture_output=True, text=True).stdout
        needed = [l for l in r.splitlines() if "NEEDED" in l]
        self.assertFalse([l for l in needed if "crypto" in l or "libssl" in l], needed)
        self.assertFalse(list(m.parent.glob("yara_python.libs/*crypto*")))

    def test_openssl_in_yara_module_is_3x(self):
        data = self.module().read_bytes()
        self.assertNotIn(b"OpenSSL 1.1.1", data)
        self.assertIn(b"3.5.10", data)

    def test_hash_and_pe_modules_work(self):
        import yara
        rules = yara.compile(source='import "hash"\nimport "pe"\n'
                             'rule h { condition: hash.md5(0, filesize) == "x" or pe.is_signed }')
        self.assertEqual(len(list(rules)), 1)


class T92AppId(unittest.TestCase):
    """1.0.4: new app ID io.github.anyones2019_cloud.LinuxGuard; old linux-guard.desktop / linux-guard.png
    left by 1.0.0 - 1.0.3 are moved to the new name, Gear Lever entries are kept."""

    def setUp(self):
        reset()
        from linuxguard import desktop
        self.desktop = desktop
        self.apps = desktop.APPS_DIR
        self.desk = desktop.desktop_dir()
        self.icons = desktop.ICON_DIR
        for d in (self.apps, self.desk, self.icons):
            d.mkdir(parents=True, exist_ok=True)
        self.clean()

    def tearDown(self):
        self.clean()

    def clean(self):
        for d in (self.apps, self.desk):
            for f in d.glob("*.desktop"):
                f.unlink()
        for f in self.icons.glob("*"):
            f.unlink()

    def old_entry(self, d):
        p = d / "linux-guard.desktop"
        p.write_text('[Desktop Entry]\nType=Application\nName=Linux Guard\nExec="/home/x/Applications/Linux-Guard.AppImage" gui\n'
                     'Icon=linux-guard\nStartupWMClass=linux-guard\n')
        return p

    def test_ids(self):
        dk = self.desktop
        self.assertEqual(dk.APP_ID, "io.github.anyones2019_cloud.LinuxGuard")
        self.assertEqual(dk.DESKTOP_FILE.name, "io.github.anyones2019_cloud.LinuxGuard.desktop")
        self.assertIn("Icon=io.github.anyones2019_cloud.LinuxGuard\n", dk.desktop_entry("/x/Linux-Guard.AppImage"))

    def test_old_menu_entry_and_icon_are_moved(self):
        old = self.old_entry(self.apps)
        old_desk = self.old_entry(self.desk)
        (self.icons / "linux-guard.png").write_bytes(b"png")
        gone = self.desktop.migrate_old_menu_entries()
        self.assertEqual(len(gone), 3)
        self.assertFalse(old.exists())
        self.assertFalse(old_desk.exists())
        self.assertFalse((self.icons / "linux-guard.png").exists())
        new = self.apps / "io.github.anyones2019_cloud.LinuxGuard.desktop"
        self.assertTrue(new.exists())
        self.assertIn("Icon=io.github.anyones2019_cloud.LinuxGuard\n", new.read_text())
        self.assertIn('Exec="/home/x/Applications/Linux-Guard.AppImage" gui', new.read_text())
        self.assertTrue((self.desk / "io.github.anyones2019_cloud.LinuxGuard.desktop").exists())
        self.assertEqual((self.icons / "io.github.anyones2019_cloud.LinuxGuard.png").read_bytes(), b"png")
        self.assertEqual(self.desktop.migrate_old_menu_entries(), [])      # second run: nothing to do

    def test_gearlever_entry_with_old_name_is_kept(self):
        gl = self.apps / "linux-guard.desktop"
        gl.write_text("[Desktop Entry]\nName=Linux Guard\nExec=/home/x/AppImages/linux_guard.appimage\n"
                      "Icon=linux-guard\nX-AppImage-Version=1.0.3\n")
        (self.icons / "linux-guard.png").write_bytes(b"png")
        self.assertEqual(self.desktop.migrate_old_menu_entries(), [])
        self.assertTrue(gl.exists())
        self.assertTrue((self.icons / "linux-guard.png").exists())
        self.assertFalse((self.apps / "io.github.anyones2019_cloud.LinuxGuard.desktop").exists())

    def test_uninstall_removes_new_and_old_names(self):
        dk = self.desktop
        (self.apps / dk.DESKTOP_NAME).write_text("[Desktop Entry]\nName=Linux Guard\n")
        self.old_entry(self.apps)
        (self.icons / (dk.ICON_NAME + ".png")).write_bytes(b"png")
        (self.icons / "linux-guard.png").write_bytes(b"png")
        sc = watch.systemctl
        watch.systemctl = lambda *a: common.run(["true"])
        fw = dk.firewall_needs_restore
        dk.firewall_needs_restore = lambda: False
        try:
            dk.uninstall(lambda *a: None)
        finally:
            watch.systemctl = sc
            dk.firewall_needs_restore = fw
        self.assertFalse((self.apps / dk.DESKTOP_NAME).exists())
        self.assertFalse((self.apps / "linux-guard.desktop").exists())
        self.assertFalse((self.icons / (dk.ICON_NAME + ".png")).exists())
        self.assertFalse((self.icons / "linux-guard.png").exists())

    def test_reconcile_migrates_old_entry_on_start(self):
        old = self.old_entry(self.apps)
        env = os.environ.pop("APPIMAGE", None)
        try:
            self.desktop.reconcile()
        finally:
            if env is not None:
                os.environ["APPIMAGE"] = env
        self.assertFalse(old.exists())
        self.assertTrue((self.apps / self.desktop.DESKTOP_NAME).exists())

    def test_reconcile_keeps_gearlever_and_drops_our_old_entry(self):
        gl = self.apps / "linux_guard.desktop"
        gl.write_text("[Desktop Entry]\nName=Linux Guard\nExec=/home/x/AppImages/linux_guard.appimage\n"
                      "X-AppImage-Version=1.0.3\n")
        old = self.old_entry(self.apps)
        env = os.environ.pop("APPIMAGE", None)
        try:
            self.desktop.reconcile()
        finally:
            if env is not None:
                os.environ["APPIMAGE"] = env
        self.assertTrue(gl.exists())
        self.assertFalse(old.exists())
        self.assertFalse((self.apps / self.desktop.DESKTOP_NAME).exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
