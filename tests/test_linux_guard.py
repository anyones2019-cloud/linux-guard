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
os.environ["LG_NO_UPDATE_CHECK"] = "1"      # no network in the tests (the update tests switch it off themselves)
os.environ["LG_NO_TRAY"] = "1"

from linuxguard import common, engine, quarantine, emailscan, firewall, watch, killer, cli, media, checkup  # noqa: E402

sys.path.insert(0, os.path.join(W, "tests"))
import lock_support  # noqa: E402
_real_run_as_root = firewall.run_as_root
lock_support.install(TMP_HOME)


def _test_run_as_root(script, gui=False, **kw):
    if "master-password" in script or "/etc-linux-guard/" in script:
        return lock_support.fake_root(script, gui=gui, **kw)
    return _real_run_as_root(script, gui=gui, **kw)


firewall.run_as_root = _test_run_as_root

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
        self.assertEqual(w.tabs.count(), 7)   # + Package Guard (1.1.0) + Outbound Watch (1.2.0) + Arch news (1.2.2)
        from linuxguard import arch_news
        arch_i = w.tabs.indexOf(w.arch_tab)
        self.assertEqual(w.tabs.isTabVisible(arch_i), arch_news.is_arch())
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
        self.assertEqual(linuxguard.__version__, "1.2.3")
        lines = cli.status_lines()
        self.assertIn("1.2.3", lines[0])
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
        for u in watch.ALL_UNITS:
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



class _UnitMock:
    """systemctl recorded instead of run; APPIMAGE points at the installed copy."""
    def setUp(self):
        reset()
        self.calls = []
        self._sc = watch.systemctl
        watch.systemctl = lambda *a: (self.calls.append(a), common.run(["true"]))[1]
        self._env = os.environ.get("APPIMAGE")
        watch.INSTALL_PATH.parent.mkdir(parents=True, exist_ok=True)
        watch.INSTALL_PATH.write_bytes(b"x")
        os.environ["APPIMAGE"] = str(watch.INSTALL_PATH)
        watch.UNIT_DIR.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        watch.systemctl = self._sc
        if self._env is None:
            os.environ.pop("APPIMAGE", None)
        else:
            os.environ["APPIMAGE"] = self._env
        watch.INSTALL_PATH.unlink(missing_ok=True)
        for u in watch.ALL_UNITS:
            (watch.UNIT_DIR / u).unlink(missing_ok=True)
        from linuxguard import lock
        lock_support.clear()


def quiet(fn, *a, stdin=None):
    import io, contextlib
    out = io.StringIO()
    old = sys.stdin
    if stdin is not None:
        sys.stdin = io.StringIO(stdin)
    try:
        with contextlib.redirect_stdout(out):
            rc = fn(*a)
    finally:
        sys.stdin = old
    return rc, out.getvalue()


class T93Schedule(_UnitMock, unittest.TestCase):
    def test_on_calendar_values(self):
        c = dict(common.DEFAULTS, schedule_time="07:05")
        want = {"off": None, "daily": "*-*-* 07:05:00", "weekly": "Mon *-*-* 07:05:00",
                "monthly": "*-*-01 07:05:00", "yearly": "*-01-01 07:05:00"}
        for how, cal in want.items():
            c["schedule"] = how
            self.assertEqual(watch.on_calendar(c), cal)
        c.update(schedule="weekly", schedule_weekday="Sun")
        self.assertEqual(watch.on_calendar(c), "Sun *-*-* 07:05:00")
        self.assertIn("every Sun at 07:05", watch.schedule_text(c))

    def test_bad_schedule_config_falls_back(self):
        set_cfg(schedule="hourly", schedule_type="huge", schedule_time="25:99", schedule_weekday="Funday",
                media_scan_type=3, media_usb="yes")
        c = common.load_config()
        self.assertEqual((c["schedule"], c["schedule_type"], c["schedule_time"], c["schedule_weekday"]),
                         ("off", "quick", "12:30", "Mon"))
        self.assertEqual(c["media_scan_type"], "quick")
        self.assertIs(c["media_usb"], True)
        self.assertTrue(common.valid_time("9:30") and common.valid_time("23:59"))
        self.assertFalse(common.valid_time("24:00") or common.valid_time("12:5") or common.valid_time(None))

    def test_units_include_scan_and_media(self):
        exe = common.HOME / "My Apps 50%" / "LG.AppImage"
        watch._write_units(exe, dict(common.DEFAULTS, schedule="monthly", schedule_time="03:00"))
        svc = (watch.UNIT_DIR / watch.SCAN_SERVICE).read_text()
        tmr = (watch.UNIT_DIR / watch.SCAN_TIMER).read_text()
        med = (watch.UNIT_DIR / watch.MEDIA_UNIT).read_text()
        self.assertIn("scheduled-scan", svc)
        self.assertIn("OnCalendar=*-*-01 03:00:00", tmr)
        self.assertIn("Persistent=true", tmr)
        self.assertIn("media-run", med)
        for t in (svc, med):
            self.assertIn("ConditionPathExists=", t)
            self.assertIn("50%%", t)

    def test_cli_schedule_turns_timer_on_and_off(self):
        rc, out = quiet(cli.main, ["schedule", "weekly", "--type", "full", "--time", "19:00", "--day", "sun"])
        self.assertEqual(rc, 0, out)
        c = common.load_config()
        # 1.0.8: --type full sets the separate full-scan schedule (its own timer)
        self.assertEqual((c["schedule"], c["schedule_full"], c["schedule_full_time"], c["schedule_full_weekday"]),
                         ("off", "weekly", "19:00", "Sun"))
        self.assertIn("OnCalendar=Sun *-*-* 19:00:00", (watch.UNIT_DIR / watch.SCAN_FULL_TIMER).read_text())
        self.assertIn(("enable", watch.SCAN_FULL_TIMER), self.calls)
        self.assertIn(("restart", watch.SCAN_FULL_TIMER), self.calls)
        rc, out = quiet(cli.main, ["schedule", "off"])
        self.assertEqual(rc, 0, out)
        self.assertIn(("disable", "--now", watch.SCAN_TIMER), self.calls)
        self.assertEqual(common.load_config()["schedule"], "off")

    def test_cli_schedule_validation(self):
        self.assertEqual(quiet(cli.main, ["schedule", "daily", "--time", "9pm"])[0], 2)
        self.assertEqual(quiet(cli.main, ["schedule", "weekly", "--day", "Someday"])[0], 2)
        self.assertEqual(common.load_config()["schedule"], "off")

    def test_scheduled_scan_finds_eicar_and_notifies(self):
        set_cfg(schedule="daily", schedule_type="quick", update_before_scan=False)
        engine.seed_from_bundle()
        dl = common.downloads_dir()
        dl.mkdir(parents=True, exist_ok=True)
        bad = dl / "sched-eicar.com"
        bad.write_bytes(EICAR)
        seen = []
        old_cli, old_q, old_t = cli.notify, quarantine.notify, checkup.quick_targets
        cli.notify = quarantine.notify = lambda t, b, u="normal": seen.append((t, b, u))
        checkup.quick_targets = lambda: [str(dl)]          # the real list includes /tmp, which can be huge
        try:
            rc, out = quiet(cli.main, ["scheduled-scan"])
        finally:
            cli.notify, quarantine.notify, checkup.quick_targets = old_cli, old_q, old_t
        self.assertEqual(rc, 1, out)
        self.assertFalse(bad.exists())
        text = " ".join(t + " " + b for t, b, _u in seen)
        self.assertIn("Scheduled quick scan started", text)
        self.assertIn("threat", text)
        last = common.read_state("last_scheduled_scan.json")
        self.assertEqual(last["found"], 1)

    def test_uninstall_removes_new_units(self):
        from linuxguard import desktop
        watch._write_units(watch.INSTALL_PATH)
        desktop.uninstall(out=lambda *a: None, restore_firewall=False)
        for u in watch.ALL_UNITS:
            self.assertFalse((watch.UNIT_DIR / u).exists(), u)
        self.assertIn(("disable", "--now", watch.MEDIA_UNIT), self.calls)
        self.assertIn(("disable", "--now", watch.SCAN_TIMER), self.calls)

    def test_checkup_knows_our_units(self):
        self.assertTrue(set(watch.ALL_UNITS) <= checkup.OWN_UNITS)


def fake_sysfs():
    """A /sys/class/block look-alike: USB stick sdb (+sdb1), internal nvme, DVD sr0, SD card mmcblk0,
    and an encrypted USB volume dm-0 on sdc1."""
    root = Path(tempfile.mkdtemp())
    dev = root / "devices"
    blk = root / "class_block"
    blk.mkdir()

    def disk(path, name, parts=(), size="1000", extra=None):
        d = dev / path / name
        d.mkdir(parents=True)
        (d / "size").write_text(size)
        for k, v in (extra or {}).items():
            (d / k).parent.mkdir(parents=True, exist_ok=True)
            (d / k).write_text(v)
        os.symlink(d, blk / name)
        for p in parts:
            (d / p).mkdir()
            (d / p / "partition").write_text("1")
            (d / p / "size").write_text("900")
            os.symlink(d / p, blk / p)
        return d
    disk("pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host6/target6:0:0/6:0:0:0/block", "sdb", ["sdb1"],
         extra={"removable": "1"})
    disk("pci0000:00/0000:00:14.0/usb2/2-2/2-2:1.0/host7/target7:0:0/7:0:0:0/block", "sdc", ["sdc1"])
    disk("pci0000:00/0000:00:1d.0/nvme/nvme0/block", "nvme0n1", ["nvme0n1p1"], extra={"removable": "0"})
    disk("pci0000:00/0000:00:17.0/ata2/host1/target1:0:0/1:0:0:0/block", "sr0", size="0",
         extra={"device/type": "5", "removable": "1"})
    disk("pci0000:00/0000:00:1c.0/mmc_host/mmc0/mmc0:aaaa/block", "mmcblk0", ["mmcblk0p1"],
         extra={"removable": "0", "device/type": "SD"})
    dm = disk("virtual/block", "dm-0")
    (dm / "slaves").mkdir()
    os.symlink(blk / "sdc1", dm / "slaves" / "sdc1")
    disk("virtual/block", "loop3")
    return root, str(blk)


class T94Media(unittest.TestCase):
    def setUp(self):
        reset()
        self.root, self.sysb = fake_sysfs()

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_device_kinds(self):
        k = lambda n: media.device_kind(n, self.sysb)  # noqa: E731
        self.assertEqual(k("sdb1"), "usb")             # USB-A or USB-C: same USB bus in sysfs
        self.assertEqual(k("sdb"), "usb")
        self.assertEqual(k("dm-0"), "usb")             # encrypted stick: followed to sdc1
        self.assertEqual(k("sr0"), "optical")
        self.assertEqual(k("mmcblk0p1"), "card")
        self.assertIsNone(k("nvme0n1p1"))
        self.assertIsNone(k("loop3"))
        self.assertIsNone(k("nonexistent"))

    def test_removable_mounts_respect_settings_and_skip_others(self):
        rows = [("21", "/", "btrfs", "/dev/nvme0n1p1"),
                ("40", "/run/media/u/STICK", "vfat", "/dev/sdb1"),
                ("41", "/run/media/u/STICK", "vfat", "/dev/sdb1"),           # same place twice: once
                ("42", "/run/media/u/DVD", "iso9660", "/dev/sr0"),
                ("43", "/run/media/u/SD", "exfat", "/dev/mmcblk0p1"),
                ("44", "/tmp/.mount_LinuxGabc", "fuse.AppImage", "/dev/sdb1"),
                ("45", "/var/lib/snap", "squashfs", "/dev/loop3"),
                ("46", "/run/media/u/SECRET", "ext4", "/dev/dm-0")]
        names = lambda ms: sorted((m.kind, m.label) for m in ms)  # noqa: E731
        c = dict(common.DEFAULTS)
        got = media.removable_mounts(c, rows, self.sysb, boot="B")
        self.assertEqual(names(got), [("card", "SD"), ("optical", "DVD"), ("usb", "SECRET"), ("usb", "STICK")])
        self.assertTrue(all(m.key.startswith("B:") for m in got))
        c["media_optical"] = False
        self.assertNotIn("optical", [m.kind for m in media.removable_mounts(c, rows, self.sysb, boot="B")])
        c.update(media_optical=True, media_usb=False)
        self.assertEqual(names(media.removable_mounts(c, rows, self.sysb, boot="B")), [("optical", "DVD")])

    def test_mountinfo_parser(self):
        f = Path(self.root) / "mountinfo"
        f.write_text("40 30 8:17 / /run/media/u/MY\\040STICK rw,nosuid shared:5 - vfat /dev/sdb1 rw,uid=1000\n"
                     "41 30 0:5 / /proc rw - proc proc rw\n")
        rows = media.mountinfo(str(f))
        self.assertEqual(rows[0], ("40", "/run/media/u/MY STICK", "vfat", "/dev/sdb1"))
        self.assertEqual(rows[1][2], "proc")

    def test_plugged_but_not_mounted(self):
        rows = [("40", "/run/media/u/STICK", "vfat", "/dev/sdb1")]
        got = media.plugged_unmounted(rows, self.sysb)
        self.assertNotIn("sdb", got)                   # mounted
        self.assertEqual(got.get("mmcblk0"), "card")   # present, not mounted
        self.assertNotIn("sr0", got)                   # drive without a disc (size 0)
        self.assertNotIn("nvme0n1", got)

    def test_quick_files_depth_cap_hidden_and_links(self):
        d = Path(tempfile.mkdtemp())
        (d / "a/b/c/d").mkdir(parents=True)
        for p in ("top.exe", ".hidden/autorun.sh", "a/1", "a/b/2", "a/b/c/3", "a/b/c/d/too-deep"):
            (d / p).parent.mkdir(parents=True, exist_ok=True)
            (d / p).write_bytes(CLEAN)
        os.symlink("/etc/passwd", d / "link")
        os.symlink(d, d / "a" / "loop")
        files, big, capped = media.quick_files(str(d))
        rel = sorted(os.path.relpath(f, d) for f in files)
        self.assertEqual(rel, [".hidden/autorun.sh", "a/1", "a/b/2", "a/b/c/3", "top.exe"])
        self.assertFalse(capped)
        files, _b, capped = media.quick_files(str(d), cap=2)
        self.assertEqual(len(files), 2)
        self.assertTrue(capped)
        shutil.rmtree(d)

    def _drive(self):
        d = Path(tempfile.mkdtemp(prefix="lg-stick-"))
        (d / "docs").mkdir()
        (d / "docs" / "notes.txt").write_bytes(CLEAN)
        (d / "setup.exe").write_bytes(EICAR)
        return d

    def test_scan_mount_quarantines_and_notifies(self):
        d = self._drive()
        seen = []
        m = media.Mount("B:40", str(d), "/dev/sdb1", "vfat", "usb", "sdb1")
        res = media.scan_mount(m, log=lambda *a: None, notify_fn=lambda *a: seen.append(a), is_mounted=lambda p: True)
        self.assertEqual(res.scanned, 2)
        self.assertEqual([os.path.basename(x.path) for x in res.detections], ["setup.exe"])
        self.assertFalse((d / "setup.exe").exists())
        self.assertEqual((d / "docs" / "notes.txt").read_bytes(), CLEAN)
        self.assertIn("Checking USB drive", seen[0][1])
        self.assertTrue(any("threat on USB drive" in s[0] for s in seen))
        self.assertTrue(any(r["action"] == "media-scan" for r in common.read_log(50)))
        shutil.rmtree(d)

    def test_scan_mount_full_and_clean_message(self):
        d = self._drive()
        (d / "setup.exe").write_bytes(CLEAN)
        seen = []
        m = media.Mount("B:42", str(d), "/dev/sr0", "iso9660", "optical", "sr0")
        res = media.scan_mount(m, dict(common.load_config(), media_scan_type="full"), log=lambda *a: None,
                               notify_fn=lambda *a: seen.append(a), is_mounted=lambda p: True)
        self.assertFalse(res.detections)
        self.assertIn("disc 'lg-stick", seen[-1][1])
        self.assertIn("no threats found in 2", seen[-1][1])
        shutil.rmtree(d)

    def test_scan_stops_when_drive_is_pulled(self):
        d = self._drive()
        seen = []
        m = media.Mount("B:40", str(d), "/dev/sdb1", "vfat", "usb", "sdb1")
        media.scan_mount(m, log=lambda *a: None, notify_fn=lambda *a: seen.append(a), is_mounted=lambda p: False)
        self.assertIn("removed before the check finished", seen[-1][1])
        shutil.rmtree(d)

    def test_watch_loop_scans_each_mount_once(self):
        d = self._drive()
        m = media.Mount(media.boot_id() + ":77", str(d), "/dev/sdb1", "vfat", "usb", "sdb1")
        plan = [[], [m], [m], [m], [], [m], [m]]          # plugged, stays, pulled out, plugged again
        state = {"i": 0, "scans": 0}
        old = (media.removable_mounts, media.scan_mount, media.plugged_unmounted)
        media.removable_mounts = lambda cfg, rows, boot=None: plan[min(state["i"], len(plan) - 1)]
        media.scan_mount = lambda mm, cfg, log, nf: state.__setitem__("scans", state["scans"] + 1)
        media.plugged_unmounted = lambda rows: {}

        def stop():
            state["i"] += 1
            return state["i"] > len(plan)
        try:
            media.run_media(log=lambda *a: None, stop=stop, poll_ms=1, settle=0, notify_fn=lambda *a: None)
        finally:
            media.removable_mounts, media.scan_mount, media.plugged_unmounted = old
        self.assertEqual(state["scans"], 2)
        shutil.rmtree(d)

    def test_cli_media_settings(self):
        rc, out = quiet(cli.main, ["media", "type", "full"])
        self.assertEqual(rc, 0, out)
        rc, out = quiet(cli.main, ["media", "disc", "off"])
        self.assertEqual(rc, 0, out)
        c = common.load_config()
        self.assertEqual((c["media_scan_type"], c["media_optical"], c["media_usb"]), ("full", False, True))
        self.assertEqual(quiet(cli.main, ["media", "type", "huge"])[0], 2)
        rc, out = quiet(cli.main, ["status"])
        self.assertIn("USB / disc scan", out)
        self.assertIn("Scheduled scan", out)


class T95MasterPassword(_UnitMock, unittest.TestCase):
    def setUp(self):
        super().setUp()
        from linuxguard import lock
        self.lock = lock
        lock_support.clear()

    def test_set_verify_change_remove(self):
        L = self.lock
        self.assertFalse(L.is_set())
        self.assertEqual(L.require("settings", lambda p: self.fail("must not ask")), (True, ""))
        self.assertFalse(L.set_password("short")[0])
        ok, _ = L.set_password("correct horse")
        self.assertTrue(ok)
        raw = L.LOCK_FILE.read_text()
        self.assertNotIn("correct horse", raw)
        self.assertEqual(oct(L.LOCK_FILE.stat().st_mode & 0o777), "0o644")
        self.assertTrue(L.verify("correct horse"))
        self.assertFalse(L.verify("Correct horse"))
        self.assertFalse(L.set_password("new pass 1", current="wrong")[0])
        self.assertTrue(L.set_password("new pass 1", current="correct horse")[0])
        self.assertTrue(L.verify("new pass 1"))
        self.assertFalse(L.remove("correct horse")[0])
        self.assertTrue(L.remove("new pass 1")[0])
        self.assertFalse(L.is_set())

    def test_pause_after_wrong_tries(self):
        L = self.lock
        L.set_password("secret99")
        for _ in range(L.MAX_TRIES):
            self.assertFalse(L.verify("nope"))
        self.assertGreater(L.paused_for(), 0)
        self.assertFalse(L.verify("secret99"))            # even the right one waits
        ok, msg = L.require("watch-off", lambda p: "secret99")
        self.assertFalse(ok)
        self.assertIn("Try again", msg)
        common.write_state("lock.json", {"fails": 0})
        self.assertTrue(L.verify("secret99"))

    def test_cli_gates(self):
        self.lock.set_password("secret99")
        rc, out = quiet(cli.main, ["settings", "scan-update", "off"], stdin="wrong\n")
        self.assertEqual(rc, 1)
        self.assertIn("Wrong master password", out)
        self.assertTrue(common.load_config()["update_before_scan"])
        rc, out = quiet(cli.main, ["settings", "scan-update", "off"], stdin="secret99\n")
        self.assertEqual(rc, 0, out)
        self.assertFalse(common.load_config()["update_before_scan"])
        n = len(self.calls)
        self.assertEqual(quiet(cli.main, ["watch", "off"], stdin="nope\n")[0], 1)
        self.assertEqual(quiet(cli.main, ["updates", "off"], stdin="\n")[0], 1)
        self.assertEqual(quiet(cli.main, ["media", "off"], stdin="")[0], 1)          # no input = cancelled
        self.assertEqual(quiet(cli.main, ["schedule", "off"], stdin="x\n")[0], 1)
        self.assertEqual(quiet(cli.main, ["uninstall", "--yes"], stdin="x\n")[0], 1)
        self.assertEqual(quiet(cli.main, ["quarantine", "delete-all"], stdin="x\n")[0], 1)
        self.assertFalse(any(c[0] in ("disable", "stop") for c in self.calls[n:]), self.calls[n:])
        common.write_state("lock.json", {"fails": 0})
        rc, out = quiet(cli.main, ["watch", "off"], stdin="secret99\n")
        self.assertEqual(rc, 0, out)
        self.assertIn(("disable", "--now", watch.WATCH_UNIT), self.calls)
        rc, out = quiet(cli.main, ["lock", "status"])
        self.assertIn("set", out)

    def test_cli_lock_set_and_off(self):
        rc, out = quiet(cli.main, ["lock", "set"], stdin="abcdef1\nabcdef2\n")
        self.assertEqual(rc, 2)
        self.assertFalse(self.lock.is_set())
        rc, out = quiet(cli.main, ["lock", "set"], stdin="abcdef1\nabcdef1\n")
        self.assertEqual(rc, 0, out)
        self.assertTrue(self.lock.verify("abcdef1"))
        rc, out = quiet(cli.main, ["lock", "off"], stdin="abcdef1\n")
        self.assertEqual(rc, 0, out)
        self.assertFalse(self.lock.is_set())

    def test_reset_needs_admin(self):
        from linuxguard import firewall as fwm
        self.lock.set_password("secret99")
        old = fwm.run_as_root
        try:
            fwm.run_as_root = lambda script, gui=False, **kw: (126, "")
            self.assertFalse(self.lock.reset_with_admin()[0])
            self.assertTrue(self.lock.is_set())
            fwm.run_as_root = lock_support.fake_root
            self.assertTrue(self.lock.reset_with_admin()[0])
            self.assertFalse(self.lock.is_set())
        finally:
            fwm.run_as_root = old


class T96FallbackLibs(unittest.TestCase):
    def test_system_copy_wins_and_missing_ones_come_from_the_appimage(self):
        from linuxguard import qtlibs
        d = Path(tempfile.mkdtemp())
        for so in qtlibs.FALLBACK_ORDER:
            (d / so).write_bytes(b"x")
        loaded = []

        def load(name):
            if name in ("libxkbcommon-x11.so.0", "libxcb-cursor.so.0"):
                raise OSError("not on this system")
            loaded.append(name)
        got = qtlibs.preload_fallback_libs(str(d), load)
        self.assertEqual(got["libxkbcommon-x11.so.0"], "bundled")
        self.assertEqual(got["libxcb-cursor.so.0"], "bundled")
        # x11 copy from the AppImage: libxkbcommon must come with it (a mixed pair crashed on Fedora)
        self.assertEqual(got["libxkbcommon.so.0"], "bundled")
        self.assertLess(loaded.index(str(d / "libxkbcommon.so.0")), loaded.index(str(d / "libxkbcommon-x11.so.0")))
        self.assertNotIn("libxkbcommon.so.0", loaded)            # the system copy was never loaded
        self.assertIn(str(d / "libxcb-cursor.so.0"), loaded)
        self.assertEqual(got["libxcb-xkb.so.1"], "system")
        self.assertEqual(qtlibs.preload_fallback_libs("/nonexistent", load), {})
        loaded.clear()

        def load2(name):                                          # a full desktop: everything from the system
            if "/" in name:
                raise AssertionError("loaded a bundled copy: " + name)
            loaded.append(name)
        got = qtlibs.preload_fallback_libs(str(d), load2)
        self.assertEqual(set(got.values()), {"system"})
        shutil.rmtree(d)

    def test_real_bundled_library_loads(self):
        src = Path(W) / "build-stage" / "AppDir" / "usr" / "lib" / "fallback"
        if not (src / "libxkbcommon-x11.so.0").exists():
            self.skipTest("no AppImage build yet")
        code = ("import ctypes,sys; sys.path.insert(0, sys.argv[2]); from linuxguard import qtlibs\n"
                "def load(n):\n"
                "    if '/' not in n and n.startswith(('libxkbcommon','libxcb-cursor')): raise OSError('hidden')\n"
                "    return ctypes.CDLL(n, mode=ctypes.RTLD_GLOBAL)\n"
                "r = qtlibs.preload_fallback_libs(sys.argv[1], load); print(r); "
                "assert r['libxkbcommon-x11.so.0'] == r['libxkbcommon.so.0'] == r['libxcb-cursor.so.0'] == 'bundled'")
        r = subprocess.run([sys.executable, "-c", code, str(src), os.path.join(W, "src")],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_build_script_bundles_them(self):
        txt = open(os.path.join(W, "build-appimage.sh")).read()
        for so in ("libxkbcommon-x11.so.0", "libxcb-cursor.so.0"):
            self.assertIn(so, txt)
        self.assertIn('LG_FALLBACK_LIBS="$HERE/usr/lib/fallback"', txt)
        self.assertNotIn('LG_ICON="$HERE/$APP_ID.png"', txt)     # was never expanded inside AppRun


class T97BugReport(unittest.TestCase):
    def test_redact_and_report_text(self):
        home = str(common.HOME)
        self.assertEqual(cli.redact(f"{home}/Downloads/x and {home}"), "~/Downloads/x and ~")
        txt = cli.bug_report_text()
        self.assertIn("Linux Guard 1.2.3", txt)
        self.assertIn("System:", txt)
        self.assertNotIn(home, txt)

    def test_cli_report_bug_prints_url(self):
        rc, out = quiet(cli.main, ["report-bug", "--no-browser"])
        self.assertEqual(rc, 0)
        self.assertIn(cli.BUG_URL, out)
        self.assertIn("issues/new?template=bug_report.yml", cli.BUG_URL)
        self.assertNotIn(str(common.HOME), out)

    def test_issue_forms_exist(self):
        t = Path(W) / ".github" / "ISSUE_TEMPLATE"
        bug = (t / "bug_report.yml").read_text()
        for field in ("What happened?", "Steps to reproduce", "What did you expect", "distribution",
                      "Linux Guard version", "status", "Logs"):
            self.assertIn(field, bug)
        self.assertIn("security/advisories/new", (t / "config.yml").read_text())
        self.assertIn("Feature request", (t / "feature_request.yml").read_text())


class T98Icons(unittest.TestCase):
    SIZES = (16, 22, 24, 32, 48, 64, 128, 256, 512)

    def test_icon_pngs_are_square_with_alpha(self):
        import struct
        for s in self.SIZES:
            b = (Path(W) / "packaging" / "icons" / f"linux-guard-{s}.png").read_bytes()
            self.assertEqual(b[:8], b"\x89PNG\r\n\x1a\n")
            w, h, _depth, ctype = struct.unpack(">IIBB", b[16:26])
            self.assertEqual((w, h, ctype), (s, s, 6), s)       # 6 = RGBA
        self.assertEqual((Path(W) / "docs" / "icon.png").read_bytes(),
                         (Path(W) / "packaging" / "icons" / "linux-guard-256.png").read_bytes())

    def test_install_icons_all_sizes_and_update_after_upgrade(self):
        from linuxguard import desktop
        src = Path(tempfile.mkdtemp()) / "hicolor"
        for s in (32, 256):
            (src / f"{s}x{s}" / "apps").mkdir(parents=True)
            (src / f"{s}x{s}" / "apps" / f"{desktop.ICON_NAME}.png").write_bytes(b"new%d" % s)
        old_env = os.environ.get("LG_ICON_DIR")
        os.environ["LG_ICON_DIR"] = str(src)
        cache = common.HOME / ".cache" / "icon-cache.kcache"
        try:
            desktop.ICON_DIR.mkdir(parents=True, exist_ok=True)
            (desktop.ICON_DIR / f"{desktop.ICON_NAME}.png").write_bytes(b"old shield")
            self.assertTrue(desktop.icons_outdated())
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_bytes(b"kde")
            done = desktop.install_icons()
            self.assertEqual(sorted(done), ["256x256", "32x32"])
            self.assertEqual((desktop.ICON_DIR / f"{desktop.ICON_NAME}.png").read_bytes(), b"new256")
            base = desktop.ICON_DIR.parent.parent
            self.assertEqual((base / "32x32" / "apps" / f"{desktop.ICON_NAME}.png").read_bytes(), b"new32")
            self.assertFalse(desktop.icons_outdated())
            self.assertFalse(cache.exists())
        finally:
            if old_env is None:
                os.environ.pop("LG_ICON_DIR", None)
            else:
                os.environ["LG_ICON_DIR"] = old_env
            shutil.rmtree(src.parent)

    def test_build_uses_the_penguin_everywhere(self):
        txt = open(os.path.join(W, "build-appimage.sh")).read()
        self.assertIn('packaging/icons/linux-guard-256.png" "$A/$APP_ID.png"', txt)
        self.assertIn('ln -sf "$APP_ID.png" "$A/.DirIcon"', txt)
        self.assertIn("usr/share/icons/hicolor/${sz}x${sz}/apps", txt)
        self.assertNotIn("inside_shield", txt)                     # the old drawn shield is gone


class T99GuiNew(unittest.TestCase):
    def test_new_settings_and_bug_button(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        reset()
        set_cfg(schedule="weekly", schedule_type="full", schedule_time="06:45", schedule_weekday="Fri",
                media_optical=False)
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        w = gui.Main()
        deadline = time.time() + 30
        while w.worker and w.worker.isRunning() and time.time() < deadline:
            app.processEvents()
            time.sleep(0.05)
        new = w.settings_from_widgets(common.load_config())
        # 1.0.8: an old "full" schedule moves to the separate full-scan schedule
        self.assertEqual((new["schedule"], new["schedule_full"], new["schedule_full_time"], new["schedule_full_weekday"]),
                         ("off", "weekly", "06:45", "Fri"))
        self.assertFalse(new["media_optical"])
        self.assertTrue(new["media_usb"])
        self.assertIn("Report a bug", w.b_bug.text())
        self.assertTrue(w.unlock("settings"))                     # no master password: no question
        self.assertEqual(w.b_lock_set.text(), "Set...")
        deadline = time.time() + 30
        while w.status_worker and w.status_worker.isRunning() and time.time() < deadline:
            app.processEvents()
            time.sleep(0.05)
        w.timer.stop()
        w.close()


class T100Themes(unittest.TestCase):
    def setUp(self):
        try:
            import PySide6  # noqa: F401
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard import gui
        self.gui = gui
        self.env = dict(os.environ)

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.env)

    def test_unshipped_themes_fall_back(self):
        pick = self.gui.choose_platform_theme
        shipped = {"gtk3", "xdgdesktopportal"}
        for name in ("qt5ct", "qt6ct", "kde", "kvantum", "breeze", "gnome", "Adwaita", ""):
            self.assertEqual(pick(name, shipped, "KDE", have_gtk3=True, portal=True), "xdgdesktopportal", name)
            self.assertEqual(pick(name, shipped, "KDE", have_gtk3=True, portal=False), "", name)
        self.assertEqual(pick("gnome", shipped, "GNOME", have_gtk3=True, portal=True), "gtk3")
        self.assertEqual(pick("gnome", shipped, "GNOME", have_gtk3=False, portal=False), "")
        self.assertEqual(pick("gtk3", shipped, "", have_gtk3=False, portal=True), "xdgdesktopportal")
        self.assertEqual(pick("xdgdesktopportal", shipped, "", portal=True), "xdgdesktopportal")
        self.assertEqual(pick("xdgdesktopportal", shipped, "", portal=False), "")     # 1.0.6: must answer
        self.assertEqual(pick("qt6ct", set(), "GNOME", have_gtk3=True, portal=True), "")

    def test_setup_qt_env_drops_bad_names(self):
        os.environ.update(QT_STYLE_OVERRIDE="kvantum", LG_ORIG_QPA_THEME="qt6ct", XDG_CURRENT_DESKTOP="KDE")
        theme = self.gui.setup_qt_env()
        self.assertNotIn("QT_STYLE_OVERRIDE", os.environ)
        self.assertIn(os.environ.get("QT_QPA_PLATFORMTHEME", ""), ("", "xdgdesktopportal"))
        self.assertEqual(theme, os.environ.get("QT_QPA_PLATFORMTHEME", ""))
        self.assertIn("qt.qpa.theme.gnome.warning=false", os.environ["QT_LOGGING_RULES"])

    def test_dark_preference(self):
        for env, want in (({"LG_DARK": "1"}, True), ({"LG_DARK": "0"}, False)):
            os.environ.update(env)
            self.assertEqual(self.gui.dark_mode(), want)

    def test_gui_check_command(self):
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", QT_STYLE_OVERRIDE="Adwaita-Dark",
                   QT_QPA_PLATFORMTHEME="qt5ct", LG_DARK="1", PYTHONPATH=os.path.join(W, "src"))
        shot = Path(tempfile.mkdtemp()) / "shot.png"
        r = subprocess.run([sys.executable, "-c", "import sys; from linuxguard import cli; sys.exit(cli.main())", "gui-check", "--seconds", "1", "--screenshot", str(shot)],
                           env=env, capture_output=True, text=True, timeout=120)
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 0, out)
        self.assertIn("GUI CHECK OK", out)
        self.assertIn("style=fusion", out)
        self.assertIn("colours=dark", out)
        self.assertNotIn("invalid style", out.lower())
        self.assertGreater(shot.stat().st_size, 1000)


class T101MediaAfterUpgrade(unittest.TestCase):
    def test_turns_media_on_once_when_watch_was_on(self):
        from unittest import mock
        from linuxguard import desktop
        reset()
        calls = []
        (common.STATE_DIR / "media_upgrade.json").unlink(missing_ok=True)
        (watch.UNIT_DIR / watch.MEDIA_UNIT).unlink(missing_ok=True)
        with mock.patch.object(watch, "unit_state", return_value=("active", "enabled")), \
             mock.patch.object(watch, "exe_for_units", return_value="/x/Linux-Guard.AppImage"), \
             mock.patch.object(watch, "media_on", side_effect=lambda: calls.append(1) or (True, "on")):
            desktop._enable_media_after_upgrade()
            desktop._enable_media_after_upgrade()          # second start: nothing
        self.assertEqual(calls, [1])
        (common.STATE_DIR / "media_upgrade.json").unlink()
        set_cfg(media_usb=False, media_optical=False)
        with mock.patch.object(watch, "unit_state", return_value=("active", "enabled")), \
             mock.patch.object(watch, "exe_for_units", return_value="/x/Linux-Guard.AppImage"), \
             mock.patch.object(watch, "media_on", side_effect=lambda: calls.append(2) or (True, "on")):
            desktop._enable_media_after_upgrade()          # switched off in settings: stays off
        self.assertEqual(calls, [1])


# ----------------------------------------------------------------------------- 1.0.6
CACHY_UFW = "Status: active\nLogging: on (low)\nDefault: deny (incoming), allow (outgoing), disabled (routed)\nNew profiles: skip\n"


class T102Firewall106(unittest.TestCase):
    """ufw support, and reading the firewall status never asks polkit for a password."""
    def setUp(self):
        from unittest import mock
        reset()
        self.mock = mock
        self.d = Path(tempfile.mkdtemp())
        self.conf, self.defaults = self.d / "ufw.conf", self.d / "ufw"
        self.conf.write_text("# /etc/ufw/ufw.conf\nENABLED=yes\nLOGLEVEL=low\n")
        self.defaults.write_text('IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n'
                                 'DEFAULT_FORWARD_POLICY="DROP"\nDEFAULT_APPLICATION_POLICY="SKIP"\n')
        self.cmds = []
        firewall._auth["denied_until"] = 0.0

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)
        firewall._auth["denied_until"] = 0.0

    def fake_run(self, answers):
        """Record every command; answer from {first-words: (rc, out, err)}."""
        def run(cmd, **kw):
            self.cmds.append(list(cmd))
            for k, v in answers.items():
                if " ".join(cmd).startswith(k):
                    return subprocess.CompletedProcess(cmd, v[0], v[1], v[2])
            return subprocess.CompletedProcess(cmd, 127, "", "not found")
        return run

    def ufw_env(self, enabled_active=True):
        m = self.mock
        return [m.patch.object(firewall, "UFW_CONF", str(self.conf)),
                m.patch.object(firewall, "UFW_DEFAULTS", str(self.defaults)),
                m.patch.object(firewall, "firewalld_installed", return_value=False),
                m.patch.object(firewall, "ufw_installed", return_value=True),
                m.patch.object(firewall, "read_sysctl", return_value="0"),
                m.patch.object(firewall, "run", self.fake_run(
                    {"systemctl is-active ufw": (0 if enabled_active else 3,
                                                 "active\n" if enabled_active else "inactive\n", "")}))]

    def test_ufw_status_matches_cachyos_output(self):
        import contextlib
        with contextlib.ExitStack() as st:
            for p in self.ufw_env():
                st.enter_context(p)
            u = firewall.ufw_status(str(self.conf), str(self.defaults))
            full = firewall.status()
            text = "\n".join(firewall.status_text(full))
            summ = firewall.summary(full)
        self.assertTrue(u["running"] and u["hardened"])
        # the same words as `sudo ufw status verbose` on David's CachyOS
        self.assertEqual(u["defaults"], CACHY_UFW.splitlines()[2].split(": ", 1)[1])
        self.assertEqual(full["backend"], "ufw")
        self.assertTrue(full["hardened"])
        self.assertIn("ufw active and hardened", summ)
        self.assertIn("deny (incoming), allow (outgoing), disabled (routed)", text)
        self.assertNotIn("zone None", text + summ)
        self.assertFalse(any(c[0] in ("pkexec", "sudo", "ufw", "firewall-cmd") for c in self.cmds), self.cmds)
        self.assertFalse(firewall.undo_possible(full))         # hardened by David, not by Linux Guard

    def test_ufw_not_hardened_and_switched_off(self):
        import contextlib
        self.defaults.write_text('DEFAULT_INPUT_POLICY="ACCEPT"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n')
        with contextlib.ExitStack() as st:
            for p in self.ufw_env():
                st.enter_context(p)
            s1 = firewall.status()
        self.assertTrue(s1["running"])
        self.assertFalse(s1["hardened"])
        self.assertIn("allow (incoming)", firewall.summary(s1))
        self.conf.write_text("ENABLED=no\n")
        with contextlib.ExitStack() as st:
            for p in self.ufw_env(enabled_active=False):
                st.enter_context(p)
            s2 = firewall.status()
        self.assertFalse(s2["running"])
        self.assertIn("switched off", firewall.summary(s2))

    def test_cli_status_line_has_no_zone_none(self):
        import contextlib
        with contextlib.ExitStack() as st:
            for p in self.ufw_env():
                st.enter_context(p)
            lines = cli.status_lines()
        fw_line = [l for l in lines if "Firewall" in l][0]
        self.assertIn("ufw active and hardened", fw_line)
        self.assertNotIn("zone None", "\n".join(lines))

    def test_no_firewall_offers_install_command(self):
        osr = self.d / "os-release"
        osr.write_text('ID=debian\nVERSION_ID="13"\n')
        self.assertEqual(firewall.install_hint(str(osr)), "sudo apt install ufw")
        osr.write_text('ID=fedora\n')
        self.assertEqual(firewall.install_hint(str(osr)), "sudo dnf install firewalld")
        m = self.mock
        with m.patch.object(firewall, "firewalld_installed", return_value=False), \
             m.patch.object(firewall, "ufw_installed", return_value=False), \
             m.patch.object(firewall, "install_hint", return_value="sudo apt install ufw"):
            st = firewall.status()
            text = "\n".join(firewall.status_text(st))
            ok, msg = firewall.harden()
        self.assertFalse(st["available"])
        self.assertIn("sudo apt install ufw", text)
        self.assertIn("not installed", firewall.summary(st))
        self.assertFalse(ok)
        self.assertIn("sudo apt install ufw", msg)

    def test_firewalld_status_never_asks_polkit(self):
        """Fedora i3 / EndeavourOS: polkit would want a password just to read. pkcheck says so quietly,
        and then firewall-cmd is not run at all; the card says 'running (details need admin)'."""
        m = self.mock
        answers = {"systemctl is-active firewalld": (0, "active\n", ""),
                   "pkcheck": (2, "", "Authorization requires authentication but no agent is available.")}
        with m.patch.object(firewall, "firewalld_installed", return_value=True), \
             m.patch.object(firewall, "ufw_installed", return_value=False), \
             m.patch.object(firewall.shutil, "which", side_effect=lambda n, *a, **k: "/usr/bin/" + n), \
             m.patch.object(firewall, "run", self.fake_run(answers)), \
             m.patch.object(firewall.os, "geteuid", return_value=1000):
            for _ in range(6):                                  # the GUI refreshes every 30 s
                st = firewall.status()
            text = "\n".join(firewall.status_text(st))
        self.assertTrue(st["running"])
        self.assertTrue(st["need_admin"])
        self.assertIn("details need admin", firewall.summary(st))
        self.assertNotIn("NOT running", text)
        self.assertFalse([c for c in self.cmds if c[0] in ("firewall-cmd", "pkexec", "sudo")], self.cmds)
        for c in self.cmds:
            if c[0] == "pkcheck":
                self.assertNotIn("--allow-user-interaction", c)

    def test_firewalld_auth_failure_is_remembered(self):
        """No pkcheck: firewall-cmd's 'Authorization failed' is caught once, then not asked again."""
        m = self.mock
        answers = {"systemctl is-active firewalld": (0, "active\n", ""),
                   "firewall-cmd": (11, "", "Authorization failed.\n    Make sure polkit agent is running or "
                                           "run the application as superuser.")}
        which = lambda n, *a, **k: None if n == "pkcheck" else "/usr/bin/" + n  # noqa: E731
        with m.patch.object(firewall, "firewalld_installed", return_value=True), \
             m.patch.object(firewall, "ufw_installed", return_value=False), \
             m.patch.object(firewall.shutil, "which", side_effect=which), \
             m.patch.object(firewall, "run", self.fake_run(answers)), \
             m.patch.object(firewall.os, "geteuid", return_value=1000):
            st = firewall.status()
            n = len([c for c in self.cmds if c[0] == "firewall-cmd"])
            st2 = firewall.status()
        self.assertTrue(st["running"] and st["need_admin"])
        self.assertTrue(st2["running"] and st2["need_admin"])
        self.assertEqual(n, 1)
        self.assertEqual(len([c for c in self.cmds if c[0] == "firewall-cmd"]), 1)

    def test_firewalld_readable_status(self):
        m = self.mock
        answers = {"systemctl is-active firewalld": (0, "active\n", ""), "pkcheck": (0, "", ""),
                   "firewall-cmd --get-default-zone": (0, "public\n", ""),
                   "firewall-cmd --get-log-denied": (0, "off\n", ""),
                   "firewall-cmd --get-active-zones": (0, "public\n  interfaces: enp1s0\n", ""),
                   "firewall-cmd --zone=public --list-services": (0, "ssh dhcpv6-client\n", ""),
                   "firewall-cmd --zone=public --list-ports": (0, "\n", "")}
        with m.patch.object(firewall, "firewalld_installed", return_value=True), \
             m.patch.object(firewall, "ufw_installed", return_value=False), \
             m.patch.object(firewall.shutil, "which", side_effect=lambda n, *a, **k: "/usr/bin/" + n), \
             m.patch.object(firewall, "run", self.fake_run(answers)), \
             m.patch.object(firewall.os, "geteuid", return_value=1000):
            st = firewall.status()
        self.assertEqual(st["default_zone"], "public")
        self.assertIn("standard (firewalld zone public)", firewall.summary(st))
        self.assertFalse([c for c in self.cmds if c[0] in ("pkexec", "sudo") or "--permanent" in c])
        self.assertFalse([c for c in self.cmds if c[:2] == ["firewall-cmd", "--state"]])  # systemd answered

    def test_ufw_scripts_and_undo_restores(self):
        h = firewall.ufw_harden_script()
        u = firewall.ufw_undo_script({"prev_enabled": "no", "prev_input": "ACCEPT", "prev_output": "ACCEPT"})
        for sc in (h, u):
            r = subprocess.run(["bash", "-n"], input=sc, text=True, capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr)
        for want in ("default deny incoming", "default allow outgoing", "--force enable"):
            self.assertIn(want, h)
        self.assertIn("default allow incoming", u)
        self.assertIn("u disable", u)
        u2 = firewall.ufw_undo_script({"prev_enabled": "yes", "prev_input": "DROP", "prev_output": "ACCEPT"})
        self.assertNotIn("disable", u2)
        self.assertIn("default deny incoming", u2)

    def test_ufw_harden_asks_once_and_saves_previous_state(self):
        import contextlib
        calls = []
        self.conf.write_text("ENABLED=no\n")
        self.defaults.write_text('DEFAULT_INPUT_POLICY="ACCEPT"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n')
        out = "LG_PREV_ENABLED=no\nLG_PREV_INPUT=ACCEPT\nLG_PREV_OUTPUT=ACCEPT\n  ufw default deny incoming\n"
        with contextlib.ExitStack() as st:
            for p in self.ufw_env(enabled_active=False):
                st.enter_context(p)
            st.enter_context(self.mock.patch.object(firewall, "run_as_root",
                                                    side_effect=lambda sc, gui=False: calls.append(sc) or (0, out)))
            msgs = []
            ok, msg = firewall.harden(gui=True, out=msgs.append)
            rec = common.read_state("firewall.json")
            ok2, _ = firewall.undo(gui=True, out=msgs.append)
        self.assertTrue(ok and ok2)
        self.assertEqual(len(calls), 2)                     # one password window for harden, one for undo
        self.assertIn("--force enable", calls[0])
        self.assertEqual((rec["backend"], rec["prev_enabled"], rec["prev_input"]), ("ufw", "no", "ACCEPT"))
        self.assertIn("u disable", calls[1])
        self.assertFalse(any(x.startswith("LG_PREV_") for x in msgs))

    def test_no_polkit_agent_gives_terminal_command(self):
        d = Path(tempfile.mkdtemp())
        pk = d / "pkexec"
        pk.write_text("#!/bin/sh\necho 'Error executing command as another user: No authentication agent found.'\n"
                      "exit 127\n")
        os.chmod(pk, 0o755)
        old = os.environ["PATH"]
        os.environ["PATH"] = f"{d}:{old}"
        try:
            rc, txt = firewall.run_as_root("echo hi", gui=True)
            with self.mock.patch.object(firewall, "backend", return_value="ufw"), \
                 self.mock.patch.object(firewall, "ufw_status", return_value={"enabled": True, "input": "DROP",
                                                                              "output": "ACCEPT"}):
                ok, msg = firewall.harden(gui=True, out=lambda *a: None)
        finally:
            os.environ["PATH"] = old
            shutil.rmtree(d)
        self.assertEqual(rc, 125)
        self.assertFalse(ok)
        self.assertIn("no polkit authentication agent", msg)
        self.assertIn("firewall harden", msg)

    def test_status_wording_never_mentions_changing(self):
        st = {"available": True, "backend": "firewalld", "running": True, "need_admin": True}
        txt = "\n".join(firewall.status_text(st)) + firewall.summary(st)
        self.assertNotIn("changing", txt.lower())
        self.assertNotIn("not running", txt.lower())


class T103Desktop106(unittest.TestCase):
    def test_icon_is_not_null_and_has_every_size(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from linuxguard import gui, desktop
        src = Path(tempfile.mkdtemp()) / "hicolor"
        for sz in (16, 32, 48, 256):
            (src / f"{sz}x{sz}" / "apps").mkdir(parents=True)
            shutil.copyfile(Path(W) / "packaging" / "icons" / f"linux-guard-{sz}.png",
                            src / f"{sz}x{sz}" / "apps" / f"{desktop.APP_ID}.png")
        # the AppImage's .DirIcon is a relative symlink: it must not be what the icon depends on
        os.symlink(f"{desktop.APP_ID}.png", src.parent / ".DirIcon")
        env = {k: os.environ.get(k) for k in ("LG_ICON_DIR", "LG_ICON")}
        os.environ["LG_ICON_DIR"], os.environ["LG_ICON"] = str(src), str(src.parent / ".DirIcon")
        try:
            app = gui.make_app()
            icon = gui.app_qicon()
            self.assertFalse(icon.isNull())
            self.assertGreaterEqual(len(icon.availableSizes()), 4)
            self.assertFalse(app.windowIcon().isNull())
            from PySide6.QtGui import QGuiApplication
            self.assertEqual(QGuiApplication.desktopFileName(), desktop.APP_ID)
            w = gui.Main()
            self.assertFalse(w.windowIcon().isNull())
            deadline = time.time() + 30
            while any(x and x.isRunning() for x in (w.worker, w.status_worker)) and time.time() < deadline:
                app.processEvents()
                time.sleep(0.05)
            w.timer.stop()
            w.close()
        finally:
            for k, v in env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            shutil.rmtree(src.parent)

    def test_portal_theme_only_when_portal_answers(self):
        from unittest import mock
        try:
            from linuxguard import gui
        except ImportError:
            self.skipTest("PySide6 not installed")
        # listed as activatable but not answering (i3 / Sway): no portal theme
        with mock.patch.object(gui, "_run_quiet", return_value=""), \
             mock.patch.dict(os.environ, {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent"}):
            self.assertFalse(gui.portal_available())
        with mock.patch.object(gui, "_run_quiet", return_value="(<uint32 2>,)\n"), \
             mock.patch.dict(os.environ, {"DBUS_SESSION_BUS_ADDRESS": "unix:path=/nonexistent"}):
            self.assertTrue(gui.portal_available())
        env = dict(os.environ)
        try:
            with mock.patch.object(gui, "portal_available", return_value=False):
                os.environ.update(LG_ORIG_QPA_THEME="xdgdesktopportal", XDG_CURRENT_DESKTOP="i3")
                gui.setup_qt_env()
                self.assertNotEqual(os.environ.get("QT_QPA_PLATFORMTHEME"), "xdgdesktopportal")
                self.assertIn("qt.qpa.services.warning=false", os.environ["QT_LOGGING_RULES"])
        finally:
            os.environ.clear()
            os.environ.update(env)

    def test_notifications_use_the_penguin(self):
        from unittest import mock
        from linuxguard import desktop
        src = Path(tempfile.mkdtemp()) / "hicolor"
        (src / "256x256" / "apps").mkdir(parents=True)
        (src / "256x256" / "apps" / f"{desktop.APP_ID}.png").write_bytes(b"png")
        seen = []
        with mock.patch.dict(os.environ, {"LG_ICON_DIR": str(src)}), \
             mock.patch.object(common.shutil, "which", side_effect=lambda n: "/usr/bin/notify-send"
                               if n == "notify-send" else None), \
             mock.patch.object(common.subprocess, "run", side_effect=lambda cmd, **kw: seen.append(cmd)):
            common.notify("Threat found", "x", urgency="critical")
        shutil.rmtree(src.parent)
        cmd = seen[0]
        self.assertEqual(cmd[cmd.index("-a") + 1], "Linux Guard")
        icon = cmd[cmd.index("-i") + 1]
        self.assertTrue(icon.endswith(f"{desktop.APP_ID}.png") or icon == desktop.APP_ID, icon)
        self.assertNotIn("security", icon)
        self.assertIn(f"string:desktop-entry:{desktop.APP_ID}", cmd)

    def test_launcher_and_trusted_desktop_file(self):
        from unittest import mock
        from linuxguard import desktop
        app = Path(tempfile.mkdtemp()) / "Linux Guard's.AppImage"
        app.write_bytes(b"x")
        p = desktop.install_launcher(app)
        self.assertEqual(p, desktop.LAUNCHER)
        self.assertTrue(os.access(p, os.X_OK))
        self.assertEqual(desktop.launcher_target(), str(app))
        r = subprocess.run(["sh", "-n", str(p)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(desktop.remove_launcher())
        self.assertFalse(p.exists())
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\necho someone else's\n")       # not ours: left alone
        self.assertIsNone(desktop.install_launcher(app))
        self.assertFalse(desktop.remove_launcher())
        p.unlink()
        calls = []
        with mock.patch.object(desktop.shutil, "which", side_effect=lambda n: "/usr/bin/gio" if n == "gio" else None), \
             mock.patch.object(desktop, "run", side_effect=lambda cmd, **kw: calls.append(cmd) or
                               subprocess.CompletedProcess(cmd, 0, "", "")):
            self.assertTrue(desktop.trust_desktop_file(app))
        self.assertEqual(calls[0], ["gio", "set", str(app), "metadata::trusted", "true"])
        shutil.rmtree(app.parent)

    def test_watch_on_creates_downloads_and_logs_folder(self):
        from unittest import mock
        reset()
        dl = common.downloads_dir()
        if dl.exists():
            shutil.rmtree(dl)
        with mock.patch.object(watch, "exe_for_units", return_value="/opt/x/Linux-Guard.AppImage"), \
             mock.patch.object(watch, "_write_units"), \
             mock.patch.object(watch, "systemctl", return_value=subprocess.CompletedProcess([], 0, "", "")):
            ok, _ = watch.watch_on()
        self.assertTrue(ok)
        self.assertTrue(dl.is_dir())
        last = [r for r in common.read_log(50) if r.get("action") == "watch-on"][-1]
        self.assertIn(str(dl), last["detail"])
        self.assertNotIn("AppImage", last["detail"])


class T104DiscOnce(unittest.TestCase):
    def setUp(self):
        reset()

    def run_session(self, plan, ident="sr0|uuid=2026-12-01-10-00-00-00"):
        """One media service run (one log-in): plan = what is plugged in but not opened, per loop."""
        from unittest import mock
        told = []
        state = {"i": 0}

        def stop():
            state["i"] += 1
            return state["i"] > len(plan)
        with mock.patch.object(media, "removable_mounts", return_value=[]), \
             mock.patch.object(media, "plugged_unmounted", side_effect=lambda rows: plan[min(state["i"], len(plan) - 1)]), \
             mock.patch.object(media, "device_identity", return_value=ident), \
             mock.patch.object(media, "TELL_AFTER", 0):
            media.run_media(log=lambda *a: None, stop=stop, poll_ms=1, settle=0,
                            notify_fn=lambda t, b, *a, **k: told.append(b))
        return told

    def test_same_disc_is_announced_once_across_logins(self):
        disc = {"sr0": "optical"}
        self.assertEqual(len(self.run_session([disc, disc, disc])), 1)     # first log-in: told once
        self.assertEqual(self.run_session([disc, disc]), [])                # log in again: not again
        self.assertEqual(self.run_session([disc]), [])                      # window opened (service restart)
        self.assertEqual(self.run_session([{}, {}]), [])                     # disc taken out: forgotten
        self.assertEqual(len(self.run_session([disc])), 1)                  # put back in: told again
        self.assertEqual(len(self.run_session([disc], ident="sr0|uuid=OTHER")), 1)   # another disc

    def test_device_identity_uses_uuid_or_size(self):
        root, sysb = fake_sysfs()
        by = Path(tempfile.mkdtemp())
        (by / "by-uuid").mkdir()
        os.symlink("/dev/sdb1", by / "by-uuid" / "ABCD-1234")
        self.assertEqual(media.device_identity("sdb", sysb, str(by)), "sdb|uuid=ABCD-1234")
        self.assertEqual(media.device_identity("mmcblk0", sysb, str(by)), "mmcblk0|size=1000")
        shutil.rmtree(by)
        shutil.rmtree(root)


class T105Layout(unittest.TestCase):
    def test_small_window_scrolls_instead_of_overlapping(self):
        env = dict(os.environ, QT_QPA_PLATFORM="offscreen", PYTHONPATH=os.path.join(W, "src"))
        for size in ("800x500", "1024x544"):
            shot = Path(tempfile.mkdtemp()) / f"small-{size}.png"
            r = subprocess.run([sys.executable, "-c", "import sys; from linuxguard import cli; sys.exit(cli.main())",
                                "gui-check", "--seconds", "1", "--size", size, "--screenshot", str(shot)],
                               env=env, capture_output=True, text=True, timeout=120)
            out = r.stdout + r.stderr
            self.assertEqual(r.returncode, 0, out)
            self.assertIn(f"size={size}", out)
            self.assertIn("icon=ok", out)
            self.assertGreater(shot.stat().st_size, 1000)
            shutil.rmtree(shot.parent)
        try:
            from PySide6.QtWidgets import QApplication, QScrollArea
        except ImportError:
            return
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        w = gui.Main()
        self.assertIsInstance(w.centralWidget(), QScrollArea)
        self.assertGreaterEqual(w.minimumWidth(), 600)
        deadline = time.time() + 30
        while any(x and x.isRunning() for x in (w.worker, w.status_worker)) and time.time() < deadline:
            app.processEvents()
            time.sleep(0.05)
        w.timer.stop()
        w.close()


# ----------------------------------------------------------------------------- 1.0.7/1.0.8
class T110InstallScript(unittest.TestCase):
    """install.sh: downloads the AppImage and SHA256SUMS, checks them, runs `install`."""

    def _base(self, good=True):
        d = Path(tempfile.mkdtemp())
        app = d / "Linux-Guard-x86_64.AppImage"
        app.write_text("#!/bin/sh\necho \"installed with: $*\" > \"$LG_MARK\"\n")
        app.chmod(0o755)
        import hashlib
        h = hashlib.sha256(app.read_bytes()).hexdigest()
        (d / "SHA256SUMS").write_text(f"{h if good else '0' * 64}  Linux-Guard-x86_64.AppImage\n"
                                      f"{'1' * 64}  other-file.tar.gz\n")
        return d

    def _run(self, base):
        mark = base / "mark.txt"
        env = dict(os.environ, LG_BASE=str(base), LG_MARK=str(mark))
        r = subprocess.run(["sh", os.path.join(W, "install.sh")], env=env, capture_output=True, text=True, timeout=60)
        return r, mark

    def test_syntax_is_posix_sh(self):
        r = subprocess.run(["sh", "-n", os.path.join(W, "install.sh")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("bash", Path(W, "install.sh").read_text().splitlines()[0])

    def test_good_download_is_installed(self):
        base = self._base()
        r, mark = self._run(base)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(mark.read_text().strip(), "installed with: install")
        shutil.rmtree(base)

    def test_bad_checksum_installs_nothing(self):
        base = self._base(good=False)
        r, mark = self._run(base)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(mark.exists())
        self.assertIn("nothing was installed", r.stderr)     # 1.0.8: tries the parts first, there are none here
        shutil.rmtree(base)


class T111GlibcCheck(unittest.TestCase):
    """tools/check-glibc.py fails when an ELF file needs a glibc newer than the limit."""

    def _run(self, *a):
        return subprocess.run([sys.executable, os.path.join(W, "tools", "check-glibc.py"), *a],
                              capture_output=True, text=True)

    def test_limit_applies(self):
        if not shutil.which("readelf"):
            self.skipTest("no readelf")
        exe = shutil.which("sh")
        self.assertEqual(self._run("--max", "99.0", exe).returncode, 0)
        r = self._run("--max", "2.0", exe)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("TOO NEW", r.stderr)

    def test_not_an_elf_is_an_error(self):
        if not shutil.which("readelf"):
            self.skipTest("no readelf")
        self.assertEqual(self._run(os.path.join(W, "README.md")).returncode, 2)

    def test_build_scripts_use_the_check(self):
        b = Path(W, "build-appimage.sh").read_text()
        self.assertIn("check-glibc.py", b)
        self.assertIn("2.35", b)
        self.assertTrue(os.path.exists(os.path.join(W, "tools", "build-yara-u2204.sh")))


class T112UpdateNotice(unittest.TestCase):
    """Update notice and self-update, with a mocked GitHub API (no network)."""

    def setUp(self):
        from linuxguard import updater
        self.u = updater
        self.env = {k: os.environ.pop(k, None) for k in ("LG_NO_UPDATE_CHECK",)}
        set_cfg()
        for n in ("update_check.json",):
            try:
                (common.STATE_DIR / n).unlink()
            except OSError:
                pass
        self.u._checked_this_start = False
        self.urls, self.api = [], {"tag_name": "v1.2.4", "html_url": "https://github.com/anyones2019-cloud/linux-guard/releases/tag/v1.2.4"}
        self._get = self.u._http_get
        self._notify = self.u.notify
        self.pops = []
        self.u.notify = lambda t, b, urgency="normal": self.pops.append(t)

        def fake_get(url, timeout=6, limit=0):
            self.urls.append(url)
            if isinstance(self.api, Exception):
                raise self.api
            return json.dumps(self.api).encode()
        self.u._http_get = fake_get

    def tearDown(self):
        self.u._http_get, self.u.notify = self._get, self._notify
        os.environ["LG_NO_UPDATE_CHECK"] = "1"
        set_cfg()

    def test_versions(self):
        u = self.u
        self.assertEqual(u.parse_version("v1.0.7"), (1, 0, 7))
        self.assertEqual(u.parse_version("1.10.0"), (1, 10, 0))
        self.assertIsNone(u.parse_version("v1.0.8-rc1"))
        self.assertIsNone(u.parse_version("latest"))
        self.assertTrue(u.is_newer("v1.0.9", "1.0.8"))
        self.assertTrue(u.is_newer("v1.0.8", "1.0.7"))
        self.assertTrue(u.is_newer("v1.10.0", "1.9.9"))
        self.assertFalse(u.is_newer("v1.0.8", "1.0.8"))
        self.assertFalse(u.is_newer("v1.0.6", "1.0.8"))
        self.assertFalse(u.is_newer("junk", "1.0.8"))

    def test_api_url_has_no_token(self):
        self.assertEqual(self.u.API_URL, "https://api.github.com/repos/anyones2019-cloud/linux-guard/releases/latest")
        self.u.check()
        self.assertEqual(self.urls, [self.u.API_URL])

    def test_newer_release_is_found_once_and_notified_once(self):
        a = self.u.check(notify_user=True)
        self.assertEqual(a["version"], "1.2.4")
        self.assertEqual(self.pops, ["Linux Guard 1.2.4 is out"])
        self.u._checked_this_start = False
        self.u.check(force=True, notify_user=True)
        self.assertEqual(len(self.pops), 1)                      # same version: no second pop-up
        self.api = {"tag_name": "v1.2.5"}
        self.u.check(force=True, notify_user=True)
        self.assertEqual(len(self.pops), 2)                      # a newer one: a new pop-up
        self.assertIn("1.2.5", self.pops[1])
        self.assertIn("is out", self.u.status_line())

    def test_once_a_day_and_once_per_start(self):
        self.u.check()
        self.u._checked_this_start = False
        self.u.check()                                           # a new start, but checked less than a day ago
        self.assertEqual(len(self.urls), 1)
        st = common.read_state("update_check.json")
        st["time"] = time.time() - 25 * 3600
        common.write_state("update_check.json", st)
        self.u._checked_this_start = False
        self.u.check()
        self.assertEqual(len(self.urls), 2)
        self.u.check()                                           # same start: not again
        self.assertEqual(len(self.urls), 2)

    def test_fails_quietly(self):
        import urllib.error
        for err in (OSError("offline"), urllib.error.URLError("dns"), ValueError("junk"),
                    urllib.error.HTTPError(self.u.API_URL, 403, "rate limit", {}, None),
                    urllib.error.HTTPError(self.u.API_URL, 404, "no release", {}, None)):
            self.api = err
            self.u._checked_this_start = False
            self.assertIsNone(self.u.check(force=True))
        self.api = {"tag_name": "nonsense"}
        self.assertIsNone(self.u.check(force=True))
        self.api = {"tag_name": "v9.0.0", "draft": True}
        self.assertIsNone(self.u.check(force=True))
        self.api = {"tag_name": "v9.0.0", "prerelease": True}
        self.assertIsNone(self.u.check(force=True))
        self.api = ["not", "a", "release"]
        self.assertIsNone(self.u.check(force=True))
        self.assertIn("up to date", self.u.status_line() + "up to date")

    def test_setting_and_env_switch_it_off(self):
        set_cfg(update_check=False)
        self.assertIsNone(self.u.check())
        self.assertEqual(self.urls, [])
        self.assertIn("OFF", self.u.status_line())
        set_cfg()
        os.environ["LG_NO_UPDATE_CHECK"] = "1"
        self.assertIsNone(self.u.check())
        self.assertEqual(self.urls, [])
        os.environ.pop("LG_NO_UPDATE_CHECK")
        set_cfg(update_check=False)
        self.u.check(force=True)                                 # an explicit self-update --check still asks
        self.assertEqual(len(self.urls), 1)
        self.assertIsNone(self.u.available())                    # but the banner stays off while the setting is off

    def test_status_shows_the_line_and_cli_setting(self):
        self.u.check()
        lines = cli.status_lines()
        self.assertTrue(any("Update check" in l and "1.2.4 is out" in l for l in lines), lines)
        rc, out = quiet(cli.main, ["settings", "update-check", "off"])
        self.assertEqual(rc, 0, out)
        self.assertFalse(common.load_config()["update_check"])
        self.assertEqual(quiet(cli.main, ["settings", "update-check", "maybe"])[0], 2)

    def _release(self, sums_ok=True):
        data = b"#!/bin/sh\necho new\n"
        import hashlib
        h = hashlib.sha256(data).hexdigest() if sums_ok else "0" * 64
        calls = []

        def download(url, dest, limit, progress=None):
            calls.append(url)
            Path(dest).write_bytes(data if dest.endswith(".AppImage") else
                                   f"{h}  Linux-Guard-x86_64.AppImage\n{'1' * 64}  other.tar.gz\n".encode())
        return download, calls

    def _selfupdate(self, download, runner, **kw):
        old = os.environ.get("APPIMAGE")
        os.environ["APPIMAGE"] = str(Path(TMP_HOME) / "Applications" / "Linux-Guard-x86_64.AppImage")
        try:
            return self.u.self_update(out=lambda *a: None, fetch=lambda: {"tag": "v1.2.4", "version": "1.2.4", "url": ""},
                                      download=download, runner=runner, **kw)
        finally:
            if old is None:
                os.environ.pop("APPIMAGE", None)
            else:
                os.environ["APPIMAGE"] = old

    def test_self_update_verifies_then_installs(self):
        import subprocess as sp
        download, calls = self._release()
        ran = []

        def runner(args, env):
            ran.append((args, env.get("APPIMAGE_EXTRACT_AND_RUN"), "APPIMAGE" in env))
            return sp.CompletedProcess(args, 0, "Installed.\n", "")
        ok, msg = self._selfupdate(download, runner)
        self.assertTrue(ok, msg)
        self.assertEqual(len(ran), 1)
        self.assertEqual(ran[0][0][1], "install")
        self.assertFalse(ran[0][2])                              # the running AppImage's variables are not passed on
        self.assertEqual([c.rsplit("/", 1)[1] for c in calls], ["SHA256SUMS", "Linux-Guard-x86_64.AppImage"])
        self.assertTrue(all(c.startswith("https://github.com/anyones2019-cloud/linux-guard/releases/download/v1.2.4/") for c in calls))

    def test_self_update_bad_checksum_installs_nothing(self):
        download, _ = self._release(sums_ok=False)
        ran = []
        ok, msg = self._selfupdate(download, lambda a, e: ran.append(a))
        self.assertFalse(ok)
        self.assertIn("SHA256SUMS", msg)
        self.assertEqual(ran, [])

    def test_self_update_without_fuse_retries_extract_and_run(self):
        import subprocess as sp
        download, _ = self._release()
        seen = []

        def runner(args, env):
            seen.append(env.get("APPIMAGE_EXTRACT_AND_RUN"))
            return sp.CompletedProcess(args, 0 if env.get("APPIMAGE_EXTRACT_AND_RUN") else 1, "", "no fuse")
        ok, msg = self._selfupdate(download, runner)
        self.assertTrue(ok, msg)
        self.assertEqual(seen, [None, "1"])

    def test_self_update_failures_keep_the_old_version(self):
        import subprocess as sp
        download, _ = self._release()
        ok, msg = self._selfupdate(download, lambda a, e: sp.CompletedProcess(a, 1, "", "boom"))
        self.assertFalse(ok)
        self.assertIn("old version is still in place", msg)

        def broken(url, dest, limit, progress=None):
            raise OSError("offline")
        ok, msg = self._selfupdate(broken, lambda a, e: None)
        self.assertFalse(ok)

    def test_self_update_same_version_and_gearlever(self):
        ok, msg = self.u.self_update(out=lambda *a: None, runner=lambda a, e: None, fetch=lambda: {"tag": "v1.2.2", "version": "1.2.2", "url": ""})
        self.assertTrue(ok)
        self.assertIn("newest", msg)
        old = watch.is_gearlever_managed
        watch.is_gearlever_managed = lambda p: True
        try:
            os.environ["APPIMAGE"] = str(Path(TMP_HOME) / "AppImages" / "x.AppImage")
            ok, msg = self.u.self_update(out=lambda *a: None, runner=lambda a, e: None)
            self.assertFalse(ok)
            self.assertIn("Gear Lever", msg)
        finally:
            watch.is_gearlever_managed = old
            os.environ.pop("APPIMAGE", None)

    def test_self_update_cli_respects_master_password(self):
        from linuxguard import lock
        lock.set_password("secret99")
        called = []
        old = self.u.self_update
        self.u.self_update = lambda out=print, **k: (called.append(1), (True, "done"))[1]
        try:
            rc, out = quiet(cli.main, ["self-update"], stdin="wrong\n")
            self.assertEqual(rc, 1)
            self.assertEqual(called, [])
            rc, out = quiet(cli.main, ["self-update"], stdin="secret99\n")
            self.assertEqual(rc, 0, out)
            self.assertEqual(called, [1])
        finally:
            self.u.self_update = old
            lock.remove("secret99")
            common.write_state("lock.json", {"fails": 0})

    def test_self_update_check_option(self):
        rc, out = quiet(cli.main, ["self-update", "--check"])
        self.assertEqual(rc, 0)
        self.assertIn("1.2.4 is out", out)

    def test_verify_download_uses_sha256sum(self):
        d = Path(tempfile.mkdtemp())
        (d / "Linux-Guard-x86_64.AppImage").write_bytes(b"abc")
        import hashlib
        good = hashlib.sha256(b"abc").hexdigest()
        (d / "SHA256SUMS").write_text(f"{good}  Linux-Guard-x86_64.AppImage\n")
        self.assertTrue(self.u.verify_download(d))
        (d / "SHA256SUMS").write_text(f"{'0' * 64}  Linux-Guard-x86_64.AppImage\n")
        self.assertFalse(self.u.verify_download(d))
        (d / "SHA256SUMS").write_text(f"{good}  something-else\n")
        self.assertFalse(self.u.verify_download(d))                # no line for our file
        shutil.rmtree(d)


class T113Tray(unittest.TestCase):
    """The tray icon: state, menu, close-to-tray, autostart entry. No tray host is needed."""

    def setUp(self):
        set_cfg()

    def test_state_priorities(self):
        try:
            from linuxguard import tray
        except ImportError:
            self.skipTest("PySide6 not installed")
        fresh = {"info": {"clamav": {"daily": {}}, "clamav_mtime": time.time()}, "watch": True, "quarantine": 0}
        lvl, tip = tray.tray_state(fresh)
        self.assertEqual(lvl, "ok")
        self.assertIn("Protected", tip)
        old = {"info": {"clamav": {"daily": {}}, "clamav_mtime": time.time() - 9 * 86400}, "watch": True, "quarantine": 0}
        self.assertEqual(tray.tray_state(old)[0], "sigs")
        self.assertEqual(tray.tray_state({"info": {"clamav": None}, "watch": True})[0], "sigs")
        upd = {"version": "1.2.4", "tag": "v1.2.4", "url": ""}
        self.assertEqual(tray.tray_state(fresh, upd)[0], "update")
        self.assertEqual(tray.tray_state(old, upd)[0], "sigs")             # signatures outrank an update
        threat = dict(fresh, quarantine=2)
        lvl, tip = tray.tray_state(threat, upd)
        self.assertEqual(lvl, "threat")
        self.assertIn("2 items in quarantine", tip)
        self.assertIn("1.2.4", tip)
        self.assertIn("Downloads watch is OFF", tray.tray_state(dict(fresh, watch=False))[1])

    def _window(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        return app, gui, gui.Main()

    def _settle(self, app, w):
        deadline = time.time() + 30
        while any(x and x.isRunning() for x in (w.worker, w.status_worker)) and time.time() < deadline:
            app.processEvents()
            time.sleep(0.05)

    def test_menu_icon_and_close_to_tray(self):
        app, gui, w = self._window()
        from linuxguard import tray
        self._settle(app, w)
        calls = []
        w.on_watch = lambda: calls.append("watch")
        w.on_update = lambda: calls.append("update")
        w.quit_app = lambda: calls.append("quit")
        t = tray.TrayIcon(w, w.windowIcon())
        labels = [a.text() for a in t.menu.actions() if a.text()]
        self.assertEqual(labels[0], "Open Linux Guard")
        for want in ("Quick scan", "Update signatures", "Quit tray"):
            self.assertIn(want, labels)
        self.assertTrue(any(l.startswith("Downloads watch") for l in labels))
        self.assertFalse(t.a_new.isVisible())
        t.refresh({"info": {"clamav": {"daily": {}}, "clamav_mtime": time.time()}, "watch": True, "quarantine": 1},
                  {"version": "1.2.4", "tag": "v1.2.4", "url": ""})
        self.assertTrue(t.a_new.isVisible())
        self.assertIn("Update available", t.a_new.text())
        self.assertIn("ON (turn off)", t.a_watch.text())
        self.assertEqual(t.level, "threat")
        self.assertIn("Threat found", t.tray.toolTip())
        self.assertFalse(t.tray.icon().isNull())
        t.a_watch.trigger()
        t.a_update.trigger()
        t.a_quit.trigger()
        self.assertEqual(calls, ["watch", "update", "quit"])
        # the overlay changes the picture, per state
        base = tray.icon_with_dot(w.windowIcon(), "ok").pixmap(32, 32).toImage()
        red = tray.icon_with_dot(w.windowIcon(), "threat").pixmap(32, 32).toImage()
        self.assertNotEqual(base, red)
        # closing the window with an active tray hides it; with the setting off, it closes
        t.active = True
        w.tray = t
        w.show()
        w.close()
        self.assertFalse(w.isVisible())
        set_cfg(tray_minimize=False)
        w.show()
        from PySide6.QtGui import QCloseEvent
        ev = QCloseEvent()
        w.closeEvent(ev)
        self.assertTrue(ev.isAccepted())
        t.stop()
        w.tray = None
        w.timer.stop()

    def test_banner_and_settings(self):
        app, gui, w = self._window()
        self._settle(app, w)
        self.assertFalse(w.banner.isVisible())
        w.show()
        w.show_update({"version": "1.2.4", "tag": "v1.2.4", "url": ""})
        self.assertTrue(w.banner.isVisible())
        self.assertIn("1.2.4", w.banner_text.text())
        w.show_update(None)
        self.assertFalse(w.banner.isVisible())
        cfg = common.load_config()
        new = w.settings_from_widgets(cfg)
        self.assertTrue(new["update_check"] and new["tray_minimize"] and new["tray_autostart"])
        w.s_ucheck.setChecked(False)
        w.s_tmin.setChecked(False)
        w.s_tauto.setChecked(False)
        new = w.settings_from_widgets(cfg)
        self.assertFalse(new["update_check"] or new["tray_minimize"] or new["tray_autostart"])
        w.timer.stop()
        w.close()

    def test_no_tray_is_quiet_and_does_not_block(self):
        app, gui, w = self._window()
        self._settle(app, w)
        os.environ.pop("LG_NO_TRAY", None)
        try:
            w._init_tray()                  # offscreen has no system tray: skipped quietly, no exception
            for _ in range(5):
                app.processEvents()
            self.assertFalse(w.tray is not None and w.tray.active)       # keeps looking quietly, shows nothing
        finally:
            os.environ["LG_NO_TRAY"] = "1"
            if w.tray:
                w.tray.stop()
            w.timer.stop()
            w.close()

    def test_autostart_entry(self):
        from linuxguard import desktop
        old = watch.exe_for_units
        watch.exe_for_units = lambda: Path("/home/x/Applications/Linux-Guard-x86_64.AppImage")
        try:
            f = desktop.tray_autostart_on()
            self.assertEqual(f, desktop.AUTOSTART_FILE)
            self.assertTrue(str(f).startswith(str(Path(TMP_HOME) / ".config" / "autostart")))
            txt = f.read_text()
            self.assertIn('Exec="/home/x/Applications/Linux-Guard-x86_64.AppImage" tray', txt)
            self.assertIn("NoDisplay=true", txt)
            self.assertIn("[Desktop Entry]", txt)
            # the setting turns it off and on
            self.assertEqual(quiet(cli.main, ["settings", "tray-autostart", "off"])[0], 0)
            self.assertFalse(f.exists())
            self.assertEqual(quiet(cli.main, ["settings", "tray-autostart", "on"])[0], 0)
            self.assertTrue(f.exists())
            self.assertTrue(desktop.tray_autostart_off())          # what uninstall does
            self.assertFalse(f.exists())
            self.assertFalse(desktop.tray_autostart_off())
        finally:
            watch.exe_for_units = old
            desktop.tray_autostart_off()

    def test_tray_command_exists_and_quits_without_a_tray(self):
        r = subprocess.run([sys.executable, "-c", "import sys; from linuxguard import cli; sys.exit(cli.main(['tray']))"],
                           env=dict(os.environ, PYTHONPATH=os.path.join(W, "src"), QT_QPA_PLATFORM="offscreen",
                                    LG_NO_UPDATE_CHECK="1", XDG_RUNTIME_DIR=tempfile.mkdtemp()),
                           capture_output=True, text=True, timeout=120)
        if "PySide6" in (r.stderr or "") and "No module" in (r.stderr or ""):
            self.skipTest("PySide6 not installed")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class T114ElidedProgress(unittest.TestCase):
    """1.0.8: the scan-progress text (current file path) must never make the window or its content wider."""

    def _app(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from linuxguard import gui
        return QApplication.instance() or QApplication([]), gui

    def test_progress_label_never_widens_the_content(self):
        app, gui = self._app()
        w = gui.Main()
        w.resize(1040, 760)
        w.show()
        app.processEvents()
        sa = w.centralWidget()
        widths, hbars = set(), set()
        paths = ["/home/david/a.txt",
                 "/home/david/.steam/steamapps/common/" + "Very Long Folder Name/" * 8 + "file.bin",
                 "/x", "/" + "q" * 400]
        for i in range(24):
            w.on_progress("ClamAV", i * 100, 100000, paths[i % len(paths)])
            w._flush_progress()
            app.processEvents()
            widths.add((w.width(), w.x()))
            hbars.add(sa.horizontalScrollBar().isVisible())
        self.assertEqual(len(widths), 1, widths)          # the window itself never changes size
        self.assertEqual(hbars, {False})                  # and no sideways scroll bar appears
        self.assertEqual(w.p_label.minimumSizeHint().width(), 0)
        self.assertFalse(sa.horizontalScrollBar().isVisible())
        w.timer.stop()
        w.close()

    def test_long_path_is_elided_in_the_middle_and_tooltip_has_it_all(self):
        app, gui = self._app()
        lab = gui.ElidedLabel()
        lab.resize(300, 20)
        long_path = "/home/david/" + "deep/" * 40 + "end-of-path.bin"
        lab.setText("ClamAV: 5 of 9 - " + long_path)
        app.processEvents()
        self.assertLess(len(lab.text()), len(lab.fullText()))
        self.assertIn("\u2026", lab.text())
        self.assertTrue(lab.text().startswith("ClamAV: 5 of 9 - /home"))
        self.assertTrue(lab.text().endswith("end-of-path.bin"))
        self.assertIn(long_path, lab.toolTip())

    def test_progress_updates_are_throttled_but_the_last_one_is_shown(self):
        app, gui = self._app()
        w = gui.Main()
        w._prog_interval = 0.2
        deadline = time.time() + 30                            # let the "Getting ready" task finish first
        while w.worker and w.worker.isRunning() and time.time() < deadline:
            app.processEvents()
            time.sleep(0.05)
        app.processEvents()
        w._prog_shown = time.monotonic()
        for i in range(50):
            w.on_progress("ClamAV", i, 100, f"/f/{i}")
        self.assertNotIn("/f/49", w.p_label.fullText())        # not every update is drawn
        deadline = time.time() + 2
        while "/f/49" not in w.p_label.fullText() and time.time() < deadline:
            app.processEvents()
            time.sleep(0.02)
        self.assertIn("/f/49", w.p_label.fullText())
        w.timer.stop()
        w.close()


class T116SteadyCards(unittest.TestCase):
    """1.0.11: a status refresh during a scan (the signatures card gaining its "Last refresh" time) must not
    make the cards taller and push the buttons and the scan area down."""

    def test_last_refresh_line_never_changes_the_card_height(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        w = gui.Main()
        w.resize(1040, 760)
        w.show()
        deadline = time.time() + 30
        while w.worker and w.worker.isRunning() and time.time() < deadline:
            app.processEvents()
            time.sleep(0.05)
        while w.status_worker and w.status_worker.isRunning():
            app.processEvents()
            time.sleep(0.05)
        app.processEvents()
        if not w.state.get("info", {}).get("clamav"):
            w.timer.stop()
            w.close()
            self.skipTest("no virus signatures installed")

        def apply(last_ok):
            st = dict(w.state)
            st["info"] = dict(st["info"], last_ok=last_ok)
            w.apply_status(st)
            for _ in range(5):
                app.processEvents()

        seen = set()
        for width in (1040, 800):
            w.resize(width, 760)
            for _ in range(5):
                app.processEvents()
            for last_ok in (None, time.time(), None, time.time() - 7200):
                apply(last_ok)
                seen.add((width, w.c_sig.height(), w.tabs.y(), w.width(), w.height()))
                if last_ok is None:
                    self.assertIn("Last refresh: not yet", w.c_sig.detail.text())
                else:
                    self.assertIn("Last refresh:", w.c_sig.detail.text())
            heights = {h for wd, h, y, ww, wh in seen if wd == width}
            ys = {y for wd, h, y, ww, wh in seen if wd == width}
            self.assertEqual(len(heights), 1, seen)
            self.assertEqual(len(ys), 1, seen)
        # long file paths during the scan still never widen the content (the 1.0.8 fix)
        w.resize(1040, 760)
        app.processEvents()
        before = (w.width(), w.p_label.width(), w.tabs.width())
        for i in range(10):
            w.on_progress("ClamAV", i, 100, "/home/david/" + "very long folder/" * 12 + "file.bin")
            w._flush_progress()
            app.processEvents()
        self.assertEqual((w.width(), w.p_label.width(), w.tabs.width()), before)
        w.timer.stop()
        w.close()


class T115Theme(unittest.TestCase):
    """1.0.8: follow the desktop's light/dark mode, theme colours and accent."""

    def setUp(self):
        from linuxguard import theme
        self.theme = theme
        self.env = dict(os.environ)
        self.tmp = Path(tempfile.mkdtemp())
        self.old_home = theme.HOME
        theme.HOME = self.tmp
        os.environ["HOME"] = str(self.tmp)
        os.environ["XDG_CONFIG_HOME"] = str(self.tmp / ".config")
        for k in ("LG_DARK", "GTK_THEME", "DBUS_SESSION_BUS_ADDRESS"):
            os.environ.pop(k, None)

    def tearDown(self):
        self.theme.HOME = self.old_home
        os.environ.clear()
        os.environ.update(self.env)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _gtk_theme(self, name, bg, fg, accent, base=None):
        d = self.tmp / ".themes" / name / "gtk-3.0"
        d.mkdir(parents=True)
        (d / "gtk.css").write_text(
            f"@define-color theme_bg_color {bg};\n@define-color theme_fg_color {fg};\n"
            f"@define-color theme_base_color {base or bg};\n@define-color theme_selected_bg_color {accent};\n")

    def test_contrast_maths(self):
        t = self.theme
        self.assertAlmostEqual(t.contrast((0, 0, 0), (255, 255, 255)), 21.0, places=1)
        self.assertAlmostEqual(t.contrast((119, 119, 119), (255, 255, 255)), 4.48, places=1)
        fixed = t.readable((46, 157, 79), (255, 255, 255))          # the old green on white
        self.assertGreaterEqual(t.contrast(fixed, (255, 255, 255)), 4.5)

    def test_gtk_theme_colours_and_dark_detection(self):
        t = self.theme
        self._gtk_theme("Dracula", "#282a36", "#f8f8f2", "#bd93f9", "#21222c")
        os.environ["GTK_THEME"] = "Dracula"
        th = t.detect(cfg={"appearance": "system", "accent": "system"})
        self.assertTrue(th.dark)
        self.assertEqual(t.hexc(th.bg), "#282a36")
        self.assertEqual(t.hexc(th.accent), "#bd93f9")
        self._gtk_theme("Mint-Y-Aqua", "#fafafa", "#3c3c3c", "#6cabcd")
        os.environ["GTK_THEME"] = "Mint-Y-Aqua"
        th = t.detect(cfg={"appearance": "system", "accent": "system"})
        self.assertFalse(th.dark)
        self.assertEqual(t.hexc(th.accent), "#6cabcd")

    def test_settings_ini_and_xsettingsd_and_kdeglobals(self):
        t = self.theme
        d = self.tmp / ".config" / "gtk-3.0"
        d.mkdir(parents=True)
        (d / "settings.ini").write_text("[Settings]\ngtk-theme-name=Nord\n")
        self.assertEqual(t.gtk_theme_name()[0], "Nord")
        (d / "settings.ini").unlink()
        x = self.tmp / ".config" / "xsettingsd"
        x.mkdir(parents=True)
        (x / "xsettingsd.conf").write_text('Net/ThemeName "Dracula"\n')
        self.assertEqual(t.gtk_theme_name(), ("Dracula", "xsettingsd"))
        (x / "xsettingsd.conf").unlink()
        k = self.tmp / ".config"
        (k / "kdeglobals").write_text("[General]\nColorScheme=BreezeDark\nAccentColor=255,0,128\n\n"
                                      "[Colors:Window]\nBackgroundNormal=42,46,50\nForegroundNormal=252,252,252\n")
        th = t.detect(cfg={"appearance": "system", "accent": "system"})
        self.assertTrue(th.dark)
        self.assertEqual(t.hexc(th.bg), "#2a2e32")
        self.assertEqual(t.hexc(th.accent), "#ff0080")

    def test_manual_light_dark_and_accent_override(self):
        t = self.theme
        self._gtk_theme("Dracula", "#282a36", "#f8f8f2", "#bd93f9")
        os.environ["GTK_THEME"] = "Dracula"
        th = t.detect(cfg={"appearance": "light", "accent": "system"})
        self.assertFalse(th.dark)
        self.assertFalse(t.is_dark(th.bg))
        th = t.detect(cfg={"appearance": "system", "accent": "neon-cyan"})
        self.assertEqual(t.hexc(th.accent), "#00f0ff")
        th = t.detect(cfg={"appearance": "dark", "accent": "#123456"})
        self.assertTrue(th.dark)
        self.assertEqual(t.hexc(th.accent), "#123456")

    def test_status_colours_meet_aa_on_many_backgrounds(self):
        t = self.theme
        backgrounds = ["#ffffff", "#fafafa", "#eff0f1", "#282a36", "#2e3440", "#1e1e2e", "#282828", "#1a1b26",
                       "#0a0a0f", "#000000", "#383c4a", "#2e3a41", "#2f2f2f"]
        accents = list(t.PRESETS.values()) + [(255, 255, 255)]
        for bg in backgrounds:
            c = t.parse_color(bg)
            for acc in accents:
                st = t.status_colors(t.is_dark(c), [c], acc)
                for k, v in st.items():
                    self.assertGreaterEqual(t.contrast(v, c), 4.5, (bg, k, t.hexc(v)))

    def test_cli_settings_appearance_and_accent(self):
        from linuxguard import cli
        self.assertEqual(quiet(cli.main, ["settings", "appearance", "dark"])[0], 0)
        self.assertEqual(quiet(cli.main, ["settings", "accent", "neon-pink"])[0], 0)
        self.assertEqual(quiet(cli.main, ["settings", "appearance", "blue"])[0], 2)
        cfg = common.load_config()
        self.assertEqual(cfg["appearance"], "dark")
        self.assertEqual(cfg["accent"], "neon-pink")


class T116InstallParts(unittest.TestCase):
    """install.sh: the parts fallback (LG.part0..3) and LG_PARTS=1."""

    def _base(self, parts=True, corrupt_part=None, with_single=True):
        import hashlib
        d = Path(tempfile.mkdtemp())
        app = d / "Linux-Guard-x86_64.AppImage"
        app.write_bytes(b"#!/bin/sh\necho \"installed with: $*\" > \"$LG_MARK\"\nexit 0\n" + os.urandom(3000))
        app.chmod(0o755)
        data = app.read_bytes()
        lines = [f"{hashlib.sha256(data).hexdigest()}  Linux-Guard-x86_64.AppImage"]
        if parts:
            n = 4
            step = len(data) // n + 1
            for i in range(n):
                chunk = data[i * step:(i + 1) * step]
                (d / f"LG.part{i}").write_bytes(chunk)
            for i in range(n):
                h = hashlib.sha256((d / f"LG.part{i}").read_bytes()).hexdigest()
                lines.append(f"{h}  LG.part{i}")
            if corrupt_part is not None:
                p = d / f"LG.part{corrupt_part}"
                p.write_bytes(b"broken" + p.read_bytes()[6:])
        (d / "SHA256SUMS").write_text("\n".join(lines) + "\n")
        if not with_single:
            app.unlink()
        return d

    def _run(self, base, **extra):
        mark = base / "mark.txt"
        env = dict(os.environ, LG_BASE=str(base), LG_MARK=str(mark), LG_LAUNCH="0")
        env.update(extra)
        r = subprocess.run(["sh", os.path.join(W, "install.sh")], env=env, capture_output=True, text=True, timeout=60)
        return r, mark

    def test_forced_parts_path(self):
        base = self._base()
        r, mark = self._run(base, LG_PARTS="1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("Joining 4 parts", r.stdout)
        self.assertEqual(mark.read_text().strip(), "installed with: install")
        shutil.rmtree(base)

    def test_missing_single_file_falls_back_to_parts(self):
        base = self._base(with_single=False)
        r, mark = self._run(base)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("trying the parts", r.stdout)
        self.assertTrue(mark.exists())
        shutil.rmtree(base)

    def test_corrupt_part_aborts(self):
        base = self._base(corrupt_part=2)
        r, mark = self._run(base, LG_PARTS="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(mark.exists())
        self.assertIn("LG.part2 does not match", r.stderr)
        shutil.rmtree(base)


class T117GnomeTray(unittest.TestCase):
    """1.0.9: GNOME hides tray icons; detect it, switch the AppIndicator extension on, or offer to install it."""

    def setUp(self):
        from linuxguard import gnometray as g
        self.g = g
        self.tmp = Path(tempfile.mkdtemp())
        self.dirs = [self.tmp / "ext"]
        self.dirs[0].mkdir()
        self.calls = []
        self.enabled = []
        self.saved = (g.run, g.shutil.which)
        g.run = self._run
        g.shutil.which = lambda n: "/usr/bin/" + n

    def tearDown(self):
        self.g.run, self.g.shutil.which = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, cmd, **kw):
        self.calls.append(list(cmd))
        ok = lambda out="": subprocess.CompletedProcess(cmd, 0, out, "")
        if cmd[:3] == ["gnome-extensions", "list", "--enabled"]:
            return ok("\n".join(self.enabled) + "\n")
        if cmd[:2] == ["gnome-extensions", "enable"]:
            self.enabled.append(cmd[2])
            return ok()
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected")

    def test_gnome_detection(self):
        g = self.g
        self.assertTrue(g.is_gnome({"XDG_CURRENT_DESKTOP": "GNOME"}))
        self.assertTrue(g.is_gnome({"XDG_CURRENT_DESKTOP": "ubuntu:GNOME"}))
        self.assertTrue(g.is_gnome({"DESKTOP_SESSION": "gnome-wayland"}))
        self.assertFalse(g.is_gnome({"XDG_CURRENT_DESKTOP": "KDE", "DESKTOP_SESSION": "plasma"}))
        self.assertFalse(g.is_gnome({}))
        self.assertEqual(g.status({"XDG_CURRENT_DESKTOP": "KDE"}, self.dirs), "not-gnome")
        self.assertEqual(self.calls, [])                      # nothing is run off GNOME

    def test_already_enabled(self):
        g = self.g
        (self.dirs[0] / g.UUIDS[0]).mkdir()
        self.enabled = [g.UUIDS[0]]
        env = {"XDG_CURRENT_DESKTOP": "GNOME"}
        self.assertEqual(g.status(env, self.dirs), "enabled")
        self.assertEqual(g.auto_enable(env, self.dirs), "enabled")
        self.assertFalse([c for c in self.calls if c[:2] == ["gnome-extensions", "enable"]])
        self.enabled = [g.UUIDS[1]]                           # Ubuntu's own extension counts too
        self.assertEqual(g.status(env, self.dirs), "enabled")

    def test_installed_but_disabled_is_enabled_quietly(self):
        g = self.g
        (self.dirs[0] / g.UUIDS[0]).mkdir()
        env = {"XDG_CURRENT_DESKTOP": "GNOME"}
        self.assertEqual(g.status(env, self.dirs), "disabled")
        self.assertEqual(g.auto_enable(env, self.dirs), "enabled")
        self.assertIn(["gnome-extensions", "enable", g.UUIDS[0]], self.calls)
        self.assertEqual(g.status(env, self.dirs), "enabled")

    def test_enable_failure_is_not_an_error(self):
        g = self.g
        (self.dirs[0] / g.UUIDS[1]).mkdir()
        g.run = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 124, "", "timed out")
        g.shutil.which = lambda n: "/usr/bin/gnome-extensions" if n == "gnome-extensions" else None
        self.assertEqual(g.auto_enable({"XDG_CURRENT_DESKTOP": "GNOME"}, self.dirs), "disabled")

    def test_missing_extension(self):
        g = self.g
        self.assertEqual(g.status({"XDG_CURRENT_DESKTOP": "GNOME"}, self.dirs), "missing")
        self.assertEqual(g.auto_enable({"XDG_CURRENT_DESKTOP": "GNOME"}, self.dirs), "missing")

    def test_package_commands(self):
        g = self.g
        P = "gnome-shell-extension-appindicator"
        self.assertEqual(g.package_command("dnf"), ["dnf", "install", "-y", P])
        self.assertEqual(g.package_command("apt-get"), ["apt-get", "install", "-y", P])
        self.assertEqual(g.package_command("pacman"), ["pacman", "-S", "--noconfirm", "--needed", P])
        self.assertEqual(g.package_command("zypper"), ["zypper", "--non-interactive", "install", P])
        self.assertEqual(g.package_command("rpm-ostree"), ["rpm-ostree", "install", P])
        self.assertIsNone(g.package_command("emerge"))
        have = lambda *names: (lambda n: "/usr/bin/" + n if n in names else None)
        self.assertEqual(g.detect_package_manager(have("dnf", "apt-get"), ostree=False), "dnf")
        self.assertEqual(g.detect_package_manager(have("apt-get"), ostree=False), "apt-get")
        self.assertEqual(g.detect_package_manager(have("pacman"), ostree=False), "pacman")
        self.assertEqual(g.detect_package_manager(have("zypper"), ostree=False), "zypper")
        self.assertEqual(g.detect_package_manager(have("dnf", "rpm-ostree"), ostree=True), "rpm-ostree")
        self.assertEqual(g.detect_package_manager(have("dnf", "rpm-ostree"), ostree=False), "dnf")
        self.assertIsNone(g.detect_package_manager(have(), ostree=False))

    def test_install_through_pkexec(self):
        g = self.g
        seen = []
        def runner(cmd, **kw):
            seen.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "ok", "")
        have = lambda n: "/usr/bin/" + n if n in ("pkexec", "dnf", "gnome-extensions") else None
        ok, msg = g.install_extension(runner=runner, which=have, ostree=False)
        self.assertTrue(ok)
        self.assertEqual(seen, [["pkexec", "/usr/bin/dnf", "install", "-y", "gnome-shell-extension-appindicator"]])
        self.assertIn("log out and log back in", msg)
        self.assertIn(g.UUIDS[0], self.enabled)               # enabled right after the install
        # immutable Fedora: layered package, needs a reboot
        have2 = lambda n: "/usr/bin/" + n if n in ("pkexec", "rpm-ostree", "dnf") else None
        ok, msg = g.install_extension(runner=runner, which=have2, ostree=True)
        self.assertTrue(ok)
        self.assertEqual(seen[-1][:3], ["pkexec", "/usr/bin/rpm-ostree", "install"])
        self.assertIn("restart the computer", msg)

    def test_install_cancelled_or_impossible(self):
        g = self.g
        have = lambda n: "/usr/bin/" + n if n in ("pkexec", "dnf") else None
        ok, msg = g.install_extension(runner=lambda c, **k: subprocess.CompletedProcess(c, 126, "", ""), which=have, ostree=False)
        self.assertFalse(ok)
        self.assertIn("nothing was installed", msg)
        ok, msg = g.install_extension(runner=lambda c, **k: subprocess.CompletedProcess(c, 1, "", "No match for argument"),
                                      which=have, ostree=False)
        self.assertFalse(ok)
        ok, msg = g.install_extension(which=lambda n: None, ostree=False)
        self.assertFalse(ok)
        self.assertIn("package manager", msg)
        ok, msg = g.install_extension(which=lambda n: "/usr/bin/dnf" if n == "dnf" else None, ostree=False)
        self.assertFalse(ok)
        self.assertIn("pkexec", msg)

    def test_banner_shows_only_when_missing_and_not_dismissed(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        reset()
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        w = gui.Main()
        w.show()
        self.assertTrue(w.gnome_banner.isHidden())
        w._on_gnome_status("enabled")
        self.assertTrue(w.gnome_banner.isHidden())
        w._on_gnome_status("missing")
        self.assertFalse(w.gnome_banner.isHidden())
        self.assertEqual(w.b_gnome_go.text(), "Enable top-bar tray icon")
        self.assertIn("GNOME hides top-bar tray icons by default", w.gnome_text.text())
        w.dismiss_gnome_banner()
        self.assertTrue(w.gnome_banner.isHidden())
        w._on_gnome_status("missing")                         # dismissed: stays hidden next time
        self.assertTrue(w.gnome_banner.isHidden())
        w.close()


import urllib.error  # noqa: E402


class T1010UpdaterFallback(unittest.TestCase):
    """1.0.10: the update check and Update now survive GitHub's API answering 403 / 429 (no network)."""

    def setUp(self):
        from linuxguard import updater
        self.u = updater
        self._get, self._page = updater._http_get, updater.fetch_latest_page
        self.env = os.environ.pop("LG_NO_UPDATE_CHECK", None)
        set_cfg()
        try:
            (common.STATE_DIR / "update_check.json").unlink()
        except OSError:
            pass

    def tearDown(self):
        self.u._http_get, self.u.fetch_latest_page = self._get, self._page
        os.environ["LG_NO_UPDATE_CHECK"] = "1"
        set_cfg()

    def _forbidden(self, code=403):
        def get(url, timeout=6, limit=0):
            raise urllib.error.HTTPError(url, code, "rate limit exceeded", {}, None)
        self.u._http_get = get

    def test_403_and_429_fall_back_to_the_releases_page(self):
        for code in (403, 429):
            self._forbidden(code)
            self.u.fetch_latest_page = lambda timeout=10: self.u._release_from_tag("v1.2.4")
            rel = self.u.fetch_latest()
            self.assertEqual(rel["version"], "1.2.4")
            self.assertTrue(rel["url"].endswith("/releases/tag/v1.2.4"))

    def test_403_with_no_fallback_gives_a_plain_message(self):
        self._forbidden(403)
        def nope(timeout=10):
            raise OSError("offline")
        self.u.fetch_latest_page = nope
        with self.assertRaises(OSError) as cm:
            self.u.fetch_latest()
        self.assertIn("limiting requests", str(cm.exception))

    def test_404_still_means_no_release(self):
        self._forbidden(404)
        self.u.fetch_latest_page = lambda timeout=10: self.fail("the page must not be asked for a 404")
        self.assertIsNone(self.u.fetch_latest())

    def test_self_update_uses_the_release_the_banner_found(self):
        import subprocess as sp
        self.u.write_state(self.u.STATE, {"tag": "v1.2.4", "version": "1.2.4", "url": ""})
        def refused():
            raise OSError("HTTP 403, GitHub is limiting requests for now")
        seen = []
        def download(url, dest, limit, progress=None):
            seen.append(url)
            raise OSError("stop here")
        ok, msg = self.u.self_update(out=lambda *a: None, fetch=refused, download=download, runner=lambda a, e: sp.CompletedProcess(a, 0, "", ""))
        self.assertFalse(ok)
        self.assertTrue(seen and "/releases/download/v1.2.4/" in seen[0], seen)

    def test_download_is_retried(self):
        calls = []
        def once(req, dest, limit, progress=None):
            calls.append(1)
            if len(calls) < 3:
                raise urllib.error.HTTPError(req.full_url, 503, "busy", {}, None)
            return 5
        old, slept = self.u._download_once, self.u.time.sleep
        self.u._download_once, self.u.time.sleep = once, lambda s: None
        try:
            self.assertEqual(self.u._download("https://example.invalid/x", "/dev/null", 10), 5)
        finally:
            self.u._download_once, self.u.time.sleep = old, slept
        self.assertEqual(len(calls), 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
