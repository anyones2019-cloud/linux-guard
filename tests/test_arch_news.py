import os, sys, tempfile, unittest
from pathlib import Path
from unittest import mock

TMP = tempfile.mkdtemp(prefix="lg-arch-news-")
os.environ["HOME"] = TMP
for v in ("XDG_DATA_HOME", "XDG_CONFIG_HOME"):
    os.environ.pop(v, None)
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(W, "src"))

from linuxguard import arch_news, common, outbound_apps

FEED = Path(W) / "tests/fixtures/arch-news.xml"


class ArchNewsTests(unittest.TestCase):
    def setUp(self):
        common.STATE_DIR.mkdir(parents=True, exist_ok=True)
        for name in (arch_news.STATE, arch_news.PACNEW_STATE):
            p = common.STATE_DIR / name
            if p.exists():
                p.unlink()
        self.feed = FEED.read_bytes()

    def test_parse_sample_feed(self):
        items = arch_news.parse_feed(self.feed)
        self.assertGreaterEqual(len(items), 3)
        titles = [it["title"] for it in items]
        self.assertTrue(any("gcc-libs" in t for t in titles))
        gcc = next(it for it in items if "gcc-libs" in it["title"])
        self.assertEqual(gcc["date"], "2026-12-24")
        self.assertTrue(gcc["link"].startswith("https://archlinux.org/news/"))

    def test_bad_xml_does_not_crash(self):
        with self.assertRaises(ValueError):
            arch_news.parse_feed(b"<rss><channel><item>")
        with mock.patch.object(arch_news, "enabled", return_value=True):
            st = arch_news.refresh(force=True, notify_user=False, fetch_fn=lambda: b"not xml", installed=set())
        self.assertIn("error", st)

    def test_important_manual_intervention(self):
        items = arch_news.parse_feed(self.feed)
        mk = next(it for it in items if "manual intervention" in it["title"].lower())
        got = arch_news.classify(mk, set())
        self.assertTrue(got["manual"])
        self.assertTrue(got["important"])

    def test_installed_package_match(self):
        items = arch_news.parse_feed(self.feed)
        gcc = next(it for it in items if it["title"].startswith("gcc-libs"))
        got = arch_news.classify(gcc, {"gcc-libs", "bash"})
        self.assertIn("gcc-libs", got["matched"])
        self.assertNotIn("bash", got["matched"])
        self.assertTrue(got["important"])
        none = arch_news.classify(gcc, {"bash"})
        self.assertEqual(none["matched"], [])

    def test_seen_tracking_and_baseline(self):
        notes = []
        with mock.patch.object(arch_news, "enabled", return_value=True), \
             mock.patch.object(arch_news, "notify", side_effect=lambda *a, **k: notes.append(a)):
            st = arch_news.refresh(force=True, notify_user=True, fetch_fn=lambda: self.feed,
                                   installed={"gcc-libs"})
            self.assertTrue(st["baseline"])
            self.assertEqual(st.get("new_ids"), [])
            self.assertEqual(notes, [])
            # second fetch of the same feed: nothing new
            st = arch_news.refresh(force=True, notify_user=True, fetch_fn=lambda: self.feed,
                                   installed={"gcc-libs"})
            self.assertEqual(st.get("new_ids"), [])
            self.assertEqual(notes, [])
            # a new item appears
            extra = self.feed.replace(
                b"<channel>",
                b"<channel><item><title>brand new pacman note</title>"
                b"<link>https://archlinux.org/news/brand-new/</link>"
                b"<guid>brand-new</guid><description>hello</description>"
                b"<pubDate>Tue, 29 Dec 2026 12:00:00 +0000</pubDate></item>",
                1)
            st = arch_news.refresh(force=True, notify_user=True, fetch_fn=lambda: extra,
                                   installed={"gcc-libs"})
            self.assertEqual(st.get("new_ids"), ["brand-new"])
            self.assertTrue(notes)
            self.assertIn("brand-new", st["seen"])

    def test_non_arch_disabled(self):
        with mock.patch.object(arch_news, "is_arch", return_value=False):
            self.assertFalse(arch_news.enabled())
            st = arch_news.refresh(force=True, fetch_fn=lambda: self.feed)
            self.assertFalse(st.get("active"))
            lines = arch_news.listing(refresh_first=False)
            self.assertIn("only checked on Arch", lines[0])
            pn = arch_news.check_pacnew()
            self.assertFalse(pn["active"])

    def test_pacnew_scan_lists_and_detects_new(self):
        root = Path(tempfile.mkdtemp(prefix="lg-pacnew-"))
        (root / "pacman.conf").write_text("x")
        a = root / "pacman.conf.pacnew"
        a.write_text("new")
        sub = root / "sub"
        sub.mkdir()
        b = sub / "old.conf.pacsave"
        b.write_text("old")
        found = arch_news.find_pacnew(root)
        paths = [f["path"] for f in found]
        self.assertIn(str(a), paths)
        self.assertIn(str(b), paths)
        self.assertTrue(all(f["date"] for f in found))
        notes = []
        with mock.patch.object(arch_news, "enabled", return_value=True), \
             mock.patch.object(arch_news, "notify", side_effect=lambda *a, **k: notes.append(a[0])):
            first = arch_news.check_pacnew(notify_user=True, root=str(root))
            self.assertEqual(len(first["new"]), 2)
            self.assertTrue(notes)
            second = arch_news.check_pacnew(notify_user=True, root=str(root))
            self.assertEqual(second["new"], [])
            c = root / "extra.pacnew"
            c.write_text("z")
            third = arch_news.check_pacnew(notify_user=True, root=str(root))
            self.assertEqual([f["path"] for f in third["new"]], [str(c)])
        # files untouched
        self.assertEqual(a.read_text(), "new")
        self.assertEqual(b.read_text(), "old")

    def test_linux_guard_is_protected_from_blocking(self):
        self.assertTrue(outbound_apps.own_program("app:linux-guard"))
        self.assertTrue(outbound_apps.own_program("linux-guard"))
        from linuxguard import outbound_control
        self.assertTrue(outbound_control.protected("app:linux-guard"))


class HookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="lg-hook-"))
        os.environ["LG_SYSTEM_DIR"] = str(self.tmp / "system")
        self.feed = FEED.read_bytes()

    def test_hook_pre_offline_does_not_block(self):
        def boom():
            raise OSError("offline")
        with mock.patch.object(arch_news, "is_arch", return_value=True):
            rc = arch_news.hook_pre(fetch_fn=boom, installed=set())
        self.assertEqual(rc, 0)

    def test_hook_pre_bad_xml_does_not_block(self):
        with mock.patch.object(arch_news, "is_arch", return_value=True):
            rc = arch_news.hook_pre(fetch_fn=lambda: b"<broken", installed=set())
        self.assertEqual(rc, 0)

    def test_pause_only_on_unread_important(self):
        home = Path(TMP)
        cfgdir = home / ".config/linux-guard"
        cfgdir.mkdir(parents=True, exist_ok=True)
        (cfgdir / "config.json").write_text('{"arch_news": true, "arch_news_pause": true}')
        with mock.patch.object(arch_news, "is_arch", return_value=True),              mock.patch.object(arch_news, "user_homes", return_value=[home]):
            # first look baselines, does not pause
            rc = arch_news.hook_pre(fetch_fn=lambda: self.feed, installed={"gcc-libs"})
            self.assertEqual(rc, 0)
            extra = self.feed.replace(
                b"<channel>",
                b"<channel><item><title>glibc requires manual intervention</title>"
                b"<link>https://archlinux.org/news/glibc-manual/</link>"
                b"<guid>glibc-manual</guid><description>manual intervention needed</description>"
                b"<pubDate>Tue, 29 Dec 2026 12:00:00 +0000</pubDate></item>",
                1)
            rc = arch_news.hook_pre(fetch_fn=lambda: extra, installed={"gcc-libs"})
            self.assertEqual(rc, 10)
            arch_news.mark_read()
            rc = arch_news.hook_pre(fetch_fn=lambda: extra, installed={"gcc-libs"})
            self.assertEqual(rc, 0)

    def test_pause_off_does_not_abort(self):
        home = Path(TMP)
        cfgdir = home / ".config/linux-guard"
        cfgdir.mkdir(parents=True, exist_ok=True)
        (cfgdir / "config.json").write_text('{"arch_news": true, "arch_news_pause": false}')
        with mock.patch.object(arch_news, "is_arch", return_value=True),              mock.patch.object(arch_news, "user_homes", return_value=[home]):
            arch_news.hook_pre(fetch_fn=lambda: self.feed, installed={"gcc-libs"})
            extra = self.feed.replace(
                b"<channel>",
                b"<channel><item><title>foo requires manual intervention</title>"
                b"<link>https://archlinux.org/news/foo/</link>"
                b"<guid>foo-manual</guid><description>manual intervention</description>"
                b"<pubDate>Tue, 29 Dec 2026 12:00:00 +0000</pubDate></item>",
                1)
            rc = arch_news.hook_pre(fetch_fn=lambda: extra, installed=set())
            self.assertEqual(rc, 0)

    def test_hook_post_lists_new_pacnew_only(self):
        root = Path(tempfile.mkdtemp(prefix="lg-hook-etc-"))
        with mock.patch.object(arch_news, "is_arch", return_value=True):
            arch_news.snapshot_pacnew(str(root))
            (root / "demo.conf.pacnew").write_text("new")
            import io, contextlib
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = arch_news.hook_post(str(root))
            self.assertEqual(rc, 0)
            self.assertIn("demo.conf.pacnew", buf.getvalue())
            self.assertIn("sudo pacdiff", buf.getvalue())
            self.assertEqual((root / "demo.conf.pacnew").read_text(), "new")


if __name__ == "__main__":
    unittest.main(verbosity=2)

class DiffTests(unittest.TestCase):
    def test_diff_marks_changed_added_removed(self):
        from linuxguard import pacnew_view
        rows = pacnew_view.diff_lines("keep\nold\n", "keep\nnew\nextra\n")
        tags = [r[4] for r in rows]
        self.assertEqual(rows[0][4], "equal")
        self.assertIn("changed", tags)
        self.assertIn("added", tags)
        gone = pacnew_view.diff_lines("a\nb\n", "a\n")
        self.assertIn("removed", [r[4] for r in gone])

    def test_pair_paths(self):
        from linuxguard import pacnew_view
        cur, side, kind = pacnew_view.pair_paths("/etc/pacman.conf.pacnew")
        self.assertEqual(str(cur), "/etc/pacman.conf")
        self.assertEqual(kind, "pacnew")
        cur, side, kind = pacnew_view.pair_paths("/etc/foo.conf.pacsave")
        self.assertEqual(str(cur), "/etc/foo.conf")
        self.assertEqual(kind, "pacsave")

    def test_actions_keep_backups_and_do_not_run_by_themselves(self):
        from linuxguard import pacnew_view
        d = Path(tempfile.mkdtemp(prefix="lg-diff-"))
        cur = d / "app.conf"
        side = d / "app.conf.pacnew"
        cur.write_text("mine\n")
        side.write_text("theirs\n")
        backup = pacnew_view.keep_mine(side)
        self.assertFalse(side.exists())
        self.assertEqual(cur.read_text(), "mine\n")
        self.assertTrue(Path(backup).exists())
        self.assertEqual(Path(backup).read_text(), "theirs\n")
        side.write_text("theirs\n")
        res = pacnew_view.use_new(side)
        self.assertEqual(cur.read_text(), "theirs\n")
        self.assertFalse(side.exists())
        self.assertEqual(Path(res["config_backup"]).read_text(), "mine\n")
