import os, sys, tempfile, time, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from linuxguard import outbound_names as n


class NameTests(unittest.TestCase):
    def setUp(self):
        n._memory.clear()

    def test_remember_keeps_name_after_process_closes(self):
        s = {"proto": "tcp", "local_ip": "10.0.0.2", "local_port": 40000,
             "remote_ip": "151.101.189.91", "remote_port": 443, "inode": "55", "uid": 1000}
        n.remember(s, {"id": "app:brave", "name": "Brave"}, pid=12)
        closed = dict(s, inode="0")
        hit = n.recall(closed)
        self.assertEqual(hit["info"]["name"], "Brave")

    def test_expired_memory_is_ignored(self):
        s = {"proto": "tcp", "local_ip": "10.0.0.2", "local_port": 1,
             "remote_ip": "1.1.1.1", "remote_port": 443, "inode": "9"}
        n.remember(s, {"id": "app:curl", "name": "curl"}, now=100)
        self.assertIsNone(n.recall(s, now=100 + n.MEMORY_SECONDS + 1))

    def test_ss_cgroup_and_friendly_service(self):
        text = (
            "ESTAB 0 0 192.168.1.2:45678 151.101.189.91:443 uid:0 ino:42 "
            "cgroup:/system.slice/NetworkManager.service <->\n"
        )
        rows = n.parse_ss_cgroups(text)
        self.assertEqual(rows[0]["cgroup"], "/system.slice/NetworkManager.service")
        self.assertEqual(rows[0]["uid"], 0)
        info = n.name_from_cgroup(rows[0]["cgroup"])
        self.assertEqual(info["name"], "Network Manager")

    def test_flatpak_scope_brave(self):
        info = n.name_from_cgroup("/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.brave.Browser-1234.scope")
        self.assertEqual(info["name"], "Brave")

    def test_unknown_root_hint_is_labelled_possibly(self):
        info = n.hint_unknown(0, "151.101.189.91", "n.sni.global.fastly.net")
        self.assertEqual(info["name"], "System service (root)")
        self.assertIn("possibly", info["description"])
        self.assertIn("Fastly", info["description"])
        self.assertNotEqual(info["name"], "(unknown program)")

    def test_closed_user_hint(self):
        info = n.hint_unknown(1000, "8.8.8.8", "")
        self.assertEqual(info["name"], "Program already closed")

    def test_helper_match(self):
        s = {"proto": "tcp", "local_ip": "10.0.0.2", "local_port": 9,
             "remote_ip": "1.2.3.4", "remote_port": 443, "inode": "0"}
        owners = [{"key": n.socket_key(s), "time": time.time(), "comm": "chronyd",
                   "cgroup": "/system.slice/chronyd.service", "uid": 0, "socket_uid": 0}]
        found = n.match_helper(s, owners)
        info = n.info_from_owner(found)
        self.assertEqual(info["name"], "Time synchronisation")

    def test_identify_script_does_not_touch_nft(self):
        script = n.start_identify_script(1000, "/opt/outbound_helper.py")
        self.assertIn("--identify-only", script)
        self.assertNotIn("nft", script)


if __name__ == "__main__":
    unittest.main()
