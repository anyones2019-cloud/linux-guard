# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Outbound Watch and Outbound Control tests.

The Attack-Pattern Test Bench entry below uses only made-up connection data and reserved documentation
addresses: no network traffic, and no firewall rules on this computer are changed by these tests.
Run:  work/python/bin/python3 tests/test_outbound.py"""
import contextlib, io, ipaddress, json, os, shutil, socket, struct, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from unittest import mock

TMP_HOME = tempfile.mkdtemp(prefix="lg-outbound-home-")
os.environ["HOME"] = TMP_HOME
for v in ("XDG_DATA_HOME", "XDG_CONFIG_HOME"):
    os.environ.pop(v, None)
W = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(W, "src"))
os.environ["LG_NO_UPDATE_CHECK"] = "1"
os.environ["LG_NO_TRAY"] = "1"
os.environ["QT_QPA_PLATFORM"] = "offscreen"

from linuxguard import common, outbound, outbound_games as G, outbound_apps as A  # noqa: E402
from linuxguard import outbound_control as C, outbound_helper as H, outbound_lookup as LK  # noqa: E402
from linuxguard import cli, watch, desktop  # noqa: E402

UID = os.geteuid()


def write(path, text="", exe=False):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(text, (dict, list)):
        text = json.dumps(text)
    if isinstance(text, bytes):
        p.write_bytes(text)
    else:
        p.write_text(text, encoding="utf-8")
    if exe:
        p.chmod(0o755)
    return p


def enc(ip, port):
    raw = ipaddress.ip_address(ip).packed
    words = "".join(f"{struct.unpack('=I', raw[i:i + 4])[0]:08X}" for i in range(0, len(raw), 4))
    return f"{words}:{port:04X}"


class Fixture:
    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="lg-ob-", dir=TMP_HOME))
        self.home = self.root / "home"
        self.proc = self.root / "proc"
        self.home.mkdir()
        (self.proc / "net").mkdir(parents=True)
        self.tables = {n: [] for n in ("tcp", "tcp6", "udp", "udp6")}
        self.fds = {}
        self.save()

    def sock(self, remote, rport=443, inode=None, uid=UID, proto="tcp", state="01", lport=40000, local=None):
        inode = inode or (1000 + sum(len(v) for v in self.tables.values()))
        v6 = ":" in remote
        local = local or ("fd00::2" if v6 else "192.0.2.10")
        self.tables[proto + ("6" if v6 else "")].append(
            f"{len(self.tables[proto]):4}: {enc(local, lport)} {enc(remote, rport)} {state} "
            f"00000000:00000000 00:00000000 00000000 {uid} 0 {inode} 1 0000\n")
        self.save()
        return str(inode)

    def save(self):
        for n, lines in self.tables.items():
            write(self.proc / "net" / n, "  sl  local_address rem_address   st ...\n" + "".join(lines))

    def process(self, pid, comm, inodes=(), exe="/usr/bin/test", args=None, env=None, cg=None, cwd=None):
        p = self.proc / str(pid)
        (p / "fd").mkdir(parents=True, exist_ok=True)
        write(p / "comm", comm + "\n")
        write(p / "status", f"Name:\t{comm}\nUid:\t{UID}\t{UID}\t{UID}\t{UID}\n")
        write(p / "stat", f"{pid} ({comm}) " + " ".join(["S"] + ["0"] * 18 + ["100"] + ["0"] * 10))
        write(p / "cmdline", "\0".join(args if args is not None else [exe]).encode() + b"\0")
        write(p / "environ", b"".join(f"{k}={v}".encode() + b"\0" for k, v in (env or {}).items()))
        write(p / "cgroup", "0::" + (cg or f"/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/app-{pid}.scope") + "\n")
        os.symlink(exe, p / "exe")
        os.symlink(cwd or str(self.home), p / "cwd")
        for i, ino in enumerate(inodes):
            os.symlink(f"socket:[{ino}]", p / "fd" / str(i + 3))
        return p

    def catalog(self):
        return G.Catalog(self.home, system=False)


class Base(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        for d in (common.DATA, common.CONF_DIR, common.UNIT_DIR):
            shutil.rmtree(d, ignore_errors=True)
        outbound._catalog.update(time=0.0, obj=None, sig=None)

    def tearDown(self):
        shutil.rmtree(self.f.root, ignore_errors=True)

    def collect(self, cat=None, **kw):
        return outbound.collect(proc=self.f.proc, uid=UID, catalog=cat or self.f.catalog(), **kw)

    def conn(self, program="curl", ip="198.51.100.7", host="", **kw):
        return outbound.Connection(program, 10, "david", "tcp", ip, 443, hostname=host,
                                   app_id=kw.pop("app_id", "app:" + program), process=program, **kw)


class T01Connections(Base):
    def test_ipv4_ipv6_and_process_mapping(self):
        a = self.f.sock("198.51.100.7", 443)
        b = self.f.sock("2001:db8::1", 27015, proto="udp", lport=40001)
        self.f.process(100, "steam", [a, b])
        cs = self.collect()
        self.assertEqual({(c.remote_ip, c.remote_port, c.proto) for c in cs},
                         {("198.51.100.7", 443, "tcp"), ("2001:db8::1", 27015, "udp")})
        self.assertTrue(all(c.pid == 100 and c.app_id == "launcher:steam" for c in cs))
        self.assertIn("[2001:db8::1]:27015", "\n".join(outbound.list_lines(cs)))

    def test_listener_incoming_loopback_and_other_users_are_skipped(self):
        self.f.sock("0.0.0.0", 0, state="0A", lport=8080)
        self.f.sock("198.51.100.8", 50000, lport=8080)                  # incoming
        self.f.sock("127.0.0.1", 9000, local="127.0.0.1")
        other = self.f.sock("203.0.113.9", uid=UID + 1234)
        mine = self.f.sock("203.0.113.10")
        cs = self.collect()
        self.assertEqual([c.remote_ip for c in cs], ["203.0.113.10"])
        self.assertEqual(cs[0].program, outbound.UNKNOWN)
        self.assertEqual(len(self.collect(include_local=True)), 2)
        del other, mine

    def test_bad_lines_are_ignored_and_missing_proc_is_reported(self):
        self.assertEqual(outbound.parse_proc_table("garbage\n0: zz 00\n", "tcp"), [])
        with self.assertRaises(RuntimeError):
            outbound.read_sockets(self.f.root / "missing")

    def test_output_is_grouped_and_control_characters_removed(self):
        cs = [self.conn("b"), self.conn("a"), self.conn("b", ip="198.51.100.8")]
        text = "\n".join(outbound.list_lines(outbound.classify(cs)))
        self.assertEqual(text.count("b  (user:"), 1)
        self.assertEqual(G.clean("bad\x1b[31m"), "bad?[31m")


class T02Games(Base):
    def make_library(self):
        h = self.f.home
        steam = h / ".local/share/Steam"
        lib = self.f.root / "disk2/SteamLibrary"
        write(steam / "steamapps/libraryfolders.vdf",
              '"libraryfolders"\n{\n"0"\n{\n"path" "' + str(steam).replace("\\", "\\\\") +
              '"\n}\n"1"\n{\n"path" "' + str(lib) + '"\n}\n}\n')
        write(lib / "steamapps/appmanifest_100.acf",
              '"AppState"\n{\n"appid" "100"\n"name" "Test Racer"\n"installdir" "TestRacer"\n}\n')
        (lib / "steamapps/common/TestRacer").mkdir(parents=True)
        write(steam / "steamapps/appmanifest_200.acf",
              '"AppState"\n{\n"appid" "200"\n"name" "VR Voyage"\n"installdir" "VRVoyage"\n}\n')
        write(steam / "steamapps/common/VRVoyage/openxr_loader.dll", b"x")
        write(steam / "steamapps/appmanifest_300.acf",
              '"AppState"\n{\n"appid" "300"\n"name" "EA Test Game"\n"installdir" "EATest"\n}\n')
        write(steam / "steamapps/common/EATest/__Installer/installerdata.xml", "<x/>")
        write(steam / "steamapps/appmanifest_400.acf",
              '"AppState"\n{\n"appid" "400"\n"name" "Proton 9.0"\n"installdir" "Proton 9.0"\n}\n')
        return steam, lib

    def test_steam_proton_vr_and_ea_link(self):
        _, lib = self.make_library()
        cat = self.f.catalog()
        self.assertEqual(cat.games["steam:100"]["name"], "Test Racer")
        self.assertNotIn("steam:400", cat.games)
        self.assertTrue(cat.games["steam:200"]["vr"])
        self.assertIn("VR", G.labels(cat.games["steam:200"]))
        self.assertEqual(cat.games["steam:300"]["launcher"], "launcher:ea")
        self.assertEqual(cat.games["steam:300"]["started_by"], "launcher:steam")
        self.assertIn("launcher:ea", cat.games)
        game = lib / "steamapps/common/TestRacer/racer.exe"
        a = self.f.sock("198.51.100.1")
        b = self.f.sock("198.51.100.2", lport=40001)
        env = {"WINEPREFIX": str(lib / "steamapps/compatdata/300/pfx"), "SteamAppId": "300"}
        self.f.process(10, "wine64-preloade", [a], exe="/opt/proton/wine64-preloader",
                       args=["Z:" + str(game), ], env={"SteamAppId": "100"})
        self.f.process(11, "EABackgroundSer", [b], exe="/opt/proton/wine64-preloader",
                       args=["C:\\Program Files\\Electronic Arts\\EA Desktop\\EABackgroundService.exe"], env=env)
        cs = {c.pid: c for c in self.collect(cat)}
        self.assertEqual(cs[10].app_id, "steam:100")
        self.assertEqual(cs[11].app_id, "launcher:ea")
        self.assertIn("EA", cs[11].program)

    def test_flatpak_steam_and_other_stores(self):
        h = self.f.home
        fs = h / ".var/app/com.valvesoftware.Steam/.local/share/Steam"
        write(fs / "steamapps/appmanifest_55.acf",
              '"AppState" { "appid" "55" "name" "Sandboxed Game" "installdir" "SB" }')
        gog = h / "GOG Games/Space"
        write(h / ".config/heroic/gog_store/installed.json",
              {"installed": [{"appName": "111", "install_path": str(gog)}]})
        write(h / ".config/heroic/store_cache/gog_library.json",
              {"games": [{"app_name": "111", "title": "Space GOG"}]})
        write(h / ".config/legendary/installed.json",
              {"epic1": {"title": "Epic One", "install_path": str(h / "Epic/One")}})
        write(h / ".var/app/com.heroicgameslauncher.hgl/config/heroic/nile_config/nile/installed.json",
              [{"id": "amz1", "path": str(h / "Amazon/One")}])
        mini = h / "Mini" / "MiniGame"
        write(h / ".config/minigalaxy/config.json", {"install_dir": str(h / "Mini")})
        write(mini / "gameinfo", "Mini Game\n1.0\n")
        write(mini / "start.sh", "#!/bin/sh\n", exe=True)
        luc = h / "Games/StandaloneGOG"
        write(luc / "start.sh", "#!/bin/sh\n", exe=True)
        write(luc / "goggame-999.info", {"name": "Standalone GOG"})
        write(h / ".config/lutris/games/battle-1.yml",
              f"game:\n  exe: {h}/Games/Bnet/Battle.net.exe\n  prefix: {h}/Games/Bnet\n")
        self.make_wine_ea(h / "Games/lutris-ea")
        write(h / ".local/share/faugus-launcher/games.json",
              [{"gameid": "u1", "title": "Faugus Game", "path": str(h / "F/Game/f.exe"),
                "prefix": str(h / "F/prefix")}])
        bottle = h / ".local/share/bottles/bottles/MyBottle"
        (bottle / "drive_c").mkdir(parents=True)
        write(bottle / "bottle.yml",
              f"Name: MyBottle\nExternal_Programs:\n  abc:\n    name: Bottle Game\n    path: {h}/B/bottle.exe\n"
              "    folder: \nArch: win64\n")
        write(h / ".config/itch/apps/tiny-itch/tiny", b"\x7fELF", exe=True)
        cat = self.f.catalog()
        ids = set(cat.games)
        for key in ("steam:55", "gog:111", "epic:epic1", "amazon:amz1", "gog:999", "launcher:battlenet",
                    "launcher:ea", "faugus:u1", "bottles:" + G.digest(str(bottle) + str(h / "B/bottle.exe")),
                    "itch:" + G.digest(str(h / ".config/itch/apps/tiny-itch"))):
            self.assertIn(key, ids)
        self.assertEqual(cat.games["gog:111"]["name"], "Space GOG")
        mini_games = [g for g in cat.games.values() if g["name"] == "Mini Game"]
        self.assertEqual(len(mini_games), 1)
        self.assertEqual(mini_games[0]["store"], "GOG")
        ea = [g for g in cat.games.values() if g["name"] == "Another EA Game"]
        self.assertEqual(len(ea), 1)
        self.assertEqual(ea[0]["launcher"], "launcher:ea")

    def make_wine_ea(self, prefix):
        write(prefix / "drive_c/Program Files/Electronic Arts/EA Desktop/EADesktop.exe", b"MZ")
        write(prefix / "drive_c/Program Files/Electronic Arts/Another EA Game/Another.exe", b"MZ")

    def test_star_citizen_and_runtime_vr(self):
        p = self.f.home / "Games/star-citizen"
        sc = p / "drive_c/Program Files/Roberts Space Industries/StarCitizen/LIVE"
        sc.mkdir(parents=True)
        rsi = p / "drive_c/Program Files/Roberts Space Industries/RSI Launcher"
        rsi.mkdir(parents=True)
        cat = self.f.catalog()
        self.assertEqual(cat.games["rsi:starcitizen"]["store"], "RSI")
        self.assertIn("launcher:rsi", cat.games)
        ins = [self.f.sock(f"198.51.100.{i}", lport=41000 + i) for i in range(1, 4)]
        env = {"WINEPREFIX": str(p)}
        self.f.process(1, "wine64-preloade", [ins[0]], exe="/usr/bin/wine64-preloader",
                       args=[r"C:\Program Files\Roberts Space Industries\StarCitizen\LIVE\StarCitizen.exe"], env=env)
        self.f.process(2, "RSI Launcher.ex", [ins[1]], exe="/usr/bin/wine64-preloader",
                       args=[r"C:\Program Files\Roberts Space Industries\RSI Launcher\RSI Launcher.exe"], env=env)
        self.f.process(3, "monado-service", [ins[2]], exe="/usr/bin/monado-service")
        cs = {c.pid: c for c in self.collect(cat)}
        self.assertEqual(cs[1].app_id, "rsi:starcitizen")
        self.assertEqual(cs[2].app_id, "launcher:rsi")
        self.assertEqual(cs[3].app_id, "vr:monado")

    def test_standalone_desktop_manual_and_runtime_games(self):
        h = self.f.home
        write(h / "Games/Indie/indie.x86_64", b"\x7fELF", exe=True)
        write(h / "My Stuff/Other/other", b"\x7fELF", exe=True)
        write(h / ".local/share/applications/other.desktop",
              f'[Desktop Entry]\nType=Application\nName=Other Game\nExec="{h}/My Stuff/Other/other" %U\n'
              "Categories=Game;\n")
        cat = self.f.catalog()
        names = {g["name"] for g in cat.games.values()}
        self.assertIn("Indie", names)
        self.assertIn("Other Game", names)
        custom = write(h / "Downloads/custom.exe", b"MZ")
        outbound.add_manual(custom, "My Custom Game")
        manual = outbound.load_manual()
        cat = G.Catalog(h, system=False, manual=manual)
        a = self.f.sock("198.51.100.20")
        b = self.f.sock("198.51.100.21", lport=40001)
        self.f.process(20, "wine64-preloade", [a], exe="/usr/bin/wine64-preloader",
                       args=["wine", str(custom)], env={"WINEPREFIX": str(h / ".custom-prefix")})
        self.f.process(21, "wine", [b], exe="/usr/bin/wine",
                       args=[r"C:\Portable\Mystery.exe"], env={"WINEPREFIX": str(h / ".mystery")})
        cs = {c.pid: c for c in self.collect(cat)}
        self.assertEqual(cs[20].program, "My Custom Game")
        self.assertEqual(cs[21].program, "Mystery")
        self.assertIn(cs[21].app_id, cat.games)
        outbound.remove_manual(manual[0]["id"])
        self.assertEqual(outbound.load_manual(), [])


class T03AllPrograms(Base):
    def classify(self, comm, **kw):
        p = dict(pid=1, comm=comm, exe=kw.pop("exe", "/usr/bin/" + comm), cwd="", args=[], env={},
                 flatpak="", cgroup="")
        p.update(kw)
        if not p["args"]:
            p["args"] = [p["exe"]]
        return A.classify_process(p, self.f.catalog(), A.AppIndex(self.f.home, system=False))

    def test_categories(self):
        for n in ("rpm-ostree", "rpm-ostreed", "bootc", "dnf", "dnf5", "packagekitd", "ujust", "topgrade",
                  "fwupd", "flatpak"):
            r = self.classify(n)
            self.assertEqual(r["category"], A.UPDATES, n)
            self.assertIn("Linux system update/upgrade", r["name"])
            self.assertEqual(r["default_mode"], "granted")
        b = self.classify("brave", flatpak="com.brave.Browser")
        self.assertEqual((b["id"], b["category"]), ("flatpak:com.brave.Browser", A.FLATPAK))
        s = self.classify("firefox", cgroup="/user.slice/user-1000.slice/snap.firefox.firefox-abc.scope")
        self.assertEqual(s["category"], A.SNAP)
        ai = self.classify("Tool", exe="/tmp/.mount_ToolAB/Tool",
                           env={"APPIMAGE": str(self.f.home / "Applications/Tool-1.0.AppImage")})
        self.assertEqual((ai["category"], ai["name"]), (A.APPIMAGE, "Tool-1.0.AppImage"))
        mounted = self.classify("Tool", exe="/tmp/.mount_ToolAB/Tool")
        self.assertEqual(mounted["category"], A.APPIMAGE)
        self.assertEqual(self.classify("firefox")["category"], A.BROWSERS)
        svc = self.classify("syncthing", cgroup="/user.slice/user-1000.slice/user@1000.service/app.slice/syncthing.service")
        self.assertEqual(svc["category"], A.SERVICES)
        self.assertIn("syncthing.service", svc["detail"])
        ct = self.classify("python3", cgroup="/user.slice/libpod-" + "a" * 64 + ".scope",
                           container={"name": "fedora-toolbox-45", "engine": "podman", "toolbox": "1"})
        self.assertEqual(ct["category"], A.CONTAINERS)
        self.assertIn("toolbox", ct["description"])
        w = self.classify("wine64", exe="/usr/bin/wine64", args=[r"C:\windows\system32\explorer.exe"])
        self.assertIn(w["category"], (A.WINE, A.GAMES))
        self.assertEqual(self.classify("mytool")["category"], A.NATIVE)

    def test_flatpak_and_container_are_read_from_proc(self):
        p = self.f.process(30, "someapp", cg="/user.slice/libpod-conmon-" + "b" * 64 + ".scope")
        write(p / "root/.flatpak-info", "[Application]\nname=com.brave.Browser\n")
        write(p / "root/run/.containerenv", 'engine="podman"\nname="mybox"\n')
        d = A.read_process(self.f.catalog(), 30, self.f.proc)
        self.assertEqual(d["flatpak"], "com.brave.Browser")
        self.assertEqual(d["container"]["name"], "mybox")

    def test_desktop_metadata_gives_friendly_name_and_icon(self):
        write(self.f.home / ".local/share/applications/mytool.desktop",
              "[Desktop Entry]\nName=My Friendly Tool\nComment=Edits pictures\nIcon=mytool-icon\nExec=mytool %F\n")
        r = self.classify("mytool")
        self.assertEqual((r["name"], r["description"], r["icon"]), ("My Friendly Tool", "Edits pictures", "mytool-icon"))


def no_notify(t, b, u):
    return None


class T04Watch(Base):
    def test_new_destination_logged_once_and_files_private(self):
        notes = []
        rec = outbound.Recorder(lambda t, b, u: notes.append((t, b, u)))
        c = outbound.classify([self.conn()])[0]
        self.assertEqual(len(rec.record([c])), 1)
        c2 = outbound.classify([self.conn()])[0]
        c2.pid = 999
        self.assertEqual(outbound.Recorder(lambda *a: notes.append(a)).record([c2]), [])
        self.assertEqual(len(notes), 1)
        self.assertEqual(outbound.log_file().stat().st_mode & 0o777, 0o600)
        self.assertIn("curl", "\n".join(outbound.report_lines()))
        self.assertIn("app:curl", outbound.load_inventory())

    def test_allow_list_and_telemetry_priority(self):
        notes = []
        rec = outbound.Recorder(lambda t, b, u: notes.append((t, b, u)))
        allowed = self.conn("steam", host="store.steampowered.com", app_id="launcher:steam")
        other = self.conn("curl", host="store.steampowered.com")
        tele = self.conn("firefox", host="incoming.telemetry.mozilla.org")
        outbound.add_allow("firefox", "incoming.telemetry.mozilla.org")
        cs = outbound.classify([allowed, other, tele])
        self.assertEqual([c.level for c in cs], ["allowed", "new", "telemetry"])
        rec.record(cs)
        self.assertEqual(len(notes), 2)
        self.assertEqual(notes[0][2], "critical")
        self.assertIn("WARNING", notes[0][0])

    def test_granted_program_is_quiet_but_telemetry_still_warns(self):
        notes = []
        c = self.conn("browser")
        c.mode = "granted"
        t = self.conn("browser", ip="198.51.100.50", host="www.google-analytics.com")
        t.level, t.reason, t.mode = "telemetry", "known telemetry", "granted"
        rec = outbound.Recorder(lambda *a: notes.append(a))
        self.assertEqual(len(rec.record([c, t])), 2)
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0][2], "critical")

    def test_dns_change_does_not_repeat_and_later_telemetry_warns(self):
        notes = []
        rec = outbound.Recorder(lambda *a: notes.append(a))
        rec.record(outbound.classify([self.conn()]))
        c = self.conn(host="server.example.com")
        self.assertEqual(rec.record(outbound.classify([c])), [])
        t = outbound.classify([self.conn(known_hosts=["incoming.telemetry.mozilla.org"])])[0]
        self.assertEqual(t.level, "telemetry")
        self.assertEqual(len(rec.record([t])), 1)

    def test_bad_list_lines_warn_and_domains_do_not_match_lookalikes(self):
        write(outbound.allow_file(), "steam one two three\n")
        self.assertEqual(len(outbound.load_lists()[2]), 1)
        self.assertFalse(outbound.dest_matches("*.example.com", "badexample.com"))
        self.assertTrue(outbound.dest_matches("*.example.com", "a.example.com"))
        self.assertTrue(outbound.dest_matches("192.0.2.0/24", "192.0.2.5"))

    def test_many_new_connections_make_few_notifications(self):
        notes = []
        rec = outbound.Recorder(lambda *a: notes.append(a))
        rec.record(outbound.classify([self.conn(ip=f"198.51.100.{i}") for i in range(1, 12)]))
        self.assertEqual(len(notes), 3)

    def test_user_service_and_uninstall(self):
        exe = self.f.root / "My Apps 50%" / "LG.AppImage"
        calls = []
        def fake(*args):
            calls.append(args)
            return subprocess.CompletedProcess(args, 0, "", "")
        with mock.patch.object(watch, "exe_for_units", return_value=exe), \
             mock.patch.object(watch, "systemctl", side_effect=fake), \
             mock.patch.object(C, "installed", return_value=False):
            ok, _ = outbound.service_on()
            self.assertTrue(ok)
            text = (watch.UNIT_DIR / watch.OUTBOUND_UNIT).read_text()
            self.assertIn("outbound-run", text)
            self.assertIn("50%%", text)
            self.assertIn(("enable", "--now", watch.OUTBOUND_UNIT), calls)
            desktop.uninstall(out=lambda *a: None, restore_firewall=False)
            self.assertFalse((watch.UNIT_DIR / watch.OUTBOUND_UNIT).exists())
            self.assertIn(("disable", "--now", watch.OUTBOUND_UNIT), calls)


class T05Control(Base):
    def plan(self, policy, catalog=None):
        cat = catalog or self.f.catalog()
        p = H.Planner(UID, self.f.home, proc=self.f.proc)
        p.policy = H.validate_policy({"programs": policy})
        p.set_catalog(list(cat.games.values()))
        return p.plan()

    def test_defaults_and_warnings(self):
        pol = C.load_policy()
        self.assertEqual(C.mode_for(pol, "app:curl"), "watch")
        self.assertEqual(C.mode_for(pol, "update:rpm-ostree"), "granted")
        self.assertEqual(C.mode_for(pol, "core:systemd-resolved"), "granted")
        with self.assertRaisesRegex(RuntimeError, "WARNING"):
            C.set_mode("update:rpm-ostree", "blocked")
        with mock.patch.object(C, "status", return_value={"enabled": False}):
            self.assertEqual(C.set_mode("update:rpm-ostree", "blocked", confirmed=True), "saved")
        with self.assertRaisesRegex(RuntimeError, "Always ask is not available"):
            C.set_mode("app:curl", "ask")

    def test_block_only_selected_game_and_separate_shared_groups(self):
        h = self.f.home
        write(h / "Games/One/one", b"\x7fELF", exe=True)
        write(h / "Games/Two/two", b"\x7fELF", exe=True)
        a = self.f.sock("198.51.100.1", lport=41001)
        b = self.f.sock("198.51.100.2", lport=41002)
        c = self.f.sock("198.51.100.3", lport=41003, proto="udp")
        shared = f"/user.slice/user-{UID}.slice/shared.scope"
        self.f.process(1, "one", [a], exe=str(h / "Games/One/one"))
        self.f.process(2, "two", [b], exe=str(h / "Games/Two/two"), cg=shared)
        self.f.process(3, "twohelper", [c], exe=str(h / "Games/Two/two"), cg=shared)
        cat = self.f.catalog()
        one = next(g["id"] for g in cat.games.values() if g["name"] == "One")
        plan = self.plan({one: "blocked", "app:nothing": "granted"}, cat)
        self.assertEqual(plan["processes"], [1])
        self.assertEqual(plan["tcp"], [41001])
        self.assertEqual(len(plan["cgroups"]), 1)
        two = next(g["id"] for g in cat.games.values() if g["name"] == "Two")
        self.f.process(4, "editor", [], cg=shared)
        plan = self.plan({two: "blocked"}, cat)
        self.assertEqual(plan["cgroups"], [])
        self.assertEqual((plan["tcp"], plan["udp"]), ([41002], [41003]))

    def test_rules_are_leased_and_touch_only_our_table(self):
        r = H.ruleset(1000, {"cgroups": ["/user.slice/a/b"], "tcp": [4000], "udp": [5000]})
        self.assertIn("policy accept", r)
        self.assertIn("flags timeout", r)
        self.assertIn("meta skuid 1000 socket cgroupv2 level 3 @cg3", r)
        self.assertNotIn("flush ruleset", r)
        for line in r.splitlines():
            if " table " in " " + line and "delete" in line:
                self.assertIn(H.TABLE, line)
        self.assertEqual(H.ruleset(1000, {"cgroups": [], "tcp": [], "udp": []}).count(" drop"), 2)

    def test_helper_rejects_bad_input(self):
        with self.assertRaises(ValueError):
            H.validate_policy({"programs": {"x": "ask"}})
        with self.assertRaises(ValueError):
            H.validate_catalog([{"id": "x", "paths": ["relative"]}])

    def test_daemon_messages_and_cleanup_when_stopped(self):
        state = self.f.root / "helper-state"
        applied = []
        d = None
        with mock.patch.object(H, "STATE", state), \
             mock.patch.object(H, "run_nft", side_effect=lambda script=None, delete=False:
                               applied.append("delete" if delete else script)):
            d = H.Daemon(UID, str(self.f.home))
            d.planner.proc = self.f.proc
            r = d.handle({"op": "apply", "policy": {"programs": {"app:curl": "blocked"}}, "catalog": []})
            self.assertTrue(r["ok"])
            self.assertEqual(d.handle({"op": "status"})["policy"]["programs"], {"app:curl": "blocked"})

    def test_install_and_remove_scripts_use_root_owned_copy(self):
        s = C.install_script({"default": "watch", "programs": {}}, [], uid=1000, home="/home/test user")
        r = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("restorecon", s)
        u = C.unit_text(1000, "/home/test")
        self.assertIn("ExecStopPost=-", u)
        self.assertIn("delete table inet linux_guard_outbound", u)
        rem = C.remove_script()
        self.assertEqual(subprocess.run(["bash", "-n"], input=rem, text=True).returncode, 0)
        self.assertNotIn("flush ruleset", rem)

    def test_disable_and_uninstall_call_helper(self):
        with mock.patch.object(C, "installed", return_value=True), \
             mock.patch.object(C, "request", return_value={"ok": True}) as req, \
             mock.patch.object(watch, "systemctl", return_value=subprocess.CompletedProcess([], 0, "", "")):
            todo = desktop.uninstall(out=lambda *a: None, restore_firewall=False)
            self.assertEqual(todo, [])
            req.assert_called_with({"op": "disable"}, timeout=30)

    def test_failed_apply_keeps_previous_choice(self):
        with mock.patch.object(C, "status", return_value={"enabled": True}), \
             mock.patch.object(C, "apply_saved", return_value=(False, "no")):
            with self.assertRaisesRegex(RuntimeError, "previous setting was kept"):
                C.set_mode("app:curl", "blocked")
        self.assertEqual(C.load_policy()["programs"], {})


class T06Lookup(unittest.TestCase):
    def fake(self, url):
        if url.startswith("https://data.iana.org/"):
            return {"services": [[["192.0.2.0/24"], ["https://rdap.example.com/"]]]}
        if "/ip/" in url:
            return {"name": "EXAMPLE-NET", "country": "GB", "startAddress": "8.8.4.0", "endAddress": "8.8.4.255",
                    "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Org"]]]}],
                    "arin_originas0_originautnums": [64500]}
        if "/autnum/" in url:
            return {"name": "EXAMPLE-AS"}
        if "stat.ripe.net" in url:
            return {"data": {"asns": ["15169"]}}
        raise AssertionError(url)

    def run_lookup(self, target, get=None, names=None):
        names = names or {}
        def fake_lookups(keys, timeout=0):
            out = {}
            for k in keys:
                if k[0] == "rev":
                    out[k] = names.get(k[1])
                else:
                    out[k] = {"incoming.telemetry.mozilla.org": ["8.8.8.8"],
                              "telemetry.test": ["8.8.8.8"]}.get(k[1], [])
            return out
        with mock.patch.object(outbound, "lookups", side_effect=fake_lookups):
            return LK.lookup(target, get=get or self.fake)

    def test_parse_targets(self):
        self.assertEqual(LK.parse_target("8.8.8.8"), ("ip", "8.8.8.8"))
        self.assertEqual(LK.parse_target("[2001:db8::1]:443"), ("ip", "2001:db8::1"))
        self.assertEqual(LK.parse_target("https://example.com/a"), ("host", "example.com"))
        with self.assertRaises(RuntimeError):
            LK.parse_target("not a valid / address")

    def test_rdap_details(self):
        r = self.run_lookup("8.8.4.4", names={"8.8.4.4": "dns.example.com"})
        a = r["addresses"][0]
        self.assertEqual((a["organisations"], a["asns"], a["country"]), (["Example Org"], ["AS64500"], "GB"))
        self.assertIn("dns.example.com", "\n".join(LK.lines(r)))

    def test_telemetry_and_missing_asn_fallback(self):
        def get(url):
            if "/ip/" in url:
                return {"name": "SHARED"}
            return self.fake(url)
        r = self.run_lookup("incoming.telemetry.mozilla.org", get=get)
        self.assertTrue(r["telemetry"])
        self.assertEqual(r["addresses"][0]["asns"], ["AS15169"])
        self.assertIn("RIPEstat", r["addresses"][0]["asn_source"])

    def test_private_address_is_not_sent_anywhere(self):
        def get(url):
            raise AssertionError("unexpected network request")
        r = self.run_lookup("192.168.1.1", get=get)
        self.assertIn("Local or reserved", r["addresses"][0]["error"])


class T07Cli(Base):
    def test_cli_commands(self):
        env = dict(os.environ, PYTHONPATH=os.path.join(W, "src"), HOME=TMP_HOME)
        def run(*args):
            r = subprocess.run([sys.executable, "-c", "import sys; from linuxguard import cli; sys.exit(cli.main())",
                                *args], env=env, capture_output=True, text=True, timeout=120)
            return r.returncode, r.stdout + r.stderr
        self.assertIn("outbound", run("--help")[1])
        rc, out = run("outbound", "list", "--no-dns", "--json")
        self.assertEqual(rc, 0, out)
        self.assertIsInstance(json.loads(out), list)
        rc, out = run("outbound", "report")
        self.assertEqual(rc, 0, out)
        rc, out = run("outbound", "games", "--no-dns")
        self.assertEqual(rc, 0, out)
        rc, out = run("outbound", "set", "curl", "blocked")
        self.assertEqual(rc, 0, out)
        rc, out = run("outbound", "set", "curl", "ask")
        self.assertEqual(rc, 2, out)
        self.assertIn("not available", out)
        rc, out = run("outbound", "control", "status")
        self.assertEqual(rc, 0, out)


class T08AttackPattern(Base):
    """Harmless mock beacon: a fictional program repeatedly contacts a documentation address."""

    def test_mock_beacon_is_reported_once(self):
        beacon = []
        for i in range(5):
            c = self.conn("mock-beacon", ip="203.0.113.66", host="beacon.example.com")
            c.pid = 500 + i
            c.remote_port = 443 + i
            beacon.append(c)
        notes = []
        rec = outbound.Recorder(lambda *a: notes.append(a))
        events = []
        for c in beacon:
            events += rec.record(outbound.classify([c]))
        self.assertEqual(len(events), 1)
        self.assertEqual(len(notes), 1)
        self.assertEqual(events[0]["destination"], "beacon.example.com")

    def test_mock_program_contacting_telemetry_is_critical(self):
        c = self.conn("mock-beacon", ip="203.0.113.77", known_hosts=["incoming.telemetry.mozilla.org"])
        notes = []
        outbound.Recorder(lambda *a: notes.append(a)).record(outbound.classify([c]))
        self.assertEqual(notes[0][2], "critical")


class T09Gui(Base):
    def test_outbound_tab_renders_groups_and_games(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        with mock.patch.object(gui.Main, "run_task", return_value=False):
            w = gui.Main()
        try:
            a = self.f.sock("198.51.100.30")
            write(self.f.home / "Games/Indie/indie", b"\x7fELF", exe=True)
            exe = str(self.f.home / "Games/Indie/indie")
            self.f.process(40, "indie", [a], exe=exe)
            cat = self.f.catalog()
            cs = outbound.classify(self.collect(cat))
            cs[0].hostname = "very-long-" + "x" * 200 + ".example.com"
            p = w.outbound_panel
            w.resize(1040, 760)
            w.show()
            p.show_data({"all": outbound.all_programs(cs, cat), "games": outbound.game_rows(cs, cat),
                         "warnings": [], "control": {"installed": False, "enabled": False}})
            app.processEvents()
            self.assertEqual(p.all_tree.topLevelItemCount(), 1)
            self.assertEqual(p.game_tree.topLevelItemCount(), 1)
            self.assertEqual(w.tabs.tabText(w.tabs.indexOf(p)), "Outbound Watch")
            p.category.setCurrentIndex(p.category.findData(A.BROWSERS))
            self.assertEqual(p.all_tree.topLevelItemCount(), 0)
            self.assertFalse(w.centralWidget().horizontalScrollBar().isVisible())
        finally:
            w.timer.stop()
            w.close()


MOCK_SERVER = "import sys, json\nfrom gi.repository import Gio, GLib\n\nXML = '''<node><interface name=\"org.freedesktop.Notifications\">\n<method name=\"GetCapabilities\"><arg type=\"as\" direction=\"out\"/></method>\n<method name=\"Notify\">\n<arg type=\"s\" direction=\"in\"/><arg type=\"u\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/>\n<arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"as\" direction=\"in\"/>\n<arg type=\"a{sv}\" direction=\"in\"/><arg type=\"i\" direction=\"in\"/>\n<arg type=\"u\" direction=\"out\"/></method>\n</interface></node>'''\nconn = Gio.bus_get_sync(Gio.BusType.SESSION, None)\ndef call(c, sender, path, iface, method, params, inv):\n    if method == \"GetCapabilities\":\n        inv.return_value(GLib.Variant(\"(as)\", ([] if \"--none\" in sys.argv else [\"actions\", \"body\"],)))\n    elif method == \"Notify\":\n        print(json.dumps(params.unpack()), flush=True)\n        inv.return_value(GLib.Variant(\"(u)\", (42,)))\n        def emit():\n            c.emit_signal(sender, \"/org/freedesktop/Notifications\", \"org.freedesktop.Notifications\",\n                          \"ActionInvoked\", GLib.Variant(\"(us)\", (42, \"block\")))\n            return False\n        GLib.timeout_add(100, emit)\ninfo = Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0]\nconn.register_object(\"/org/freedesktop/Notifications\", info, call, None, None)\nconn.call_sync(\"org.freedesktop.DBus\",\"/org/freedesktop/DBus\",\"org.freedesktop.DBus\",\"RequestName\",\n               GLib.Variant(\"(su)\",(\"org.freedesktop.Notifications\",0)),None,Gio.DBusCallFlags.NONE,-1,None)\nprint(\"ready\", flush=True)\nGLib.MainLoop().run()\n"


class T10DefaultWatch(Base):
    def setUp(self):
        super().setUp()
        self.exe = write(self.f.root / "Linux-Guard.AppImage", "test", exe=True)
        self.state = {"active": "inactive", "enabled": "disabled"}
        self.calls = []
        self.fail = False

        def systemctl(*args):
            self.calls.append(args)
            if self.fail:
                return subprocess.CompletedProcess(args, 1, "", "simulated failure")
            if args[:2] == ("enable", "--now"):
                self.state.update(active="active", enabled="enabled")
            elif args[:2] == ("disable", "--now"):
                self.state.update(active="inactive", enabled="disabled")
            return subprocess.CompletedProcess(args, 0, "", "")

        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        for obj, name, value in (
            (watch, "systemctl", systemctl),
            (watch, "unit_state", lambda unit: (self.state["active"], self.state["enabled"])),
            (watch, "exe_for_units", lambda: self.exe),
            (watch, "INSTALL_PATH", self.exe),
        ):
            self.stack.enter_context(mock.patch.object(obj, name, value))

    def test_enabled_once_monitor_only_and_off_survives_upgrade(self):
        with mock.patch.object(C, "enable") as control_on:
            self.assertEqual(outbound.enable_default(), (True, ""))
            self.assertIn(("enable", "--now", outbound.OUTBOUND_UNIT), self.calls)
            self.assertEqual(outbound.service_status()[0], "ON")
            self.assertTrue(any("Outbound Watch" in x and ": ON" in x for x in cli.status_lines()))
            self.assertEqual(outbound.enable_default(), (False, ""))
            self.assertTrue(outbound.service_off()[0])
            self.assertEqual(json.loads(outbound.watch_choice_file().read_text()), {"enabled": False})
            self.calls.clear()
            desktop.enable_outbound_after_upgrade(self.exe)
            self.assertEqual(outbound.enable_default(), (False, ""))
            self.assertFalse(any(c and c[0] == "enable" for c in self.calls))
            self.assertTrue(any("Outbound Watch" in x and ": OFF" in x for x in cli.status_lines()))
            self.assertTrue(any("Outbound Control" in x for x in cli.status_lines()))
            control_on.assert_not_called()
            self.assertTrue(outbound.service_on()[0])
            self.assertEqual(outbound.service_status()[0], "ON")

    def test_upgrade_and_first_run_and_opt_out_before_install(self):
        desktop.enable_outbound_after_upgrade(self.exe)
        self.assertEqual(outbound.service_status()[0], "ON")
        shutil.rmtree(common.UNIT_DIR)
        shutil.rmtree(common.CONF_DIR)
        self.state.update(active="inactive", enabled="disabled")
        other = write(self.f.root / "Downloads" / "Other.AppImage", "test", exe=True)
        with mock.patch.object(watch, "is_gearlever_managed", return_value=False), \
             mock.patch.object(desktop, "DESKTOP_FILE", self.f.root / "missing.desktop"):
            desktop.enable_outbound_after_upgrade(other)
            self.assertFalse(outbound.watch_choice_file().exists())
            desktop.enable_outbound_after_upgrade(other, first_run=True)
            self.assertEqual(outbound.service_status()[0], "ON")
        shutil.rmtree(common.UNIT_DIR)
        shutil.rmtree(common.CONF_DIR)
        self.calls.clear()
        outbound.service_off()
        desktop.enable_outbound_after_upgrade(self.exe, first_run=True)
        self.assertNotIn(("enable", "--now", outbound.OUTBOUND_UNIT), self.calls)

    def test_failed_enable_can_retry_and_existing_service_is_preserved(self):
        self.fail = True
        ok, msg = outbound.enable_default()
        self.assertFalse(ok)
        self.assertIn("simulated failure", msg)
        self.assertFalse(outbound.watch_choice_file().exists())
        shutil.rmtree(common.UNIT_DIR)
        self.fail = False
        self.assertTrue(outbound.enable_default()[0])
        outbound.watch_choice_file().unlink()
        self.state.update(active="inactive", enabled="disabled")
        self.calls.clear()
        self.assertEqual(outbound.enable_default(), (False, ""))
        self.assertEqual(self.calls, [])
        self.assertEqual(json.loads(outbound.watch_choice_file().read_text()), {"enabled": False})

    def test_install_desktop_enables_and_respects_choice(self):
        with mock.patch.object(desktop, "install_desktop", return_value=[]), \
             mock.patch.object(desktop, "reconcile"), \
             mock.patch.object(cli, "say") as say, \
             mock.patch.object(cli.lock, "state", return_value=("none", None)):
            self.assertEqual(cli.main(["install-desktop"]), 0)
            self.assertEqual(outbound.service_status()[0], "ON")
            outbound.service_off()
            self.assertEqual(cli.main(["install-desktop"]), 0)
            self.assertEqual(outbound.service_status()[0], "OFF")

    def test_full_install_starts_watch_without_control(self):
        common.ensure_dirs()
        with contextlib.ExitStack() as st:
            for obj, name, kw in (
                (desktop, "appimage_path", {"return_value": self.exe}),
                (watch, "is_gearlever_managed", {"return_value": False}),
                (desktop.engine, "seed_from_bundle", {}),
                (desktop, "install_desktop", {"return_value": []}),
                (desktop, "install_launcher", {"return_value": None}),
                (desktop, "tray_autostart_on", {"return_value": True}),
                (watch, "timer_on", {"return_value": (True, "")}),
                (desktop, "load_config", {"return_value": {"tray_autostart": False}}),
                (C, "installed", {"return_value": False}),
            ):
                st.enter_context(mock.patch.object(obj, name, **kw))
            from linuxguard import media  # noqa: F401
            st.enter_context(mock.patch.object(watch, "media_wanted", return_value=False))
            st.enter_context(mock.patch.object(desktop, "schedule_apply", create=True)) if hasattr(desktop, "schedule_apply") else None
            enable = st.enter_context(mock.patch.object(C, "enable"))
            out = []
            desktop.install(out=out.append)
            self.assertEqual(outbound.service_status()[0], "ON", out)
            self.assertTrue(any("Outbound Watch" in x and "ON" in x for x in out), out)
            self.assertTrue(any("Outbound Control" in x and "OFF" in x for x in out), out)
            outbound.service_off()
            desktop.install(out=out.append)
            self.assertEqual(outbound.service_status()[0], "OFF")
            enable.assert_not_called()

    def test_isolated_launcher_refuses_background_service(self):
        for action in ("on", "off"):
            r = subprocess.run([sys.executable, os.path.join(W, "test-outbound-run.py"), "outbound", action],
                               capture_output=True, text=True, timeout=30,
                               env=dict(os.environ, HOME=str(self.f.home)))
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn("does not install a background user service", r.stderr)
        self.assertFalse(outbound.watch_choice_file().exists())

    def test_gui_toggle(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard.outbound_gui import OutboundPanel
        app = QApplication.instance() or QApplication([])
        main = type("Main", (), {})()
        main.unlock = mock.Mock(return_value=False)
        p = OutboundPanel(main)
        try:
            self.assertIn("OFF", p.watch_label.text())
            outbound.service_on()
            p.show_watch(outbound.service_status())
            self.assertIn("Background watch: ON", p.watch_label.text())
            p.toggle_watch()
            main.unlock.assert_called_once_with("outbound-watch-off")
            self.assertEqual(outbound.service_status()[0], "ON")
            main.unlock.return_value = True
            with mock.patch.object(p, "_change", side_effect=lambda fn, text: fn()):
                p.toggle_watch()
            self.assertEqual(outbound.service_status()[0], "OFF")
            p.watch_toggle_allowed = False
            p.show_watch(outbound.service_status())
            self.assertFalse(p.b_watch.isEnabled())
            p.toggle_watch()
            self.assertEqual(outbound.service_status()[0], "OFF")
        finally:
            p.stop()
            p.close()


class T11Explanations(Base):
    def game_conn(self, **kw):
        cat = self.f.catalog()
        g = G.entry("rsi:starcitizen", "Star Citizen", "RSI", store="RSI")
        with mock.patch.object(cat, "identify", return_value=g):
            info = A.classify_process({"comm": "StarCitizen", "exe": "/games/StarCitizen"}, cat)
        c = self.conn(info["name"], app_id=info["id"], friendly=info, **kw)
        return outbound.classify([c])[0]

    def test_friendly_names_categories_and_stores(self):
        from linuxguard import outbound_explain as E
        cat = self.f.catalog()
        self.assertEqual(E.title(E.as_event(self.game_conn())), "Star Citizen (RSI, Game)")
        brave = A.classify_process({"comm": "brave", "exe": "/app/bin/brave",
                                    "flatpak": "com.brave.Browser"}, cat)
        brave["name"] = "Brave Browser"
        c = self.conn("Brave Browser", app_id=brave["id"], friendly=brave, flatpak="com.brave.Browser")
        self.assertEqual(E.title(E.as_event(c)), "Brave Browser (Flatpak app)")
        up = A.classify_process({"comm": "rpm-ostree", "exe": "/usr/bin/rpm-ostree"}, cat)
        c = self.conn(up["name"], app_id=up["id"], friendly=up)
        self.assertEqual(E.title(E.as_event(c)), "rpm-ostree (Linux system update)")

    def test_notification_report_and_telemetry(self):
        from linuxguard import outbound_explain as E
        c = self.game_conn(host="incoming.telemetry.mozilla.org")
        with mock.patch.object(E, "notify") as n:
            events = outbound.Recorder().record([c])
        self.assertEqual(n.call_count, 1)
        t, body, urgency, event = n.call_args[0]
        self.assertEqual(urgency, "critical")
        for s in ("Star Citizen (RSI, Game)", c.friendly["description"],
                  "Connects to: incoming.telemetry.mozilla.org", "Known telemetry list"):
            self.assertIn(s, body)
        self.assertEqual(event, events[0])
        self.assertLessEqual(len(body.splitlines()), 4)
        report = "\n".join(outbound.report_lines())
        for line in E.explain(events[0]):
            self.assertIn(line, report)

        notes = []
        c2 = self.conn("<b>odd</b>", host="example.org")
        outbound.Recorder(lambda *a: notes.append(a)).record(outbound.classify([c2]))
        self.assertIn("&lt;b&gt;odd&lt;/b&gt;", notes[0][1])
        self.assertNotIn("Known telemetry", notes[0][1])

    def test_lookup_cache_fills_history_in_background(self):
        from linuxguard import outbound_explain as E
        import threading
        gate = threading.Event()
        called = []

        def fake(ip):
            called.append(ip)
            gate.wait(5)
            return {"ip": ip, "organisations": ["Example Network"], "country": "NZ", "error": ""}

        notes = []
        rec = outbound.Recorder(lambda *a: notes.append(a))
        rec.background_lookups = True
        with mock.patch.object(E, "resolve_owner", side_effect=fake):
            try:
                ev = rec.record(outbound.classify([self.conn(ip="8.8.4.4")]))[0]
                self.assertIn("8.8.4.4", notes[0][1])
                self.assertIn("looking up…", notes[0][1])
            finally:
                gate.set()
            E._queue.join()
            self.assertIn("Example Network, NZ", "\n".join(outbound.report_lines()))
            self.assertIn("Example Network, NZ", E.destination(ev))
            self.assertEqual(E.request_lookups(["8.8.4.4", "192.168.1.2", "127.0.0.1"]), [])
            self.assertEqual(called, ["8.8.4.4"])
        self.assertEqual(E.cache_file().stat().st_mode & 0o777, 0o600)
        self.assertIn("local or private", E.destination({"remote_ip": "192.168.1.2"}))
        with mock.patch.dict(os.environ, {"LG_OUTBOUND_NO_LOOKUP": "1"}):
            self.assertEqual(E.request_lookups(["9.9.9.9"]), [])
        with mock.patch.object(E, "resolve_owner", return_value={"ip": "9.9.9.9", "error": "failed"}):
            E.request_lookups(["9.9.9.9"])
            E._queue.join()
        self.assertIn("could not be looked up", E.destination({"remote_ip": "9.9.9.9"}))

    def test_legacy_history_uses_remembered_program(self):
        from linuxguard import outbound_explain as E
        c = self.game_conn(host="example.org")
        e = outbound.Recorder(no_notify).record([c])[0]
        e = dict(e)
        e.pop("app_info")
        self.assertEqual(E.title(e), "Star Citizen (RSI, Game)")

    def test_actions_use_existing_mode_and_password_checks(self):
        from linuxguard import outbound_explain as E, lock
        e = E.as_event(self.game_conn())
        key = e["app_id"]
        with mock.patch.object(C, "status", return_value={"enabled": False, "installed": False}), \
             mock.patch.object(C, "enable") as enable:
            unlock = mock.Mock(return_value=(True, ""))
            ok, msg = E.perform("block", e, unlock=unlock)
            self.assertFalse(ok)
            self.assertIn("Outbound Control needs turning on first", msg)
            self.assertEqual(C.load_policy()["programs"], {})
            unlock.assert_not_called()
            enable.assert_not_called()
        with mock.patch.object(C, "status", return_value={"enabled": True, "installed": True}), \
             mock.patch.object(C, "apply_saved", return_value=(True, "")) as apply:
            with mock.patch.object(lock, "is_set", return_value=True):
                self.assertFalse(E.perform("grant", e)[0])
            self.assertFalse(E.perform("grant", e, unlock=lambda: (False, "Wrong master password"))[0])
            self.assertEqual(C.load_policy()["programs"], {})
            for action, mode in (("block", "blocked"), ("grant", "granted"), ("watch", "watch")):
                ok, msg = E.perform(action, e, unlock=lambda: (True, ""))
                self.assertTrue(ok, msg)
                self.assertEqual(C.load_policy()["programs"][key], mode)
            self.assertEqual(apply.call_count, 3)
            up = {"program": "rpm-ostree", "app_id": "update:rpm-ostree"}
            self.assertFalse(E.perform("block", up, unlock=lambda: True, confirm=lambda w: False)[0])
            self.assertNotIn("update:rpm-ostree", C.load_policy()["programs"])
            self.assertTrue(E.perform("block", up, unlock=lambda: True, confirm=lambda w: True)[0])
            apply.return_value = (False, "helper refused")
            ok, msg = E.perform("block", e, unlock=lambda: True)
            self.assertFalse(ok)
            self.assertIn("helper refused", msg)
            self.assertEqual(C.load_policy()["programs"][key], "watch")
        with mock.patch.object(C, "status", return_value={"installed": True, "enabled": False}):
            self.assertIn("not running", E.perform("block", e)[1])

    def test_notification_fallback(self):
        from linuxguard import outbound_explain as E
        with mock.patch.object(E, "_notifier") as n, mock.patch.object(common, "notify", return_value=True) as plain:
            n.send.side_effect = OSError("no bus")
            self.assertTrue(E.notify("Title", "Body", "normal", {}))
            plain.assert_called_once_with("Title", "Body", urgency="normal")

    def test_dbus_notification_buttons(self):
        from linuxguard import outbound_notify as N
        import threading
        if not shutil.which("dbus-daemon") or not os.path.exists("/usr/bin/python3"):
            self.skipTest("private D-Bus or system Python not available")
        chk = subprocess.run(["/usr/bin/python3", "-c", "from gi.repository import Gio"],
                             capture_output=True, timeout=10)
        if chk.returncode:
            self.skipTest("GIO not available for the test notification server")
        server = write(self.f.root / "notify-server.py", MOCK_SERVER)
        d = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--print-address=1"],
                             stdout=subprocess.PIPE, text=True)
        try:
            address = d.stdout.readline().strip()
            with mock.patch.dict(os.environ, {"DBUS_SESSION_BUS_ADDRESS": address}):
                for args, grouped, expected in (
                    ([], False, ["Details", "Grant", "Block", "Keep watching"]),
                    ([], True, ["Details"]),
                    (["--none"], False, []),
                ):
                    m = subprocess.Popen(["/usr/bin/python3", str(server), *args],
                                         stdout=subprocess.PIPE, text=True)
                    nt = None
                    try:
                        self.assertEqual(m.stdout.readline().strip(), "ready")
                        got, done = [], threading.Event()

                        def handler(action, event):
                            got.append(action)
                            done.set()
                        nt = N.Notifier(handler)
                        ev = {"group_events": []} if grouped else {"program": "test"}
                        self.assertEqual(nt.send("Title", "Body", "normal", ev), 42)
                        data = json.loads(m.stdout.readline())
                        self.assertEqual(data[5][1::2], expected)
                        self.assertEqual(data[4], "Body")
                        self.assertTrue(done.wait(3))
                        self.assertEqual(got, ["block"])
                    finally:
                        if nt and nt.bus:
                            nt.bus.close()
                        m.terminate()
                        m.wait(timeout=5)
                        m.stdout.close()
        finally:
            d.terminate()
            d.wait(timeout=5)
            d.stdout.close()

    def test_gui_details_show_current_and_saved_connections(self):
        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard.outbound_gui import OutboundPanel
        from linuxguard import outbound_explain as E
        app = QApplication.instance() or QApplication([])
        c = self.game_conn(ip="8.8.4.4")
        rec = outbound.Recorder(no_notify).record([c])
        p = OutboundPanel(object())
        try:
            cat = self.f.catalog()
            rows = [dict(c.friendly, connections=[c], mode="watch", never_seen=False)]
            p.show_data({"all": rows, "games": [], "warnings": [], "control": {}})
            item = p.all_tree.topLevelItem(0).child(0).child(0)
            p.all_tree.setCurrentItem(item)
            item.setSelected(True)
            p._selection()
            self.assertIn("Star Citizen (RSI, Game)", p.details.text())
            self.assertIn(c.friendly["description"], p.details.text())
            E.remember({"addresses": [{"ip": "8.8.4.4", "organisations": ["Example Network"], "country": "NZ"}]})
            p._update_details()
            self.assertIn("Example Network, NZ", p.details.text())
            rows = [dict(c.friendly, connections=[], mode="watch", never_seen=False)]
            p.show_data({"all": rows, "games": [], "warnings": [], "control": {}})
            parent = p.all_tree.topLevelItem(0).child(0)
            p.all_tree.setCurrentItem(parent)
            parent.setSelected(True)
            p._selection()
            self.assertIn("Earlier connections:", p.details.text())
            self.assertIn("Example Network, NZ", p.details.text())
        finally:
            p.stop()
            p.close()



if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(TMP_HOME, ignore_errors=True)
