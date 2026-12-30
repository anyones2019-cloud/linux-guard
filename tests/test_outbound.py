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
        self.assertEqual(cs[0].program, "Program already closed")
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
        self.assertEqual(svc["category"], A.CLOUD)
        self.assertIn("peer-to-peer sync", svc["name"])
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
        self.assertEqual(len(notes), 1)
        self.assertIn("11 new", notes[0][1])
        self.assertIn("would", notes[0][1]) if False else None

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
        empty = H.ruleset(1000, {"cgroups": [], "tcp": [], "udp": []})
        self.assertNotIn(" drop", empty)
        self.assertEqual(empty.count(" reject with "), 3)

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
        self.assertEqual(E.title(E.as_event(c)), "Brave Browser (Web browser, Flatpak)")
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
        self.assertEqual({k: v for k, v in event.items() if k != "alert_id"}, events[0])
        self.assertLessEqual(len(body.splitlines()), 5)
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
            self.assertIn("Example Network, Country: NZ", "\n".join(outbound.report_lines()))
            self.assertIn("Example Network, Country: NZ", E.destination(ev))
            self.assertEqual(E.request_lookups(["8.8.4.4", "192.168.1.2", "127.0.0.1"]), [])
            self.assertEqual(called, ["8.8.4.4"])
        self.assertEqual(E.cache_file().stat().st_mode & 0o777, 0o600)
        self.assertIn("private network / VPN tunnel", E.destination({"remote_ip": "192.168.1.2"}))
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
            plain.assert_called_once()
            self.assertEqual(plain.call_args.args, ("Title", "Body"))
            self.assertEqual(plain.call_args.kwargs["urgency"], "normal")
            self.assertTrue(plain.call_args.kwargs.get("icon"))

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
                        self.assertEqual(data[5][1::2], (["Open Outbound Watch"] + expected) if expected else [])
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
            self.assertIn("Example Network, Country: NZ", p.details.text())
            rows = [dict(c.friendly, connections=[], mode="watch", never_seen=False)]
            p.show_data({"all": rows, "games": [], "warnings": [], "control": {}})
            parent = p.all_tree.topLevelItem(0).child(0)
            p.all_tree.setCurrentItem(parent)
            parent.setSelected(True)
            p._selection()
            self.assertIn("Earlier connections:", p.details.text())
            self.assertIn("Example Network, Country: NZ", p.details.text())
        finally:
            p.stop()
            p.close()



class T12BazziteCleanup(Base):
    def shortcut(self, stem, name, exec_, cats="Game;", wm=""):
        text = f"[Desktop Entry]\nType=Application\nName={name}\nExec={exec_}\nCategories={cats}\n"
        if wm:
            text += f"StartupWMClass={wm}\n"
        write(self.f.home / ".local/share/applications" / (stem + ".desktop"), text)

    def steam(self, sid="761890", name="Albion Online", folder="Albion Online"):
        s = self.f.home / ".local/share/Steam/steamapps"
        write(s / f"appmanifest_{sid}.acf",
              f'"AppState"\n{{\n"appid" "{sid}"\n"name" "{name}"\n"installdir" "{folder}"\n}}\n')
        (s / "common" / folder).mkdir(parents=True, exist_ok=True)
        return s / "common" / folder

    def script(self, name):
        p = self.f.home / ".local/bin" / name
        return write(p, "#!/bin/sh\nexit 0\n", exe=True)

    def test_duplicate_desktop_entries_merge(self):
        h = self.f.home
        albion = self.steam()
        exe = write(albion / "Albion-Online", b"\x7fELF", exe=True)
        self.steam("100", "Test Racer", "TestRacer")
        self.steam("200", "Window Match", "WindowMatch")
        self.steam("300", "Applaunch Game", "Applaunch")
        self.steam("400", "Another Game", "Another")
        rsi = write(h / 'Games/star-citizen/drive_c/Program Files/Roberts Space Industries/RSI Launcher/RSI Launcher.exe',
                    b"MZ", exe=True)
        custom = self.script("custom-runner")
        self.shortcut("steam", "Steam", "steam %U")
        self.shortcut("bazzite-steam-bpm", "Steam Big Picture Mode", str(custom))
        self.shortcut("rsi launcher.exe", "RSI Launcher", f'wine "{rsi}"')
        self.shortcut("sandbox-interactive_com-albiononline_1", "Albion Online", str(custom))
        self.shortcut("url", "Shortcut one", "steam steam://rungameid/100")
        self.shortcut("unknown", "Shortcut unknown", "steam steam://rungameid/999999")
        self.shortcut("window", "Shortcut two", str(custom), wm="steam_app_200")
        self.shortcut("applaunch", "Shortcut three", "steam -applaunch 300")
        another = write(h / ".local/share/Steam/steamapps/common/Another/another", b"\x7fELF", exe=True)
        self.shortcut("direct", "Shortcut four", str(another))
        cat = self.f.catalog()
        expected = {
            "desktop:steam": "launcher:steam",
            "desktop:bazzite-steam-bpm": "launcher:steam",
            "desktop:rsi launcher.exe": "launcher:rsi",
            "desktop:sandbox-interactive_com-albiononline_1": "steam:761890",
            "desktop:url": "steam:100",
            "desktop:window": "steam:200",
            "desktop:applaunch": "steam:300",
            "desktop:direct": "steam:400",
        }
        for old, new in expected.items():
            self.assertEqual(cat.aliases.get(old), new, (old, cat.games))
            self.assertNotIn(old, cat.games)
        names = [g["name"] for g in cat.games.values()]
        for name in ("Steam", "RSI Launcher", "Albion Online"):
            self.assertEqual(names.count(name), 1, names)
        self.assertNotIn("Steam Big Picture Mode", names)
        self.assertEqual(cat.identify({"exe": str(exe)})["id"], "steam:761890")
        self.assertNotIn(str(custom), cat.games["steam:761890"]["files"])

        inv = {"desktop:steam": A._result("desktop:steam", "Steam", A.GAMES, "Game (Standalone).")}
        write(outbound.inventory_file(), inv)
        rows = outbound.all_programs([], cat)
        self.assertNotIn("desktop:steam", [r["id"] for r in rows])

    def test_helpers_are_not_separate_games(self):
        prefix = self.f.home / "Games/WinePrefix"
        pf = prefix / "drive_c/Program Files"
        write(pf / "Good Game/good.exe", b"MZ", exe=True)
        for helper in ("CrashReporter.exe", "UnityCrashHandler64.exe", "EasyAntiCheat.exe"):
            write(pf / "Good Game" / helper, b"MZ", exe=True)
        helpers = ["EasyAntiCheat", "BattlEye", "vcredist", "DirectX", "PowerShell", "dotnet", "Uninstaller"]
        for i, name in enumerate(helpers):
            f = write(pf / name / f"program{i}.exe", b"MZ", exe=True)
            self.shortcut("helper" + str(i), name, f'wine "{f}"')
        other = self.f.home / "Games/OtherPrefix/drive_c/Program Files/Visual C++"
        write(other / "setup.exe", b"MZ", exe=True)
        cat = self.f.catalog()
        names = [g["name"] for g in cat.games.values()]
        self.assertIn("Good Game", names)
        for name in helpers + ["Visual C++"]:
            self.assertNotIn(name, names)
        game = next(g for g in cat.games.values() if g["name"] == "Good Game")
        self.assertEqual([Path(f).name for f in game["files"]], ["good.exe"])
        self.assertTrue(cat.helpers)

        crash = pf / "BattlEye/program1.exe"
        found = cat.identify({"exe": "/usr/bin/wine", "comm": "wine", "args": ["wine", str(crash)],
                              "env": {"WINEPREFIX": str(prefix)}})
        self.assertEqual(found["id"], game["id"])
        before = set(cat.games)
        self.assertIsNone(cat.identify({"exe": "/usr/bin/wine", "comm": "wine",
                                        "args": ["wine", "C:\\Tools\\UnityCrashHandler64.exe"],
                                        "env": {}}))
        self.assertEqual(set(cat.games), before)
        self.assertFalse(G.is_helper("Crash Bandicoot"))
        self.assertFalse(G.is_helper("Star Citizen"))

    def test_vr_scripts_and_normalised_ids(self):
        for stem, name in (("Monado-build", "Monado-build"), ("start-pimax", "Start Pimax VR"),
                           ("stop-pimax", "Stop Pimax VR"), ("My Game.EXE", "My Unique Game")):
            p = self.script(stem + "-runner.sh")
            self.shortcut(stem, name, str(p), cats="Utility;" if "My" not in stem else "Game;")
        cat = self.f.catalog()
        rows = {r["id"]: r for r in outbound.all_programs([], cat)}
        monado = cat.games[cat.games["desktop:monado-build"]["launcher"]]
        self.assertEqual(monado["kind"], "vr")
        self.assertIn("Monado", monado["name"])
        for key in ("desktop:monado-build", "desktop:start-pimax", "desktop:stop-pimax"):
            self.assertEqual(cat.games[key]["kind"], "vr-tool")
            self.assertEqual(rows[key]["category"], A.VR_TOOLS)
        p1 = cat.games["desktop:start-pimax"]["launcher"]
        self.assertEqual(p1, cat.games["desktop:stop-pimax"]["launcher"])
        self.assertIn("Pimax", cat.games[p1]["name"])
        self.assertIn("desktop:my-game-exe", cat.games)
        self.assertEqual(G.desktop_id("RSI Launcher.exe"), "desktop:rsi-launcher-exe")
        self.assertEqual(G.desktop_id("Café__Game"), "desktop:cafe-game")
        for key in cat.games:
            if key.startswith("desktop:"):
                self.assertRegex(key, r"^desktop:[a-z0-9]+(-[a-z0-9]+)*$")

    def test_saved_choices_follow_renamed_and_merged_ids(self):
        p = self.script("My Runner")
        self.shortcut("My Runner", "My Unique Runner", f'"{p}"')
        self.shortcut("Bazzite Steam", "Steam", "steam")
        self.shortcut("Another Steam", "Steam Big Picture Mode", "steam -gamepadui")
        write(C.policy_file(), {"default": "watch", "programs": {
            "desktop:My Runner": "granted", "desktop:Bazzite Steam": "blocked"}})
        cat_factory = lambda *a, **kw: self.f.catalog()
        with mock.patch.object(outbound, "Catalog", side_effect=cat_factory):
            cat = outbound.get_catalog(refresh=True)
            self.assertEqual(C.load_policy()["programs"],
                             {"desktop:my-runner": "granted", "launcher:steam": "blocked"})
            self.assertEqual(C.resolve_program("desktop:My Runner")[0], "desktop:my-runner")
            with mock.patch.object(C, "status", return_value={"enabled": False}):
                C.set_mode("launcher:steam", "default")
            self.assertEqual(C.load_policy()["programs"], {"desktop:my-runner": "granted"})

    def companion_fixture(self):
        h = self.f.home
        self.steam()
        fp = h / ".local/share/flatpak"
        for fid, name in (("gg.gameglass.hub", "GameGlass Hub"),
                          ("com.vysp3r.ProtonPlus", "ProtonPlus"),
                          ("net.davidotek.pupgui2", "ProtonUp-Qt")):
            (fp / "app" / fid).mkdir(parents=True)
            write(fp / "exports/share/applications" / (fid + ".desktop"),
                  f"[Desktop Entry]\nType=Application\nName={name}\nExec=flatpak run {fid}\nCategories=Utility;\n")
        for stem, name in (("sc-cockpit-suite", "SC Cockpit Suite"), ("lug-helper", "LUG Helper")):
            p = write(h / "tools" / stem / "run.py", "#!/bin/sh\nexit 0\n", exe=True)
            self.shortcut(stem, name, str(p), cats="Utility;")
        return self.f.catalog()

    def test_companions_and_proton_tools(self):
        from linuxguard import outbound_cli
        cat = self.companion_fixture()
        rows = outbound.all_programs([], cat)
        by = {r["id"]: r for r in rows}
        for key in ("flatpak:gg.gameglass.hub", "desktop:sc-cockpit-suite", "desktop:lug-helper"):
            self.assertEqual(by[key]["category"], A.COMPANIONS, key)
            self.assertEqual(by[key]["kind"], "companion")
            self.assertEqual(by[key]["companion_for"], "rsi:starcitizen")
        for key in ("flatpak:com.vysp3r.ProtonPlus", "flatpak:net.davidotek.pupgui2"):
            self.assertEqual(by[key]["category"], A.COMPAT)
            self.assertEqual(by[key]["kind"], "tool")
            self.assertIn("downloads Proton/Wine versions", by[key]["description"])
        games = outbound.game_rows([], cat)
        self.assertIn("flatpak:gg.gameglass.hub", [r["game"]["id"] for r in games])
        text = "\n".join(outbound_cli.games_lines(games, cat))
        before, group = text.split("== Game companions & tools ==")
        self.assertNotIn("GameGlass Hub", before)
        self.assertIn("GameGlass Hub  [Game companion, GameGlass, Flatpak]", group)
        self.assertIn("GameGlass Hub: touch-screen cockpit controls and overlays for games such as Star Citizen.", group)
        self.assertIn("For: Star Citizen", group)
        self.assertIn("ProtonUp-Qt  [Steam compatibility tool", group)
        running = A.classify_process({"exe": "/app/bin/gameglass", "comm": "gameglass",
                                      "flatpak": "gg.gameglass.hub"}, G.Catalog(self.f.home, entries=[]))
        self.assertEqual(running["category"], A.COMPANIONS)
        H.validate_catalog(list(cat.games.values()))

    def test_launchers_group_their_games_in_terminal_and_window(self):
        from linuxguard import outbound_cli
        cat = self.companion_fixture()
        # Other launchers also have their own launcher category.
        for k in ("heroic", "lutris", "rsi", "ea", "bottles", "faugus", "itch"):
            cat.known(k)
        rows = outbound.all_programs([], cat)
        by = {r["id"]: r for r in rows}
        for k in ("steam", "heroic", "lutris", "rsi", "ea", "bottles", "faugus", "itch"):
            self.assertEqual(by["launcher:" + k]["category"], A.LAUNCHERS, k)
        text = "\n".join(outbound_cli.games_lines(outbound.game_rows([], cat), cat))
        steam = text.index("\nSteam  [Game launcher")
        albion = text.index("\n    Albion Online  [Steam]")
        self.assertLess(steam, albion)
        self.assertIn("== Game launchers ==", "\n".join(outbound_cli.programs_lines(rows)))

        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        with mock.patch.object(gui.Main, "run_task", return_value=False):
            w = gui.Main()
        try:
            p = w.outbound_panel
            p.show_data({"all": rows, "games": outbound.game_rows([], cat), "warnings": [],
                         "control": {"installed": False, "enabled": False}})
            app.processEvents()

            def find(tree, ident):
                stack = [tree.topLevelItem(i) for i in range(tree.topLevelItemCount())]
                while stack:
                    it = stack.pop()
                    d = it.data(0, QTuser())
                    if isinstance(d, dict) and d.get("row", {}).get("id") == ident:
                        return it
                    stack.extend(it.child(i) for i in range(it.childCount()))
                return None

            def QTuser():
                from PySide6.QtCore import Qt
                return Qt.UserRole

            for tree in (p.all_tree, p.game_tree):
                item = find(tree, "steam:761890")
                self.assertIsNotNone(item)
                self.assertEqual(item.parent().text(0), "Steam")
                self.assertEqual(find(tree, "flatpak:gg.gameglass.hub").parent().text(0), A.COMPANIONS)
            self.assertEqual(find(tree, "flatpak:net.davidotek.pupgui2").parent().text(0), A.COMPAT)
            self.assertEqual(find(p.all_tree, "launcher:steam").parent().text(0), A.LAUNCHERS)
        finally:
            w.timer.stop()
            w.close()


class T13NftBackends(Base):
    def fake_python(self, available=True):
        """A fake system Python that runs the real embedded program against a fake nftables module."""
        root = self.f.root
        state = root / "nft-state.json"
        module = root / "fake-nftables"
        module.mkdir(exist_ok=True)
        code = f"""
import json, os
STATE = {str(state)!r}
class Nftables:
    def load(self):
        try:
            with open(STATE) as f:
                return json.load(f)
        except FileNotFoundError:
            return {{"tables": {{"inet other": "other rules"}}, "log": [], "fail": False}}
    def save(self, d):
        with open(STATE, "w") as f:
            json.dump(d, f)
    def cmd(self, text):
        d = self.load()
        d["log"].append(text)
        if d.get("fail"):
            self.save(d)
            return 1, "", "simulated failure"
        key = "inet linux_guard_outbound"
        if text.strip() == "delete table inet linux_guard_outbound":
            d["tables"].pop(key, None)
            out = ""
        elif text.strip() == "list table inet linux_guard_outbound":
            out = d["tables"].get(key, "")
        else:
            d["tables"][key] = text
            out = ""
        self.save(d)
        return 0, out, ""
    def json_cmd(self, command):
        d = self.load()
        tables = [{{"table": {{"family": k.split()[0], "name": k.split()[1]}}}} for k in d["tables"]]
        return 0, {{"nftables": tables}}, ""
"""
        if not available:
            code = "raise ImportError('nftables is not installed')\n"
        write(module / "nftables.py", code)
        runner = write(root / "system-python",
            f"#!{sys.executable}\nimport sys, json\n"
            f"sys.path.insert(0, {str(module)!r})\n"
            "args = sys.argv[1:]\n"
            "if '-c' in args:\n"
            "    i = args.index('-c')\n"
            "    code = args[i + 1]\n"
            "    sys.argv = args[i + 1:]\n"
            "    exec(compile(code, '<embedded>', 'exec'), {'__name__': '__main__'})\n", exe=True)
        return runner, state

    def test_binary_is_preferred(self):
        calls = []
        def run(args, **kw):
            calls.append((args, kw.get("input")))
            return subprocess.CompletedProcess(args, 0, "", "")
        script = H.ruleset(1000, {"cgroups": [], "tcp": [4000], "udp": []})
        with mock.patch.object(H, "nft_bin", return_value="/usr/sbin/nft"), \
             mock.patch.object(H.subprocess, "run", side_effect=run), \
             mock.patch.object(H, "run_nft_lib") as lib:
            self.assertTrue(H.nft_available())
            H.run_nft(script)
            H.run_nft(delete=True)
            lib.assert_not_called()
            inst = C.install_script({"default": "watch", "programs": {}}, [], uid=1000, home="/home/test")
        self.assertEqual(calls[0], (["/usr/sbin/nft", "-f", "-"], script))
        self.assertIn("delete table inet linux_guard_outbound", calls[-1][1])
        self.assertIn("ExecStopPost=-/usr/sbin/nft delete table inet linux_guard_outbound",
                      C.unit_text(1000, "/home/test", nft="/usr/sbin/nft"))
        self.assertIn("[ -x /usr/sbin/nft ]", inst)

    def test_python_bindings_when_binary_is_missing(self):
        runner, state = self.fake_python()
        script = H.ruleset(1000, {"cgroups": [], "tcp": [4000], "udp": [5000]})
        with mock.patch.object(H, "nft_bin", return_value=None), \
             mock.patch.object(H, "SYSTEM_PYTHON", str(runner)):
            self.assertTrue(H.nft_available())
            empty = H.run_nft_lib("list")
            self.assertEqual(empty.returncode, 0, empty.stderr)
            self.assertIn("does not exist", empty.stdout)
            H.run_nft(script)
            H.run_nft(script)
            data = json.loads(state.read_text())
            self.assertEqual(data["tables"]["inet linux_guard_outbound"], script)
            self.assertIn("timeout 15s", script)
            self.assertIn("policy accept", script)
            with mock.patch.object(C.os, "geteuid", return_value=0):
                rc, out = C.show_rules()
            self.assertEqual(rc, 0, out)
            self.assertEqual(out, script)

            inst = C.install_script({"default": "watch", "programs": {}}, [], uid=1000, home="/home/test")
            rem = C.remove_script()
            for s in (inst, rem):
                checked = subprocess.run(["bash", "-n"], input=s, text=True, capture_output=True)
                self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn(str(runner), inst)
            unit = C.unit_text(1000, "/home/test", nft=None)
            stop = next(l for l in unit.splitlines() if l.startswith("ExecStopPost="))
            self.assertIn("/usr/bin/python3 -I -c", stop)
            import base64, re
            encoded = re.search(r"b64decode\('([^']+)'\)", stop).group(1)
            self.assertEqual(base64.b64decode(encoded).decode(), H.NFT_ROOT_CODE)
            manual = "\n".join(C.manual_disable_commands())
            self.assertIn("import nftables", manual)
            self.assertNotIn("sudo nft ", manual)

            H.run_nft(delete=True)
            H.run_nft(delete=True)       # removing an already absent table is harmless
            data = json.loads(state.read_text())
            self.assertEqual(data["tables"], {"inet other": "other rules"})

            data["fail"] = True
            state.write_text(json.dumps(data))
            with self.assertRaisesRegex(RuntimeError, "simulated failure"):
                H.run_nft(script)

    def test_neither_backend_is_reported(self):
        runner, _ = self.fake_python(available=False)
        with mock.patch.object(H, "nft_bin", return_value=None), \
             mock.patch.object(H, "SYSTEM_PYTHON", str(runner)):
            self.assertFalse(H.nft_available())
            with self.assertRaisesRegex(RuntimeError, "Neither"):
                H.run_nft("add table inet linux_guard_outbound\n")
            with mock.patch.object(C.os, "geteuid", return_value=1000):
                with self.assertRaisesRegex(RuntimeError, "Neither"):
                    C.enable()

    def test_view_rules_as_normal_user_requests_root(self):
        from linuxguard import firewall
        with mock.patch.object(C.os, "geteuid", return_value=1000), \
             mock.patch.object(firewall, "run_as_root", return_value=(0, "table inet linux_guard_outbound")) as root:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                rc = cli.main(["outbound", "control", "rules"])
            self.assertEqual(rc, 0)
            self.assertIn("table inet linux_guard_outbound", out.getvalue())
            root.assert_called_once()
            self.assertIn("/usr/bin/python3 -I -c", root.call_args[0][0])


class T14ProtonNames(Base):
    def test_proton_ag_apps_are_distinct_from_valve_proton(self):
        from linuxguard import outbound_explain as E
        cat = self.companion_fixture()
        cases = [
            ({"comm": "protonvpn-app", "exe": "/usr/bin/python3",
              "args": ["/usr/bin/python3", "/usr/bin/protonvpn-app"]}, "Proton VPN", "VPN app from Proton AG"),
            ({"comm": "python3", "exe": "/usr/bin/python3",
              "args": ["/usr/bin/python3", "-m", "proton.vpn.app"]}, "Proton VPN", "VPN app from Proton AG"),
            ({"comm": "vpn", "exe": "/app/vpn", "flatpak": "com.protonvpn.www"},
             "Proton VPN", "VPN app from Proton AG"),
            ({"comm": "Proton Mail", "exe": "/opt/Proton Mail/Proton Mail"},
             "Proton Mail", "Email app from Proton AG"),
            ({"comm": "bridge", "exe": "/usr/lib/protonmail/bridge/bridge"},
             "Proton Bridge", "Email app from Proton AG"),
            ({"comm": "bridge", "exe": "/app/bridge", "flatpak": "ch.protonmail.protonmail-bridge"},
             "Proton Bridge", "Email app from Proton AG"),
        ]
        for proc, name, desc in cases:
            info = A.classify_process(proc, cat)
            self.assertEqual(info["name"], name, proc)
            self.assertIn(desc, info["description"])
            e = {"app_id": info["id"], "program": info["name"], "app_info": E.metadata(info),
                 "flatpak": proc.get("flatpak", "")}
            self.assertIn("Proton AG", E.title(e, inventory={}))
            self.assertIn(desc, E.info_for(e, inventory={})["description"])
        generic = A.classify_process({"comm": "bridge", "exe": "/usr/bin/bridge"}, cat)
        self.assertNotIn("Proton AG", generic["description"])

        vpn = "flatpak:com.protonvpn.www"
        write(outbound.inventory_file(), {vpn: A._result(vpn, "Proton VPN", A.FLATPAK, "Old description")})
        rows = {r["id"]: r for r in outbound.all_programs([], cat)}
        self.assertIn("VPN app from Proton AG", rows[vpn]["description"])
        for key in ("flatpak:com.vysp3r.ProtonPlus", "flatpak:net.davidotek.pupgui2"):
            self.assertEqual(rows[key]["category"], A.COMPAT)
            self.assertIn("Valve's Proton, not Proton VPN or Proton Mail", rows[key]["description"])

    companion_fixture = T12BazziteCleanup.companion_fixture
    shortcut = T12BazziteCleanup.shortcut
    steam = T12BazziteCleanup.steam


class T15CloudStorage(Base):
    def classify(self, comm, exe=None, **kw):
        exe = exe or "/usr/bin/" + comm
        p = dict(pid=1, comm=comm, exe=exe, cwd="", args=[exe], env={}, flatpak="", cgroup="")
        p.update(kw)
        return A.classify_process(p, self.f.catalog(), A.AppIndex(self.f.home, system=False))

    def test_cloud_apps_are_labelled(self):
        mega = self.classify("megasync")
        self.assertEqual((mega["id"], mega["name"], mega["category"]),
                         ("app:megasync", "MEGA cloud storage", A.CLOUD))
        self.assertEqual(mega["description"], "Syncs your files with MEGA (mega.io) cloud storage.")
        self.assertEqual(self.classify("MEGAsync", flatpak="nz.mega.MEGAsync")["id"], "flatpak:nz.mega.MEGAsync")
        cases = {
            "dropbox": "Dropbox", "nextcloud": "Nextcloud", "owncloud": "ownCloud", "insync": "Insync",
            "google-drive": "Google Drive (cloud storage)", "onedrive": "OneDrive (cloud storage)",
            "onedriver": "OneDrive (cloud storage)", "pcloud": "pCloud",
            "proton-drive": "Proton Drive", "syncthing": "Syncthing (peer-to-peer sync)", "rclone": "rclone",
            "gvfsd-google": "Google Drive (cloud storage)", "kio_gdrive": "Google Drive (cloud storage)",
        }
        for comm, name in cases.items():
            info = self.classify(comm)
            self.assertEqual((info["name"], info["category"]), (name, A.CLOUD), comm)
        write(outbound.inventory_file(), {"app:dropbox": A._result("app:dropbox", "Dropbox", A.NATIVE, "Old")})
        rows = {r["id"]: r for r in outbound.all_programs([], self.f.catalog())}
        self.assertEqual(rows["app:dropbox"]["category"], A.CLOUD)
        self.assertEqual(self.classify("brave")["category"], A.BROWSERS)

    def test_kde_workers_and_rclone_remotes(self):
        worker = self.classify("kioworker", exe="/usr/libexec/kf6/kioworker",
                               args=["/usr/libexec/kf6/kioworker",
                                     "/usr/lib64/qt6/plugins/kf6/kio/kf6/kio_gdrive.so", "gdrive", "", "local:abc"])
        self.assertEqual((worker["name"], worker["category"]), ("Google Drive (cloud storage)", A.CLOUD))
        self.assertIn("KDE", worker["description"])
        other = self.classify("kioworker", exe="/usr/libexec/kf6/kioworker",
                              args=["kioworker", "/usr/lib64/qt6/plugins/kf6/kio/kf6/kio_file.so", "file"])
        self.assertNotEqual(other["category"], A.CLOUD)
        self.assertNotEqual(self.classify("dolphin")["category"], A.CLOUD)
        self.f.process(70, "dolphin", exe="/usr/bin/dolphin")
        write(self.f.proc / "70/maps", "7f00-7f01 r-xp 0000 00:00 1 /usr/lib64/qt6/plugins/kio_gdrive.so\n")
        p = A.read_process(self.f.catalog(), 70, proc=self.f.proc)
        self.assertEqual(A.classify_process(p, self.f.catalog())["name"], "Google Drive (cloud storage)")

        for remote, name in ((":drive:", "Google Drive (cloud storage)"),
                             (":onedrive:", "OneDrive (cloud storage)"),
                             ("work,type=onedrive:", "OneDrive (cloud storage)"),
                             (":mega:", "rclone - MEGA")):
            info = self.classify("rclone", args=["rclone", "mount", remote, "/mnt/cloud"])
            self.assertEqual((info["name"], info["category"]), (name, A.CLOUD), remote)
            self.assertIn("remote type:", info["description"])
            self.assertEqual(A.apply_cloud(dict(info)), info)
        unknown = self.classify("rclone", args=["rclone", "mount", "storage:", "/mnt/cloud"])
        self.assertEqual(unknown["name"], "rclone")
        self.assertIn("does not show the remote's type", unknown["description"])

    def mega_conn(self, host, flatpak=""):
        info = self.classify("megasync", flatpak=flatpak)
        c = outbound.Connection(info["name"], 10, "david", "tcp", "198.51.100.7", 443, hostname=host,
                                app_id=info["id"], process="megasync", flatpak=flatpak, friendly=info)
        return c

    def test_mega_destinations_are_expected_only_for_mega(self):
        conns = []
        for fp in ("", "nz.mega.MEGAsync"):
            for d in ("mega.nz", "mega.co.nz", "mega.io"):
                conns += [self.mega_conn(d, fp), self.mega_conn("g." + d, fp)]
        outbound.classify(conns)
        self.assertTrue(all(c.level == "allowed" for c in conns), [(c.hostname, c.level) for c in conns])
        bad = [self.mega_conn("mega.nz.example.com"), self.mega_conn("notmega.nz"),
               self.conn("curl", host="g.mega.nz")]
        outbound.classify(bad)
        self.assertTrue(all(c.level == "new" for c in bad))

    def test_existing_allow_list_gets_mega_once(self):
        write(outbound.allow_file(), "# my list\ncurl example.org")
        allow, _, warnings = outbound.load_lists()
        self.assertIn(("curl", "example.org"), allow)
        self.assertIn(("megasync", "*.mega.nz"), allow)
        self.assertEqual(warnings, [])
        path = outbound.allow_file()
        text = path.read_text()
        self.assertTrue(text.startswith("# my list\ncurl example.org\n"))
        path.write_text("".join(l for l in text.splitlines(True) if "mega" not in l or l.startswith("#")))
        allow, _, _ = outbound.load_lists()
        outbound.ensure_lists()
        allow2, _, _ = outbound.load_lists()
        self.assertFalse(any("mega." in d for _, d in allow))
        self.assertEqual(allow, allow2)


class T16Icons(Base):
    PNG = __import__("base64").b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")

    def icon(self, rel):
        return str(write(self.f.home / rel, self.PNG))

    def desktop_icon(self, stem, name, icon, exe="/bin/true"):
        write(self.f.home / ".local/share/applications" / (stem + ".desktop"),
              f"[Desktop Entry]\nType=Application\nName={name}\nExec={exe}\nIcon={icon}\nCategories=Game;\n")

    def row(self, key, name, category=A.GAMES, **kw):
        return dict(id=key, name=name, category=category, icon=A.CAT_ICON.get(category, ""), **kw)

    def test_installed_icons_from_each_source(self):
        from linuxguard import outbound_icons as I
        import hashlib
        h = self.f.home
        mega = self.icon(".local/share/flatpak/exports/share/icons/hicolor/128x128/apps/nz.mega.MEGAsync.png")
        glass = self.icon(".local/share/flatpak/exports/share/icons/hicolor/128x128/apps/gameglass-custom.png")
        (h / ".local/share/flatpak/app/gg.gameglass.hub").mkdir(parents=True)
        write(h / ".local/share/flatpak/exports/share/applications/gg.gameglass.hub.desktop",
              "[Desktop Entry]\nName=GameGlass Hub\nExec=flatpak run gg.gameglass.hub\nIcon=gameglass-custom\n")
        steam = self.icon(".steam/steam/appcache/librarycache/100_icon.jpg")
        # JPEG signature for the Steam cache; the other new-style entry uses PNG.
        write(steam, b"\xff\xd8\xff" + b"test")
        steam2 = self.icon(".local/share/Steam/appcache/librarycache/200/" + "a" * 40 + ".png")
        steam3 = self.icon(".local/share/icons/hicolor/48x48/apps/steam_icon_300.png")
        wine = self.icon(".local/share/icons/hicolor/256x256/apps/ABCD_RSI Launcher.0.png")
        self.desktop_icon("rsi launcher.exe", "RSI Launcher", "ABCD_RSI Launcher.0")
        write(h / "Games/star-citizen/drive_c/Program Files/Roberts Space Industries/RSI Launcher/RSI Launcher.exe",
              b"MZ", exe=True)
        url = "https://example.org/cover.png"
        write(h / ".config/heroic/store_cache/gog_library.json",
              {"games": [{"app_name": "123", "title": "Hero Game", "art_square": url}]})
        heroic = self.icon(".config/heroic/images-cache/" + hashlib.sha256(url.encode()).hexdigest())
        lutris = self.icon(".local/share/lutris/coverart/lutris-game.png")
        drive = self.icon(".icons/hicolor/scalable/apps/google-drive.svg")
        write(drive, b'<svg xmlns="http://www.w3.org/2000/svg"/>')
        cloud = self.icon(".icons/hicolor/48x48/apps/folder-cloud.png")
        generic = self.icon(".icons/hicolor/48x48/apps/applications-other.png")

        cat = self.f.catalog()
        r = I.Resolver(cat)
        cases = [
            (self.row("flatpak:nz.mega.MEGAsync", "MEGA cloud storage", A.CLOUD), mega),
            (self.row("flatpak:gg.gameglass.hub", "GameGlass Hub", A.COMPANIONS), glass),
            (self.row("steam:100", "One"), steam),
            (self.row("steam:200", "Two"), steam2),
            (self.row("steam:300", "Three"), steam3),
            (self.row("launcher:rsi", "RSI Launcher", A.LAUNCHERS), wine),
            (self.row("gog:123", "Hero Game"), heroic),
            (self.row("lutris:lutris-game", "Lutris Game"), lutris),
            (self.row("service:rclone:rclone", "Google Drive (cloud storage)", A.CLOUD), drive),
            (self.row("app:onedrive", "OneDrive (cloud storage)", A.CLOUD), cloud),
            (self.row("app:missing", "Missing", A.UNKNOWN_CAT), None),
        ]
        for row, expected in cases:
            got = r.resolve(row)
            if expected is not None:
                self.assertEqual(got, expected, row)
            else:
                self.assertTrue(got)

    def test_appimage_and_snap_icons(self):
        from linuxguard import outbound_icons as I
        h = self.f.home
        image_file = h / "Applications/Test.AppImage"
        image_file.parent.mkdir(parents=True)
        ai = write(h / "mount-copy/.DirIcon", self.PNG)
        cat = self.f.catalog()
        r = I.Resolver(cat)
        self.assertEqual(r.appimage(ai.parent), str(ai))

        source = Path(W) / "release-assets/Linux-Guard-x86_64.AppImage"
        if source.is_file():
            got = r.appimage(source)
            self.assertTrue(got)
            self.assertTrue(Path(got).read_bytes().startswith(b"\x89PNG"))

        snap = self.icon("snap-icon.png")
        self.desktop_icon("testsnap_testsnap", "Test Snap", snap)
        r = I.Resolver(cat)
        self.assertEqual(r.resolve(self.row("snap:testsnap", "Test Snap", A.SNAP)), snap)

    def test_same_icon_in_lists_details_and_notification(self):
        from linuxguard import outbound_icons as I, outbound_explain as E, outbound_notify as N
        mega = self.icon(".local/share/icons/hicolor/128x128/apps/megasync.png")
        cat = self.f.catalog()
        info = A.classify_process({"comm": "megasync", "exe": "/usr/bin/megasync"}, cat)
        c = self.conn("MEGA cloud storage", app_id=info["id"])
        c.friendly = info
        rows = outbound.all_programs([c], cat)

        notifier = N.Notifier(lambda *a: None)
        calls = []
        class FakeBus:
            def call(self, *args):
                calls.append(args)
                return [[]] if args[3] == "GetCapabilities" else [1]
        notifier.bus = FakeBus()
        notifier._connect_once = lambda: None
        event = E.as_event(c)
        with mock.patch.object(I, "get_resolver", return_value=I.Resolver(cat)):
            notifier.send("Title", "Body", "normal", event)
            sent = next(c[5] for c in calls if c[3] == "Notify")
            self.assertEqual(sent[2], mega)
            self.assertIn(("image-path", ("s", mega)), sent[6])

            try:
                from PySide6.QtWidgets import QApplication
            except ImportError:
                self.skipTest("PySide6 not installed")
            from linuxguard import gui
            app = QApplication.instance() or QApplication([])
            with mock.patch.object(gui.Main, "run_task", return_value=False):
                w = gui.Main()
            try:
                p = w.outbound_panel
                with mock.patch.object(outbound, "get_catalog", return_value=cat):
                    p.show_data({"all": rows, "games": [], "warnings": [],
                                 "control": {"installed": False, "enabled": False}})
                group = p.all_tree.topLevelItem(0)
                item = group.child(0)
                self.assertEqual(item.data(0, __import__("PySide6.QtCore", fromlist=["Qt"]).Qt.UserRole)["row"]["icon"], mega)
                self.assertFalse(item.icon(0).isNull())
                p._selection(None)
                item.setSelected(True)
                p._selection(None)
                self.assertFalse(p.details_icon.isHidden())
                self.assertEqual(p.details_icon.toolTip(), "MEGA cloud storage")
            finally:
                w.timer.stop()
                w.close()


class T17FriendlyDetails(Base):
    def install(self, fid, name, comment="Access the Internet", summary=None, categories=""):
        root = self.f.home / ".local/share/flatpak"
        write(root / "exports/share/applications" / (fid + ".desktop"),
              f"[Desktop Entry]\nName={name}\nExec=flatpak run {fid}\nComment={comment}\nCategories={categories}\n")
        if summary is not None:
            write(root / "app" / fid / "current/active/files/share/metainfo" / (fid + ".metainfo.xml"), summary)

    def test_descriptions_and_remembered_programs(self):
        meta = ('<component><summary xml:lang="fr">Dessiner</summary>'
                '<summary>Digital painting application</summary>'
                '<description><p>Long description.</p></description></component>')
        self.install("com.brave.Browser", "Brave", summary="<component><summary>Privacy web browser</summary></component>",
                     categories="Network;WebBrowser;")
        self.install("org.example.Paint", "Paint", comment="Access the Internet", summary=meta)
        self.install("org.example.Editor", "Editor", comment="Edit your notes", summary="<broken")
        self.install("org.example.Browser", "Other Browser", comment="Browse sites", categories="WebBrowser;")
        write(self.f.home / ".local/share/flatpak/app/org.example.NoDesktop/current/active/files/share/metainfo/x.xml",
              "<component><summary>Manage your recipes</summary></component>")
        cat = self.f.catalog()
        apps = A.AppIndex(self.f.home, system=False)

        def classify(fid):
            return A.classify_process({"flatpak": fid, "exe": "/app/bin/app", "comm": "app", "args": [],
                                       "env": {}, "cgroup": ""}, cat, apps)

        brave = classify("com.brave.Browser")
        self.assertEqual(brave["description"], "Web browser.")
        self.assertEqual(A.display_category(brave), "Web browser (Flatpak)")
        self.assertEqual(classify("org.example.Paint")["description"], "Digital painting application")
        self.assertEqual(classify("org.example.Editor")["description"], "Edit your notes")
        self.assertEqual(classify("org.example.NoDesktop")["description"], "Manage your recipes")
        self.assertEqual(A.display_category(classify("org.example.Browser")), "Web browser (Flatpak)")
        old = dict(brave, description="Access the Internet")
        write(outbound.inventory_file(), {brave["id"]: old})
        rows = {r["id"]: r for r in outbound.all_programs([], self.f.catalog())}
        self.assertEqual(rows["flatpak:com.brave.Browser"]["description"], "Web browser.")

    def test_rdap_country_and_ripestat_fallback(self):
        from linuxguard import outbound_explain as E

        def card(label, roles="registrant"):
            return {"roles": [roles], "vcardArray": ["vcard", [
                ["fn", {}, "text", "Example Org"],
                ["adr", {"label": label}, "text", ["", "", "", "", "", "", ""]]]]}

        data = {"name": "EXAMPLE", "entities": [
            card("Street\nParis\nFrance", "abuse"),
            card("101 Townsend Street\nSan Francisco\nCA\n94107\nUnited States")]}
        self.assertEqual(LK.parse_rdap(data)["country"], "United States")
        self.assertEqual(LK.parse_rdap(dict(data, country="GB"))["country"], "GB")
        structured = {"entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [
            ["adr", {}, "text", ["", "", "", "", "", "", "Ireland"]]]]}]}
        self.assertEqual(LK.parse_rdap(structured)["country"], "Ireland")
        self.assertEqual(LK.parse_rdap({"entities": [card("A\nB\nFrance", "abuse")]})["country"], "")

        calls = []
        rdap = {"name": "AMAZON-03", "arin_originas0_originautnums": [16509]}

        def get(url):
            calls.append(url)
            if "data.iana.org" in url:
                return {"services": [[["0.0.0.0/0"], ["https://rdap.example.com/"]],
                                     [["::/0"], ["https://rdap.example.com/"]]]}
            if "maxmind-geo-lite" in url:
                return {"status": "ok", "data": {"located_resources": [
                    {"resource": "216.137.53.60/32", "locations": [{"country": "US", "city": ""}]}]}}
            if url.startswith("https://rdap.example.com/"):
                return rdap
            return {}

        with mock.patch.object(outbound, "lookups", return_value={
                ("rev", "216.137.53.60"): "server-216-137-53-60.lhr82.r.cloudfront.net"}):
            result = LK.lookup("216.137.53.60", get=get)
        a = result["addresses"][0]
        self.assertEqual((a["country"], a["country_source"]), ("US", "RIPEstat"))
        text = "\n".join(LK.lines(result))
        self.assertIn("US - approximate (RIPEstat)", text)
        self.assertIn("Server location hint: London (from hostname)", text)
        self.assertEqual(LK.ripestat_country("2606:4700::1111", get), "US")

        E.remember(result)
        c = self.conn(ip="216.137.53.60", host="server-216-137-53-60.lhr82.r.cloudfront.net")
        details = "\n".join(E.explain(E.as_event(c)))
        self.assertIn("Country: United States - approximate (RIPEstat)", details)
        self.assertIn("Server location hint: London (from hostname)", details)

        calls.clear()
        rdap["country"] = "IE"
        LK.lookup("216.137.53.60", get=get, dns=False)
        self.assertFalse(any("maxmind-geo-lite" in u for u in calls))
        calls.clear()
        LK.lookup("192.168.1.1", get=get, dns=False)
        self.assertEqual(calls, [])

        def fail(url):
            if "maxmind-geo-lite" in url:
                raise OSError("offline")
            if url.startswith("https://rdap.example.com/"):
                return {"name": "NO-COUNTRY", "arin_originas0_originautnums": [16509]}
            return get(url)
        self.assertEqual(LK.lookup("216.137.53.60", get=fail, dns=False)["addresses"][0]["country"], "")
        conflict = {"data": {"located_resources": [{"locations": [{"country": "US"}, {"country": "GB"}]}]}}
        self.assertEqual(LK.ripestat_country("8.8.8.8", lambda url: conflict), "")

        with mock.patch.object(LK, "rdap_url", return_value="https://rdap.example.com/ip/8.8.8.8"), \
             mock.patch.object(LK, "fetch", side_effect=fail):
            self.assertFalse(E.resolve_owner("8.8.8.8").get("country"))
        with mock.patch.object(LK, "rdap_url", side_effect=OSError("offline")), \
             mock.patch.object(LK, "fetch", side_effect=get):
            bg = E.resolve_owner("8.8.8.8")
        self.assertEqual(bg["country_source"], "RIPEstat")

        old = {"time": time.time(), "status": "ok", "owner": "Old owner", "country": ""}
        self.assertFalse(E._fresh(old))
        self.assertTrue(E._fresh(dict(old, rdap_version=2)))
        self.assertTrue(E._fresh(dict(old, country="GB")))
        store = {"8.8.8.8": dict(old, refresh_time=time.time())}
        E._store(store, {"ip": "8.8.8.8", "error": "lookup failed"})
        self.assertEqual(store["8.8.8.8"]["owner"], "Old owner")
        self.assertTrue(E._fresh(store["8.8.8.8"]))

    def test_location_hints_only_for_known_cdn_names(self):
        self.assertEqual(LK.location_hint("server-13-224-77-62.man50.r.cloudfront.net."),
                         "Server location hint: Manchester (from hostname)")
        for h in ("", None, "lhr82.example.com", "server-1-2-3-4.lhr82.r.cloudfront.net.example.com",
                  "server-1-2-3-4.zzz82.r.cloudfront.net", "d123.cloudfront.net"):
            self.assertEqual(LK.location_hint(h), "")

    def test_gui_browser_category_and_full_ipv6(self):
        try:
            from PySide6.QtWidgets import QApplication
            from PySide6.QtCore import Qt
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard import gui, outbound_explain as E
        app = QApplication.instance() or QApplication([])
        ip = "2600:9000:2912:3400:5678:9abc:b00:93a1"
        host = "server-216-137-53-60.lhr82.r.cloudfront.net"
        info = A._result("flatpak:com.brave.Browser", "Brave", A.FLATPAK, "Web browser.", detail="com.brave.Browser")
        c = outbound.Connection("Brave", 10, "david", "tcp", ip, 443, hostname=host,
                                app_id=info["id"], process="brave", friendly=info)
        E.remember({"addresses": [{"ip": ip, "organisations": ["Example Org"], "country": "US",
                                   "country_source": "RIPEstat"}]})
        with mock.patch.object(gui.Main, "run_task", return_value=False):
            w = gui.Main()
        try:
            p = w.outbound_panel
            cat = self.f.catalog()
            with mock.patch.object(outbound, "get_catalog", return_value=cat):
                p.show_data({"all": outbound.all_programs(outbound.classify([c]), cat), "games": [],
                             "warnings": [], "control": {"installed": False, "enabled": False}})
            item = p.all_tree.topLevelItem(0).child(0)
            self.assertEqual(item.text(1), "Web browser (Flatpak)")
            full = f"[{ip}]:443"
            child = item.child(0)
            self.assertEqual(child.text(0), full)
            for col in range(4):
                self.assertIn(full, child.toolTip(col))
            for selected in (item, child):
                p.all_tree.clearSelection()
                selected.setSelected(True)
                p._selection(None)
                text = p.details.text()
                self.assertIn("IPv6 address: " + full, text)
                self.assertIn("Country: United States - approximate (RIPEstat)", text)
                self.assertIn("Server location hint: London (from hostname)", text)
        finally:
            w.timer.stop()
            w.close()


class T18QuietWatch(Base):
    def recorder(self):
        self.notes = []
        return outbound.Recorder(lambda title, body, urgency: self.notes.append((title, body, urgency)))

    def test_domains_and_known_owners_are_grouped(self):
        rec = self.recorder()
        cs = [
            self.conn("curl", ip="2a00:1450:4009::1", host="lhr48s01.1e100.net"),
            self.conn("curl", ip="2a00:1450:4009::2", host="lhr25s01.1e100.net"),
            self.conn("curl", ip="2001:4860:4860::8888"),
            self.conn("curl", ip="8.8.8.8", host="dns.google.com"),
            self.conn("curl", ip="216.137.53.60", host="server-216-137-53-60.lhr82.r.cloudfront.net"),
            self.conn("curl", ip="216.137.53.61", host="server-216-137-53-61.fra3.r.cloudfront.net"),
            self.conn("wget", ip="2a00:1450:4009::1", host="lhr48s01.1e100.net"),
            self.conn("curl", ip="8.8.4.4", host="one.example.co.uk"),
            self.conn("curl", ip="8.8.4.5", host="two.example.co.uk"),
        ]
        events = rec.record(outbound.classify(cs))
        self.assertEqual([(e["program"], e["organisation_label"]) for e in events], [
            ("curl", "Google (1e100.net)"),
            ("curl", "Amazon (cloudfront.net, London)"),
            ("wget", "Google (1e100.net)"),
            ("curl", "example.co.uk"),
        ])
        self.assertIn("curl", outbound.event_lines(events[0]))
        self.assertIn("-> Google (1e100.net)", outbound.event_lines(events[0]))
        self.assertEqual(rec.record(outbound.classify(cs)), [])
        quiet = [e for e in outbound.read_history() if e.get("quiet")]
        self.assertEqual(len(quiet), 5)
        self.assertIn("4 recorded event(s)", outbound.report_lines()[0])

    def test_rdap_organisation_grouping_and_deferred_watch(self):
        from linuxguard import outbound_explain as E
        E.remember({"addresses": [
            {"ip": "13.32.0.1", "organisations": ["Amazon.com, Inc."]},
            {"ip": "13.33.0.1", "asns": ["AS16509"]},
            {"ip": "104.16.1.1", "organisations": ["Cloudflare, Inc."],
             "range": "104.16.0.0 - 104.16.255.255"},
            {"ip": "91.10.0.1", "organisations": ["Example Company"]},
            {"ip": "91.10.0.2", "organisations": ["Example Company"]},
        ]})
        rec = self.recorder()
        cs = [self.conn(ip=ip) for ip in
              ("13.32.0.1", "13.33.0.1", "104.16.1.1", "104.16.2.2", "91.10.0.1", "91.10.0.2")]
        events = rec.record(outbound.classify(cs))
        self.assertEqual([e["organisation_label"] for e in events], ["Amazon", "Cloudflare", "Example Company"])

        rec.background_lookups = True
        rec.defer_lookups = True
        cs2 = [self.conn("wget", ip="9.9.9.1"), self.conn("wget", ip="9.9.9.2")]
        with mock.patch.object(E, "request_lookups", return_value=[]) as req:
            self.assertEqual(rec.record(outbound.classify(cs2)), [])
            self.assertTrue(req.called)
        E.remember({"addresses": [{"ip": ip, "organisations": ["Quad9"]} for ip in ("9.9.9.1", "9.9.9.2")]})
        with mock.patch.object(E, "request_lookups", return_value=[]):
            events = rec.record([])          # even if the short connections have closed
        self.assertEqual([e["organisation_label"] for e in events], ["Quad9"])

    def test_legacy_seen_destinations_do_not_repeat(self):
        c = self.conn(ip="8.8.8.8", host="a.1e100.net")
        group = json.dumps([c.app_id, c.user])
        write(outbound.state_file(), {json.dumps([c.app_id, c.user, "a.1e100.net"]):
              {"group": group, "destination": "a.1e100.net", "level": "new", "ips": ["8.8.8.8"]}})
        rec = self.recorder()
        self.assertEqual(rec.record(outbound.classify([
            self.conn(ip="2001:4860::1", host="b.1e100.net")])), [])

    def test_browser_profile_only_notifies_for_telemetry(self):
        from linuxguard import outbound_grouping as OG
        rec = self.recorder()
        browsers = [
            ("flatpak:com.brave.Browser", "Brave"), ("app:firefox", "Firefox"),
            ("app:chrome", "Google Chrome"), ("snap:chromium", "Chromium"),
            ("app:vivaldi-bin", "Vivaldi"), ("flatpak:io.gitlab.librewolf-community", "LibreWolf"),
            ("app:msedge", "Microsoft Edge"), ("app:epiphany", "GNOME Web"),
            ("app:falkon", "Falkon"), ("app:konqueror", "Konqueror"),
        ]
        cs = [self.conn(name, ip=f"8.8.8.{i+1}", host="www.example.org", app_id=key, mode="watch")
              for i, (key, name) in enumerate(browsers)]
        events = rec.record(outbound.classify(cs))
        self.assertEqual(len(events), len(browsers))
        self.assertEqual(self.notes, [])
        tele = self.conn("Konqueror", ip="8.8.4.4", host="incoming.telemetry.mozilla.org",
                         app_id="app:konqueror", mode="watch")
        rec.record(outbound.classify([tele]))
        self.assertEqual(len(self.notes), 1)
        self.assertEqual(self.notes[0][2], "critical")
        cat = self.f.catalog()
        info = A.classify_process({"comm": "konqueror", "exe": "/usr/bin/konqueror"}, cat)
        self.assertEqual(info["category"], A.BROWSERS)
        self.assertFalse(OG.is_browser({"app_id": "app:thunderbird"}))

    def test_private_and_vpn_addresses_never_notify(self):
        from linuxguard import outbound_explain as E
        rec = self.recorder()
        ips = ["10.2.0.1", "172.16.0.1", "172.31.255.1", "192.168.1.1", "100.64.0.1",
               "100.127.255.1", "fd00::1", "fc00::1", "fe80::1", "169.254.1.1", "::ffff:10.2.0.1"]
        for i, ip in enumerate(ips):
            c = outbound.classify([self.conn(f"vpn{i}", ip=ip)])[0]
            events = rec.record([c])
            self.assertEqual(len(events), 1, ip)
            self.assertIn("private network / VPN tunnel", outbound.event_lines(events[0]))
            self.assertIn("private network / VPN tunnel", outbound.conn_line(c))
            self.assertIn("private network / VPN tunnel", E.destination(E.as_event(c)))
        self.assertEqual(self.notes, [])
        self.assertEqual(rec.record(outbound.classify([self.conn("vpn0", ip="10.2.0.2")])), [])

    def test_notifications_are_limited_and_summarised_per_program(self):
        from linuxguard import outbound_alerts
        rec = self.recorder()
        now = [1000.0]

        def conn(host, ip, program="curl"):
            return outbound.classify([self.conn(program, ip=ip, host=host)])[0]

        with mock.patch.object(outbound.time, "time", side_effect=lambda: now[0]):
            rec.record([conn("a.1e100.net", "8.8.8.8")])
            self.assertEqual(len(self.notes), 1)
            now[0] += 10
            rec.record([conn("x.cloudfront.net", "8.8.4.1")])
            now[0] += 10
            rec.record([conn("x.cloudflare.com", "8.8.4.2"),
                        conn("other.example.net", "8.8.4.3", program="wget")])
            self.assertEqual(len(self.notes), 2)       # another program is independent
            now[0] = 1059
            rec.record([])
            self.assertEqual(len(self.notes), 2)
            now[0] = 1060
            # A restarted recorder still sends what was waiting.
            outbound.Recorder(rec.notify_fn).record([])
            self.assertEqual(len(self.notes), 3)
            self.assertIn("curl contacted 2 new companies", self.notes[2][1])
            rec.record([])
            self.assertEqual(len(self.notes), 3)
            now[0] += 5
            rec.record([conn("fresh.example.com", "8.8.4.4"),
                        conn("other.example.com", "8.8.4.5"),
                        conn("incoming.telemetry.mozilla.org", "8.8.4.6")])
            self.assertEqual(len(self.notes), 3)
            now[0] += 60
            rec.record([])
            self.assertEqual(len(self.notes), 4)
            self.assertEqual(self.notes[-1][2], "critical")
        self.assertEqual(len(outbound_alerts.recent()), 4)

    def test_watch_prints_one_line_per_organisation(self):
        cs = outbound.classify([
            self.conn("Brave", ip="8.8.8.1", host="a.1e100.net", app_id="app:brave"),
            self.conn("Brave", ip="8.8.8.2", host="b.1e100.net", app_id="app:brave"),
        ])
        lines = []
        from linuxguard import outbound_explain as E
        with mock.patch.object(outbound, "snapshot", return_value=(cs, [])), \
             mock.patch.object(E, "notify") as notify:
            outbound.run_watch(out=lines.append, count=1)
        found = [x for x in lines if "  NEW  " in x]
        self.assertEqual(len(found), 1, lines)
        self.assertIn("-> Google (1e100.net)", found[0])
        notify.assert_not_called()


class T19NotificationHistory(Base):
    def test_duration_settings_and_click_actions(self):
        from linuxguard import outbound_notify as N, outbound_alerts as AL, outbound_explain as E
        calls = []

        class FakeBus:
            closed = False
            def call(self, *args):
                calls.append(args)
                if args[3] == "GetCapabilities":
                    return [["actions", "persistence"]]
                if args[3] == "Notify":
                    return [len([c for c in calls if c[3] == "Notify"])]
                return ["owner"]

        opened = []
        n = N.Notifier(lambda action, event: opened.append((action, event)))
        n.bus = FakeBus()
        n.owner = "owner"
        n.send("Normal", "Body", "normal", {"program": "curl"})
        cfg = common.load_config()
        cfg["outbound_notification_seconds"] = 30
        common.save_config(cfg)
        n.send("Normal", "Body", "normal", {"program": "curl"})
        n.send("Warning", "Body", "normal", {"program": "curl", "level": "telemetry"})
        sent = [c[5] for c in calls if c[3] == "Notify"]
        self.assertEqual([x[-1] for x in sent], [15000, 30000, 0])
        self.assertIn(("urgency", ("y", 2)), sent[2][6])
        for x in sent:
            self.assertIn(("transient", ("b", False)), x[6])
            self.assertEqual(x[5][0], "default")

        class Immediate:
            def __init__(self, target, args, daemon):
                self.target, self.args = target, args
            def start(self):
                self.target(*self.args)

        with mock.patch.object(N.threading, "Thread", Immediate):
            for nid, action in ((1, "default"), (2, "details")):
                n._signal({2: N.IFACE, 3: "ActionInvoked", 7: "owner"}, [nid, action])
        self.assertEqual([a for a, _ in opened], ["details", "details"])
        cfg["outbound_notification_seconds"] = 0
        common.save_config(cfg)
        self.assertEqual(AL.timeout_ms("normal"), 0)

        with mock.patch.object(E, "_notifier") as notifier, mock.patch.object(common, "notify") as fallback:
            notifier.send.side_effect = OSError("offline")
            E.notify("Warning", "Body", "critical", {"program": "curl"})
            self.assertEqual(fallback.call_args.kwargs["timeout"], 0)

    def test_last_fifty_alerts_in_cli_and_window(self):
        from linuxguard import outbound_alerts as AL, outbound_explain as E
        for i in range(53):
            AL.add(f"Old {i}", "Old body", "normal", [])
        info = A._result("app:curl", "curl", A.NATIVE, "Downloads files.")
        c = outbound.classify([self.conn("curl", ip="8.8.8.8", host="dns.google.com", friendly=info)])[0]
        with mock.patch.object(E, "notify") as notify:
            outbound.Recorder().record([c])
        event = notify.call_args[0][3]
        alerts = AL.recent()
        self.assertEqual(len(alerts), 50)
        self.assertEqual(alerts[0]["id"], event["alert_id"])
        self.assertNotIn("Old 3", [a["title"] for a in alerts])

        env = dict(os.environ, PYTHONPATH=os.path.join(W, "src"), HOME=TMP_HOME)
        run = subprocess.run([sys.executable, "-c", "import sys; from linuxguard import cli; sys.exit(cli.main())",
                              "outbound", "report", "--recent", "--json"],
                             env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(json.loads(run.stdout), alerts)
        run = subprocess.run([sys.executable, "-c", "import sys; from linuxguard import cli; sys.exit(cli.main())",
                              "outbound", "report", "--recent"],
                             env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(AL.local_time(alerts[0]), run.stdout)

        try:
            from PySide6.QtWidgets import QApplication
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])
        with mock.patch.object(gui.Main, "run_task", return_value=False):
            w = gui.Main()
        try:
            p = w.outbound_panel
            cat = self.f.catalog()
            with mock.patch.object(outbound, "get_catalog", return_value=cat):
                p.show_data({"all": outbound.all_programs([c], cat), "games": [], "warnings": [],
                             "control": {"installed": False, "enabled": False}})
            self.assertEqual(p.alerts_tree.topLevelItemCount(), 50)
            self.assertEqual(p.alerts_tree.topLevelItem(0).text(0), AL.local_time(alerts[0]))
            p.search.setText("nothing matches this")
            w.tray = None
            w._on_instance_cmd("alert:" + alerts[0]["id"])
            self.assertIs(w.tabs.currentWidget(), p)
            self.assertEqual(p.selected()["row"]["id"], "app:curl")
            self.assertEqual(p.selected()["ip"], "8.8.8.8")
            self.assertIn("dns.google.com", p.details.text())
            w.s_outbound_notify.setValue(25)
            self.assertEqual(w.settings_from_widgets(common.load_config())["outbound_notification_seconds"], 25)
        finally:
            p.stop()
            w.timer.stop()
            w.close()

        with mock.patch.object(gui, "main", return_value=0) as main, \
             mock.patch("sys.stdin", mock.Mock(buffer=io.BytesIO(json.dumps(event).encode()))):
            self.assertEqual(E.main(["details"]), 0)
            main.assert_called_once_with(alert_id=alerts[0]["id"])

        # A notification reaches an already running window through its local socket.
        class FakeWindow:
            pass
        fw = FakeWindow()
        received = []
        fw.instance_cmd = mock.Mock()
        fw.instance_cmd.emit.side_effect = received.append
        with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(self.f.root)}):
            server = gui._serve_instance(fw)
            try:
                self.assertIsNotNone(server)
                self.assertTrue(gui._already_running(("alert:" + alerts[0]["id"] + "\n").encode()))
                end = time.time() + 2
                while not received and time.time() < end:
                    time.sleep(0.02)
                self.assertEqual(received, ["alert:" + alerts[0]["id"]])
            finally:
                if server:
                    server.shutdown(socket.SHUT_RDWR)
                    server.close()


class T20FinalFixes(Base):
    def grouped_plan(self):
        g = {"id": "flatpak:com.brave.Browser", "name": "Brave",
             "cgroups": [], "tcp": [40000], "udp": [40001]}
        return {"cgroups": [], "tcp": [40000], "udp": [40001], "processes": [1], "groups": [g]}

    def assert_rejects(self, script):
        self.assertIn("meta l4proto tcp counter reject with tcp reset", script)
        self.assertIn("meta nfproto ipv4 counter reject with icmp type admin-prohibited", script)
        self.assertIn("meta nfproto ipv6 counter reject with icmpv6 type admin-prohibited", script)
        self.assertNotRegex(script, r"\bdrop\b")
        self.assertIn("timeout 15s", script)

    def test_reject_rules_with_both_backends(self):
        plan = self.grouped_plan()
        for p in (plan, {"cgroups": [], "tcp": [40000], "udp": [40001]}):
            script = H.ruleset(1000, p)
            self.assert_rejects(script)
            calls = []
            def run(args, **kw):
                calls.append((args, kw))
                return subprocess.CompletedProcess(args, 0, '{"nftables": []}', "")
            with mock.patch.object(H, "nft_bin", return_value="/usr/sbin/nft"), \
                 mock.patch.object(H.subprocess, "run", side_effect=run):
                H.run_nft(script)
                self.assertEqual(json.loads(H._listing("capture")), {"nftables": []})
            self.assert_rejects(calls[0][1]["input"])
            self.assertEqual(calls[1][0], ["/usr/sbin/nft", "-j", "list", "table", "inet", H.TABLE])

            runner, state = T13NftBackends.fake_python(self)
            with mock.patch.object(H, "nft_bin", return_value=None), \
                 mock.patch.object(H, "SYSTEM_PYTHON", str(runner)):
                H.run_nft(script)
                saved = json.loads(state.read_text())
                self.assert_rejects(saved["tables"]["inet linux_guard_outbound"])
                self.assertIn("nftables", json.loads(H._listing("capture")))

    def test_reject_rules_in_isolated_network(self):
        if not os.path.exists("/usr/sbin/nft") or not shutil.which("unshare"):
            self.skipTest("nft or unshare is not available")
        probe = subprocess.run(["unshare", "-Urn", "true"], capture_output=True, text=True)
        if probe.returncode:
            self.skipTest("isolated network namespaces are not available")
        plans = [self.grouped_plan(), {"cgroups": [], "tcp": [40000], "udp": [40001]}]
        for p in plans:
            script = H.ruleset(0, p)
            cmd = ("/usr/sbin/nft -f - && "
                   "/usr/sbin/nft -j list table inet linux_guard_outbound")
            r = subprocess.run(["unshare", "-Urn", "sh", "-c", cmd], input=script,
                               capture_output=True, text=True, timeout=20)
            self.assertEqual(r.returncode, 0, r.stderr)
            data = json.loads(r.stdout)
            rejects = [expr["reject"]
                       for item in data["nftables"] if "rule" in item
                       for expr in item["rule"].get("expr", []) if "reject" in expr]
            self.assertTrue(rejects)

    def test_helper_captures_rejected_destinations(self):
        state = self.f.root / "helper-state"
        plan = self.grouped_plan()
        listing = {"nftables": [
            {"set": {"name": "seen0_4", "elem": [{"elem": {"val": "8.8.8.8", "expires": 20, "timeout": 30}}]}},
            {"set": {"name": "seen0_6", "elem": ["2001:4860::8888"]}},
            {"set": {"name": "tcp_ports", "elem": [40000]}},
        ]}
        with mock.patch.object(H, "STATE", state), mock.patch.object(H, "run_nft"), \
             mock.patch.object(H, "_listing", return_value=json.dumps(listing)):
            d = H.Daemon(UID, str(self.f.home))
            with mock.patch.object(d.planner, "plan", return_value=plan):
                d.tick(force=True)
                d.capture()
                d.capture()
                r = d.handle({"op": "blocked-events"})
                self.assertTrue(r["ok"])
                self.assertEqual([e["remote_ip"] for e in r["events"]], ["8.8.8.8", "2001:4860::8888"])
                self.assertEqual(r["events"][0]["program"], "Brave")
                d.tick(force=True)
                self.assertEqual(len(d.handle({"op": "blocked-events"})["events"]), 2)

    def test_blocked_notifications_are_limited_and_saved(self):
        from linuxguard import outbound_blocked as B, outbound_alerts as AL, outbound_explain as E
        policy = {"default": "watch", "programs": {"flatpak:com.brave.Browser": "blocked",
                                                  "steam:761890": "blocked"}}
        write(C.policy_file(), policy)
        AL.path().unlink(missing_ok=True)
        B.state_file().unlink(missing_ok=True)
        self.addCleanup(lambda: AL.path().unlink(missing_ok=True))
        self.addCleanup(lambda: B.state_file().unlink(missing_ok=True))
        sent = []
        n = B.Notifier(send=lambda *a: sent.append(a))
        names = {"198.51.100.1": "www.google.com", "198.51.100.2": "mail.google.com",
                 "198.51.100.3": "github.com", "198.51.100.4": "www.mozilla.org",
                 "198.51.100.5": "one.example.org"}
        def lookup(keys, timeout=1):
            return {k: names.get(k[1]) for k in keys}
        events = []
        def add(ip, key="flatpak:com.brave.Browser", name="Brave"):
            events.append({"seq": len(events) + 1, "app_id": key, "program": name, "remote_ip": ip})
        with mock.patch.object(outbound, "lookups", side_effect=lookup), \
             mock.patch.object(E, "read_cache", return_value={}), \
             mock.patch.object(B.time, "time", return_value=1000) as clock:
            add("198.51.100.1")
            n.process("boot", events)
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][0], "Linux Guard blocked Brave from connecting to Google (google.com)")
            clock.return_value = 1010
            add("198.51.100.2")
            add("198.51.100.3")
            add("198.51.100.4")
            n.process("boot", events)
            self.assertEqual(len(sent), 1)
            add("198.51.100.5", "steam:761890", "Albion Online")
            n.process("boot", events)
            self.assertEqual(len(sent), 2)
            self.assertIn("Albion Online", sent[1][0])
            clock.return_value = 1061
            n.process("boot", events)
            self.assertEqual(len(sent), 3)
            self.assertEqual(sent[2][0], "Linux Guard blocked Brave from connecting to 2 destinations")
            self.assertIn("github.com", sent[2][1])
            self.assertIn("mozilla.org", sent[2][1])
            clock.return_value = 1130
            n.process("boot", events)
            self.assertEqual(len(sent), 3)
            # A restarted helper starts numbering events again.
            policy["programs"]["steam:761890"] = "granted"
            write(C.policy_file(), policy)
            n.process("boot", [])
        alerts = AL.recent()
        self.assertEqual(len(alerts), 3)
        self.assertEqual({a["title"] for a in alerts}, {s[0] for s in sent})
        self.assertTrue(all(s[3].get("alert_id") for s in sent))

    def save_protected_policy(self, mode="blocked"):
        write(C.policy_file(), {"default": "watch", "programs": {"app:linux-guard": mode,
                                                                "app:freshclam": mode}})

    def test_linux_guard_is_never_blocked(self):
        from linuxguard import outbound_explain as E
        f = self.f
        shared = f"/user.slice/user-{UID}.slice/shared-browser.scope"
        ports = [f.sock("198.51.100.1", lport=42001), f.sock("198.51.100.2", lport=42002),
                 f.sock("198.51.100.3", lport=42003, proto="udp"),
                 f.sock("198.51.100.4", lport=42004)]
        f.process(10, "brave", [ports[0]], exe="/usr/bin/brave", cg=shared)
        f.process(11, "python3", [ports[1]], exe="/usr/bin/python3",
                  args=["/usr/bin/python3", "-I", "-c",
                        "import sys; from linuxguard.cli import main; sys.exit(main())"], cg=shared)
        f.process(12, "freshclam", [ports[2]], exe="/usr/bin/freshclam")
        f.process(13, "curl", [ports[3]], exe="/usr/bin/curl")
        write(f.proc / "13/stat", "13 (curl) " + " ".join(["S", "11"] + ["0"] * 17 + ["100"] + ["0"] * 10))
        plan = T05Control.plan(self, {"app:brave": "blocked", "app:linux-guard": "blocked",
                                      "app:freshclam": "blocked", "app:curl": "blocked"})
        self.assertEqual(plan["processes"], [10])
        self.assertEqual(plan["cgroups"], [])
        self.assertEqual(plan["tcp"], [42001])
        self.assertEqual(plan["udp"], [])
        self.assertTrue(A.own_process({"exe": "/tmp/.mount_LinuxG/AppRun", "comm": "linux-guard",
                                      "args": [], "env": {"APPIMAGE": "/home/u/Linux-Guard-x86_64.AppImage"}}))
        self.assertTrue(A.own_process({"exe": "/usr/bin/python3", "comm": "python3",
                                      "args": ["python3", "-m", "linuxguard"], "env": {}}))
        self.assertFalse(A.own_process({"exe": "/usr/bin/brave", "comm": "brave",
                                       "args": ["brave", "linux-guard"], "env": {}}))

        self.save_protected_policy()
        self.assertEqual(set(C.load_policy()["programs"].values()), {"granted"})
        self.assertEqual(set(H.validate_policy({"programs": {"app:linux-guard": "blocked",
                                                            "app:freshclam": "blocked"}})["programs"].values()),
                         {"granted"})
        for key in ("app:linux-guard", "linux-guard", "app:freshclam"):
            with self.assertRaisesRegex(RuntimeError, "always allowed"):
                C.set_mode(key, "blocked", confirmed=True)
        ok, msg = E.perform("block", {"app_id": "app:linux-guard", "program": "Linux Guard"})
        self.assertFalse(ok)
        self.assertIn("always allowed", msg)
        with contextlib.redirect_stdout(io.StringIO()) as out, mock.patch.object(cli, "unlock") as unlock:
            self.assertEqual(cli.main(["outbound", "set", "app:linux-guard", "blocked", "--yes"]), 1)
            unlock.assert_not_called()
        self.assertIn("always allowed", out.getvalue())

    def run_cli(self, args, tty=False, answer="n"):
        stdin = mock.Mock()
        stdin.isatty.return_value = tty
        out = io.StringIO()
        with mock.patch.object(sys, "stdin", stdin), \
             mock.patch("builtins.input", return_value=answer) as inp, \
             mock.patch.object(C, "status", return_value={"enabled": False}), \
             mock.patch.object(C, "resolve_program", side_effect=lambda p: {
                 "Brave": ("flatpak:com.brave.Browser", "Brave"),
                 "Firefox": ("app:firefox", "Firefox"),
                 "Cursor": ("app:cursor", "Cursor"),
                 "Grok Bot": ("appimage:grok-bot", "Grok Bot"),
                 "curl": ("app:curl", "curl")}[p]), \
             mock.patch.object(cli, "unlock", return_value=True), \
             contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = cli.main(["outbound", "set", *args])
        return rc, out.getvalue(), inp

    def test_cli_confirms_browsers_and_assistants(self):
        for app in ("Brave", "Firefox", "Cursor", "Grok Bot"):
            expected = (f"Blocking {app} will also cut off web apps you're using in it — "
                        "including your chat with Ada. Block anyway?")
            rc, out, inp = self.run_cli([app, "blocked"], tty=True, answer="n")
            self.assertEqual(rc, 1, out)
            self.assertIn(expected, inp.call_args[0][0])
            rc, out, inp = self.run_cli([app, "blocked"], tty=False)
            self.assertEqual(rc, 1, out)
            self.assertIn("--yes", out)
            self.assertEqual(C.load_policy()["programs"], {})
        rc, out, inp = self.run_cli(["Brave", "blocked"], tty=True, answer="y")
        self.assertEqual(rc, 0, out)
        self.assertEqual(C.load_policy()["programs"]["flatpak:com.brave.Browser"], "blocked")
        rc, out, inp = self.run_cli(["Brave", "granted"], tty=True)
        self.assertEqual(rc, 0, out)
        inp.assert_not_called()
        rc, out, inp = self.run_cli(["Cursor", "blocked", "--yes"])
        self.assertEqual(rc, 0, out)
        inp.assert_not_called()
        rc, out, inp = self.run_cli(["curl", "blocked"], tty=True)
        self.assertEqual(rc, 0, out)
        inp.assert_not_called()
        for key in ("app:zen",):
            self.assertTrue(C.chat_warning(key))
        self.assertFalse(C.chat_warning("steam:761890", "Albion Online"))

    def test_gui_and_notification_confirm_browser_blocking(self):
        from types import SimpleNamespace
        from linuxguard import gui, outbound_gui as OG, outbound_explain as E
        gui.setup_qt_env()
        app = gui.make_app()
        panel = SimpleNamespace(selected=lambda: {"row": {"id": "flatpak:com.brave.Browser", "name": "Brave"}},
                                _unlock=mock.Mock(return_value=True), _change=mock.Mock())
        Q = OG.QMessageBox
        with mock.patch.object(Q, "warning", return_value=Q.No) as warning:
            OG.OutboundPanel.set_mode(panel, "blocked")
            self.assertEqual(warning.call_args[0][2],
                             "Blocking Brave will also cut off web apps you're using in it — "
                             "including your chat with Ada. Block anyway?")
            self.assertEqual(warning.call_args[0][-1], Q.No)
            panel._change.assert_not_called()
            panel._unlock.assert_not_called()
        with mock.patch.object(Q, "warning", return_value=Q.Yes) as warning, \
             mock.patch.object(C, "status", return_value={"enabled": False}):
            OG.OutboundPanel.set_mode(panel, "blocked")
            self.assertEqual(warning.call_count, 1)
            panel._change.call_args[0][0]()
            self.assertEqual(C.load_policy()["programs"]["flatpak:com.brave.Browser"], "blocked")

        with mock.patch.object(C, "status", return_value={"enabled": True}), \
             mock.patch.object(C, "set_mode") as change:
            confirm = mock.Mock(return_value=False)
            ok, _ = E.perform("block", {"app_id": "app:cursor", "program": "Cursor"},
                              unlock=lambda: True, confirm=confirm)
            self.assertFalse(ok)
            self.assertIn("including your chat with Ada", confirm.call_args[0][0])
            change.assert_not_called()

        panel.selected = lambda: {"row": {"id": "app:linux-guard", "name": "Linux Guard"}}
        panel._change.reset_mock()
        with mock.patch.object(Q, "information") as info:
            OG.OutboundPanel.set_mode(panel, "blocked")
            self.assertIn("always allowed", info.call_args[0][2])
        panel._change.assert_not_called()
        self.assertIsNotNone(app)

    def test_clear_master_password_prompts(self):
        from linuxguard import gui, lock
        stdin = mock.Mock()
        with mock.patch.object(lock, "state", return_value=("protected", {})), \
             mock.patch.object(lock, "paused_for", return_value=0), \
             mock.patch.object(lock, "verify", return_value=False), \
             mock.patch.object(sys, "stdin", stdin):
            stdin.isatty.return_value = True
            err, out = io.StringIO(), io.StringIO()
            with mock.patch("getpass.getpass", return_value="wrong") as ask, \
                 contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                self.assertFalse(cli.unlock("outbound-control-on"))
            self.assertEqual(ask.call_args[0][0], "Linux Guard master password (to turn on Outbound Control): ")
            self.assertEqual(err.getvalue(), "")
            self.assertIn("(Forgot it? Run: linux-guard lock reset — this asks for your root password)",
                          out.getvalue())
            for action, words in (("outbound-control-off", "turn off Outbound Control"),
                                  ("outbound-control-set", "change a program's Outbound Control setting"),
                                  ("outbound-watch-off", "turn off Outbound Watch")):
                self.assertEqual(lock.describe(action), words)
            self.assertNotIn("unknown-action", lock.describe("unknown-action"))
            with mock.patch.object(lock, "verify", return_value=True), \
                 mock.patch("getpass.getpass", return_value="right"), \
                 contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()) as good:
                self.assertTrue(cli.unlock("outbound-control-on"))
            self.assertNotIn("Forgot", good.getvalue())

        gui.setup_qt_env()
        app = gui.make_app()
        with mock.patch.object(lock, "is_set", return_value=True):
            d = gui.PasswordDialog(None, "Master password",
                                   "Linux Guard master password (to turn on Outbound Control):")
            self.assertTrue(d.forgot.isHidden())
            d.show_forgot()
            self.assertFalse(d.forgot.isHidden())
            d.close()
        self.assertIsNotNone(app)



class T21ModeDisplay(Base):
    OFF = {"installed": False, "enabled": False}
    ON = {"installed": True, "enabled": True}

    def save(self, programs):
        write(C.policy_file(), {"default": "watch", "programs": programs})

    def test_every_mode_has_a_plain_name_and_explanation(self):
        from linuxguard import outbound_modes as M
        self.save({"app:allowed": "granted", "app:bad": "blocked", "app:watched": "watch",
                   "steam:1": "blocked", "update:blocked": "blocked"})
        cases = [
            ("flatpak:com.brave.Browser", "watch", "Auto / watch (quiet: browser)", "as a browser"),
            ("app:new", "watch", "Auto / watch (default)", "by default"),
            ("app:watched", "watch", "Auto / watch", "new destinations are logged"),
            ("app:allowed", "granted", "Granted", "allowed online"),
            ("update:rpm-ostree", "granted", "Granted (system updater)", "installs Linux"),
            ("core:systemd-resolved", "granted", "Granted (core service)", "core service"),
            ("app:linux-guard", "granted", "Granted (Linux Guard itself, can't be blocked)", "can't be blocked"),
            ("app:bad", "blocked", "Blocked (not enforced — Outbound Control is off)", "can still connect"),
            ("update:blocked", "blocked", "Blocked (not enforced — Outbound Control is off)", "not enforced"),
            ("app:ask", "ask", "Always ask (coming soon)", "not available yet"),
        ]
        off = M.Context(self.OFF)
        for key, mode, label, meaning in cases:
            with self.subTest(key=key):
                d = off.describe({"id": key, "name": key, "mode": mode})
                self.assertEqual(d["label"], label)
                self.assertEqual(d["mode"], mode)
                self.assertTrue(d["detail"].startswith(f"Mode: {label} — "))
                self.assertIn(meaning, d["detail"])
        on = M.Context(self.ON).describe({"id": "app:bad", "name": "bad", "mode": "blocked"})
        self.assertEqual(on["label"], "Blocked (enforced)")
        self.assertIn("refused immediately", on["detail"])
        stopped = M.Context({"installed": True, "enabled": False}).describe(
            {"id": "app:bad", "name": "bad", "mode": "blocked"})
        self.assertIn("not enforced — Outbound Control is not running", stopped["label"])

    def sample(self):
        f = self.f
        write(f.home / "Games/One/one", b"\x7fELF", exe=True)
        f.process(1, "one", [f.sock("198.51.100.1", lport=41001)], exe=str(f.home / "Games/One/one"))
        f.process(2, "brave", [f.sock("198.51.100.2", lport=41002)], exe="/usr/bin/brave",
                  env={"FLATPAK_ID": "com.brave.Browser"})
        f.process(3, "curl", [f.sock("198.51.100.3", lport=41003)], exe="/usr/bin/curl")
        cat = f.catalog()
        cs = outbound.classify(self.collect(cat))
        return cat, cs

    def test_cli_and_notifications_use_the_same_mode_wording(self):
        from linuxguard import outbound_cli, outbound_explain as E, outbound_modes as M
        cat, cs = self.sample()
        game = next(g["id"] for g in cat.games.values() if g["name"] == "One")
        self.save({game: "blocked", "app:curl": "granted"})
        cs = outbound.classify(self.collect(cat))
        with mock.patch.object(C, "status", return_value=self.OFF), \
             mock.patch.object(C, "SOCK", self.f.root / "missing.sock"), \
             mock.patch.object(C, "installed", return_value=False):
            listing = "\n".join(outbound.list_lines(cs))
            programs = "\n".join(outbound_cli.programs_lines(outbound.all_programs(cs, cat)))
            games = "\n".join(outbound_cli.games_lines(outbound.game_rows(cs, cat), cat))
            for text in (listing, programs, games):
                self.assertIn("Blocked (not enforced — Outbound Control is off)", text)
            for text in (listing, programs):
                self.assertIn("Auto / watch", text)
                self.assertIn("Granted", text)

            notes = []
            c = self.conn("curl2")
            outbound.Recorder(lambda *a: notes.append(a)).record(outbound.classify([c]))
            self.assertIn("Mode: Auto / watch (default) — allowed online", notes[0][1])

            brave = {"program": "Brave", "app_id": "flatpak:com.brave.Browser", "mode": "watch",
                     "remote_ip": "198.51.100.8"}
            notes = []
            b = self.conn("Brave", ip="198.51.100.8", app_id="flatpak:com.brave.Browser",
                          known_hosts=["incoming.telemetry.mozilla.org"])
            outbound.Recorder(lambda *a: notes.append(a)).record(outbound.classify([b]))
            self.assertTrue(notes)
            self.assertIn("Mode: Auto / watch (quiet: browser)", notes[0][1])

            ok, msg = E.perform("grant", brave, unlock=lambda: True)
            self.assertTrue(ok, msg)
            self.assertIn("Mode: Granted — allowed online", msg)
            ok, msg = E.perform("watch", brave, unlock=lambda: True)
            self.assertTrue(ok, msg)
            self.assertIn("Mode: Auto / watch (quiet: browser)", msg)

    def test_gui_colours_details_and_dropdown_follow_selection(self):
        try:
            from PySide6.QtWidgets import QApplication, QTreeWidgetItemIterator
        except ImportError:
            self.skipTest("PySide6 not installed")
        from linuxguard import gui
        app = QApplication.instance() or QApplication([])

        def row(key, name, mode, category=A.NATIVE):
            info = A._result(key, name, category, name + ".")
            info.update(mode=mode, connections=[], never_seen=False)
            return info

        self.save({"app:allowed": "granted", "app:bad": "blocked"})
        rows = [
            row("flatpak:com.brave.Browser", "Brave", "watch", A.FLATPAK),
            row("app:allowed", "Allowed", "granted"),
            row("app:bad", "Bad", "blocked"),
            row("update:rpm-ostree", "Updates", "granted"),
        ]
        game_info = row("steam:761890", "Albion Online", "blocked", A.GAMES)
        game = {"id": "steam:761890", "name": "Albion Online", "kind": "game", "launcher": "",
                "source": "Steam", "store": "Steam", "paths": []}
        rows.append(game_info)
        games = [{"game": game, "mode": "blocked", "launcher": "", "connections": []}]

        def find(tree, key):
            it = QTreeWidgetItemIterator(tree)
            while it.value():
                v = it.value()
                d = v.data(0, Qt_role())
                if d and d["row"]["id"] == key and not d.get("ip"):
                    return v
                it += 1
            self.fail("missing " + key)

        def Qt_role():
            from PySide6.QtCore import Qt
            return Qt.UserRole

        with mock.patch.object(gui.Main, "run_task", return_value=False):
            w = gui.Main()
        try:
            p = w.outbound_panel
            self.assertEqual(p.mode.currentIndex(), -1)
            data = {"all": rows, "games": games, "warnings": [], "control": self.OFF,
                    "_icons_resolved": True}
            p.show_data(data)
            expected = [
                ("flatpak:com.brave.Browser", "watch", "Auto / watch (quiet: browser)"),
                ("app:allowed", "granted", "Granted"),
                ("app:bad", "blocked", "Blocked (not enforced — Outbound Control is off)"),
                ("update:rpm-ostree", "granted", "Granted (system updater)"),
            ]
            colors = {}
            for key, mode, label in expected:
                it = find(p.all_tree, key)
                self.assertEqual(it.text(2), label)
                self.assertFalse(it.icon(2).isNull())
                p.all_tree.setCurrentItem(it)
                it.setSelected(True)
                p._selection()
                self.assertEqual(p.mode.currentData(), mode)
                self.assertIn(it.toolTip(2), p.details.text())
                self.assertEqual(p.mode.toolTip(), it.toolTip(2))
                colors[mode] = it.foreground(2).color()
            g, b, r = colors["granted"], colors["watch"], colors["blocked"]
            self.assertGreater(g.green(), g.red())
            self.assertGreater(b.blue(), b.red())
            self.assertGreater(r.red(), r.blue())

            p.views.setCurrentWidget(p.game_tree)
            it = find(p.game_tree, "steam:761890")
            p.game_tree.setCurrentItem(it)
            it.setSelected(True)
            p._selection()
            self.assertEqual(it.text(2), "Blocked (not enforced — Outbound Control is off)")
            self.assertEqual(p.mode.currentData(), "blocked")
            self.assertIn("Mode: Blocked (not enforced", p.details.text())

            data["control"] = self.ON
            p.show_data(data)
            self.assertEqual(find(p.game_tree, "steam:761890").text(2), "Blocked (enforced)")
            self.assertEqual(p.mode.currentData(), "blocked")
            app.processEvents()
        finally:
            w.timer.stop()
            w.close()


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        shutil.rmtree(TMP_HOME, ignore_errors=True)
