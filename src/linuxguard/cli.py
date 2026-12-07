# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Command line + simple numbered menu."""
import argparse, os, shutil, sys, tempfile, time, zipfile
from pathlib import Path

from . import __version__, APP_NAME
from .common import (ensure_dirs, load_config, save_config, delete_label, DELETE_CHOICES, read_log, read_state,
                     downloads_dir, watch_dirs, log_action, DATA, HOME)
from . import engine, quarantine, firewall, watch, emailscan, checkup, desktop, killer

EXE = "Linux-Guard-x86_64.AppImage"
LAST_TEST_DETS = []


def say(*a):
    try:
        print(*a, flush=True)
    except UnicodeEncodeError:                 # odd file names / a terminal that is not UTF-8
        enc = sys.stdout.encoding or "ascii"
        print(" ".join(str(x) for x in a).encode(enc, "backslashreplace").decode(enc), flush=True)
    except BrokenPipeError:
        raise SystemExit(0)


class TermProgress:
    def __init__(self, quiet=False):
        self.quiet = quiet or not sys.stdout.isatty()
        self.last = 0

    def __call__(self, phase, done, total, cur):
        if self.quiet or time.time() - self.last < 0.2 and done < total:
            return
        self.last = time.time()
        w = shutil.get_terminal_size((80, 20)).columns
        txt = f"{phase}: {done}/{total}  {cur}"
        sys.stdout.write("\r" + txt[:w - 1].ljust(w - 1))
        sys.stdout.flush()

    def end(self):
        if not self.quiet:
            w = shutil.get_terminal_size((80, 20)).columns
            sys.stdout.write("\r" + " " * (w - 1) + "\r")
            sys.stdout.flush()


def prepare():
    ensure_dirs()
    if not engine.have_signatures():
        engine.seed_from_bundle()
    n = quarantine.drop_self_false_positives()
    if n:
        say(f"Removed {n} false alarm(s) from quarantine (our own AppImage files, fixed in 1.0.1).")
    quarantine.purge_due()


def refresh(no_update=False, force=False, scheduled=False, quiet=False):
    """Bring signatures up to date before a scan (never blocks or fails the scan)."""
    if no_update:
        say("Signature update skipped (--no-update).")
        return "skipped"
    status, msg = engine.refresh_if_needed(out=(lambda *a: None), force=force, scheduled=scheduled)
    if not (quiet and status in ("recent", "updated", "disabled")):
        say(f"Signatures: {msg}")
    return status


def show_signatures():
    for ln in engine.signature_summary():
        say("  " + ln)


def report_scan(res, source="scan", report_only=False):
    if res.detections and not report_only:
        quarantine.apply_policy_all(res.detections, source=source)
    elif report_only:
        for d in res.detections:
            d.action = "reported only (nothing moved)"
    say(f"Scanned {res.scanned} file(s) in {res.seconds:.0f} s" +
        (f" ({res.skipped} too large, skipped)" if res.skipped else "") +
        ("" if res.yara_used else "  [YARA rules not installed yet - run update]"))
    if res.engine_failed and not res.detections:
        say("!! The virus scanner itself failed, so this scan could NOT check your files. See the note below.")
    elif not res.scanned:
        say("There were no files to scan in that place.")
    elif not res.detections:
        say("No threats found." + (f" ({res.unreadable} file(s) could not be read.)" if res.unreadable else ""))
    for d in res.detections:
        say(f"  !! {d.threat}  ({d.engine})")
        say(f"     file  : {d.path}")
        say(f"     action: {d.action}")
    for e in list(res.notes[:10]) + res.errors[:10]:
        say("  note: " + e)
    if not report_only:
        cmd_startup()
    if any(d.kind == "malware" for d in res.detections):
        return 1
    return 2 if res.engine_failed else 0


def cmd_startup():
    """Ask about startup entries that would run a detected threat again."""
    pend = killer.take_pending()
    entries = [e for p in pend for e in p["entries"]]
    if not entries:
        return 0
    say("These startup entries would run the threat again:")
    for e in entries:
        say("   - " + e["label"])
    ans = "n"
    if sys.stdin.isatty():
        try:
            ans = input("Disable them now? [y/N]: ").strip().lower()
        except EOFError:
            ans = "n"
    if ans.startswith("y"):
        for m in killer.disable_autostart(entries):
            say("   " + m)
    else:
        killer.write_state("pending_autostart.json", pend)
        say("Left as they are. Run 'startup' (or open the window) to disable them later.")
    return 0


def cmd_scan(paths, no_yara=False, report_only=False, no_update=False, skip_dirs=None, label=None):
    prepare()
    refresh(no_update)
    if not engine.have_signatures():
        say("No virus signatures available. Connect to the internet and run: update")
        return 2
    show_signatures()
    paths = paths or [str(downloads_dir())]
    say(label or ("Scanning: " + ", ".join(paths)))
    tp = TermProgress()
    res = engine.scan_paths(paths, progress=tp, use_yara=False if no_yara else None, skip_dirs=skip_dirs)
    tp.end()
    return report_scan(res, report_only=report_only)


def cmd_quick(no_update=False):
    targets = checkup.quick_targets()
    return cmd_scan(targets, no_update=no_update)


def cmd_full(no_update=False):
    """Everything in the home folder (minus caches and game libraries from the settings)."""
    return cmd_scan([str(HOME)], no_update=no_update, skip_dirs=load_config().get("scan_exclude") or [],
                    label=f"Full scan of your home folder ({HOME}); this can take a while.")


def cmd_update(quiet=False, auto=False):
    ensure_dirs()
    engine.seed_from_bundle()
    if auto:                       # timer: same rules as a scan-time refresh (interval, back-off, rate limits)
        status, msg = engine.refresh_if_needed(out=(lambda *a: None), scheduled=True)
        if not quiet or status == "failed":
            say(msg)
        quarantine.purge_due()
        return 0                   # a missed refresh is not an error for the timer
    ok, msgs = engine.update_all(out=(lambda *a: None) if quiet else say)
    quarantine.purge_due()
    if not quiet:
        show_signatures()
    return 0 if ok else 1


def cmd_watch(action):
    if action == "on":
        ok, msg = watch.watch_on()
        watch.timer_on()
        say(f"Downloads watch is {'ON' if ok else 'NOT on: ' + msg}. Watching: " + ", ".join(map(str, watch_dirs())))
        if ok:
            say("New files are scanned a few seconds after they finish downloading; you get a pop-up if anything is found.")
        return 0 if ok else 1
    if action == "off":
        ok, msg = watch.watch_off()
        say("Downloads watch is OFF." if ok else "Could not turn it off: " + msg)
        return 0 if ok else 1
    a, e = watch.unit_state(watch.WATCH_UNIT)
    say(f"Downloads watch: {'ON' if a == 'active' else 'OFF'} (service {a}, {e})")
    return 0


def cmd_watch_run():
    prepare()

    def log(m):
        print(time.strftime("%H:%M:%S ") + m, flush=True)
    watch.run_watch(log=log)
    return 0


def cmd_email(full=False, client=None, no_update=False):
    prepare()
    refresh(no_update)
    cfg = load_config()
    if client:
        cfg["email_client"] = client
    sources = emailscan.find_sources(cfg)
    if not sources:
        say("No email stored on this computer was found "
            f"(email client setting: {cfg['email_client']}).")
        say("If you use Gmail in a web browser, your mail stays on Google's servers (Google scans it), and any")
        say("attachment you save goes to Downloads, which the Downloads watch scans automatically.")
        return 0
    say("Mail folders found:")
    for s in sources:
        say(f"  {s.client}: {s.path}" + ("" if s.curable else "  (server copy - report only)"))
    tp = TermProgress()
    findings, stats = emailscan.scan_email(progress=tp, full=full, cfg=cfg)
    tp.end()
    say(f"Checked {stats['messages']} new/changed email(s).")
    if not findings:
        say("No infected emails found.")
    for f in findings:
        say(f"  !! {f.threat} in email from {f.sender or '?'}  subject: {f.subject or '(none)'}  ({f.date})")
        say(f"     action: {f.action}")
    for e in stats["errors"][:10]:
        say("  note: " + e)
    return 1 if findings else 0


def _when(ts):
    if not ts:
        return "never"
    left = ts - time.time()
    if left <= 0:
        return "now"
    return f"in {left / 86400:.1f} days" if left > 86400 else f"in {left / 3600:.0f} h"


def cmd_quarantine(action="list", qid=None):
    if action == "clear-false":
        ensure_dirs()
        n = quarantine.drop_self_false_positives()
        say(f"Removed {n} false alarm(s) (our own AppImage files)." if n else
            "No false alarms from our own AppImage files were in quarantine.")
        quarantine.purge_due()
        return 0
    prepare()
    if action == "list":
        items = quarantine.list_items()
        if not items:
            say("Quarantine is empty.")
        for m in items:
            say(f"{m['id']}  {m['when']}  {m['threat']}  [{m['status']}]  auto-delete: {_when(m.get('delete_after'))}")
            say(f"    {m['original_path']}")
            if m.get("cure"):
                say(f"    {m['cure']}")
        return 0
    if action == "purge":
        say(f"Deleted {quarantine.purge_due()} item(s) whose grace period ended.")
        return 0
    if action == "delete-all":
        n = sum(quarantine.delete_item(m["id"]) for m in quarantine.list_items())
        say(f"Deleted {n} item(s).")
        return 0
    if not qid:
        say("Give the quarantine ID (see: quarantine list)")
        return 2
    if action == "restore":
        path, msg = quarantine.restore(qid)
        say(f"Restored to {path}. It won't be flagged again." if path else msg)
        return 0 if path else 1
    if action == "delete":
        ok = quarantine.delete_item(qid)
        say("Deleted." if ok else "No such item.")
        return 0 if ok else 1
    return 2


def cmd_firewall(action, steam_lan=None):
    if action == "status":
        for ln in firewall.status_text():
            say(ln)
        return 0
    if action == "check":
        say("Checking that games and stores can still be reached:")
        return 0 if firewall.check_outbound(say) else 1
    if action == "harden":
        ok, msg = firewall.harden(steam_lan=steam_lan, out=say)
        say(msg)
        if ok:
            for ln in firewall.status_text():
                say(ln)
            say("Checking that games and stores can still be reached:")
            firewall.check_outbound(say)
        return 0 if ok else 1
    if action == "undo":
        ok, msg = firewall.undo(out=say)
        say(msg)
        return 0 if ok else 1
    return 2


def cmd_checkup(no_update=False):
    prepare()
    refresh(no_update)
    tp = TermProgress()
    dets = checkup.run_checkup(out=say, progress=tp)
    tp.end()
    if dets:
        quarantine.apply_policy_all(dets, source="checkup")
        for d in dets:
            say(f"  !! {d.threat} in {d.path} -> {d.action}")
        cmd_startup()
    return 1 if dets else 0


def cmd_test():
    """Self-test with the harmless EICAR test file (not a real virus)."""
    prepare()
    if not engine.have_signatures():
        say("No virus signatures yet - fetching them first (needs internet)...")
        refresh(force=True)
        if not engine.have_signatures():
            say("SELF-TEST FAILED: no virus signatures. Connect to the internet and run: update")
            return 1
    say("Self-test with the EICAR test file (an industry-standard harmless test, not a real virus).")
    td = Path(tempfile.mkdtemp(prefix="linux-guard-selftest-"))
    try:
        (td / "eicar-test.com").write_bytes(engine.eicar_bytes())
        with zipfile.ZipFile(td / "eicar-test.zip", "w") as z:
            z.writestr("eicar.com", engine.eicar_bytes())
            z.writestr("readme.txt", "This harmless file should survive the clean-up.\n")
        (td / "clean.txt").write_text("hello\n")
        res = engine.scan_paths([str(td)], progress=None)
        global LAST_TEST_DETS
        LAST_TEST_DETS = res.detections
        found = {os.path.basename(d.path): d for d in res.detections}
        if res.engine_failed:
            say("  The scanner failed: " + "; ".join(res.errors[:2]))
        say(f"  ClamAV/LMD loaded and scanned {res.scanned} test files.")
        ok = "eicar-test.com" in found and "eicar-test.zip" in found and "clean.txt" not in found
        quarantine.apply_policy_all(res.detections, source="selftest")
        for n, d in sorted(found.items()):
            say(f"  {n}: detected as {d.threat} -> {d.action}")
        cleaned = list(td.glob("eicar-test*.zip"))
        if cleaned:
            with zipfile.ZipFile(cleaned[0]) as z:
                say(f"  cleaned zip now contains: {', '.join(z.namelist())}")
        for d in res.detections:     # remove the test items from quarantine
            if d.qid:
                quarantine.delete_item(d.qid, "self-test clean-up")
        say("SELF-TEST PASSED: detection, quarantine and cleaning work." if ok else "SELF-TEST FAILED - see above.")
        log_action("selftest", detail="passed" if ok else "failed")
        return 0 if ok else 1
    finally:
        shutil.rmtree(td, ignore_errors=True)


def status_lines():
    cfg = load_config()
    info = engine.signature_info()
    L = [f"{APP_NAME} {__version__} - status"]
    from .common import appimage_path
    ap = appimage_path()
    L.append(f"  Program          : version {__version__}" + (f"  ({ap})" if ap else "  (not running from the AppImage)"))
    sm = engine.signature_summary(info)
    L.append("  Virus signatures : " + sm[0])
    L.append("  Extra signatures : " + sm[1])
    L.append("  Signature refresh: " + sm[2])
    lu = read_state("last_update.json")
    if lu and lu.get("time"):
        L.append("  Last update run  : " + time.strftime("%Y-%m-%d %H:%M", time.localtime(lu["time"])) +
                 (" OK" if lu.get("ok") else " (had problems)"))
    L.append("  Scan-time refresh: " + (f"ON - before a scan if the signatures are older than {cfg['update_interval_min']} min"
                                         if cfg.get("update_before_scan", True) else "OFF"))
    L.append(f"  Downloads watch  : {'ON' if watch.watch_is_on() else 'OFF'}  ({', '.join(map(str, watch_dirs(cfg)))})")
    L.append(f"  Auto-updates     : {'ON (every 6 hours)' if watch.timer_is_on() else 'OFF'}")
    st = firewall.status()
    L.append("  Firewall         : " + ("HARDENED" if st.get("hardened") else
                                       ("not running!" if st["available"] and not st["running"] else
                                        f"standard (zone {st.get('default_zone')})")))
    items = quarantine.list_items()
    L.append(f"  Quarantine       : {len(items)} item(s); auto-delete: {delete_label(cfg['auto_delete_days'])}")
    L.append(f"  YARA matches     : {'quarantined' if cfg['yara_action'] == 'quarantine' else 'warning only'}"
             f"{'' if cfg.get('use_yara', True) else ' (YARA off)'}")
    le = read_state("last_email_scan.json")
    L.append(f"  Email client     : {cfg['email_client']}; last email scan: " +
             (time.strftime("%Y-%m-%d %H:%M", time.localtime(le["time"])) if le else "never"))
    return L


def cmd_status():
    ensure_dirs()
    for ln in status_lines():
        say(ln)
    return 0


def cmd_settings(args):
    cfg = load_config()
    if not args:
        for k, v in cfg.items():
            say(f"  {k} = {v}")
        say("Change with e.g.: settings auto-delete 7 | settings yara quarantine | settings email thunderbird")
        say("             settings scan-update on|off | settings update-interval 60 (minutes)")
        return 0
    key, val = args[0], (args[1] if len(args) > 1 else "")
    if key in ("auto-delete", "update-interval"):
        try:
            days = -1 if (key == "auto-delete" and val in ("never", "-1")) else int(val)
        except ValueError:
            say(f"{key} needs a whole number" + (" (days, or 'never')" if key == "auto-delete" else " (minutes)"))
            return 2
        if key == "update-interval":
            if not 1 <= days <= 1440:
                say("update-interval must be between 1 and 1440 minutes")
                return 2
            cfg["update_interval_min"] = days
        else:
            cfg["auto_delete_days"] = days
    elif key == "scan-update":
        if val not in ("on", "off"):
            say("scan-update must be on or off")
            return 2
        cfg["update_before_scan"] = val == "on"
    elif key == "yara":
        if val == "off":
            cfg["use_yara"] = False
        else:
            cfg["use_yara"] = True
            cfg["yara_action"] = "quarantine" if val == "quarantine" else "warn"
    elif key == "email":
        if val not in ("auto", "thunderbird", "kmail", "evolution", "none"):
            say("email must be one of: auto thunderbird kmail evolution none")
            return 2
        cfg["email_client"] = val
    elif key == "add-email-path":
        cfg["email_paths"] = list(cfg.get("email_paths") or []) + [val]
    elif key == "steam-lan":
        cfg["steam_lan"] = val in ("on", "yes", "1", "true")
    elif key == "watch-dir":
        cfg["watch_dirs"] = [val] if val else []
    else:
        say("unknown setting")
        return 2
    save_config(cfg)
    log_action("settings", detail=f"{key} = {val}")
    say(f"Saved: {key} = {val}")
    return 0


def cmd_uninstall(purge=False, remove_app=False, keep_firewall=False, yes=False):
    """Remove Linux Guard: services, menu entries, firewall zone; optionally data and the app file."""
    say("Uninstall will:")
    say("  - stop and remove the Downloads watch and the automatic update timer")
    say("  - remove the app-menu entry and desktop icon")
    if not keep_firewall:
        say("  - put the firewall back to its previous default zone and delete the 'linux-guard' zone (asks for your password)")
    if purge:
        say(f"  - DELETE signatures, settings, log and the quarantine ({DATA}) - quarantined files are deleted too")
    if remove_app:
        say("  - delete the Linux Guard app file itself")
    if not yes:
        if not sys.stdin.isatty():
            say("Run it from a terminal, or add --yes to go ahead without this question.")
            return 2
        try:
            ans = input("Go ahead? [y/N]: ").strip().lower()
        except EOFError:
            ans = "n"
        if not ans.startswith("y"):
            say("Nothing was changed.")
            return 0
    todo = desktop.uninstall(say, purge=purge, remove_app=remove_app, restore_firewall=not keep_firewall)
    if todo:
        say("")
        say("Still to do by hand:")
        for t in todo:
            say("  * " + t)
        return 1
    say("Uninstall finished.")
    return 0


def cmd_log(n=30):
    for r in read_log(n):
        say(f"{r['time']}  {r['action']:<18} {r.get('path', '')}  {r.get('detail', '')}")
    return 0


def menu():
    while True:
        say("")
        for ln in status_lines():
            say(ln)
        say("""
  1) Quick scan (Downloads + places malware hides)
  2) Scan a file or folder   (type  f  instead for a full home-folder scan)
  3) Update virus signatures
  4) Downloads watch on/off
  5) Scan email
  6) Quarantine
  7) Firewall: harden / status / undo
  8) Security check-up
  9) Self-test (EICAR)
  u) Uninstall Linux Guard
  0) Exit""")
        try:
            c = input("Choose a number: ").strip()
        except EOFError:
            return 0
        if c == "f":
            cmd_full()
        elif c == "1":
            cmd_quick()
        elif c == "2":
            p = input("Drag a file/folder here or type its path: ").strip().strip("'\"")
            if p:
                cmd_scan([p])
        elif c == "3":
            cmd_update()
        elif c == "4":
            cmd_watch("off" if watch.watch_is_on() else "on")
        elif c == "5":
            cmd_email()
        elif c == "6":
            cmd_quarantine("list")
            a = input("r ID = restore, d ID = delete, Enter = back: ").split()
            if len(a) == 2:
                cmd_quarantine({"r": "restore", "d": "delete"}.get(a[0], "list"), a[1])
        elif c == "7":
            a = input("h = harden, s = status, u = undo, c = check games still connect: ").strip()
            cmd_firewall({"h": "harden", "s": "status", "u": "undo", "c": "check"}.get(a, "status"))
        elif c == "8":
            cmd_checkup()
        elif c == "9":
            cmd_test()
        elif c == "u":
            purge = input("Also delete signatures, settings and the quarantine (quarantined files are deleted)? [y/N]: ").strip().lower().startswith("y")
            app = input("Also delete the Linux Guard app file itself? [y/N]: ").strip().lower().startswith("y")
            cmd_uninstall(purge, app)
        elif c == "0":
            return 0


def cmd_gui():
    try:
        from . import gui
    except Exception as e:
        say(f"The window could not open ({e}); using the text menu instead.")
        return menu()
    return gui.main()


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    p = argparse.ArgumentParser(prog=EXE, description=f"{APP_NAME}: malware scanner, Downloads watch, email "
                                "attachment scan and firewall hardening. Run with no command to open the window.")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="scan files or folders (default: Downloads)")
    s.add_argument("paths", nargs="*")
    s.add_argument("--no-yara", action="store_true")
    s.add_argument("--report-only", action="store_true", help="only list threats, don't move anything")
    NU = dict(action="store_true", help="don't refresh virus signatures first")
    s.add_argument("--no-update", **NU)
    qk = sub.add_parser("quick", help="scan Downloads and the places malware hides to start itself")
    qk.add_argument("--no-update", **NU)
    fl = sub.add_parser("full", help="scan your whole home folder (slow)")
    fl.add_argument("--no-update", **NU)
    u = sub.add_parser("update", help="update virus signatures")
    u.add_argument("--quiet", action="store_true")
    u.add_argument("--auto", action="store_true", help="scheduled run: respects the refresh interval and back-off")
    w = sub.add_parser("watch", help="Downloads watch: on | off | status")
    w.add_argument("action", nargs="?", default="status", choices=["on", "off", "status"])
    sub.add_parser("watch-run")
    e = sub.add_parser("email", help="scan email stored on this computer")
    e.add_argument("--full", action="store_true", help="re-check every email, not just new ones")
    e.add_argument("--no-update", **NU)
    e.add_argument("--client", choices=["auto", "thunderbird", "kmail", "evolution"])
    q = sub.add_parser("quarantine", help="list | restore ID | delete ID | purge | delete-all | clear-false")
    q.add_argument("action", nargs="?", default="list",
                   choices=["list", "restore", "delete", "purge", "delete-all", "clear-false"])
    q.add_argument("id", nargs="?")
    f = sub.add_parser("firewall", help="harden | status | undo | check")
    f.add_argument("action", nargs="?", default="status", choices=["harden", "status", "undo", "check"])
    f.add_argument("--steam-lan", action="store_true", help="also allow Steam Remote Play / LAN streaming in")
    ck = sub.add_parser("checkup", help="security check-up")
    ck.add_argument("--no-update", **NU)
    sub.add_parser("startup", help="disable startup entries that would run a found threat again")
    sub.add_parser("test", help="self-test with the harmless EICAR test file")
    sub.add_parser("status", help="summary")
    st = sub.add_parser("settings", help="show or change settings")
    st.add_argument("args", nargs="*")
    lg = sub.add_parser("log", help="show recent actions")
    lg.add_argument("n", nargs="?", type=int, default=30)
    sub.add_parser("gui", help="open the window")
    sub.add_parser("menu", help="text menu")
    sub.add_parser("install", help="copy to ~/Applications, add menu entry, turn on auto-updates")
    d = sub.add_parser("install-desktop", help="add the app-menu entry and desktop icon only")
    d.add_argument("--no-desktop-icon", action="store_true")
    un = sub.add_parser("uninstall", help="remove services and menu entries")
    un.add_argument("--purge", action="store_true",
                    help="also delete signatures, settings, log and quarantine (quarantined files are deleted too)")
    un.add_argument("--remove-app", action="store_true", help="also delete the installed AppImage file")
    un.add_argument("--keep-firewall", action="store_true", help="don't touch the firewall")
    un.add_argument("--yes", "-y", action="store_true", help="don't ask for confirmation")
    sub.add_parser("version")
    a = p.parse_args(argv)
    c = a.cmd
    try:
        if c not in ("uninstall", "install", "version"):
            desktop.reconcile()           # drop a duplicate menu entry / re-point services after a move
        if c is None:
            if os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"):
                return cmd_gui()
            return menu()
        if c == "scan":
            return cmd_scan(a.paths, a.no_yara, a.report_only, a.no_update)
        if c == "quick":
            return cmd_quick(a.no_update)
        if c == "full":
            return cmd_full(a.no_update)
        if c == "update":
            return cmd_update(a.quiet, a.auto)
        if c == "watch":
            return cmd_watch(a.action)
        if c == "watch-run":
            return cmd_watch_run()
        if c == "email":
            return cmd_email(a.full, a.client, a.no_update)
        if c == "quarantine":
            return cmd_quarantine(a.action, a.id)
        if c == "firewall":
            return cmd_firewall(a.action, True if a.steam_lan else None)
        if c == "checkup":
            return cmd_checkup(a.no_update)
        if c == "startup":
            return cmd_startup()
        if c == "test":
            return cmd_test()
        if c == "status":
            return cmd_status()
        if c == "settings":
            return cmd_settings(a.args)
        if c == "log":
            return cmd_log(a.n)
        if c == "gui":
            return cmd_gui()
        if c == "menu":
            return menu()
        if c == "install":
            dst = desktop.install(say)
            say(f"Installed. Open 'Linux Guard' from your app menu, or run: {dst}")
            say("You can delete the copy in Downloads now.")
            return 0
        if c == "install-desktop":
            for x in desktop.install_desktop(desktop_icon=not a.no_desktop_icon):
                say("Added " + x)
            return 0
        if c == "uninstall":
            return cmd_uninstall(a.purge, a.remove_app, a.keep_firewall, a.yes)
        if c == "version":
            from .common import appimage_path
            r = engine.run([engine.clam_bin('clamscan'), '--version'], env=engine.clam_env())
            say(f"{APP_NAME} {__version__}; ClamAV engine: {r.stdout.strip() or 'not found'}")
            if appimage_path():
                say(f"Running from: {appimage_path()}")
            return 0
    except KeyboardInterrupt:
        say("\nStopped.")
        return 130
    except RuntimeError as ex:
        say(f"Error: {ex}")
        return 2
    except SystemExit:
        raise
    except Exception as ex:     # never show a wall of Python to the user
        try:
            log_action("error", detail=f"{c}: {type(ex).__name__}: {ex}")
        except Exception:
            pass
        say(f"Something went wrong ({type(ex).__name__}: {ex}). Details were saved to the log; run: log")
        return 2
    return 0
