# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Command line + simple numbered menu."""
import argparse, getpass, os, re, shutil, sys, tempfile, time, zipfile
from pathlib import Path

from . import __version__, APP_NAME, theme
from .common import (ensure_dirs, load_config, save_config, delete_label, DELETE_CHOICES, read_log, read_state,
                     downloads_dir, watch_dirs, log_action, notify, write_state, valid_time, DATA, HOME, SCHEDULES,
                     WEEKDAYS)
from . import engine, quarantine, firewall, watch, emailscan, checkup, desktop, killer, lock, media, updater, pkgscan, arch_news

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


def ask_password(prompt):
    """Read a password: hidden from a terminal, or one line from a pipe. None = cancelled / nothing given."""
    try:
        if sys.stdin.isatty():
            return getpass.getpass(prompt + " ")
        ln = sys.stdin.readline()
        return ln.rstrip("\n") if ln else None
    except (EOFError, KeyboardInterrupt):
        return None


def unlock(action):
    """True if the action may go ahead (no master password set, or the right one was typed)."""
    ok, msg = lock.require(action, ask_password)
    if not ok:
        say(msg)
    return ok


def offer_master_password():
    """After protection is switched on: suggest a master password once (terminal only)."""
    cfg = load_config()
    if lock.is_set() or not cfg.get("offer_master_password", True):
        return
    say("Tip: set a master password so nobody else can switch this off: lock set")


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
        updater.check(notify_user=True)    # once a day at most; one pop-up per new version; quiet when offline
        arch_news.refresh(notify_user=True)  # Arch news, once a day, only on Arch-based systems
        arch_news.check_pacnew(notify_user=True)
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
            if watch.media_wanted():
                mok, mmsg = watch.media_on()
                say("USB drives and discs are scanned when they are opened." if mok else
                    "USB / disc scanning could not be turned on: " + mmsg)
            offer_master_password()
        return 0 if ok else 1
    if action == "off":
        if not unlock("watch-off"):
            return 1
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
        if not unlock("quarantine-delete-all"):
            return 1
        n = sum(quarantine.delete_item(m["id"]) for m in quarantine.list_items())
        say(f"Deleted {n} item(s).")
        return 0
    if not qid:
        say("Give the quarantine ID (see: quarantine list)")
        return 2
    if action == "restore":
        if not unlock("restore"):
            return 1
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
        st = firewall.status()
        if st.get("backend") == "ufw" and st.get("hardened") and not firewall.undo_possible(st):
            say("ufw is already active and hardened (" + (st.get("ufw") or {}).get("defaults", "") + "). Nothing to do.")
            return 0
        ok, msg = firewall.harden(steam_lan=steam_lan, out=say)
        say(msg)
        if ok:
            for ln in firewall.status_text():
                say(ln)
            say("Checking that games and stores can still be reached:")
            firewall.check_outbound(say)
        return 0 if ok else 1
    if action == "undo":
        if not unlock("firewall-undo"):
            return 1
        ok, msg = firewall.undo(out=say)
        say(msg)
        return 0 if ok else 1
    return 2


def cmd_packages():
    """Package Guard: screen cached AUR recipes and audit installed Flatpak apps and snaps."""
    rep = pkgscan.audit_all()
    for ln in pkgscan.report_lines(rep, "Package Guard: AUR build recipes, Flatpak apps and Snap packages"):
        say(ln)
    log_action("packages", detail=f"{len(rep.high)} high, {len(rep.medium)} medium, {len(rep.checked)} checked")
    return 1 if rep.high else 0


def cmd_scan_pkg(path):
    """Package Guard: screen a PKGBUILD / .install file (or a folder holding them) before building."""
    rep = pkgscan.scan_pkgbuild_file(path)
    for ln in pkgscan.report_lines(rep, f"Package Guard: screening {path}"):
        say(ln)
    if not rep.checked:
        return 2
    return 1 if rep.high else 0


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
    from . import outbound, outbound_control
    L.append("  Outbound Watch   : " + outbound.service_summary())
    if outbound_control.installed():
        L.append("  Outbound Control : " + outbound_control.status_lines()[0].replace("Outbound Control: ", ""))
    else:
        L.append("  Outbound Control : OFF (optional blocking)")
    sched = watch.schedule_text(cfg)
    L.append("  Scheduled scan   : " + ("OFF" if sched == "off" else
                                       sched + ("" if watch.schedule_is_on() else "  (timer not running - run: schedule apply)")))
    kinds = [x for x, on in (("USB drives / cards", cfg.get("media_usb")), ("discs", cfg.get("media_optical"))) if on]
    L.append("  USB / disc scan  : " + ((("ON" if watch.media_is_on() else "OFF (service not running)") +
                                         f" - {' and '.join(kinds)}, {cfg.get('media_scan_type')} scan") if kinds else "OFF"))
    L.append("  Master password  : " + ("set" if lock.is_set() else "not set"))
    L.append("  " + updater.status_line())
    an = arch_news.status_line()
    if an:
        L.append("  " + an)
    st = firewall.status()
    L.append("  Firewall         : " + firewall.summary(st))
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
    updater.check()                    # once a day at most; quiet when offline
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
        say("             settings update-check on|off | settings tray-minimize on|off | settings tray-autostart on|off")
        say("             settings arch-news on|off   (Arch news watch, Arch-based systems only)")
        return 0
    key, val = args[0], (args[1] if len(args) > 1 else "")
    if not unlock("settings"):
        return 1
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
    elif key in ("update-check", "tray-minimize", "tray-autostart", "arch-news", "arch-news-pause"):
        if val not in ("on", "off"):
            say(f"{key} must be on or off")
            return 2
        cfg[key.replace("-", "_")] = val == "on"
    elif key in ("appearance", "accent"):
        v = val.lower()
        ok = v in ("system", "light", "dark") if key == "appearance" else (
            v in theme.ACCENT_CHOICES or bool(re.fullmatch(r"#[0-9a-f]{6}", v)))
        if not ok:
            say(f"{key} must be one of: " + ("system light dark" if key == "appearance" else
                                             " ".join(theme.ACCENT_CHOICES) + " or #rrggbb"))
            return 2
        cfg[key] = v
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
    if key == "tray-autostart":
        desktop.tray_autostart_apply(cfg)
    log_action("settings", detail=f"{key} = {val}")
    say(f"Saved: {key} = {val}")
    return 0


def cmd_uninstall(purge=False, remove_app=False, keep_firewall=False, yes=False):
    """Remove Linux Guard: services, menu entries, firewall zone; optionally data and the app file."""
    say("Uninstall will:")
    say("  - stop and remove the Downloads watch, the automatic update timer, the scheduled scan and the USB / disc scanner")
    say("  - remove the app-menu entry and desktop icon")
    if not keep_firewall:
        say("  - put the firewall back to its previous default zone and delete the 'linux-guard' zone (asks for your password)")
    if purge:
        say(f"  - DELETE signatures, settings, log and the quarantine ({DATA}) - quarantined files are deleted too")
    if remove_app:
        say("  - delete the Linux Guard app file itself")
    if lock.is_set() and not unlock("uninstall"):
        return 1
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
        action, detail = lock.friendly_log(r)
        say(f"{r['time']}  {action:<18} {r.get('path', '')}  {detail}")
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
  s) Scheduled scan       m) USB / disc scanning       p) Master password       b) Report a bug
  o) Outbound connections and games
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
        elif c == "b":
            cmd_report_bug()
        elif c == "s":
            cmd_schedule("status")
            a = input("off / daily / weekly / monthly / yearly (Enter = no change): ").strip().lower()
            if a in SCHEDULES:
                t = input("quick or full scan? [quick]: ").strip().lower() or "quick"
                at = input("time HH:MM [12:30]: ").strip() or "12:30"
                cmd_schedule(a, t if t in ("quick", "full") else "quick", at if valid_time(at) else "12:30")
        elif c == "m":
            cmd_media("status")
            a = input("on / off / scan (Enter = back): ").strip().lower()
            if a in ("on", "off", "scan"):
                cmd_media(a)
        elif c == "p":
            cmd_lock("status")
            a = input("set / change / off (Enter = back): ").strip().lower()
            if a in ("set", "change", "off"):
                cmd_lock(a)
        elif c == "o":
            main(["outbound", "programs"])
        elif c == "u":
            purge = input("Also delete signatures, settings and the quarantine (quarantined files are deleted)? [y/N]: ").strip().lower().startswith("y")
            app = input("Also delete the Linux Guard app file itself? [y/N]: ").strip().lower().startswith("y")
            cmd_uninstall(purge, app)
        elif c == "0":
            return 0


def cmd_schedule(how=None, scan_type=None, at=None, day=None):
    """Show or change the scheduled scan."""
    cfg = load_config()
    if how in (None, "status"):
        st = watch.schedule_text(cfg)
        say("Scheduled scan: " + ("OFF" if st == "off" else st))
        if st != "off":
            a, e = watch.unit_state(watch.SCAN_TIMER)
            say(f"  timer {a}, {e}")
        last = read_state("last_scheduled_scan.json")
        if last and last.get("time"):
            say("  last run: " + time.strftime("%Y-%m-%d %H:%M", time.localtime(last["time"])) +
                f" ({last.get('type')}, {last.get('scanned', 0)} files, {last.get('found', 0)} found)")
        say("Change with: schedule daily|weekly|monthly|yearly [--type quick|full] [--time HH:MM] [--day Mon]"
            " | schedule off")
        return 0
    if how != "apply":
        if scan_type and scan_type not in ("quick", "full"):
            say("--type must be quick or full")
            return 2
        if at and not valid_time(at):
            say("--time must look like 12:30 (24-hour clock)")
            return 2
        if day and day.capitalize()[:3] not in WEEKDAYS:
            say("--day must be one of: " + " ".join(WEEKDAYS))
            return 2
        if not unlock("schedule"):
            return 1
        if how == "off" and not scan_type:
            cfg["schedule"] = "off"
            cfg["schedule_full"] = "off"
        k_how, k_time, k_day = watch._sched_keys(scan_type or "quick")
        cfg[k_how] = how
        if at:
            hh, mm = at.split(":")
            cfg[k_time] = f"{int(hh):02d}:{mm}"
        if day:
            cfg[k_day] = day.capitalize()[:3]
        save_config(cfg)
        log_action("settings", detail="schedule = " + watch.schedule_text(cfg))
    ok, msg = watch.schedule_apply(cfg)
    st = watch.schedule_text(cfg)
    if ok:
        say("Scheduled scan is OFF." if st == "off" else f"Scheduled scan is ON: {st}. A laptop that was off at that "
            "time runs the scan soon after it starts.")
        if st != "off":
            offer_master_password()
    else:
        say("The setting is saved, but the timer could not be changed: " + msg)
    return 0 if ok else 1


def cmd_scheduled_scan(scan_type=None):
    """Run by the scan timers: quick or full (the --type given by the timer), with desktop notifications."""
    prepare()
    cfg = load_config()
    how = scan_type or "quick"
    engine.refresh_if_needed(out=(lambda *a: None))   # same rules as any scan (setting, interval, back-off)
    if not engine.have_signatures():
        notify("Linux Guard", "Scheduled scan skipped: no virus signatures yet. Connect to the internet and update.")
        say("no virus signatures - scheduled scan skipped")
        return 2
    if how == "full":
        paths, skip = [str(HOME)], cfg.get("scan_exclude") or []
    else:
        paths, skip = checkup.quick_targets(), None
    notify("Linux Guard", f"Scheduled {how} scan started.")
    say(f"scheduled {how} scan: " + ", ".join(paths))
    log_action("scheduled-scan-start", detail=how)
    res = engine.scan_paths(paths, skip_dirs=skip)
    if res.detections:
        quarantine.apply_policy_all(res.detections, source="scheduled", notify_user=True)
        for d in res.detections:
            say(f"FOUND {d.threat} in {d.path} -> {d.action}")
    if res.engine_failed and not res.detections:
        notify("Linux Guard", "The scheduled scan could not check your files (the virus scanner failed). "
               "Open Linux Guard for details.", "critical")
        say("the virus scanner failed: " + "; ".join(res.errors[:2]))
    elif not res.detections:
        notify("Linux Guard", f"Scheduled {how} scan finished: {res.scanned} file(s), no threats found.")
    else:
        notify("Linux Guard", f"Scheduled {how} scan finished: {len(res.detections)} threat(s) found and dealt with.",
               "critical")
    try:
        write_state("last_scheduled_scan.json", {"time": time.time(), "type": how, "scanned": res.scanned,
                                                 "found": len(res.detections), "failed": res.engine_failed})
    except OSError:
        pass
    log_action("scheduled-scan", detail=f"{how}: {res.scanned} files, {len(res.detections)} found")
    say(f"scanned {res.scanned} file(s) in {res.seconds:.0f} s, {len(res.detections)} found")
    return 1 if any(d.kind == "malware" for d in res.detections) else (2 if res.engine_failed else 0)


def cmd_media(action="status", value=None):
    """USB drives (USB-A / USB-C), memory cards and discs."""
    cfg = load_config()
    if action == "status":
        a, e = watch.unit_state(watch.MEDIA_UNIT)
        say(f"USB / disc scanning: service {a}, {e}")
        say(f"  USB drives and memory cards: {'ON' if cfg.get('media_usb') else 'OFF'}")
        say(f"  CDs and DVDs               : {'ON' if cfg.get('media_optical') else 'OFF'}")
        say(f"  scan type                  : {cfg.get('media_scan_type')}")
        for m in media.removable_mounts(cfg):
            say(f"  mounted now: {m.what} at {m.dest} ({m.source})")
        say("Change with: media on|off | media usb on|off | media disc on|off | media type quick|full | media scan")
        return 0
    if action == "scan":
        prepare()
        res = media.scan_now(cfg, log=say)
        if not res:
            say("No USB drive, memory card or disc is mounted (open it in Dolphin first), "
                "or scanning that kind of drive is switched off.")
            return 0
        return 1 if any(r and any(d.kind == "malware" for d in r.detections) for _m, r in res) else 0
    if action == "on":
        if not (cfg.get("media_usb") or cfg.get("media_optical")):
            cfg["media_usb"] = cfg["media_optical"] = True
            save_config(cfg)
        ok, msg = watch.media_on()
        say("USB drives, memory cards and discs are now scanned when they are opened." if ok else
            "Could not turn it on: " + msg)
        if ok:
            offer_master_password()
        return 0 if ok else 1
    if not unlock("media"):
        return 1
    if action == "off":
        ok, msg = watch.media_off()
        say("USB / disc scanning is OFF." if ok else "Could not turn it off: " + msg)
        return 0 if ok else 1
    if action in ("usb", "disc"):
        if value not in ("on", "off"):
            say(f"media {action} needs on or off")
            return 2
        cfg["media_usb" if action == "usb" else "media_optical"] = value == "on"
    elif action == "type":
        if value not in ("quick", "full"):
            say("media type needs quick or full")
            return 2
        cfg["media_scan_type"] = value
    save_config(cfg)
    log_action("settings", detail=f"media {action} = {value}")
    if watch.unit_state(watch.MEDIA_UNIT)[1] == "enabled" or watch.media_is_on():
        ok, msg = watch.media_apply(cfg)
        if not ok:
            say("Saved, but the service could not be updated: " + msg)
    say(f"Saved: media {action} = {value}")
    return 0


def cmd_media_run():
    prepare()

    def log(m):
        print(time.strftime("%H:%M:%S ") + m, flush=True)
    media.run_media(log=log)
    return 0


def cmd_updates(action="status"):
    if action == "on":
        ok, msg = watch.timer_on()
        say("Automatic signature updates every 6 hours: " + ("ON" if ok else "could not be turned on: " + msg))
        return 0 if ok else 1
    if action == "off":
        if not unlock("timer-off"):
            return 1
        ok, msg = watch.timer_off()
        say("Automatic signature updates are OFF." if ok else "Could not turn them off: " + msg)
        return 0 if ok else 1
    a, e = watch.unit_state(watch.UPD_TIMER)
    say(f"Automatic signature updates: {'ON' if a == 'active' else 'OFF'} (timer {a}, {e})")
    return 0


def cmd_lock(action="status"):
    """Master password: set | change | off | status | reset | migrate."""
    if action == "migrate":
        ok, msg = lock.migrate()
        say(msg or "No old master password needs to be moved.")
        return 0 if ok else 1
    if action == "status":
        say("Master password: " + ("set" if lock.is_set() else "not set"))
        status, _ = lock.state()
        if status == "broken":
            say(lock.BROKEN)
        elif status == "legacy":
            say("The master password is still in the old user folder. Run: linux-guard lock migrate")
        elif status == "protected":
            say(f"Stored in protected storage: {lock.LOCK_FILE}")
        if lock.is_set():
            say("It is asked before: " + "; ".join(lock.ACTIONS[k] for k in
                                                   ("watch-off", "timer-off", "schedule", "media", "firewall-undo",
                                                    "settings", "restore", "uninstall")) + ".")
        else:
            say("Set one with: lock set")
        return 0
    if action == "reset":
        ok, msg = lock.reset_with_admin()
        say(msg)
        return 0 if ok else 1
    if action == "off":
        if not lock.is_set():
            say("No master password is set.")
            return 0
        pw = ask_password("Linux Guard master password (to turn off the master password):")
        ok, msg = lock.remove(pw)
        say(msg)
        return 0 if ok else 1
    if action in ("set", "change"):
        cur = None
        if lock.is_set():
            cur = ask_password("Current Linux Guard master password (to change the master password):")
            if cur is None:
                say("Cancelled - nothing was changed.")
                return 1
            if not lock.verify(cur):
                say("The current master password is wrong." + (f" Wait {lock.paused_for()} s." if lock.paused_for() else "") +
                    chr(10) + lock.FORGOT_HINT)
                return 1
        new = ask_password(f"New Linux Guard master password (at least {lock.MIN_LEN} characters):")
        if new is None:
            say("Cancelled.")
            return 1
        why = lock.check_strength(new)
        if why:
            say(why)
            return 2
        again = ask_password("Type it again:")
        if again != new:
            say("The two passwords are not the same - nothing was changed.")
            return 2
        ok, msg = lock.set_password(new, cur)
        say(msg + (" It is asked before Linux Guard's protection is switched off or its settings change. If you "
                   "forget it: linux-guard lock reset (Enter your root password to reset the master password)." if ok else ""))
        return 0 if ok else 1
    return 2


BUG_URL = "https://github.com/anyones2019-cloud/linux-guard/issues/new?template=bug_report.yml"


def redact(text):
    """Home folder paths become ~ (and the user name is left out) before anything is shared."""
    home = str(HOME).rstrip("/")
    out = text.replace(home + "/", "~/")
    out = out.replace(home, "~")
    user = os.environ.get("USER") or os.path.basename(home)
    if user and len(user) > 2:
        out = out.replace(f"/run/media/{user}/", "/run/media/USER/").replace(f"/media/{user}/", "/media/USER/")
    return out


def bug_report_text():
    """Version, system and status lines for a bug report (home paths redacted)."""
    import platform
    distro = ""
    try:
        for ln in open("/etc/os-release", encoding="utf-8", errors="replace"):
            if ln.startswith("PRETTY_NAME="):
                distro = ln.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    r = engine.run([engine.clam_bin("clamscan"), "--version"], env=engine.clam_env(), timeout=30)
    L = [f"Linux Guard {__version__}",
         f"System: {distro or 'unknown'}; kernel {platform.release()}; "
         f"desktop {os.environ.get('XDG_CURRENT_DESKTOP', '?')} ({os.environ.get('XDG_SESSION_TYPE', '?')})",
         f"ClamAV: {r.stdout.strip() or 'not found'}", ""]
    try:
        L += status_lines()
    except Exception as e:
        L.append(f"(status could not be read: {type(e).__name__}: {e})")
    L += ["", "Last log lines:"]
    for rec in read_log(15):
        action, detail = lock.friendly_log(rec)
        L.append(f"{rec.get('time', '')}  {action}  {rec.get('path', '')}  {detail}")
    return redact("\n".join(L))


def open_url(url):
    """Open a web page in the user's browser. True if a browser could be asked to."""
    for cmd in (["xdg-open", url], ["kde-open", url], ["gio", "open", url]):
        if shutil.which(cmd[0]):
            env = dict(os.environ)
            for k in ("LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME", "QT_QPA_PLATFORMTHEME", "QT_QPA_PLATFORM"):
                env.pop(k, None)              # the browser must not inherit the AppImage's settings
            try:
                import subprocess
                subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 start_new_session=True)
                return True
            except OSError:
                continue
    return False


def cmd_report_bug(no_browser=False):
    say("Thanks for reporting a problem. Copy everything between the lines into the bug report")
    say("(home folder paths are shown as ~):")
    say("-" * 70)
    say(bug_report_text())
    say("-" * 70)
    if not no_browser and open_url(BUG_URL):
        say("The bug report form is opening in your web browser (you need a GitHub account).")
    else:
        say("Open this page to write the report: " + BUG_URL)
    say("Security problems: please don't post them publicly - see SECURITY.md (private reporting on GitHub).")
    return 0


def cmd_gui_check(seconds=3.0, screenshot=None, size=None):
    """Open the window, let it run for a few seconds, close it. Used by the distro smoke tests to
    prove the GUI starts (offscreen, X11 or Wayland). Exit code 0 = the window was shown."""
    from . import qtlibs
    libs = qtlibs.preload_fallback_libs()
    bundled = sorted(k for k, v in libs.items() if v == "bundled")
    missing = sorted(k for k, v in libs.items() if v == "missing")
    try:
        from . import gui
        from PySide6.QtWidgets import QApplication
        from PySide6.QtCore import QTimer
    except Exception as e:
        say(f"GUI CHECK FAILED: Qt could not be loaded ({e})")
        return 1
    theme = gui.setup_qt_env()
    app = gui.make_app()
    dark = gui.apply_palette(app)
    w = gui.Main()
    if size:
        wd, ht = (int(x) for x in str(size).lower().split("x"))
        w.setMinimumSize(1, 1)                 # like a tiling window manager that ignores the minimum
        w.resize(wd, ht)
    w.show()
    QTimer.singleShot(int(seconds * 1000), app.quit)
    app.exec()
    shown = w.isVisible() or w.windowHandle() is not None
    if screenshot:
        w.grab().save(screenshot)
    w.timer.stop()
    for wk in (w.worker, w.status_worker):
        if wk and wk.isRunning():
            wk.wait(15000)
    say(f"GUI CHECK {'OK' if shown else 'FAILED'}: platform={app.platformName()}; style={app.style().name()}; "
        f"theme={theme or 'none'}; colours={'dark' if dark else 'light'}; "
        f"icon={'ok' if not app.windowIcon().isNull() else 'MISSING'}; size={w.width()}x{w.height()}"
        f"; fallback libraries used: {', '.join(bundled) or ('none (system has them)' if libs else 'no fallback folder')}"
        + (f"; not available: {', '.join(missing)}" if missing else ""))
    return 0 if shown else 1


def cmd_self_update(check_only=False):
    """Check for a newer release and install it (download, sha256sum check, `install`)."""
    ensure_dirs()
    if check_only:
        a = updater.check(force=True)
        say(f"Linux Guard {a['version']} is out (you have {__version__}). Run: linux-guard self-update" if a else
            f"{APP_NAME} {__version__} is the newest version (or GitHub could not be reached).")
        return 0
    if not unlock("self-update"):
        return 1
    ok, msg = updater.self_update(out=say)
    say(msg)
    return 0 if ok else 1


def cmd_tray():
    """Tray icon only (no window until you ask for it). Exits quietly when the desktop has no tray."""
    try:
        from . import gui
    except Exception:
        return 0
    return gui.main(tray_only=True)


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
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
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
    su = sub.add_parser("self-update", help="install the newest Linux Guard release (checked with SHA256SUMS)")
    su.add_argument("--check", action="store_true", help="only say whether a newer version is out")
    sub.add_parser("tray", help="start the system tray icon (used at login; quiet if there is no tray)")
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
    sc = sub.add_parser("schedule", help="scheduled scan: status | off | daily | weekly | monthly | yearly | apply")
    sc.add_argument("how", nargs="?", default="status", choices=["status", "apply"] + list(SCHEDULES))
    sc.add_argument("--type", dest="scan_type", choices=["quick", "full"])
    sc.add_argument("--time", dest="at", metavar="HH:MM")
    sc.add_argument("--day", help="weekday for weekly scans (Mon ... Sun)")
    ss = sub.add_parser("scheduled-scan")
    ss.add_argument("--type", dest="scan_type", choices=["quick", "full"])
    md = sub.add_parser("media", help="USB drive / disc scanning: status | on | off | usb on|off | disc on|off | "
                                       "type quick|full | scan")
    md.add_argument("action", nargs="?", default="status", choices=["status", "on", "off", "usb", "disc", "type", "scan"])
    md.add_argument("value", nargs="?")
    sub.add_parser("media-run")
    up = sub.add_parser("updates", help="automatic signature updates: status | on | off")
    up.add_argument("action", nargs="?", default="status", choices=["status", "on", "off"])
    lk = sub.add_parser("lock", help="master password: status | set | change | off | reset | migrate")
    lk.add_argument("action", nargs="?", default="status",
                    choices=["status", "set", "change", "off", "reset", "migrate"])
    gc = sub.add_parser("gui-check", help="start the window for a few seconds and report (for testing)")
    gc.add_argument("--seconds", type=float, default=3.0)
    gc.add_argument("--size", help="window size WIDTHxHEIGHT, e.g. 1024x544 (checks the layout of a small window)")
    gc.add_argument("--screenshot", metavar="FILE.png")
    rb = sub.add_parser("report-bug", help="open the bug report form and print the details to paste into it")
    rb.add_argument("--no-browser", action="store_true", help="only print, don't open the web page")
    sub.add_parser("packages", help="Package Guard: screen cached AUR recipes, audit Flatpak and Snap permissions")
    sp = sub.add_parser("scan-pkg", help="Package Guard: screen a PKGBUILD or .install file (or folder) before building")
    an = sub.add_parser("arch-news", help="Arch news: recent official Arch Linux news (Arch-based systems only)")
    an.add_argument("--all", action="store_true", help="show every saved post, not only the recent ones")
    an.add_argument("--mark-read", action="store_true", help="mark the saved Arch news as read")
    an.add_argument("--hook-pre", action="store_true", help=argparse.SUPPRESS)
    an.add_argument("--hook-post", action="store_true", help=argparse.SUPPRESS)
    an.add_argument("--hook-snapshot", action="store_true", help=argparse.SUPPRESS)
    sub.add_parser("pacnew", help="list .pacnew and .pacsave files under /etc (Arch-based systems only)")
    sp.add_argument("path", help="PKGBUILD, .install file, or a folder that holds them")
    from . import outbound_cli
    outbound_cli.add_parser(sub)
    sub.add_parser("outbound-run")          # background service
    sub.add_parser("version")
    a = p.parse_args(argv)
    c = a.cmd
    try:
        readonly_outbound = c == "outbound" and a.action in (
            "list", "report", "status", "games", "programs", "lookup", "lists")
        first_run = c in ("gui", "tray") or (c is None and bool(os.environ.get("WAYLAND_DISPLAY") or
                                                                  os.environ.get("DISPLAY")))
        if c not in ("uninstall", "install", "version") and not readonly_outbound:
            # drop a duplicate menu entry / re-point services after a move
            desktop.reconcile(first_run=first_run,
                              enable_outbound=not (c == "outbound" and a.action == "off"))
        elif readonly_outbound:
            desktop.enable_outbound_after_upgrade()
        gui_start = c in ("gui", "tray") or (c is None and (os.environ.get("WAYLAND_DISPLAY") or
                                                           os.environ.get("DISPLAY")))
        background = c in ("watch-run", "media-run", "outbound-run", "scheduled-scan", "startup", "gui-check")
        skip_lock = c in ("version", "uninstall", "install") or (
            c == "lock" and getattr(a, "action", "") in ("reset", "migrate"))
        if not gui_start and not background and not skip_lock:
            st_lock, _ = lock.state()
            if st_lock == "legacy" or (st_lock == "protected" and lock.LEGACY_FILE.exists()):
                ok, msg = lock.migrate(gui=False, automatic=True)
                if msg:
                    print(msg, file=sys.stderr, flush=True)
            elif st_lock == "broken":
                print(lock.BROKEN, file=sys.stderr, flush=True)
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
        if c == "schedule":
            return cmd_schedule(a.how, a.scan_type, a.at, a.day)
        if c == "scheduled-scan":
            return cmd_scheduled_scan(a.scan_type)
        if c == "media":
            return cmd_media(a.action, a.value)
        if c == "media-run":
            return cmd_media_run()
        if c == "updates":
            return cmd_updates(a.action)
        if c == "lock":
            return cmd_lock(a.action)
        if c == "gui-check":
            return cmd_gui_check(a.seconds, a.screenshot, a.size)
        if c == "report-bug":
            return cmd_report_bug(a.no_browser)
        if c == "email":
            return cmd_email(a.full, a.client, a.no_update)
        if c == "quarantine":
            return cmd_quarantine(a.action, a.id)
        if c == "outbound":
            return outbound_cli.run(a, say)
        if c == "outbound-run":
            from . import outbound
            return outbound.run_watch(say, background=True)
        if c == "firewall":
            return cmd_firewall(a.action, True if a.steam_lan else None)
        if c == "checkup":
            return cmd_checkup(a.no_update)
        if c == "packages":
            return cmd_packages()
        if c == "scan-pkg":
            return cmd_scan_pkg(a.path)
        if c == "arch-news":
            if a.hook_snapshot:
                arch_news.snapshot_pacnew()
                return 0
            if a.hook_pre:
                return arch_news.hook_pre()
            if a.hook_post:
                return arch_news.hook_post()
            if a.mark_read:
                say(arch_news.mark_read())
                return 0
            for ln in arch_news.listing(show_all=a.all):
                say(ln)
            if arch_news.is_arch():
                say("")
                for ln in arch_news.pacnew_lines(notify_user=False):
                    say(ln)
            return 0
        if c == "pacnew":
            for ln in arch_news.pacnew_lines(notify_user=False):
                say(ln)
            return 0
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
        if c == "self-update":
            return cmd_self_update(a.check)
        if c == "tray":
            return cmd_tray()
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
            from . import outbound
            try:
                _, msg = outbound.enable_default(exe=watch.exe_for_units())
            except (RuntimeError, OSError) as e:
                msg = str(e)
            state, _ = outbound.service_status()
            if msg and state != "ON":
                say("Outbound Watch (background, monitor only): could not be turned on: " + msg)
            else:
                say("Outbound Watch (background, monitor only): " + state)
            say("Outbound Control (blocking) was not changed by install-desktop.")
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
