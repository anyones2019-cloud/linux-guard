# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""USB drives (USB-A and USB-C), memory cards and CDs / DVDs: scan them when they are mounted.

Runs in your own session (systemd user service 'media-run'), so it needs no root and no udev rule.
It watches the mount table (the kernel wakes us through poll() on /proc/self/mounts when anything
is mounted or unmounted) and looks in /sys to tell what kind of device each mount is on. A drive is
scanned once per time it is mounted. Files only become readable once the drive is mounted (Dolphin
or the KDE device notifier does that when you open it), so that is when the scan runs."""
import os, select, time
from dataclasses import dataclass

from .common import DATA, load_config, log_action, notify, read_state, write_state
from . import engine, quarantine

SYS_BLOCK = "/sys/class/block"
SETTLE_SECS = 3                  # let the desktop finish mounting before we start reading
POLL_MS = 5000
TELL_AFTER = 10                  # a drive still not opened after this long gets one "open it to scan" note
QUICK_DEPTH = 3                  # quick scan: the top of the drive and three folder levels down
QUICK_MAX_FILES = 20000
SKIP_FS = {"proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "overlay", "autofs",
           "squashfs", "fuse.squashfs", "fuse.AppImage", "nfs", "nfs4", "cifs", "smb3", "fuse.sshfs",
           "fuse.portal", "fuse.gvfsd-fuse", "efivarfs", "bpf", "tracefs", "debugfs", "securityfs",
           "pstore", "configfs", "mqueue", "hugetlbfs", "fusectl", "binfmt_misc", "ramfs", "nsfs"}
KIND_LABEL = {"usb": "USB drive", "card": "memory card", "optical": "disc"}


@dataclass
class Mount:
    key: str          # unique for this mount (boot + kernel mount id)
    dest: str         # where it is mounted
    source: str       # /dev/...
    fstype: str
    kind: str         # usb | card | optical
    dev: str          # kernel name of the device (sdb1, sr0, mmcblk0p1)

    @property
    def label(self):
        return os.path.basename(self.dest.rstrip("/")) or self.dest

    @property
    def what(self):
        return f"{KIND_LABEL.get(self.kind, 'drive')} '{self.label}'"


def _unescape(s):
    return s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")


def boot_id():
    try:
        with open("/proc/sys/kernel/random/boot_id") as f:
            return f.read().strip()
    except OSError:
        return ""


def mountinfo(path="/proc/self/mountinfo"):
    """[(mount_id, dest, fstype, source)] from the kernel's mount table."""
    rows = []
    try:
        with open(path) as f:
            for ln in f:
                left, sep, right = ln.partition(" - ")
                if not sep:
                    continue
                a, b = left.split(), right.split()
                if len(a) < 5 or len(b) < 2:
                    continue
                rows.append((a[0], _unescape(a[4]), b[0], _unescape(b[1])))
    except OSError:
        pass
    return rows


def _read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def _disk_of(name, sysb=SYS_BLOCK):
    """The whole-disk sysfs folder of a block device (a partition's parent; dm devices are followed to
    the device under them, so an encrypted USB stick still counts as USB)."""
    p = os.path.realpath(os.path.join(sysb, name))
    for _ in range(4):
        slaves = os.path.join(p, "slaves")
        try:
            under = sorted(os.listdir(slaves))
        except OSError:
            under = []
        if under:
            p = os.path.realpath(os.path.join(slaves, under[0]))
            continue
        break
    if os.path.exists(os.path.join(p, "partition")):
        p = os.path.dirname(p)
    return p


def device_kind(name, sysb=SYS_BLOCK):
    """usb | card | optical | None (internal disk, loop device, anything else)."""
    if not name or name.startswith(("loop", "ram", "zram", "nbd")):
        return None
    disk = _disk_of(name, sysb)
    dname = os.path.basename(disk)
    if dname.startswith("sr") or _read(os.path.join(disk, "device/type")) == "5":
        return "optical"
    if "/usb" in disk:                      # USB-A and USB-C sticks, USB card readers, USB disks
        return "usb"
    if dname.startswith("mmcblk") and _read(os.path.join(disk, "removable")) != "0":
        return "card"
    if dname.startswith("mmcblk") and _read(os.path.join(disk, "device/type")) == "SD":
        return "card"
    return None


def _wanted(kind, cfg):
    if kind == "optical":
        return bool(cfg.get("media_optical"))
    return bool(cfg.get("media_usb"))           # USB drives and memory cards share one switch


def removable_mounts(cfg=None, rows=None, sysb=SYS_BLOCK, boot=None):
    """Mounted USB drives / memory cards / discs that the settings say to scan."""
    cfg = cfg or load_config()
    boot = boot if boot is not None else boot_id()
    out, seen_dest = [], set()
    for mid, dest, fstype, source in (rows if rows is not None else mountinfo()):
        if fstype in SKIP_FS or not source.startswith("/dev/") or dest in ("/", "/boot", "/boot/efi"):
            continue
        if "/.mount_" in dest or engine.under(dest, str(DATA)):
            continue
        name = os.path.basename(os.path.realpath(source)) if os.path.exists(source) else os.path.basename(source)
        kind = device_kind(name, sysb)
        if not kind or not _wanted(kind, cfg) or dest in seen_dest:
            continue
        seen_dest.add(dest)                  # bind mounts of the same drive: scan once
        out.append(Mount(f"{boot}:{mid}", dest, source, fstype, kind, name))
    return out


def plugged_unmounted(rows=None, sysb=SYS_BLOCK):
    """{device: kind} for USB drives, cards and discs that are present but not mounted (yet)."""
    mounted_devs = set()
    for _mid, _dest, _fs, source in (rows if rows is not None else mountinfo()):
        if source.startswith("/dev/"):
            mounted_devs.add(os.path.basename(os.path.realpath(source)) if os.path.exists(source)
                             else os.path.basename(source))
    out = {}
    try:
        names = sorted(os.listdir(sysb))
    except OSError:
        return out
    for n in names:
        p = os.path.realpath(os.path.join(sysb, n))
        if os.path.exists(os.path.join(p, "partition")):
            continue                          # judged with its disk
        kind = device_kind(n, sysb)
        if not kind or _read(os.path.join(p, "size")) in ("", "0"):
            continue                          # empty drive / no disc in it
        parts = [n] + [c for c in names if c.startswith(n) and c != n]
        if not any(x in mounted_devs for x in parts):
            out[n] = kind
    return out


# ------------------------------------------------------------------ scanning
def quick_files(root, depth=QUICK_DEPTH, cap=QUICK_MAX_FILES, max_mb=500):
    """Files at the top of a drive and `depth` folder levels down (hidden ones included: malware on
    sticks likes hidden folders). Symlinks are never followed. Returns (files, skipped_big, capped)."""
    files, big = [], 0
    limit = max_mb * 1024 * 1024
    root = os.path.abspath(root)
    base = root.rstrip("/").count("/")
    for cur, dirs, names in os.walk(root, onerror=lambda e: None):
        level = cur.rstrip("/").count("/") - base
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(cur, d))) if level < depth else []
        for n in sorted(names):
            fp = os.path.join(cur, n)
            if "\n" in fp:
                continue
            try:
                st = os.lstat(fp)
            except OSError:
                continue
            if not (st.st_mode & 0o170000 == 0o100000):
                continue
            if st.st_size > limit:
                big += 1
                continue
            files.append(fp)
            if len(files) >= cap:
                return files, big, True
    return files, big, False


def scan_mount(m, cfg=None, log=print, notify_fn=notify, is_mounted=os.path.ismount):
    """Scan one mounted drive. Returns the engine ScanResult (or None if the drive went away)."""
    cfg = cfg or load_config()
    how = cfg.get("media_scan_type", "quick")
    if not os.path.isdir(m.dest):
        return None
    if not engine.have_signatures():
        engine.seed_from_bundle()
    notify_fn("Linux Guard", f"Checking {m.what} for malware ({how} scan)...")
    log(f"{m.what} mounted at {m.dest} ({m.source}, {m.fstype}): {how} scan")
    log_action("media-scan-start", m.dest, f"{m.kind} {m.source} {how}")
    capped = False
    notes = []
    if how == "full":
        files, big = engine.collect_files([m.dest], cfg["max_file_mb"], notes=notes)
    else:
        files, big, capped = quick_files(m.dest, max_mb=cfg["max_file_mb"])
    files = [f for f in files if not engine.is_own_or_squash_path(f)]
    gone = lambda: not is_mounted(m.dest)                 # noqa: E731  stop if the drive is pulled out
    res = engine.scan_paths([m.dest], files=files, cancel=gone)
    res.skipped += big
    res.notes += notes
    if gone():
        log(f"{m.what} was removed during the scan")
        log_action("media-scan-stopped", m.dest, "drive removed")
        notify_fn("Linux Guard", f"{m.what} was removed before the check finished.")
        return res
    if res.engine_failed and not res.detections:
        log("the virus scanner failed: " + "; ".join(res.errors[:2]))
        log_action("media-scan-failed", m.dest, "; ".join(res.errors[:2]))
        notify_fn("Linux Guard", f"Could not check {m.what}: the virus scanner failed. Open Linux Guard for details.",
                  "critical")
        return res
    if res.detections:
        quarantine.apply_policy_all(res.detections, source=m.kind)
        bad = [d for d in res.detections if d.kind == "malware"]
        lines = [f"{os.path.basename(d.path)}: {d.threat} ({d.action})" for d in res.detections[:4]]
        more = len(res.detections) - 4
        notify_fn(f"Linux Guard: {'threat' if bad else 'suspicious file'} on {m.what}",
                  "\n".join(lines) + (f"\n... and {more} more" if more > 0 else ""), "critical" if bad else "normal")
        for d in res.detections:
            log(f"FOUND {d.threat} in {d.path} -> {d.action}")
    else:
        extra = f" (first {len(files)} files; run a full scan of the drive for the rest)" if capped else ""
        notify_fn("Linux Guard", f"{m.what}: no threats found in {res.scanned} file(s){extra}.")
        log(f"{m.what}: {res.scanned} file(s) clean{extra}")
    log_action("media-scan", m.dest, f"{res.scanned} files, {len(res.detections)} found" +
               (", capped" if capped else ""))
    return res


# ------------------------------------------------------------------ the watcher
def _state():
    st = read_state("media.json", {}) or {}
    return st if isinstance(st, dict) else {}


def _save_state(boot, scanned, announced):
    try:
        write_state("media.json", {"boot": boot, "scanned": sorted(scanned)[-200:],
                                   "announced": sorted(announced)[-100:]})
    except OSError:
        pass


DISK_BY = "/dev/disk"


def device_identity(dev, sysb=SYS_BLOCK, by=DISK_BY):
    """'dev|ID' for a plugged-in drive or disc: its filesystem UUID or label (from /dev/disk/by-uuid,
    by-label), otherwise its size. The same disc in the same drive gives the same identity after a
    log-in or a reboot, a different disc gives a new one."""
    ids = []
    for kind in ("by-uuid", "by-label"):
        d = os.path.join(by, kind)
        try:
            names = sorted(os.listdir(d))
        except OSError:
            continue
        for n in names:
            try:
                tgt = os.path.basename(os.path.realpath(os.path.join(d, n)))
            except OSError:
                continue
            if tgt == dev or (tgt.startswith(dev) and tgt != dev):
                ids.append(f"{kind[3:]}={n}")
        if ids:
            break
    if not ids:
        ids.append("size=" + (_read(os.path.join(sysb, dev, "size")) or "?"))
    return f"{dev}|{','.join(ids)}"


def run_media(log=print, stop=None, poll_ms=POLL_MS, settle=SETTLE_SECS, notify_fn=notify):
    """Main loop of the 'media-run' service."""
    boot = boot_id()
    st = _state()
    scanned = set(st.get("scanned", [])) if st.get("boot") == boot else set()
    # drives / discs already announced ("... found, open it to scan"), kept in the state folder so logging
    # in again, a restart of this service or opening the window does not announce the same disc again
    announced = set(st.get("announced", []))
    told = {}                                  # device -> time first seen unmounted (0 = already told)
    cfg = load_config()
    log("watching for USB drives (USB-A / USB-C), memory cards and discs: "
        f"USB {'on' if cfg.get('media_usb') else 'off'}, discs {'on' if cfg.get('media_optical') else 'off'}, "
        f"{cfg.get('media_scan_type')} scan")
    log_action("media-watch-started")
    try:
        mf = open("/proc/self/mounts")
        pl = select.poll()
        pl.register(mf, select.POLLPRI | select.POLLERR)
    except OSError:
        mf, pl = None, None
    pending = {}                               # key -> time first seen
    while not (stop and stop()):
        cfg = load_config()
        rows = mountinfo()
        now = time.time()
        current = {m.key: m for m in removable_mounts(cfg, rows, boot=boot)}
        for k in list(pending):
            if k not in current:
                pending.pop(k)
        for k in current:
            if k not in scanned and k not in pending:
                pending[k] = now
        for k, t0 in sorted(pending.items(), key=lambda kv: kv[1]):
            if now - t0 < settle:
                continue
            pending.pop(k)
            scanned.add(k)
            _save_state(boot, scanned, announced)
            try:
                scan_mount(current[k], cfg, log, notify_fn)
            except Exception as e:             # keep watching whatever happens
                log(f"scan error: {e}")
                log_action("media-error", current[k].dest, str(e))
        scanned &= set(current)                # unmounted: forget it (the kernel reuses mount ids)
        try:
            waiting, look_ok = plugged_unmounted(rows), True
        except OSError:
            waiting, look_ok = {}, False
        for dev, kind in waiting.items():
            since = told.setdefault(dev, now)
            if since and now - since >= TELL_AFTER and _wanted(kind, cfg):
                told[dev] = 0                  # said it once for this plug-in
                ident = device_identity(dev)
                if ident in announced:
                    continue                   # same drive / disc as before: no second pop-up
                announced.add(ident)
                _save_state(boot, scanned, announced)
                notify_fn("Linux Guard", f"{KIND_LABEL[kind].capitalize()} found ({dev}). It is checked for malware "
                          "as soon as you open it.")
                log(f"{KIND_LABEL[kind]} {dev} plugged in, not opened yet")
        changed = False
        for dev in list(told):
            if dev not in waiting and told[dev]:
                told.pop(dev)                  # mounted (or pulled out) before we said anything
            elif dev not in waiting and not any(m.dev.startswith(dev) for m in current.values()):
                told.pop(dev)                  # pulled out
        present = set(waiting) | {m.dev for m in current.values()}
        for ident in (list(announced) if look_ok else []):   # forget drives / discs that are gone, so a new plug-in is told
            dev = ident.split("|", 1)[0]
            if not any(p == dev or p.startswith(dev) for p in present):
                announced.discard(ident)
                changed = True
        if changed:
            _save_state(boot, scanned, announced)
        if pl is not None:
            ev = pl.poll(1000 if pending else poll_ms)
            if ev:
                try:
                    mf.seek(0)
                    mf.read()                  # re-arm the mount change notification
                except OSError:
                    pass
        else:
            time.sleep(1 if pending else poll_ms / 1000)
    if mf is not None:
        mf.close()


def scan_now(cfg=None, log=print, notify_fn=lambda *a, **k: None):
    """Scan every USB drive / card / disc that is mounted right now (the 'media scan' command)."""
    cfg = cfg or load_config()
    found = removable_mounts(cfg)
    results = []
    for m in found:
        results.append((m, scan_mount(m, cfg, log, notify_fn)))
    return results
