# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Quarantine, 'cure' (removing the infected part from a container) and the threat policy.

Policy (what happens when something is found):
  1. Quarantine: the file is moved into ~/.local/share/linux-guard/quarantine/<id>/,
     scrambled (XOR) so it cannot run or be opened by accident, and locked (mode 000).
  2. Cure: only possible when the threat is a removable part of a container:
       - an email (.eml) -> the infected attachment is replaced by a short note
       - a .zip / .tar(.gz/.bz2/.xz) archive -> rebuilt without the infected member(s)
     The cleaned copy is re-scanned and put back where the original was.
     Ordinary files (programs, documents, scripts) cannot be disinfected by any Linux
     scanner, so they are not "cured".
  3. Delete: anything that could not be cured is deleted from quarantine after the grace
     period chosen in Settings (default 7 days; 0 = straight away; -1 = never), so a false
     alarm can still be restored. YARA-only hits are "suspicious" and are never auto-deleted.
"""
import email, email.policy, io, json, os, shutil, stat, tarfile, tempfile, time, uuid, zipfile
from email.generator import BytesGenerator
from pathlib import Path

from .common import QUAR_DIR, load_config, log_action, read_state, write_state, sha256_file, notify
from . import engine, killer

XOR = bytes(b ^ 0xA5 for b in range(256))
MAX_EXTRACT = 2 * 1024 ** 3
MAX_MEMBERS = 20000


# --------------------------------------------------------------- storage
def _copy_xor(src, dst):
    with open(src, "rb") as i, open(dst, "wb") as o:
        for chunk in iter(lambda: i.read(1 << 20), b""):
            o.write(chunk.translate(XOR))
        o.flush()
        os.fsync(o.fileno())


def _meta_path(qid):
    return QUAR_DIR / qid / "meta.json"


def _save_meta(meta):
    p = _meta_path(meta["id"])
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(meta, indent=1))
    os.replace(tmp, p)


def get_item(qid):
    try:
        return json.loads(_meta_path(qid).read_text())
    except (OSError, ValueError):
        return None


def list_items():
    items = []
    if QUAR_DIR.exists():
        for d in QUAR_DIR.iterdir():
            m = get_item(d.name)
            if m:
                items.append(m)
    return sorted(items, key=lambda m: m.get("time", 0), reverse=True)


def quarantine_file(path, threat, engine_name, kind="malware", source="scan", data_bytes=None, origin=None):
    """Move a file (or raw bytes, e.g. an email attachment) into quarantine."""
    QUAR_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(QUAR_DIR, 0o700)
    qid = time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
    d = QUAR_DIR / qid
    d.mkdir(mode=0o700)
    data = d / "data"
    meta = {"id": qid, "time": time.time(), "when": time.strftime("%Y-%m-%d %H:%M"),
            "original_path": str(path), "threat": threat, "engine": engine_name, "kind": kind,
            "source": source, "status": "quarantined", "delete_after": None, "cure": "",
            "origin": origin or ""}
    try:
        if data_bytes is not None:
            data.write_bytes(data_bytes.translate(XOR))
            meta.update(size=len(data_bytes), mode=0o644)
            import hashlib
            meta["sha256"] = hashlib.sha256(data_bytes).hexdigest()
        else:
            st = os.stat(path)
            meta.update(size=st.st_size, mode=stat.S_IMODE(st.st_mode), sha256=sha256_file(path))
            _copy_xor(path, data)
            try:
                os.unlink(path)
            except OSError as e:
                meta["status"] = "copied"
                meta["cure"] = f"could not remove the original ({e.strerror}); remove it by hand"
        os.chmod(data, 0)
    except OSError as e:
        shutil.rmtree(d, ignore_errors=True)
        log_action("quarantine-failed", path, f"{threat}: {e}")
        return None
    _save_meta(meta)
    log_action("quarantined", path, f"{threat} ({engine_name})", id=qid)
    return meta


def decode_to(qid, dest):
    data = QUAR_DIR / qid / "data"
    os.chmod(data, 0o600)
    try:
        _copy_xor(data, dest)
    finally:
        os.chmod(data, 0)


def _free_name(path, tag):
    p = Path(path)
    if not p.exists():
        return p
    stem, suf = (p.name.split(".", 1) + [""])[:2]
    for i in range(1, 100):
        cand = p.with_name(f"{stem} ({tag}{'' if i == 1 else ' ' + str(i)})" + (f".{suf}" if suf else ""))
        if not cand.exists():
            return cand
    raise OSError("no free file name")


def restore(qid, allow=True):
    """Put a quarantined file back (use only for false alarms). Its fingerprint is
    remembered so it won't be flagged again."""
    m = get_item(qid)
    if not m:
        return None, "no such quarantine item"
    if m.get("source") == "email" or " [email: " in str(m.get("original_path")):
        # the 'path' of an email entry is a label (it contains the subject line), not a real place
        from .common import downloads_dir
        target = _free_name(downloads_dir() / f"restored-email-{qid}.eml", "restored")
    else:
        target = _free_name(m["original_path"], "restored")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        decode_to(qid, target)
        os.chmod(target, m.get("mode", 0o644) & 0o7777)
    except OSError as e:           # full disk, no permission ...: leave nothing half-written behind
        try:
            target.unlink()
        except OSError:
            pass
        return None, f"could not restore ({e.strerror or e}); the item is still safe in quarantine"
    if allow and m.get("sha256"):
        al = read_state("allowlist.json", {}) or {}
        al[m["sha256"]] = {"path": m["original_path"], "threat": m["threat"], "time": time.time()}
        write_state("allowlist.json", al)
    shutil.rmtree(QUAR_DIR / qid, ignore_errors=True)
    log_action("restored", target, f"{m['threat']} - marked as a false alarm", id=qid)
    return str(target), "restored"


def delete_item(qid, reason="deleted by you"):
    m = get_item(qid)
    d = QUAR_DIR / qid
    if not d.exists():
        return False
    for p in d.iterdir():
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
    shutil.rmtree(d, ignore_errors=True)
    log_action("deleted", m["original_path"] if m else qid, f"{m['threat'] if m else ''} - {reason}", id=qid)
    return True


def purge_due(now=None):
    now = now or time.time()
    n = 0
    for m in list_items():
        try:
            if m.get("delete_after") and now >= float(m["delete_after"]):
                delete_item(m["id"], "grace period over, deleted automatically")
                n += 1
        except (TypeError, ValueError, OSError):
            continue
    return n


def is_self_false_positive(meta):
    """EICAR hits that were our own AppImage files (bug in 1.0.0)."""
    path = meta.get("original_path") or ""
    threat = (meta.get("threat") or "").lower()
    if "eicar" not in threat:
        return False
    return "/.mount_Linux-" in path or "/.mount_linux-" in path or path.startswith("/tmp/.mount_")


def drop_self_false_positives():
    """Remove the 1.0.0 self-hits from quarantine. Returns how many were dropped."""
    n = 0
    for m in list_items():
        if is_self_false_positive(m):
            delete_item(m["id"], "false alarm: our own AppImage files (fixed in 1.0.1)")
            n += 1
    return n


# --------------------------------------------------------------- cure helpers
def _scan_parts(paths, det_engine):
    if det_engine == "YARA":
        dets, _ = engine.yara_scan_files(paths)
    else:
        dets, errs = engine.clamscan_files(paths)
        if errs and not dets and any("ClamAV error" in e for e in errs):
            raise RuntimeError(errs[-1])
    return {d.path for d in dets}


def strip_email(raw, det_engine="ClamAV", tmpdir=None):
    """Remove infected attachments from one email. Returns (new_bytes|None, removed_names, note)."""
    msg = email.message_from_bytes(raw, policy=email.policy.compat32)
    parts = [p for p in msg.walk() if not p.is_multipart() and p.get_content_maintype() != "message"]
    own = tmpdir is None
    tmpdir = tmpdir or tempfile.mkdtemp(prefix="lg-mail-")
    try:
        files = {}
        for i, p in enumerate(parts):
            payload = p.get_payload(decode=True)
            if not payload:
                continue
            fp = os.path.join(tmpdir, f"part{i}")
            with open(fp, "wb") as f:
                f.write(payload)
            files[fp] = p
        bad = _scan_parts(list(files), det_engine)
        if not bad:
            return None, [], "the threat is in the message itself, not in a separate attachment"
        removed = []
        for fp in bad:
            p = files[fp]
            name = p.get_filename() or p.get_content_type()
            removed.append(name)
            for h in ("Content-Type", "Content-Transfer-Encoding", "Content-Disposition", "Content-ID",
                      "Content-Description"):
                del p[h]
            p["Content-Type"] = 'text/plain; charset="us-ascii"'
            p["Content-Disposition"] = 'attachment; filename="%s.removed.txt"' % "".join(
                c for c in str(name) if c.isalnum() or c in "._- ")[:80]
            p.set_payload("Linux Guard removed this attachment (%s) because it contained malware.\n" % name)
        msg["X-Linux-Guard"] = "removed infected attachment(s): " + ", ".join(map(str, removed))[:200]
        buf = io.BytesIO()
        BytesGenerator(buf, mangle_from_=False, policy=email.policy.compat32).flatten(msg)
        return buf.getvalue(), removed, ""
    finally:
        if own:
            shutil.rmtree(tmpdir, ignore_errors=True)


def _tar_mode(path):
    with open(path, "rb") as f:
        head = f.read(6)
    if head.startswith(b"\x1f\x8b"):
        return "gz"
    if head.startswith(b"BZh"):
        return "bz2"
    if head.startswith(b"\xfd7zXZ"):
        return "xz"
    return ""


def strip_archive(src, det_engine="ClamAV", workdir=None):
    """Rebuild a zip/tar archive without its infected members.
    Returns (path_of_clean_archive|None, removed_names, note)."""
    workdir = workdir or tempfile.mkdtemp(prefix="lg-arc-")
    ex = os.path.join(workdir, "x")
    os.mkdir(ex)
    out = os.path.join(workdir, "clean")
    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as z:
            infos = [i for i in z.infolist() if not i.is_dir()]
            if len(infos) > MAX_MEMBERS or sum(i.file_size for i in infos) > MAX_EXTRACT:
                return None, [], "archive too big to clean"
            files = {}
            try:
                for n, i in enumerate(infos):
                    fp = os.path.join(ex, str(n))
                    with z.open(i) as r, open(fp, "wb") as w:
                        shutil.copyfileobj(r, w)
                    files[fp] = i
            except (RuntimeError, zipfile.BadZipFile, NotImplementedError) as e:
                return None, [], f"archive can't be opened ({e}); password-protected archives can't be cleaned"
            bad = _scan_parts(list(files), det_engine)
            if not bad:
                return None, [], "no single file inside the archive is infected"
            if len(bad) == len(files):
                return None, [files[b].filename for b in bad], "every file in the archive is infected"
            with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zo:
                for fp, i in files.items():
                    if fp not in bad:
                        zo.write(fp, arcname=i.filename, compress_type=i.compress_type
                                 if i.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED) else zipfile.ZIP_DEFLATED)
            return out, [files[b].filename for b in bad], ""
    try:
        is_tar = tarfile.is_tarfile(src)
    except OSError:
        is_tar = False
    if is_tar:
        mode = _tar_mode(src)
        with tarfile.open(src, "r:*") as t:
            members = t.getmembers()
            regs = [m for m in members if m.isreg()]
            if len(members) > MAX_MEMBERS or sum(m.size for m in regs) > MAX_EXTRACT:
                return None, [], "archive too big to clean"
            files = {}
            for n, m in enumerate(regs):
                fp = os.path.join(ex, str(n))
                with t.extractfile(m) as r, open(fp, "wb") as w:
                    shutil.copyfileobj(r, w)
                files[fp] = m
            bad = _scan_parts(list(files), det_engine)
            if not bad:
                return None, [], "no single file inside the archive is infected"
            if len(bad) == len(files):
                return None, [files[b].name for b in bad], "every file in the archive is infected"
            badm = {files[b].name for b in bad}
            byname = {m.name: fp for fp, m in files.items()}
            with tarfile.open(out, "w:" + mode) as to:
                for m in members:
                    if m.name in badm:
                        continue
                    if m.isreg():
                        with open(byname[m.name], "rb") as f:
                            to.addfile(m, f)
                    elif m.isdir() or m.issym() or m.islnk():
                        to.addfile(m)
            return out, sorted(badm), ""
    return None, [], "this kind of file can't be disinfected (only emails and zip/tar archives can be cleaned)"


def try_cure(meta):
    """Try to clean a quarantined file. On success the cleaned copy is put back."""
    det_engine = meta.get("engine", "ClamAV")
    work = tempfile.mkdtemp(prefix="lg-cure-")
    try:
        src = os.path.join(work, "orig")
        decode_to(meta["id"], src)
        name = meta["original_path"].lower()
        clean, removed, note = None, [], ""
        with open(src, "rb") as f:
            head = f.read(4096)
        looks_mail = name.endswith((".eml", ".msg.eml")) or (
            b"\nContent-Type:" in head and (head.startswith(b"From") or head.startswith(b"Return-Path") or
                                            head.startswith(b"Received") or head.startswith(b"MIME-Version")))
        if looks_mail and not zipfile.is_zipfile(src):
            raw = Path(src).read_bytes()
            new, removed, note = strip_email(raw, det_engine, tmpdir=work)
            if new:
                clean = os.path.join(work, "clean.eml")
                Path(clean).write_bytes(new)
        else:
            clean, removed, note = strip_archive(src, det_engine, workdir=work)
        if not clean:
            return False, note
        # the cleaned copy must scan clean before it goes back
        if _scan_parts([clean], det_engine):
            return False, "cleaned copy still detected; not restored"
        target = _free_name(meta["original_path"], "cleaned")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(clean, target)
        os.chmod(target, meta.get("mode", 0o644) & 0o666)
        return True, f"removed {', '.join(map(str, removed))}; cleaned copy saved as {target}"
    except Exception as e:  # never let a cure attempt crash a scan
        return False, f"cleaning failed ({e})"
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------- policy
def apply_policy(det, source="scan", cfg=None):
    action = _apply_policy(det, source, cfg)
    if det.stopped:
        det.action = action = action + "; " + "; ".join(det.stopped)
    if det.autostart:
        det.action = action = action + "; found " + ", ".join(e["label"] for e in det.autostart) + \
            " - confirm to disable it"
    return action


def _apply_policy(det, source="scan", cfg=None):
    """Quarantine -> try to cure -> schedule deletion. Updates det.action and returns it."""
    cfg = cfg or load_config()
    if det.kind == "suspicious" and cfg.get("yara_action", "warn") != "quarantine":
        det.action = "warning only (YARA rule match, file left in place)"
        log_action("suspicious", det.path, f"{det.threat} ({det.engine}) - not moved", source=source)
        return det.action
    # kill: stop running copies first, and look for startup entries (disabled only after you confirm)
    try:
        det.stopped = killer.stop_processes(det.path)
        det.autostart = killer.find_autostart(det.path)
    except Exception as e:
        det.stopped = [f"could not check running programs ({e})"]
    if det.autostart:
        killer.add_pending(det.path, det.autostart)
    if engine.is_readonly_path(det.path):
        det.action = ("left in place (this file is on a read-only filesystem, so it was not "
                      "copied or changed; nothing to restore)")
        log_action("reported-readonly", det.path, f"{det.threat} ({det.engine}) - not moved", source=source)
        return det.action
    meta = quarantine_file(det.path, det.threat, det.engine, det.kind, source)
    if not meta:
        det.action = "could NOT quarantine (see log)"
        return det.action
    det.qid = meta["id"]
    if meta["status"] == "copied":
        det.action = "copied to quarantine, original could not be removed"
        return det.action
    cured, note = try_cure(meta)
    days = int(cfg.get("auto_delete_days", 7))
    meta["cure"] = note
    if cured:
        meta["status"] = "cured"
        log_action("cured", det.path, note, id=meta["id"])
        det.action = "cured: " + note
    else:
        meta["status"] = "quarantined"
        log_action("not-curable", det.path, note, id=meta["id"])
        det.action = "quarantined (can't be cured: " + note + ")"
    if det.kind == "suspicious" or days < 0:
        meta["delete_after"] = None
    elif days == 0:
        _save_meta(meta)
        delete_item(meta["id"], "deleted immediately (setting)" + (" - cleaned copy kept" if cured else ""))
        det.action = ("cured and infected original deleted: " + note) if cured else "deleted (could not be cured)"
        return det.action
    else:
        meta["delete_after"] = time.time() + days * 86400
        det.action += f"; original will be deleted in {days} day{'s' if days != 1 else ''} unless you restore it"
    _save_meta(meta)
    return det.action


def apply_policy_all(dets, source="scan", notify_user=False):
    cfg = load_config()
    for d in dets:
        apply_policy(d, source, cfg)
    if notify_user and dets:
        bad = [d for d in dets if d.kind == "malware"]
        lines = [f"{os.path.basename(d.path)}: {d.threat}" for d in dets[:4]]
        notify("Linux Guard: threat found" if bad else "Linux Guard: suspicious file",
               "\n".join(lines) + ("\nMoved to quarantine." if bad else ""), "critical" if bad else "normal")
    return dets
