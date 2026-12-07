# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Scan email stored on this computer for infected attachments.

Supported local mail stores (the client is just a config setting, 'auto' tries all):
  thunderbird : ~/.thunderbird/<profile>/Mail (local/POP folders, mbox or maildir)  [can be cleaned]
                ~/.thunderbird/<profile>/ImapMail (offline copies of IMAP mail)        [report only]
                (also the Flatpak/Snap locations of Thunderbird)
  kmail       : ~/.local/share/local-mail (maildir)                                    [can be cleaned]
                ~/.local/share/akonadi/file_db_data (Akonadi cache)                     [report only]
  evolution   : ~/.local/share/evolution/mail/local (maildir)                          [can be cleaned]
                ~/.cache/evolution/mail (IMAP cache)                                    [report only]
Webmail (Gmail in a browser) keeps mail on Google's servers; attachments you save land in
Downloads and are covered by the Downloads watch.

Cleaning a message = replacing the infected attachment with a short note (the rest of the
email stays). If the threat is in the message itself it is removed from the local folder.
A copy of the original message always goes to quarantine first. Server-side mail (IMAP caches)
can't be changed from here: you're told which email to delete in your mail program.
"""
import email, email.header, email.policy, hashlib, os, shutil, tempfile, time
from dataclasses import dataclass
from pathlib import Path

from .common import HOME, load_config, log_action, read_state, write_state
from . import engine, quarantine

MAIL_SKIP_EXT = {".msf", ".dat", ".json", ".sqlite", ".html", ".js", ".mab", ".txt", ".xml", ".ini",
                 ".lock", ".log", ".bak", ".db", ".wal", ".shm", ".mozlz4", ".jsonlz4", ".png", ".jpg"}
BATCH = 1500
BATCH_BYTES = 300 * 1024 * 1024      # temp space used per batch (a mailbox can hold gigabytes)


def _batches(todo):
    cur, size = [], 0
    for item in todo:
        _s, p, a, b = item
        try:
            sz = (b - a) if a is not None else os.path.getsize(p)
        except OSError:
            sz = 0
        if cur and (len(cur) >= BATCH or size + sz > BATCH_BYTES):
            yield cur
            cur, size = [], 0
        cur.append(item)
        size += sz
    if cur:
        yield cur


@dataclass
class Source:
    client: str
    kind: str        # mbox | maildir | msgdir
    path: str
    curable: bool


@dataclass
class Finding:
    source: str
    client: str
    subject: str
    sender: str
    date: str
    threat: str
    action: str = ""


def _tb_roots():
    return [HOME / ".thunderbird", HOME / ".var/app/org.mozilla.Thunderbird/.thunderbird",
            HOME / ".var/app/net.thunderbird.Thunderbird/.thunderbird",
            HOME / "snap/thunderbird/common/.thunderbird"]


def _is_maildir(d):
    return os.path.isdir(os.path.join(d, "cur")) and os.path.isdir(os.path.join(d, "new"))


def _walk_mail(root, client, curable, out):
    for dirpath, dirs, files in os.walk(root, onerror=lambda e: None):
        if _is_maildir(dirpath):
            out.append(Source(client, "maildir", dirpath, curable))
        dirs[:] = [d for d in dirs if d not in ("cur", "new", "tmp")]
        for f in files:
            if os.path.splitext(f)[1].lower() in MAIL_SKIP_EXT or f.startswith("."):
                continue
            fp = os.path.join(dirpath, f)
            try:
                with open(fp, "rb") as fh:
                    if fh.read(5) == b"From ":
                        out.append(Source(client, "mbox", fp, curable))
            except OSError:
                pass


def find_sources(cfg=None):
    cfg = cfg or load_config()
    want = cfg.get("email_client", "auto")
    out = []
    if want == "none":
        return out
    if want in ("auto", "thunderbird"):
        for r in _tb_roots():
            if not r.is_dir():
                continue
            for prof in r.iterdir():
                if (prof / "prefs.js").exists() or (prof / "Mail").is_dir():
                    if (prof / "Mail").is_dir():
                        _walk_mail(prof / "Mail", "Thunderbird", True, out)
                    if (prof / "ImapMail").is_dir():
                        _walk_mail(prof / "ImapMail", "Thunderbird (IMAP copy)", False, out)
    if want in ("auto", "kmail"):
        for r in (HOME / ".local/share/local-mail", HOME / ".var/app/org.kde.kmail2/data/local-mail"):
            if r.is_dir():
                _walk_mail(r, "KMail", True, out)
        for r in (HOME / ".local/share/akonadi/file_db_data", HOME / ".var/app/org.kde.kmail2/data/akonadi/file_db_data"):
            if r.is_dir():
                out.append(Source("KMail (Akonadi cache)", "msgdir", str(r), False))
    if want in ("auto", "evolution"):
        r = HOME / ".local/share/evolution/mail/local"
        if r.is_dir():
            _walk_mail(r, "Evolution", True, out)
        r = HOME / ".cache/evolution/mail"
        if r.is_dir():
            out.append(Source("Evolution (IMAP cache)", "msgdir", str(r), False))
    for p in cfg.get("email_paths") or []:
        p = os.path.expanduser(p)
        if os.path.isfile(p):
            out.append(Source("Custom", "mbox", p, True))
        elif os.path.isdir(p):
            _walk_mail(p, "Custom", True, out)
    seen, uniq = set(), []
    for s in out:
        if s.path not in seen:
            seen.add(s.path)
            uniq.append(s)
    return uniq


# --------------------------------------------------------------- mbox handling
def mbox_messages(path, start=0):
    """Yield (start, end) byte offsets of each message (From_ line included)."""
    with open(path, "rb") as f:
        f.seek(start)
        pos, msg_start, prev_blank = start, None, True
        for line in iter(f.readline, b""):
            if line.startswith(b"From ") and prev_blank:
                if msg_start is not None:
                    yield msg_start, pos
                msg_start = pos
            prev_blank = line in (b"\n", b"\r\n")
            pos += len(line)
        if msg_start is not None:
            yield msg_start, pos


def _read(path, a, b):
    with open(path, "rb") as f:
        f.seek(a)
        return f.read(b - a)


def _split_from_line(seg):
    nl = seg.find(b"\n")
    return seg[:nl + 1], seg[nl + 1:]


def _head_hash(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read(65536)).hexdigest()


def thunderbird_running():
    for pid in os.listdir("/proc"):
        if pid.isdigit():
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as f:
                    cmd = f.read(400).lower()
                if b"thunderbird" in cmd and b"linux-guard" not in cmd:
                    return True
            except OSError:
                pass
    return False


def rewrite_mbox(path, changes, expect_size, expect_mtime):
    """changes: {start: (end, new_raw_bytes_or_None)}. Keeps the From_ line of changed
    messages; None removes the message. Deletes Thunderbird's .msf index so it rebuilds."""
    st = os.stat(path)
    if st.st_size != expect_size or st.st_mtime != expect_mtime:
        raise RuntimeError("mailbox changed while scanning - scan email again")
    tmp = path + ".linux-guard-tmp"
    with open(path, "rb") as src, open(tmp, "wb") as dst:
        pos = 0
        for start in sorted(changes):
            end, new = changes[start]
            src.seek(pos)
            dst.write(src.read(start - pos))
            if new is not None:
                src.seek(start)
                from_line, _ = _split_from_line(src.read(end - start))
                if not new.endswith(b"\n"):
                    new += b"\n"
                dst.write(from_line + new + b"\n")
            pos = end
        src.seek(pos)
        shutil.copyfileobj(src, dst)
        dst.flush()
        os.fsync(dst.fileno())
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)
    for idx in (path + ".msf",):
        if os.path.exists(idx):
            os.unlink(idx)


# --------------------------------------------------------------- scanning
def _hdr(msg, name):
    v = msg.get(name, "")
    try:
        return str(email.header.make_header(email.header.decode_header(v)))[:120]
    except Exception:
        return str(v)[:120]


def _looks_like_mail(path):
    try:
        with open(path, "rb") as f:
            head = f.read(2048)
    except OSError:
        return False
    keys = (b"Received:", b"From:", b"Return-Path:", b"Message-ID:", b"MIME-Version:", b"Date:")
    has_header = any(head.startswith(k) or (b"\n" + k) in head for k in keys)
    return has_header and head.split(b"\n", 1)[0].find(b":") > 0


def gather(sources, index, full=False):
    """Build the list of messages that need scanning: (source, path, start, end)."""
    todo, newidx = [], {}
    for s in sources:
        if s.kind == "mbox":
            try:
                st = os.stat(s.path)
                hh = _head_hash(s.path)
            except OSError:
                continue
            old = index.get(s.path)
            start = 0
            if not full and old and old.get("head") == hh and st.st_size >= old.get("end", 0):
                if st.st_size == old.get("end") and st.st_mtime == old.get("mtime"):
                    newidx[s.path] = old
                    continue
                start = old["end"]
            for a, b in mbox_messages(s.path, start):
                todo.append((s, s.path, a, b))
            newidx[s.path] = {"head": hh, "end": st.st_size, "mtime": st.st_mtime}
        else:
            subdirs = ("cur", "new") if s.kind == "maildir" else None
            roots = [os.path.join(s.path, d) for d in subdirs] if subdirs else [s.path]
            for r in roots:
                for dirpath, dirs, files in os.walk(r, onerror=lambda e: None):
                    for f in files:
                        fp = os.path.join(dirpath, f)
                        try:
                            st = os.stat(fp)
                        except OSError:
                            continue
                        key = [st.st_size, st.st_mtime]
                        if not full and index.get(fp) == key:
                            newidx[fp] = key
                            continue
                        if s.kind == "msgdir" and (st.st_size < 200 or not _looks_like_mail(fp)):
                            continue
                        todo.append((s, fp, None, None))
                        newidx[fp] = key
    return todo, newidx


def scan_email(progress=None, full=False, cancel=None, cfg=None):
    """Returns (findings, stats dict)."""
    cfg = cfg or load_config()
    sources = find_sources(cfg)
    stats = {"sources": [f"{s.client}: {s.path}" for s in sources], "messages": 0, "errors": []}
    if not sources:
        return [], stats
    index = read_state("email_index.json", {}) or {}
    todo, newidx = gather(sources, index, full)
    stats["messages"] = len(todo)
    findings = []
    mbox_changes = {}      # path -> {start: (end, new|None)}
    dirty_mboxes = set()
    tb_open = None
    done = 0
    for batch in _batches(todo):
        if cancel and cancel():
            break
        with tempfile.TemporaryDirectory(prefix="lg-mail-") as td:
            files = []
            for n, (s, p, a, b) in enumerate(batch):
                fp = os.path.join(td, f"{n}.eml")
                try:
                    raw = _split_from_line(_read(p, a, b))[1] if a is not None else Path(p).read_bytes()
                except OSError:
                    continue
                try:
                    with open(fp, "wb") as f:
                        f.write(raw)
                except OSError as e:           # e.g. disk full: say so, and don't mark anything as scanned
                    stats["errors"].append(f"ClamAV error: no room to unpack email for scanning ({e.strerror})")
                    return findings, stats
                files.append(fp)

            def cb(d, t, c):
                if progress:
                    progress("Email", done + d, len(todo), c)
            dets, errs = engine.clamscan_files(files, cb)
            stats["errors"] += errs
            if errs and any("ClamAV error" in e for e in errs):
                return findings, stats  # engine broken: don't mark anything as scanned
            for d in dets:
                n = int(os.path.basename(d.path).split(".")[0])
                s, p, a, b = batch[n]
                raw = Path(d.path).read_bytes()
                msg = email.message_from_bytes(raw, policy=email.policy.compat32)
                fnd = Finding(p, s.client, _hdr(msg, "Subject"), _hdr(msg, "From"), _hdr(msg, "Date"), d.threat)
                label = f"{p} [email: {fnd.subject or '(no subject)'}]"
                if not s.curable:
                    fnd.action = "on your mail server - delete this email in your mail program"
                    log_action("email-threat", label, f"{d.threat} - {fnd.action}")
                    findings.append(fnd)
                    continue
                if s.kind == "mbox":
                    if tb_open is None:
                        tb_open = thunderbird_running()
                    if tb_open and s.client.startswith("Thunderbird"):
                        fnd.action = "close Thunderbird, then scan email again to clean it"
                        dirty_mboxes.add(p)
                        log_action("email-threat", label, f"{d.threat} - waiting for Thunderbird to close")
                        findings.append(fnd)
                        continue
                meta = quarantine.quarantine_file(label, d.threat, d.engine, source="email", data_bytes=raw,
                                                  origin=p)
                new, removed, note = quarantine.strip_email(raw, d.engine)
                if new:
                    tp = _tmpwrite(new)
                    try:
                        if quarantine._scan_parts([tp], d.engine):
                            new, note = None, "cleaned copy still detected"
                    finally:
                        os.unlink(tp)
                if s.kind == "maildir":
                    if new:
                        _atomic_write(p, new)
                        fnd.action = f"cleaned: removed {', '.join(map(str, removed))}"
                    else:
                        os.unlink(p)
                        newidx.pop(p, None)
                        fnd.action = f"email removed from the folder ({note}); copy in quarantine"
                else:
                    mbox_changes.setdefault(p, {})[a] = (b, new)
                    fnd.action = (f"cleaned: removed {', '.join(map(str, removed))}" if new else
                                  f"email removed from the folder ({note}); copy in quarantine")
                if meta:
                    days = int(cfg.get("auto_delete_days", 7))
                    meta["status"] = "cured" if new else "quarantined"
                    meta["cure"] = fnd.action
                    meta["delete_after"] = None if days < 0 else time.time() + days * 86400
                    quarantine._save_meta(meta)
                    if days == 0:
                        quarantine.delete_item(meta["id"], "deleted immediately (setting)")
                log_action("email-cured" if new else "email-removed", label, f"{d.threat} - {fnd.action}")
                findings.append(fnd)
        done += len(batch)
    for p, ch in mbox_changes.items():
        try:
            ent = newidx.get(p) or {}
            rewrite_mbox(p, ch, ent.get("end"), ent.get("mtime"))
            st = os.stat(p)
            newidx[p] = {"head": _head_hash(p), "end": st.st_size, "mtime": st.st_mtime}
        except Exception as e:
            stats["errors"].append(f"{p}: could not clean mailbox ({e})")
            dirty_mboxes.add(p)
    for p in dirty_mboxes:
        newidx.pop(p, None)   # rescan next time
    if not (cancel and cancel()):
        write_state("email_index.json", newidx)
    write_state("last_email_scan.json", {"time": time.time(), "messages": stats["messages"],
                                          "found": len(findings)})
    return findings, stats


def _tmpwrite(data):
    fd, p = tempfile.mkstemp(prefix="lg-clean-", suffix=".eml")
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    return p


def _atomic_write(path, data):
    st = os.stat(path)
    tmp = path + ".lg-tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, st.st_mode & 0o7777)
    os.replace(tmp, path)
