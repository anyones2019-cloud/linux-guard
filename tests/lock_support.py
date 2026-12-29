# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Run the master-password root script without root, in a temporary folder."""
import shlex, subprocess, sys
from pathlib import Path

calls = []


def fake_root(script, gui=False, prompt=None):
    args = shlex.split(script.split("\n", 2)[2])
    wrapper = (
        "import os, sys\n"
        "os.chown = lambda *a, **k: None\n"
        "import shutil\n"
        "shutil.which = lambda *a, **k: None\n"
        "code = sys.argv[1]\n"
        "sys.argv = ['-c', sys.argv[2]]\n"
        "exec(compile(code, 'master-password-writer', 'exec'))\n"
    )
    from linuxguard import lock
    import base64, json
    data = json.loads(base64.b64decode(args[4]))
    if Path(data["file"]) != Path(lock.LOCK_FILE) or str(lock.LOCK_FILE).startswith("/etc/"):
        raise RuntimeError("test refused to write outside its temporary master-password folder")
    calls.append({"gui": gui, "prompt": prompt, "data": data})
    r = subprocess.run([sys.executable, "-c", wrapper, args[3], args[4]], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def install(folder):
    import os
    from linuxguard import lock, firewall
    folder = Path(folder)
    lock.SYSTEM_DIR = folder / "etc-linux-guard" / str(os.getuid())
    lock.LOCK_FILE = lock.SYSTEM_DIR / "master-password.json"
    lock.ROOT_UID = os.getuid()
    firewall.run_as_root = fake_root
    return lock


def clear():
    from linuxguard import lock
    for p in (lock.LOCK_FILE, lock.marker_file(), lock.LEGACY_FILE):
        p.unlink(missing_ok=True)
