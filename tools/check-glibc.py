#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""check-glibc.py - fail if any ELF file needs a glibc symbol version newer than --max (default 2.35,
Ubuntu 22.04). The AppImage must start on Ubuntu 22.04 (glibc 2.35), the oldest system AppImageHub tests on.

  tools/check-glibc.py [--max 2.35] [-q] PATH...

PATH is a folder (every ELF file below it, symlinks skipped), an ELF file, or an .AppImage (only its
ELF runtime in front of the SquashFS is checked, so check the AppDir for the contents).
Needs readelf (binutils). Exit 0: all fine. Exit 1: something needs a newer glibc. Exit 2: usage/tool error.
"""
import os, re, struct, subprocess, sys, tempfile

def vkey(v):
    return tuple(int(x) for x in v.split("."))

def is_elf(p):
    try:
        with open(p, "rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False

def runtime_only(p):
    """AppImage: copy the ELF part (up to the end of its section headers) to a temp file."""
    with open(p, "rb") as f:
        h = f.read(64)
        shoff, = struct.unpack_from("<Q", h, 0x28)
        shentsize, shnum = struct.unpack_from("<HH", h, 0x3A)
        size = shoff + shentsize * shnum
        f.seek(0)
        data = f.read(size)
    t = tempfile.NamedTemporaryFile(prefix="lg-runtime-", suffix=".elf", delete=False)
    t.write(data); t.close()
    return t.name

def needs(p):
    r = subprocess.run(["readelf", "--dyn-syms", "-W", p], capture_output=True, text=True)
    return {m for m in re.findall(r"@+GLIBC_(\d+(?:\.\d+)+)", r.stdout)}

def main(argv):
    mx, quiet, paths = "2.35", False, []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--max": mx = argv[i + 1]; i += 1
        elif a == "-q": quiet = True
        else: paths.append(a)
        i += 1
    if not paths:
        print(__doc__, file=sys.stderr); return 2
    if subprocess.run(["readelf", "--version"], capture_output=True).returncode != 0:
        print("check-glibc: readelf (binutils) is needed", file=sys.stderr); return 2
    files, temps = [], []
    for root in paths:
        if os.path.isdir(root):
            for d, _, fs in os.walk(root):
                for f in fs:
                    p = os.path.join(d, f)
                    if not os.path.islink(p) and is_elf(p):
                        files.append((p, p))
        elif root.endswith(".AppImage") and is_elf(root):
            t = runtime_only(root); temps.append(t); files.append((root + " (runtime)", t))
        elif is_elf(root):
            files.append((root, root))
        else:
            print(f"check-glibc: not a folder or ELF file: {root}", file=sys.stderr); return 2
    worst, bad = ("0", None), []
    try:
        for label, p in files:
            vs = needs(p)
            for v in vs:
                if vkey(v) > vkey(worst[0]): worst = (v, label)
                if vkey(v) > vkey(mx): bad.append((label, v))
    finally:
        for t in temps: os.unlink(t)
    if not quiet or bad:
        print(f"check-glibc: {len(files)} ELF files, newest glibc needed: "
              + (f"GLIBC_{worst[0]} ({worst[1]})" if worst[1] else "none (static)") + f", allowed: GLIBC_{mx}")
    if bad:
        by = {}
        for label, v in bad: by.setdefault(label, set()).add(v)
        for label, vs in sorted(by.items()):
            print(f"  TOO NEW: {label}: needs GLIBC_{max(vs, key=vkey)}", file=sys.stderr)
        print("check-glibc: FAILED. Build the module that needs it on Ubuntu 22.04 "
              "(see tools/build-yara-u2204.sh).", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
