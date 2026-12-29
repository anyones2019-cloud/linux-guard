# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Read-only comparison of a config file with its .pacnew or .pacsave copy, and the
three user actions (keep mine, use new, show the pacdiff command). Nothing runs
until the user confirms. Every change keeps a timestamped backup."""
import difflib, os, shlex, shutil, time
from pathlib import Path


def pair_paths(path):
    """Return (current_config, side_file, kind) for a .pacnew or .pacsave path."""
    p = Path(path)
    name = p.name
    if name.endswith(".pacnew"):
        return p.with_name(name[:-7]), p, "pacnew"
    if name.endswith(".pacsave"):
        return p.with_name(name[:-8]), p, "pacsave"
    raise ValueError("not a .pacnew or .pacsave file")


def read_text(path):
    """Return (text, error). error is None, 'missing', or 'denied'."""
    p = Path(path)
    try:
        data = p.read_bytes()
    except FileNotFoundError:
        return "", "missing"
    except PermissionError:
        return "", "denied"
    except OSError as e:
        return "", str(e)
    return data.decode("utf-8", "replace"), None


def diff_lines(left, right):
    """Compare two texts line by line.

    Returns a list of rows:
      (left_no or None, left_text, right_no or None, right_text, tag)
    tag is 'equal', 'changed', 'removed' (only on the left) or 'added' (only on the right).
    Line numbers are 1-based.
    """
    a = left.splitlines()
    b = right.splitlines()
    rows = []
    sm = difflib.SequenceMatcher(a=a, b=b, autojunk=False)
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag == "equal":
            for k in range(i2 - i1):
                rows.append((i1 + k + 1, a[i1 + k], j1 + k + 1, b[j1 + k], "equal"))
        elif tag == "replace":
            n = max(i2 - i1, j2 - j1)
            for k in range(n):
                ln = i1 + k + 1 if i1 + k < i2 else None
                rn = j1 + k + 1 if j1 + k < j2 else None
                lt = a[i1 + k] if ln else ""
                rt = b[j1 + k] if rn else ""
                if ln and rn:
                    kind = "changed"
                elif ln:
                    kind = "removed"
                else:
                    kind = "added"
                rows.append((ln, lt, rn, rt, kind))
        elif tag == "delete":
            for k in range(i1, i2):
                rows.append((k + 1, a[k], None, "", "removed"))
        elif tag == "insert":
            for k in range(j1, j2):
                rows.append((None, "", k + 1, b[k], "added"))
    return rows


def backup_name(path, stamp=None):
    stamp = stamp or time.strftime("%Y%m%d-%H%M%S")
    return f"{path}.linux-guard-backup-{stamp}"


def pacdiff_command():
    return "sudo pacdiff"


def _backup(path):
    src = Path(path)
    if not src.exists():
        return None
    dst = Path(backup_name(src))
    n = 1
    while dst.exists():
        dst = Path(backup_name(src) + f"-{n}")
        n += 1
    shutil.copy2(src, dst)
    return str(dst)


def keep_mine(side_path):
    """Remove the .pacnew/.pacsave, after saving a timestamped backup of it."""
    side = Path(side_path)
    if not side.name.endswith((".pacnew", ".pacsave")):
        raise ValueError("refusing to remove a file that is not .pacnew or .pacsave")
    backup = _backup(side)
    side.unlink()
    return backup


def use_new(side_path):
    """Replace the current config with the .pacnew/.pacsave, keeping a backup of the old config.
    The side file is removed afterwards, also backed up."""
    current, side, kind = pair_paths(side_path)
    if not side.exists():
        raise FileNotFoundError(str(side))
    backup = _backup(current) if current.exists() else None
    side_backup = _backup(side)
    shutil.copy2(side, current)
    side.unlink()
    return {"config_backup": backup, "side_backup": side_backup, "current": str(current)}


def root_script(action, side_path):
    """Shell script for pkexec/sudo. action is keep-mine or use-new."""
    side = shlex.quote(str(side_path))
    if action == "keep-mine":
        body = f'''
side={side}
case "$side" in *.pacnew|*.pacsave) ;; *) echo "not a pacnew/pacsave file"; exit 2;; esac
stamp=$(date +%Y%m%d-%H%M%S)
cp -a -- "$side" "$side.linux-guard-backup-$stamp"
rm -f -- "$side"
echo "backup: $side.linux-guard-backup-$stamp"
'''
    elif action == "use-new":
        current, _, _ = pair_paths(side_path)
        cur = shlex.quote(str(current))
        body = f'''
side={side}
cur={cur}
stamp=$(date +%Y%m%d-%H%M%S)
if [ -e "$cur" ]; then cp -a -- "$cur" "$cur.linux-guard-backup-$stamp"; fi
cp -a -- "$side" "$side.linux-guard-backup-$stamp"
cp -a -- "$side" "$cur"
rm -f -- "$side"
echo "done"
'''
    else:
        raise ValueError(action)
    return "#!/bin/bash\nset -euo pipefail\n" + body
