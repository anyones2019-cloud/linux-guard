# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Fallback copies of the small X11 helper libraries Qt's xcb (X11) and Wayland plugins need.

Most desktops have them, but a minimal system (or a test container) may not have libxkbcommon-x11
or libxcb-cursor, and then the window cannot open. The AppImage carries copies in usr/lib/fallback
(LG_FALLBACK_LIBS). Before Qt is imported, each library is loaded from the system if it is there;
only a missing one is loaded from the AppImage. Qt then finds it already loaded, by name.
The system's own copy always wins, so a newer system library is never replaced by ours.

One exception: libxkbcommon and libxkbcommon-x11 come from the same source and must match. If the
system has libxkbcommon but not libxkbcommon-x11 (Fedora without X11 extras, for example), our
x11 copy next to the system's newer libxkbcommon crashes the window, so then both come from the
AppImage."""
import ctypes, os

# dependency order: a library comes after the ones it needs
FALLBACK_ORDER = ("libxkbcommon.so.0", "libxcb-util.so.1", "libxcb-xkb.so.1", "libxkbcommon-x11.so.0",
                  "libxcb-render-util.so.0", "libxcb-image.so.0", "libxcb-icccm.so.4", "libxcb-keysyms.so.1",
                  "libxcb-cursor.so.0")


def preload_fallback_libs(folder=None, load=None):
    """Returns {soname: 'system' | 'bundled' | 'missing'}. Never raises."""
    folder = folder if folder is not None else os.environ.get("LG_FALLBACK_LIBS")
    load = load or (lambda name: ctypes.CDLL(name, mode=ctypes.RTLD_GLOBAL))
    out = {}
    if not folder or not os.path.isdir(folder):
        return out

    def bundled(so):
        p = os.path.join(folder, so)
        try:
            if os.path.exists(p):
                load(p)
                return "bundled"
        except OSError:
            pass
        return "missing"

    def system(so):
        try:
            load(so)
            return "system"
        except OSError:
            return None

    # Ask for the system's libxkbcommon-x11 first (it pulls in its own matching libxkbcommon).
    # Loading xcb-xkb before it lets a system x11 copy find a bundled xcb-xkb if that is all there is.
    pair_from_system = False
    xcb_xkb = system("libxcb-xkb.so.1") or bundled("libxcb-xkb.so.1")
    if system("libxkbcommon-x11.so.0"):
        pair_from_system = True
    for so in FALLBACK_ORDER:
        if so == "libxcb-xkb.so.1":
            out[so] = xcb_xkb
        elif so in ("libxkbcommon.so.0", "libxkbcommon-x11.so.0"):
            if pair_from_system:
                out[so] = "system"
            elif so == "libxkbcommon.so.0" and not os.path.exists(os.path.join(folder, "libxkbcommon-x11.so.0")):
                out[so] = system(so) or bundled(so)      # no x11 copy to match: the system one is fine
            else:
                out[so] = bundled(so)                  # matched pair from the AppImage
        else:
            out[so] = system(so) or bundled(so)
    return out
