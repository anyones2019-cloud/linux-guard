# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
"""Linux Guard - malware scanning, Downloads watch, email attachment scanning and
firewall hardening for a Linux desktop (built for Fedora Kinoite / KDE Plasma)."""
__version__ = "1.2.3"
APP = "linux-guard"
APP_NAME = "Linux Guard"
APP_EDITION = ""  # Optional edition name, inserted between the app name and version.


def display_name():
    """App name, with the edition name if this build has one."""
    return " ".join(part for part in (APP_NAME, APP_EDITION) if part)


def version_title():
    """Name and version shown in the window title, tray tooltip and About page."""
    return f"{display_name()} {__version__}"


def version_text():
    """Version line shown under the app name in the main window header."""
    return f"Version {__version__}"
