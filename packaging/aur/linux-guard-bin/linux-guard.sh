#!/bin/sh
# Linux Guard launcher (AUR package linux-guard-bin).
# The AppImage stays a single file in /opt/linux-guard, so Linux Guard can point its background
# services, menu entry and command at it (the AppImage runtime sets APPIMAGE for it).
# Without FUSE (containers, some minimal systems) run:  APPIMAGE_EXTRACT_AND_RUN=1 linux-guard
exec /opt/linux-guard/Linux-Guard-x86_64.AppImage "$@"
