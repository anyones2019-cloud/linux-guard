#!/bin/sh
# PreTransaction: print unread important Arch news. Exit 1 only when the pause setting is on
# and there is a positive unread important match. Any other failure must not stop the update.
# Also snapshot .pacnew/.pacsave files so the post hook can tell which ones this update created.
export APPIMAGE_EXTRACT_AND_RUN=1
if [ -x /usr/bin/linux-guard ]; then
  /usr/bin/linux-guard arch-news --hook-snapshot >/dev/null 2>&1 || true
  /usr/bin/linux-guard arch-news --hook-pre
  rc=$?
  if [ "$rc" -eq 10 ]; then
    exit 1
  fi
fi
exit 0
