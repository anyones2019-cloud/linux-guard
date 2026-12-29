#!/bin/sh
# PostTransaction: list .pacnew/.pacsave files created by this update. Never fails the transaction.
export APPIMAGE_EXTRACT_AND_RUN=1
if [ -x /usr/bin/linux-guard ]; then
  /usr/bin/linux-guard arch-news --hook-post || true
fi
exit 0
