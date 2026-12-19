#!/bin/sh
# Linux Guard one-line installer.
#   curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh
# Downloads the latest release AppImage, checks it against the release's SHA256SUMS,
# then runs its own installer (menu entry, desktop shortcut, `linux-guard` command).
# If the single AppImage cannot be downloaded, it falls back to the parts LG.part0, LG.part1, ...
# of the same release (each checked, then joined and checked again). LG_PARTS=1 forces the parts.
# No root needed, everything goes under $HOME. Set LG_BASE to test against another URL, or a local
# folder holding the files. LG_LAUNCH=1 starts Linux Guard at the end, LG_LAUNCH=0 never asks.
set -eu
BASE="${LG_BASE:-https://github.com/anyones2019-cloud/linux-guard/releases/latest/download}"
APP=Linux-Guard-x86_64.AppImage

say() { printf '%s\n' "$*"; }
fail() { say "Linux Guard installer: $*" >&2; exit 1; }

[ "$(uname -m)" = x86_64 ] || fail "only 64-bit PCs (x86_64) are supported."
LOCAL=0
if [ -d "$BASE" ]; then
    LOCAL=1
    get() { cp "$1" "$2" 2>/dev/null; }
elif command -v curl >/dev/null 2>&1; then
    get() { curl -fsSL --retry 3 --progress-bar -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
    get() { wget -q --show-progress -O "$2" "$1"; }
else
    fail "please install curl or wget first."
fi
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is missing (coreutils)."

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

check() {   # check FILE NAME_IN_SUMS
    line=$(sed 's|  \./|  |' "$TMP/SHA256SUMS" | grep "  $2\$" | head -n 1) || return 1
    [ -n "$line" ] || return 1
    ( cd "$TMP" && printf '%s\n' "$line" | sed "s|  $2\$|  $1|" | sha256sum -c - ) >/dev/null 2>&1
}

get_parts() {
    say "Downloading Linux Guard in parts..."
    n=0
    while :; do
        if ! grep -q "  LG\.part$n\$" "$TMP/SHA256SUMS"; then
            break
        fi
        say "  part $((n + 1)): LG.part$n"
        part=$((n + 1))
        get "$BASE/LG.part$n" "$TMP/LG.part$n" || fail "could not download LG.part$n, nothing was installed."
        check "LG.part$n" "LG.part$n" || fail "LG.part$n does not match its checksum, nothing was installed."
        say "  part $part: OK"
        n=$((n + 1))
    done
    [ "$n" -gt 0 ] || fail "the release has neither $APP nor parts (LG.part0 ...), nothing was installed."
    say "Joining $n parts..."
    : > "$TMP/$APP"
    i=0
    while [ "$i" -lt "$n" ]; do
        cat "$TMP/LG.part$i" >> "$TMP/$APP"
        i=$((i + 1))
    done
    say "Checking the joined download..."
    check "$APP" "$APP" || fail "the joined AppImage does not match its checksum, nothing was installed."
    say "$APP: OK"
}

say "Downloading Linux Guard..."
get "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" || fail "could not download SHA256SUMS."

if [ "${LG_PARTS:-0}" = 1 ]; then
    get_parts
elif get "$BASE/$APP" "$TMP/$APP" && check "$APP" "$APP"; then
    say "$APP: OK"
else
    say "The single download is missing or damaged - trying the parts instead."
    rm -f "$TMP/$APP"
    get_parts
fi

chmod +x "$TMP/$APP"
say "Installing..."
if "$TMP/$APP" install 2>"$TMP/err.txt"; then :
else
    # no FUSE here (a minimal system, a container, or an immutable distro without it): unpack to a
    # temporary folder and run from there
    APPIMAGE_EXTRACT_AND_RUN=1 "$TMP/$APP" install || {
        cat "$TMP/err.txt" >&2
        fail "install step failed (on some systems: sudo dnf install fuse-libs, or sudo apt install libfuse2)."; }
fi
say "Done. Open 'Linux Guard' from your app menu, or run: linux-guard"

LAUNCH="${LG_LAUNCH:-ask}"
if [ "$LAUNCH" = ask ]; then
    if (exec < /dev/tty) 2>/dev/null; then
        printf 'Start Linux Guard now? [Y/n] '
        read -r ans < /dev/tty || ans=n
        case "$ans" in n|N|no|NO) LAUNCH=0 ;; *) LAUNCH=1 ;; esac
    else
        LAUNCH=0
    fi
fi
if [ "$LAUNCH" = 1 ]; then
    APP_PATH="$HOME/Applications/$APP"
    [ -x "$APP_PATH" ] || APP_PATH="$HOME/.local/bin/linux-guard"
    if [ -e "$APP_PATH" ]; then
        say "Starting Linux Guard..."
        ( "$APP_PATH" gui >/dev/null 2>&1 || APPIMAGE_EXTRACT_AND_RUN=1 "$APP_PATH" gui >/dev/null 2>&1 ) &
    fi
fi
