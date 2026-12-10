#!/bin/sh
# Linux Guard one-line installer.
#   curl -fsSL https://raw.githubusercontent.com/anyones2019-cloud/linux-guard/main/install.sh | sh
# Downloads the latest release AppImage, checks it against the release's SHA256SUMS,
# then runs its own installer (menu entry, desktop shortcut, `linux-guard` command).
# No root needed. Set LG_BASE to test against another URL, or a local folder holding the two files.
set -eu
BASE="${LG_BASE:-https://github.com/anyones2019-cloud/linux-guard/releases/latest/download}"
APP=Linux-Guard-x86_64.AppImage

say() { printf '%s\n' "$*"; }
fail() { say "Linux Guard installer: $*" >&2; exit 1; }

[ "$(uname -m)" = x86_64 ] || fail "only 64-bit PCs (x86_64) are supported."
if [ -d "$BASE" ]; then
    get() { cp "$1" "$2"; }
elif command -v curl >/dev/null 2>&1; then
    get() { curl -fL --retry 3 --progress-bar -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
    get() { wget -q --show-progress -O "$2" "$1"; }
else
    fail "please install curl or wget first."
fi
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is missing (coreutils)."

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

say "Downloading Linux Guard..."
get "$BASE/$APP" "$TMP/$APP" || fail "download failed."
get "$BASE/SHA256SUMS" "$TMP/SHA256SUMS" || fail "could not download SHA256SUMS."

say "Checking the download..."
( cd "$TMP" && grep "  $APP\$" SHA256SUMS | sha256sum -c - ) || fail "checksum mismatch, nothing was installed."

chmod +x "$TMP/$APP"
say "Installing..."
if "$TMP/$APP" install 2>"$TMP/err.txt"; then :
else
    # no FUSE here (a minimal system or a container): unpack to a temporary folder and run from there
    APPIMAGE_EXTRACT_AND_RUN=1 "$TMP/$APP" install || {
        cat "$TMP/err.txt" >&2
        fail "install step failed (on some systems: sudo dnf install fuse-libs, or sudo apt install libfuse2)."; }
fi
say "Done. Open 'Linux Guard' from your app menu, or run: linux-guard"
