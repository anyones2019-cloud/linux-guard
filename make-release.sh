#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# make-release.sh OWNER - build the files to attach to a GitHub release (nothing is uploaded).
#   ./make-release.sh your-github-name
# Result: release-assets/ with the lean AppImage, its .zsync file, the source tarballs and SHA256SUMS.
set -euo pipefail
OWNER=${1:?usage: make-release.sh GITHUB_OWNER}
W=$(cd "$(dirname "$0")" && pwd)
R=$W/release-assets
rm -rf "$R"; mkdir -p "$R"
LG_GH_OWNER=$OWNER BUNDLE_DB=0 OUT=$R/Linux-Guard-x86_64.AppImage "$W/build-appimage.sh"
for f in "$W"/release-src/*.tar.*; do cp "$f" "$R/"; done
( cd "$R" && sha256sum Linux-Guard-x86_64.AppImage Linux-Guard-x86_64.AppImage.zsync *.tar.* > SHA256SUMS && cat SHA256SUMS )
echo
echo "Update information inside the AppImage:"
"$R/Linux-Guard-x86_64.AppImage" --appimage-updateinformation
