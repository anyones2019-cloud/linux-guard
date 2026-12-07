#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# build-appimage.sh - build Linux-Guard-x86_64.AppImage
#   bundled: Python 3.12 (python-build-standalone), PySide6-Essentials (Qt 6, trimmed), yara-python,
#            official ClamAV build (Cisco-Talos .deb, statically linked deps), current ClamAV signatures +
#            Linux Malware Detect signatures (BUNDLE_DB=0 to leave them out = smaller file).
# Needs: curl tar dpkg-deb gcc-free (all wheels are prebuilt), appimagetool (APPIMAGETOOL).
set -euo pipefail
W=$(cd "$(dirname "$0")" && pwd)
TOOL=${APPIMAGETOOL:-/workspace/blackwidow-re/appimage/tools/appimagetool}
CLAM_VER=${CLAM_VER:-1.5.5}; PYSIDE_VER=${PYSIDE_VER:-6.12.1}; YARA_VER=${YARA_VER:-4.5.4}
BUNDLE_DB=${BUNDLE_DB:-1}
# GitHub account that will host the releases; goes into the AppImage update information and the metainfo.
# Build with:  LG_GH_OWNER=yourname ./build-appimage.sh
LG_GH_OWNER=${LG_GH_OWNER:-OWNER}
UPD_INFO="gh-releases-zsync|$LG_GH_OWNER|linux-guard|latest|Linux-Guard-*x86_64.AppImage.zsync"
export PATH="$W/tools:$PATH"        # zsyncmake (build tool only, not shipped)
OUT=${OUT:-$W/out-appimage/Linux-Guard-x86_64.AppImage}
DL=$W/dl; B=$W/build-stage; A=$B/AppDir
die() { echo "ERROR: $*" >&2; exit 1; }
[ -x "$TOOL" ] || die "appimagetool not found at $TOOL"
rm -rf "$A"; mkdir -p "$A/usr/share/linux-guard" "$DL" "$(dirname "$OUT")"

echo "== 1/7 Python"
PYTGZ=$(ls "$DL"/cpython-3.12.*-x86_64-unknown-linux-gnu-install_only_stripped.tar.gz 2>/dev/null | head -1)
if [ -z "$PYTGZ" ]; then
  URL=$(curl -fsSL https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest |
    grep -o "https://[^\"]*cpython-3\.12\.[0-9]*[+%B2]*[0-9]*-x86_64-unknown-linux-gnu-install_only_stripped\.tar\.gz" | head -1)
  PYTGZ=$DL/$(basename "${URL//%2B/+}"); curl -fL "$URL" -o "$PYTGZ"
fi
tar -xzf "$PYTGZ" -C "$A/usr"; PY=$A/usr/python/bin/python3; P=$A/usr/python; SP=$P/lib/python3.12/site-packages

echo "== 2/7 PySide6 $PYSIDE_VER + yara-python $YARA_VER"
"$PY" -m pip install -q --no-cache-dir --no-compile "PySide6-Essentials==$PYSIDE_VER" "yara-python==$YARA_VER"
# The yara-python wheel ships OpenSSL 1.1.1w (end of life). Use our own build of yara-python 4.5.4 with
# OpenSSL 3.5.10 linked in statically instead (vendor/, built by build-yara-openssl3.sh).
YSO=$W/vendor/yara-openssl3.cpython-312-x86_64-linux-gnu.so
[ -s "$YSO" ] || die "vendor/yara-openssl3.cpython-312-x86_64-linux-gnu.so missing (run build-yara-openssl3.sh)"
cp "$YSO" "$SP/yara.cpython-312-x86_64-linux-gnu.so"
rm -rf "$SP/yara_python.libs"

echo "== 3/7 trim"
"$PY" -m pip uninstall -y -q pip setuptools wheel >/dev/null 2>&1 || true
rm -rf "$P"/include "$P"/share "$P"/lib/tcl* "$P"/lib/tk* "$P"/lib/itcl* "$P"/lib/thread* "$P"/lib/pkgconfig \
  "$P"/lib/python3.12/{test,idlelib,tkinter,turtledemo,ensurepip,lib2to3,config-*,pydoc_data} \
  "$P"/lib/python3.12/lib-dynload/{_tkinter,_test,_xx,_ctypes_test}*.so "$P"/lib/lib{tcl,tk}* \
  "$P"/bin/{pip*,idle*,pydoc*,2to3*,python3-config,python3.12-config} "$SP"/*.dist-info
Q=$SP/PySide6
( cd "$Q"
  for f in *.abi3.so; do case $f in QtCore.*|QtGui.*|QtWidgets.*) ;; *) rm -f "$f";; esac; done
  rm -rf *.pyi include typesystems scripts glue doc examples translations assistant designer linguist lrelease lupdate \
         qml* balsam* svgtoqml* uic rcc pyside6-* Qt/translations Qt/qml Qt/libexec Qt/metatypes Qt/resources/qtwebengine*
  find . -maxdepth 1 -type f -perm -u+x ! -name '*.so*' -delete
  cd Qt/plugins
  for d in *; do case $d in platforms|platformthemes|wayland-shell-integration|wayland-decoration-client|wayland-graphics-integration-client|imageformats|iconengines|platforminputcontexts|xcbglintegrations) ;; *) rm -rf "$d";; esac; done
  rm -f platforms/lib{qeglfs,qlinuxfb,qminimal,qminimalegl,qvkkhrdisplay,qvnc}.so platformthemes/libqgtk3.so \
        platforminputcontexts/libqtvirtualkeyboardplugin.so imageformats/lib{qpdf,qicns,qtga,qtiff,qwbmp,qwebp}.so \
        wayland-shell-integration/lib{fullscreen-shell-v1,ivi-shell,wl-shell-plugin}.so \
        wayland-graphics-integration-client/lib{vulkan-server,drm-egl-server,dmabuf-server,shm-emulation-server}.so \
        wayland-decoration-client/libadwaita.so )
# keep only the Qt libraries actually needed (ldd closure of the kept modules + plugins)
"$PY" - "$Q" <<'PYEOF'
import os, subprocess, sys
q = sys.argv[1]; lib = os.path.join(q, "Qt", "lib")
seeds = [os.path.join(q, f) for f in os.listdir(q) if f.endswith(".so")]
for r, _, fs in os.walk(os.path.join(q, "Qt", "plugins")):
    seeds += [os.path.join(r, f) for f in fs if f.endswith(".so")]
need, todo = set(), list(seeds)
env = dict(os.environ, LD_LIBRARY_PATH=lib)
while todo:
    f = todo.pop()
    out = subprocess.run(["ldd", f], capture_output=True, text=True, env=env).stdout
    for ln in out.splitlines():
        if "=>" in ln:
            p = ln.split("=>")[1].split("(")[0].strip()
            if p.startswith(lib) and os.path.basename(p) not in need:
                need.add(os.path.basename(p)); todo.append(p)
removed = 0
for f in os.listdir(lib):
    base = f.split(".so")[0] + ".so"
    if f.endswith((".so", ".prl")) or ".so." in f:
        if not any(n.startswith(f.split(".so")[0] + ".so") for n in need):
            os.remove(os.path.join(lib, f)); removed += 1
print("Qt libs kept:", len(need), "removed:", removed)
PYEOF
find "$A" -name __pycache__ -prune -exec rm -rf {} +
find "$P" -name '*.so*' -type f -exec strip --strip-unneeded {} + 2>/dev/null || true
strip --strip-unneeded "$P"/bin/python3.12 2>/dev/null || true

echo "== 4/7 ClamAV $CLAM_VER (official build)"
DEB=$DL/clamav-$CLAM_VER.linux.x86_64.deb
[ -s "$DEB" ] || curl -fL "https://github.com/Cisco-Talos/clamav/releases/download/clamav-$CLAM_VER/clamav-$CLAM_VER.linux.x86_64.deb" -o "$DEB"
rm -rf "$B/clamdeb"; mkdir -p "$B/clamdeb"; dpkg-deb -x "$DEB" "$B/clamdeb"
C=$B/clamdeb/usr/local; CA=$A/usr/clamav; mkdir -p "$CA/bin" "$CA/lib" "$CA/certs"
cp "$C"/bin/{clamscan,freshclam,sigtool} "$CA/bin/"; cp -a "$C"/lib/*.so* "$CA/lib/"; cp "$C"/etc/certs/* "$CA/certs/"
# libclamunrar is under the UnRAR licence (not free software, may not be used to build a RAR compressor).
# We do not ship it: ClamAV loads it only when present, RAR archives are then simply not opened.
rm -f "$CA"/lib/libclamunrar*
strip --strip-unneeded "$CA"/bin/* "$CA"/lib/*.so.* 2>/dev/null || true
LD_LIBRARY_PATH=$CA/lib "$CA/bin/clamscan" --version

echo "== 5/7 signatures"
if [ "$BUNDLE_DB" = 1 ]; then
  mkdir -p "$DL/db"
  printf 'DatabaseDirectory %s\nDatabaseMirror database.clamav.net\nCVDCertsDirectory %s\nForeground yes\n' "$DL/db" "$CA/certs" > "$B/fc.conf"
  CVD_CERTS_DIR=$CA/certs LD_LIBRARY_PATH=$CA/lib "$CA/bin/freshclam" --config-file="$B/fc.conf" --stdout | grep -E 'updated|up-to-date|ERROR' || true
  D=$A/usr/share/linux-guard/db; mkdir -p "$D/clamav" "$D/lmd"
  cp "$DL"/db/*.c[vl]d "$D/clamav/"; cp "$DL"/db/*.sign "$D/clamav/" 2>/dev/null || true   # never freshclam.dat
  curl -fsSL https://cdn.rfxn.com/downloads/maldet-sigpack.tgz -o "$B/sigpack.tgz"
  [ "$(sha256sum "$B/sigpack.tgz" | cut -d' ' -f1)" = "$(curl -fsSL https://cdn.rfxn.com/downloads/maldet-sigpack.tgz.sha256 | cut -d' ' -f1)" ] || die "LMD checksum"
  tar -xzf "$B/sigpack.tgz" -C "$B"; cp "$B"/sigs/{rfxn.hdb,rfxn.ndb,maldet.sigs.ver} "$D/lmd/"; [ -f "$B/sigs/rfxn.hsb" ] && cp "$B/sigs/rfxn.hsb" "$D/lmd/"
  ls -la "$D"/*
fi

echo "== 6/7 app, AppRun, desktop file, icon"
cp -r "$W/src/linuxguard" "$A/usr/share/linux-guard/app-linuxguard"; mkdir -p "$A/usr/share/linux-guard/app"
mv "$A/usr/share/linux-guard/app-linuxguard" "$A/usr/share/linux-guard/app/linuxguard"
find "$A/usr/share/linux-guard/app" -name __pycache__ -prune -exec rm -rf {} +
"$PY" -m compileall -q -j0 "$P/lib/python3.12" "$A/usr/share/linux-guard/app" >/dev/null 2>&1 || true
L=$A/usr/share/licenses/linux-guard; mkdir -p "$L"
cp -r "$W/licenses/." "$L/"; cp "$W/LICENSE" "$W/CREDITS.md" "$W/THIRD-PARTY-NOTICES.md" "$W/SOURCE-OFFER.md" "$L/"
cp "$W/README.md" "$W/CHANGELOG.md" "$A/usr/share/linux-guard/"
cat > "$A/usr/share/linux-guard/BUILD-INFO.txt" <<BI_EOF
Linux Guard $(sed -n 's/^__version__ = "\(.*\)"/\1/p' "$W/src/linuxguard/__init__.py")
ClamAV $CLAM_VER   (Cisco-Talos official Linux build, $(basename "$DEB"), sha256 $(sha256sum "$DEB" | cut -d' ' -f1))
PySide6-Essentials $PYSIDE_VER   yara-python $YARA_VER   $(basename "$PYTGZ")
Signatures bundled: $([ "$BUNDLE_DB" = 1 ] && echo yes || echo no)
BI_EOF
mkdir -p "$A/usr/share/metainfo"
# App ID: the GitHub name with hyphens turned into underscores (AppStream warns about hyphens in the
# domain part of an ID). The desktop file and the icon use the same ID. URLs keep the real GitHub name.
OWNER_LC=$(echo "$LG_GH_OWNER" | tr 'A-Z' 'a-z')
APP_ID="io.github.${OWNER_LC//-/_}.LinuxGuard"
sed -e "s|@OWNER_LC@|$OWNER_LC|g" -e "s|@OWNER_ID@|${OWNER_LC//-/_}|g" -e "s|@OWNER@|$LG_GH_OWNER|g" \
  "$W/packaging/linux-guard.metainfo.xml.in" > "$A/usr/share/metainfo/$APP_ID.appdata.xml"
cat > "$A/AppRun" <<'APPRUN_EOF'
#!/bin/bash
HERE="$(dirname "$(readlink -f "$0")")"
export LG_CLAM_DIR="$HERE/usr/clamav" LG_BUNDLED_DB="$HERE/usr/share/linux-guard/db" LG_ICON="$HERE/$APP_ID.png"
unset PYTHONHOME QT_PLUGIN_PATH QML2_IMPORT_PATH QT_STYLE_OVERRIDE
export PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$HERE/usr/share/linux-guard/app"
[ -n "${WAYLAND_DISPLAY:-}" ] && export QT_QPA_PLATFORM="${LG_QT_PLATFORM:-wayland;xcb}"
export QT_QPA_PLATFORMTHEME=xdgdesktopportal       # KDE's own file picker via the desktop portal
exec "$HERE/usr/python/bin/python3" -c 'import sys; from linuxguard.cli import main; sys.exit(main())' "$@"
APPRUN_EOF
chmod +x "$A/AppRun"
cat > "$A/$APP_ID.desktop" <<D_EOF
[Desktop Entry]
Type=Application
Name=Linux Guard
GenericName=Virus scanner and firewall
Comment=Scan for malware, watch Downloads, check email attachments, harden the firewall
Exec=AppRun gui
Icon=$APP_ID
Terminal=false
Categories=System;Security;
Keywords=antivirus;virus;malware;clamav;firewall;security;
StartupWMClass=linux-guard
X-AppImage-Name=Linux Guard
D_EOF
"$PY" - "$A/$APP_ID.png" <<'ICON_EOF'
import sys, zlib, struct
N = 256
def inside_shield(x, y):
    if y < 30 or y > 236: return False
    if y < 150:
        half = 92 - max(0, (60 - y)) * 0.25
        return abs(x - 128) <= half
    t = (y - 150) / 86.0
    return abs(x - 128) <= 92 * (1 - t ** 1.6)
def on_check(x, y):
    def seg(ax, ay, bx, by, w):
        dx, dy = bx - ax, by - ay
        t = max(0, min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
        return ((x - ax - t * dx) ** 2 + (y - ay - t * dy) ** 2) ** .5 < w
    return seg(84, 128, 116, 162, 13) or seg(116, 162, 176, 92, 13)
rows = []
for y in range(N):
    r = bytearray(b"\0")
    for x in range(N):
        if inside_shield(x, y):
            if on_check(x, y): r += bytes((255, 255, 255, 255))
            else:
                g = 150 + int(60 * (1 - y / 256)); r += bytes((30, g, 80, 255))
        elif inside_shield(x - 6, y - 6) or inside_shield(x + 6, y + 6) or inside_shield(x, y + 8):
            r += bytes((20, 70, 40, 255))
        else: r += bytes((0, 0, 0, 0))
    rows.append(bytes(r))
def ch(t, b): return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b))
open(sys.argv[1], "wb").write(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", N, N, 8, 6, 0, 0, 0))
                              + ch(b"IDAT", zlib.compress(b"".join(rows), 9)) + ch(b"IEND", b""))
ICON_EOF
ln -sf "$APP_ID.png" "$A/.DirIcon"
# A copy in usr/share/applications, so AppStream finds the desktop file named in <launchable>
# (otherwise appstreamcli warns "desktop-file-not-found").
mkdir -p "$A/usr/share/applications"
cp "$A/$APP_ID.desktop" "$A/usr/share/applications/$APP_ID.desktop"
du -sh "$A/usr/python" "$A/usr/clamav" "$A/usr/share/linux-guard" "$Q"

echo "== 7/7 appimagetool"
rm -f "$OUT" "$OUT.zsync"
# appimagetool's own AppStream check also checks that the homepage URL exists, which fails until the
# GitHub repo is public. We check the metadata ourselves with "appstreamcli validate --no-net".
NOAS=--no-appstream
( cd "$(dirname "$OUT")" && ARCH=x86_64 APPIMAGE_EXTRACT_AND_RUN=1 "$TOOL" $NOAS --comp zstd -u "$UPD_INFO" "$A" "$OUT" )
[ -f "$OUT.zsync" ] || echo "WARNING: no .zsync file was written (zsyncmake missing?)"
chmod +x "$OUT"; ls -lh "$OUT"; sha256sum "$OUT"
