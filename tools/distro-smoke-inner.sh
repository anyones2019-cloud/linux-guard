#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# distro-smoke-inner.sh - runs INSIDE one distro container (podman/docker, a GitHub Actions
# container job, or tools/distro-smoke.sh's bwrap fallback). Needs: /lg/Linux-Guard-x86_64.AppImage.
# Optional: /lg-db with ClamAV main + daily signatures (otherwise the EICAR scan is skipped).
# Prints one "RESULT <check> PASS|FAIL|SKIP <note>" line per check and exits 1 if any check failed.
#   LG_SMOKE_NO_INSTALL=1   don't install the GUI test packages (they are already there)
APP=${LG_APP:-/lg/Linux-Guard-x86_64.AppImage}
DB=${LG_DB:-/lg-db}
FAILED=0
export HOME=/tmp/lg-smoke-home LANG=C.UTF-8
mkdir -p "$HOME"
res() { echo "RESULT $1 $2 $3"; [ "$2" = FAIL ] && FAILED=1; return 0; }

. /etc/os-release 2>/dev/null
echo "== $PRETTY_NAME"

# --- packages a desktop normally has (OpenGL, fontconfig, X11 core, Xvfb). On purpose NOT
# libxkbcommon-x11 or libxcb-cursor: the AppImage has to bring those itself (the 1.0.5 fix).
if [ "${LG_SMOKE_NO_INSTALL:-0}" != 1 ]; then
  case "$ID" in
    ubuntu|debian|linuxmint)
      export DEBIAN_FRONTEND=noninteractive
      apt-get -o APT::Sandbox::User=root update -qq >/dev/null 2>&1
      apt-get -o APT::Sandbox::User=root install -y -qq --no-install-recommends \
        libgl1 libegl1 libfontconfig1 fontconfig-config fonts-dejavu-core libfreetype6 libdbus-1-3 libglib2.0-0 libx11-6 libx11-xcb1 libxcb1 \
        libxcb-randr0 libxcb-shm0 libxcb-sync1 libxcb-xfixes0 libxcb-render0 libxcb-shape0 \
        xvfb xauth >/dev/null 2>&1 || echo "note: some packages did not install" ;;
    fedora)
      dnf -y -q install mesa-libGL mesa-libEGL fontconfig freetype dbus-libs glib2 libX11 libX11-xcb libxcb \
        xorg-x11-server-Xvfb xorg-x11-xauth >/dev/null 2>&1 || echo "note: some packages did not install" ;;
    arch|archlinux)
      sed -i 's#^Server = http://#Server = https://#' /etc/pacman.d/mirrorlist 2>/dev/null
      grep -q '^Server' /etc/pacman.d/mirrorlist 2>/dev/null ||
        echo 'Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch' >> /etc/pacman.d/mirrorlist
      pacman-key --list-keys >/dev/null 2>&1 && [ -s /etc/pacman.d/gnupg/pubring.gpg ] ||
        { pacman-key --init && pacman-key --populate archlinux; } >/dev/null 2>&1
      pacman -Sy --noconfirm --needed --disable-sandbox libglvnd mesa fontconfig freetype2 dbus glib2 libx11 libxcb \
        xorg-server-xvfb xorg-xauth >/dev/null 2>&1 ||
      pacman -Sy --noconfirm --needed libglvnd mesa fontconfig freetype2 dbus glib2 libx11 libxcb \
        xorg-server-xvfb xorg-xauth >/dev/null 2>&1 || echo "note: some packages did not install" ;;
    opensuse-tumbleweed|opensuse*)
      sed -i 's#http://download.opensuse.org#https://download.opensuse.org#;s#http://codecs.opensuse.org#https://codecs.opensuse.org#' \
        /etc/zypp/repos.d/*.repo 2>/dev/null
      zypper -n --gpg-auto-import-keys refresh >/dev/null 2>&1 || zypper -n --gpg-auto-import-keys refresh >/dev/null 2>&1 || true
      SUSE_PKGS="Mesa-libGL1 Mesa-libEGL1 fontconfig libfreetype6 libdbus-1-3 libglib-2_0-0 libgthread-2_0-0 libX11-6 libX11-xcb1 libxcb1 libxcb-render0 libxcb-shape0 libxcb-shm0 libxcb-randr0 libxcb-sync1 libxcb-xfixes0 xvfb-run"
      if ! zypper -q -n install --no-recommends $SUSE_PKGS >/tmp/zypper.log 2>&1; then
        echo "note: batch zypper install failed, retrying individually"
        tail -n 5 /tmp/zypper.log || true
        for pkg in $SUSE_PKGS; do
          zypper -q -n install --no-recommends "$pkg" >/dev/null 2>&1 || echo "note: could not install $pkg"
        done
      fi ;;
    alpine) echo "note: Alpine uses musl libc; the AppImage needs glibc, so failures are expected here" ;;
  esac
fi
have_lib() { for d in /usr/lib/x86_64-linux-gnu /usr/lib64 /usr/lib /lib/x86_64-linux-gnu /lib64; do
  [ -e "$d/$1" ] && return 0; done; return 1; }
for l in libxkbcommon-x11.so.0 libxcb-cursor.so.0; do
  have_lib "$l" && echo "note: the system has $l (the fallback copy is not needed here)" ||
    echo "note: the system has no $l (the AppImage's fallback copy must be used)"
done

# --- 1. the AppImage runtime itself (extract-and-run, no FUSE in containers)
OUT=$(APPIMAGE_EXTRACT_AND_RUN=1 "$APP" --version 2>&1)
case "$OUT" in "Linux Guard "*) res version PASS "$OUT" ;; *) res version FAIL "$(echo "$OUT" | tail -1)" ;; esac

# extract once for the remaining checks (faster than extracting for every command)
cd /tmp && rm -rf squashfs-root && "$APP" --appimage-extract >/dev/null 2>&1
R=/tmp/squashfs-root/AppRun
export APPIMAGE="$APP"
if [ ! -x "$R" ]; then
  res extract FAIL "could not extract the AppImage"; echo "SUMMARY $ID FAIL"; exit 1
fi

# --- 2. status
OUT=$("$R" status 2>&1)
echo "$OUT" | grep -q "Linux Guard 1\." && res status PASS "" || res status FAIL "$(echo "$OUT" | tail -1)"

# --- 3. EICAR scan (the harmless test string, built here; never stored anywhere)
if [ -s "$DB/main.cvd" ] || [ -s "$DB/main.cld" ]; then
  mkdir -p "$HOME/.local/share/linux-guard/clamav-db" /tmp/lg-eicar
  cp "$DB"/main.c?d "$DB"/daily.c?d "$HOME/.local/share/linux-guard/clamav-db/" 2>/dev/null
  printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS' '-TEST-FILE!$H+H*' > /tmp/lg-eicar/eicar.com
  echo hello > /tmp/lg-eicar/clean.txt
  OUT=$("$R" scan /tmp/lg-eicar --no-update --report-only --no-yara 2>&1); rc=$?
  if [ $rc = 1 ] && echo "$OUT" | grep -q "eicar.com"; then res eicar-scan PASS "EICAR found, clean file left alone"
  else res eicar-scan FAIL "exit $rc: $(echo "$OUT" | grep -v '^ ' | tail -1)"; fi
else
  res eicar-scan SKIP "no signatures mounted at $DB"
fi

# --- 4. the window: offscreen, then X11 (xcb) under Xvfb
OUT=$(QT_QPA_PLATFORM=offscreen timeout 120 "$R" gui-check --seconds 2 2>&1)
L=$(echo "$OUT" | grep "GUI CHECK" | tail -1)
case "$L" in *"GUI CHECK OK"*) res gui-offscreen PASS "${L#GUI CHECK OK: }" ;;
  *) res gui-offscreen FAIL "$(echo "${L:-$OUT}" | tail -1)" ;; esac
if command -v xvfb-run >/dev/null 2>&1; then
  OUT=$(QT_QPA_PLATFORM=xcb timeout 120 xvfb-run -a "$R" gui-check --seconds 2 2>&1)
  L=$(echo "$OUT" | grep "GUI CHECK" | tail -1)
  case "$L" in *"GUI CHECK OK"*) res gui-xcb PASS "${L#GUI CHECK OK: }" ;;
    *) res gui-xcb FAIL "$(echo "${L:-$OUT}" | grep -v '^$' | tail -2 | tr '\n' ' ')" ;; esac
else
  res gui-xcb SKIP "xvfb-run not available"
fi
# --- 4b. (1.0.6) the window icon is set, and a small window (tiling window manager, scale 2) works
case "$L" in *"icon=ok"*) res gui-icon PASS "window icon set" ;;
  *"GUI CHECK OK"*) res gui-icon FAIL "window icon missing: ${L#GUI CHECK OK: }" ;;
  *) res gui-icon SKIP "window did not open" ;; esac
for sz in 800x500 1024x544; do
  OUT=$(QT_QPA_PLATFORM=offscreen timeout 120 "$R" gui-check --seconds 2 --size $sz \
        --screenshot "${LG_SHOTS:-/tmp/lg-shots}/${LG_SMOKE_NAME:-$ID}-small-$sz.png" 2>&1)
  L2=$(echo "$OUT" | grep "GUI CHECK" | tail -1)
  case "$L2" in *"GUI CHECK OK"*"size=$sz"*) res "gui-small-$sz" PASS "scrolls instead of overlapping" ;;
    *) res "gui-small-$sz" FAIL "$(echo "${L2:-$OUT}" | tail -1)" ;; esac
done
# --- 4c. (1.0.6) firewall status: never a password prompt, never "zone None"
OUT=$(timeout 60 "$R" firewall status 2>&1 </dev/null); rc=$?
if [ $rc = 0 ] && ! echo "$OUT" | grep -qE "zone None|Authorization failed|polkit"; then
  res firewall-status PASS "$(echo "$OUT" | head -1)"
else res firewall-status FAIL "exit $rc: $(echo "$OUT" | head -2 | tr '\n' ' ')"; fi
OUT=$(timeout 60 "$R" status 2>&1 </dev/null)
if echo "$OUT" | grep -q "zone None"; then res status-firewall-line FAIL "$(echo "$OUT" | grep Firewall)"
else res status-firewall-line PASS "$(echo "$OUT" | grep Firewall | sed 's/^ *//')"; fi
# --- 5. desktop themes: style / platform-theme names the AppImage does not ship must fall back to
# Fusion quietly (no "invalid style override", no failed plugin loads); dark preference is followed.
SHOTS=${LG_SHOTS:-/tmp/lg-shots}; mkdir -p "$SHOTS" 2>/dev/null || SHOTS=/tmp/lg-shots
if command -v xvfb-run >/dev/null 2>&1; then RUNX="xvfb-run -a"; PLAT=xcb; else RUNX=""; PLAT=offscreen; fi
while IFS='|' read -r tname tenv; do
  [ -n "$tname" ] || continue
  if [ "$tname" = wayland-fallback ] && [ -z "$RUNX" ]; then res "theme-$tname" SKIP "xvfb-run not available"; continue; fi
  OUT=$(env QT_QPA_PLATFORM=$PLAT $tenv timeout 120 $RUNX "$R" gui-check --seconds 2 --screenshot "$SHOTS/${LG_SMOKE_NAME:-$ID}-$tname.png" 2>&1)
  L=$(echo "$OUT" | grep "GUI CHECK" | tail -1)
  # with no Wayland compositor Qt says once that it could not load "wayland", then uses xcb: expected
  [ "$tname" = wayland-fallback ] && OUT=$(echo "$OUT" | grep -v 'platform plugin "wayland"')
  W=$(echo "$OUT" | grep -iE "invalid style|qt.qpa.plugin|could not load the qt platform|failed to load platform plugin|could not find the qt platform|qt.qpa.theme|platformtheme" | head -1)
  [ "$tname" = wayland-fallback ] && [ -z "$W" ] && case "$L" in *platform=xcb*) ;; *) W="did not fall back to xcb" ;; esac
  if [ -n "$W" ]; then res "theme-$tname" FAIL "warning: $W"
  else case "$L" in *"GUI CHECK OK"*) res "theme-$tname" PASS "${L#GUI CHECK OK: }" ;;
    *) res "theme-$tname" FAIL "$(echo "${L:-$OUT}" | grep -v '^$' | tail -1)" ;; esac; fi
done <<'THEMES'
default|
adwaita|QT_STYLE_OVERRIDE=Adwaita
adwaita-dark|QT_STYLE_OVERRIDE=Adwaita-Dark GTK_THEME=Adwaita:dark
kvantum|QT_STYLE_OVERRIDE=kvantum
breeze|QT_STYLE_OVERRIDE=breeze QT_QPA_PLATFORMTHEME=kde XDG_CURRENT_DESKTOP=KDE
qt5ct|QT_QPA_PLATFORMTHEME=qt5ct
qt6ct|QT_QPA_PLATFORMTHEME=qt6ct QT_STYLE_OVERRIDE=kvantum-dark
gnome|QT_QPA_PLATFORMTHEME=gnome XDG_CURRENT_DESKTOP=GNOME
gtk3|QT_QPA_PLATFORMTHEME=gtk3 XDG_CURRENT_DESKTOP=GNOME
kde|QT_QPA_PLATFORMTHEME=kde XDG_CURRENT_DESKTOP=KDE
dark|LG_DARK=1
wayland-fallback|QT_QPA_PLATFORM=wayland;xcb
THEMES
echo "screenshots: $SHOTS"
echo "SUMMARY $ID $([ $FAILED = 0 ] && echo PASS || echo FAIL)"
exit $FAILED
