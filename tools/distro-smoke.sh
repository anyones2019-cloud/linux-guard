#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# distro-smoke.sh - start the built AppImage on several distributions and check that it works:
#   version (extract-and-run), status, an EICAR scan, the window (offscreen, and X11 under Xvfb), and
#   the window under common desktop theme settings (see distro-smoke-inner.sh).
#
#   tools/distro-smoke.sh [APPIMAGE] [distro ...]
#
# Uses podman or docker when one is installed. Without them it falls back to bubblewrap (bwrap)
# with the distributions' container root filesystems from images.linuxcontainers.org, run in a
# user namespace (no root needed). Each distro runs tools/distro-smoke-inner.sh.
#   LG_SMOKE_DB     folder with ClamAV main/daily signatures for the EICAR scan
#                   (default: work/bundled-db/clamav; leave empty to skip that check)
#   LG_SMOKE_CACHE  where root filesystems are kept (default: dl/rootfs, rebuildable)
#   LG_SMOKE_ENGINE podman | docker | bwrap (default: the first one found)
#   LG_SMOKE_SHOTS  where the window screenshots go (default: out-appimage/distro-smoke/shots)
set -uo pipefail
W=$(cd "$(dirname "$0")/.." && pwd)
APP=${1:-$W/out-appimage/Linux-Guard-x86_64.AppImage}; shift || true
[ -f "$APP" ] || { echo "AppImage not found: $APP" >&2; exit 2; }
APP=$(readlink -f "$APP")
DB=${LG_SMOKE_DB-$W/work/bundled-db/clamav}
CACHE=${LG_SMOKE_CACHE:-$W/dl/rootfs}
INNER=$W/tools/distro-smoke-inner.sh
LOGS=$W/out-appimage/distro-smoke; mkdir -p "$LOGS"
SHOTS=${LG_SMOKE_SHOTS:-$LOGS/shots}; mkdir -p "$SHOTS"   # window screenshots, one per distro and theme
# name | linuxcontainers.org path (empty = newest of that release line) | container image
ALL="ubuntu-22.04|ubuntu/jammy|docker.io/library/ubuntu:22.04
ubuntu-24.04|ubuntu/noble|docker.io/library/ubuntu:24.04
debian-12|debian/bookworm|docker.io/library/debian:12
debian-13|debian/trixie|docker.io/library/debian:13
fedora-latest|fedora/|registry.fedoraproject.org/fedora:latest
arch|archlinux/current|docker.io/library/archlinux:latest
opensuse-tumbleweed|opensuse/tumbleweed|registry.opensuse.org/opensuse/tumbleweed:latest
mint-22|mint/|docker.io/linuxmintd/mint22-amd64:latest
alpine|alpine/|docker.io/library/alpine:latest"
WANT=" ${*:-} "

ENGINE=${LG_SMOKE_ENGINE:-}
if [ -z "$ENGINE" ]; then
  for e in podman docker bwrap; do command -v "$e" >/dev/null && { ENGINE=$e; break; }; done
fi
[ -n "$ENGINE" ] || { echo "Needs podman, docker or bwrap." >&2; exit 2; }
echo "Engine: $ENGINE   AppImage: $APP"

lxc_rootfs() {   # $1 name, $2 lxc path -> prints the extracted root folder
  local name=$1 path=$2 dir=$CACHE/$1 line url
  if [ ! -x "$dir/bin/sh" ]; then
    line=$(curl -fsSL https://images.linuxcontainers.org/meta/1.0/index-system |
      awk -F';' -v d="${path%%/*}" -v r="${path#*/}" '$1==d && (r=="" || $2==r) && $3=="amd64" && $4=="default"' |
      sort -t';' -k2,2V | tail -1)
    [ -n "$line" ] || { echo "no image for $path" >&2; return 1; }
    url="https://images.linuxcontainers.org$(echo "$line" | cut -d';' -f6)rootfs.tar.xz"
    echo "   downloading $(echo "$line" | cut -d';' -f1,2) root filesystem" >&2
    rm -rf "$dir"; mkdir -p "$dir"
    curl -fsSL "$url" -o "$dir.tar.xz" || return 1
    python3 - "$dir.tar.xz" "$dir" <<'PY' || return 1
import sys, tarfile
with tarfile.open(sys.argv[1], "r:xz") as t:
    t.errorlevel = 0
    for m in t:
        if m.isdev():
            continue                       # device nodes need root; bwrap provides /dev
        m.mode |= 0o200 if not m.issym() else 0
        try:
            t.extract(m, sys.argv[2], set_attrs=not m.issym(), filter="fully_trusted")
        except (OSError, tarfile.TarError):
            pass
PY
    rm -f "$dir.tar.xz"
  fi
  rm -f "$dir/etc/resolv.conf"; cp /etc/resolv.conf "$dir/etc/resolv.conf"
  echo "$dir"
}

run_one() {   # $1 name, $2 lxc path, $3 image
  local name=$1 log=$LOGS/$1.log dbm=() root
  if [ "$ENGINE" = bwrap ]; then
    root=$(lxc_rootfs "$1" "$2") || { echo "RESULT setup FAIL could not get the root filesystem" > "$log"; return; }
    [ -n "$DB" ] && [ -d "$DB" ] && dbm=(--ro-bind "$DB" /lg-db)
    timeout 1800 bwrap --unshare-user --uid 0 --gid 0 --unshare-pid --unshare-ipc --die-with-parent \
      --bind "$root" / --dev /dev --proc /proc --ro-bind "$(dirname "$APP")" /lg-dir \
      --ro-bind "$INNER" /smoke.sh "${dbm[@]}" --bind "$SHOTS" /lg-shots --setenv LG_SHOTS /lg-shots --setenv LG_SMOKE_NAME "$name" --setenv LG_APP "/lg-dir/$(basename "$APP")" \
      --setenv PATH /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
      /bin/sh /smoke.sh > "$log" 2>&1
  else
    [ -n "$DB" ] && [ -d "$DB" ] && dbm=(-v "$DB:/lg-db:ro")
    timeout 1800 "$ENGINE" run --rm -v "$APP:/lg/Linux-Guard-x86_64.AppImage:ro" -v "$INNER:/smoke.sh:ro" \
      -v "$SHOTS:/lg-shots" -e LG_SHOTS=/lg-shots -e LG_SMOKE_NAME="$name" "${dbm[@]}" "$3" /bin/sh /smoke.sh > "$log" 2>&1
  fi
}

declare -a NAMES
while IFS='|' read -r name path image; do
  [ "$WANT" = "  " ] || [[ "$WANT" == *" $name "* ]] || continue
  echo "== $name"
  run_one "$name" "$path" "$image"
  grep -E "^(RESULT|SUMMARY|note:|== )" "$LOGS/$name.log" | sed 's/^/   /'
  NAMES+=("$name")
done <<< "$ALL"

echo
printf '%-20s %-9s %-11s %-14s %-9s %-9s %s\n' distro version status eicar-scan gui-off gui-xcb themes
for n in "${NAMES[@]}"; do
  g() { grep -m1 "^RESULT $1 " "$LOGS/$n.log" | awk '{print $3}'; }
  t_all=$(grep -c "^RESULT theme-" "$LOGS/$n.log"); t_ok=$(grep -c "^RESULT theme-[^ ]* PASS" "$LOGS/$n.log")
  printf '%-20s %-9s %-11s %-14s %-9s %-9s %s\n' "$n" "$(g version)" "$(g status)" "$(g eicar-scan)" \
    "$(g gui-offscreen)" "$(g gui-xcb)" "$t_ok/$t_all"
done
echo "Logs: $LOGS   Screenshots: $SHOTS"
