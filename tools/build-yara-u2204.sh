#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# build-yara-u2204.sh - build the YARA module (vendor/yara-openssl3...so) on Ubuntu 22.04 (glibc 2.35).
#
# WHY: a module compiled on a newer system (Debian 13 has glibc 2.41) picks up newer glibc symbols
# (__isoc23_sscanf, strlcpy ... = GLIBC_2.38) and then fails to load on Ubuntu 22.04 with
# "version `GLIBC_2.38' not found". The AppImage has to start on Ubuntu 22.04, so build-appimage.sh
# refuses to build when any file in it needs a glibc newer than 2.35 (tools/check-glibc.py).
#
# Run it on any x86_64 Linux machine - no root needed - whenever vendor/ is missing, or after changing
# build-yara-openssl3.sh or the OpenSSL / yara-python versions:
#     tools/build-yara-u2204.sh
# It uses podman or docker when installed (image ubuntu:22.04). Without them it uses bubblewrap (bwrap)
# with the Ubuntu 22.04 (jammy) root filesystem from images.linuxcontainers.org, in a user namespace.
# Inside, it installs gcc, make and perl once (kept in the cache folder) and runs build-yara-openssl3.sh.
#   LG_SMOKE_ENGINE   podman | docker | bwrap   (default: the first one found; same name as distro-smoke.sh)
#   LG_U2204_CACHE    where the build root filesystem is kept (default: dl/rootfs-build/ubuntu-22.04)
# Needs: work/python (the bundled Python 3.12 - build-appimage.sh creates it when dl/ has it, or see
#        dev-run.sh) and release-src/ (OpenSSL and yara-python sources) - same as build-yara-openssl3.sh.
set -euo pipefail
W=$(cd "$(dirname "$0")/.." && pwd)
SO=vendor/yara-openssl3.cpython-312-x86_64-linux-gnu.so
[ -x "$W/work/python/bin/python3" ] || { echo "missing work/python/bin/python3 (Python 3.12 for the headers)" >&2; exit 1; }
PKGS="build-essential perl python3 python3-pip ca-certificates"
ENGINE=${LG_SMOKE_ENGINE:-}
if [ -z "$ENGINE" ]; then
  for e in podman docker bwrap; do command -v "$e" >/dev/null && { ENGINE=$e; break; }; done
fi
[ -n "$ENGINE" ] || { echo "Needs podman, docker or bwrap." >&2; exit 2; }
echo "== YARA module on Ubuntu 22.04 (engine: $ENGINE)"

if [ "$ENGINE" != bwrap ]; then
  "$ENGINE" run --rm -v "$W:$W" -w "$W" -e DEBIAN_FRONTEND=noninteractive docker.io/library/ubuntu:22.04 bash -c "
    set -e; apt-get update -qq; apt-get install -y -qq --no-install-recommends $PKGS >/dev/null
    TMPDIR=/tmp ./build-yara-openssl3.sh; chown -R $(id -u):$(id -g) vendor"
else
  command -v curl >/dev/null && command -v python3 >/dev/null || { echo "bwrap mode needs curl and python3" >&2; exit 2; }
  ROOT=${LG_U2204_CACHE:-$W/dl/rootfs-build/ubuntu-22.04}
  if [ ! -x "$ROOT/bin/sh" ]; then
    echo "   downloading the Ubuntu 22.04 root filesystem"
    line=$(curl -fsSL https://images.linuxcontainers.org/meta/1.0/index-system |
      awk -F';' '$1=="ubuntu" && $2=="jammy" && $3=="amd64" && $4=="default"' | sort -t';' -k5,5 | tail -1)
    [ -n "$line" ] || { echo "no ubuntu/jammy image found" >&2; exit 1; }
    mkdir -p "$ROOT"; rm -rf "$ROOT"; mkdir -p "$ROOT"
    curl -fsSL "https://images.linuxcontainers.org$(echo "$line" | cut -d';' -f6)rootfs.tar.xz" -o "$ROOT.tar.xz"
    python3 - "$ROOT.tar.xz" "$ROOT" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:xz") as t:
    t.errorlevel = 0
    for m in t:
        if m.isdev(): continue                    # device nodes need root; bwrap provides /dev
        m.mode |= 0o200 if not m.issym() else 0
        try: t.extract(m, sys.argv[2], set_attrs=not m.issym(), filter="fully_trusted")
        except (OSError, tarfile.TarError): pass
PY
    rm -f "$ROOT.tar.xz"
  fi
  rm -f "$ROOT/etc/resolv.conf"; cp /etc/resolv.conf "$ROOT/etc/resolv.conf"
  RUN() { bwrap --unshare-user --uid 0 --gid 0 --unshare-pid --die-with-parent --bind "$ROOT" / --dev /dev --proc /proc \
      --tmpfs /tmp --tmpfs /run --bind "$W" "$W" --setenv HOME /root --setenv DEBIAN_FRONTEND noninteractive \
      --setenv PATH /usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin --chdir "$W" "$@"; }
  if [ ! -e "$ROOT/.lg-toolchain" ]; then
    echo "   installing gcc, make and perl in the root filesystem (once)"
    # APT::Sandbox::User=root: apt cannot drop to its _apt user inside a user namespace.
    RUN bash -c "apt-get -o APT::Sandbox::User=root update -qq && \
      apt-get -o APT::Sandbox::User=root install -y -qq --no-install-recommends $PKGS >/dev/null" \
      && touch "$ROOT/.lg-toolchain" || { echo "installing the build tools failed" >&2; exit 1; }
  fi
  RUN bash ./build-yara-openssl3.sh
fi
python3 "$W/tools/check-glibc.py" "$W/$SO"
echo "OK: $SO needs nothing newer than glibc 2.35"
