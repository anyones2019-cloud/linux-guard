#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# build-yara-openssl3.sh - rebuild the yara-python 4.5.4 module with OpenSSL 3.5.10 linked in statically.
# The PyPI wheel ships OpenSSL 1.1.1w, which is end of life. Result: vendor/yara-openssl3.cpython-312-x86_64-linux-gnu.so
# Needs: gcc, perl, and GNU make (any make; the OpenSSL build uses it). Sources come from release-src/.
# Run it on Ubuntu 22.04 (glibc 2.35) - a module built on a newer system needs a newer glibc and does not load
# on Ubuntu 22.04. tools/build-yara-u2204.sh does exactly that in a container or bwrap; this script then
# checks the result and fails when it needs a glibc newer than 2.35.
set -euo pipefail
W=$(cd "$(dirname "$0")" && pwd)
PY=$W/work/python/bin/python3
T=${TMPDIR:-/tmp}/lg-yara-build
rm -rf "$T"; mkdir -p "$T"
[ -s "$W/release-src/openssl-3.5.10.tar.gz" ] || { echo "missing release-src/openssl-3.5.10.tar.gz" >&2; exit 1; }

echo "== OpenSSL 3.5.10 (static, PIC)"
tar --no-same-owner -xzf "$W/release-src/openssl-3.5.10.tar.gz" -C "$T"
( cd "$T/openssl-3.5.10"
  ./Configure linux-x86_64 no-shared no-tests no-apps no-docs -fPIC --prefix="$T/ossl" --openssldir="$T/ossl/ssl" >/dev/null
  make -j"$(nproc)" build_libs >/dev/null
  make install_dev >/dev/null )

echo "== yara-python 4.5.4 sdist (contains libyara)"
# The corresponding source for the release is in release-src/. Use it first so the rebuild works offline.
if [ -s "$W/release-src/yara-python-4.5.4-sdist.tar.gz" ]; then
  cp "$W/release-src/yara-python-4.5.4-sdist.tar.gz" "$T/yara_python-4.5.4.tar.gz"
elif [ ! -s "$T/yara_python-4.5.4.tar.gz" ]; then
  curl -fsSL -o "$T/yara_python-4.5.4.tar.gz" https://files.pythonhosted.org/packages/source/y/yara-python/yara_python-4.5.4.tar.gz || true
fi
if ! tar -tzf "$T/yara_python-4.5.4.tar.gz" >/dev/null 2>&1; then
  echo "missing release-src/yara-python-4.5.4-sdist.tar.gz (the yara-python sdist from PyPI)" >&2; exit 1
fi
tar --no-same-owner -xzf "$T/yara_python-4.5.4.tar.gz" -C "$T"
mkdir -p "$T/st"
python3 -m pip install -q --target "$T/st" setuptools
( cd "$T/yara_python-4.5.4"
  PYTHONPATH="$T/st" CC=gcc LDFLAGS="-L$T/ossl/lib64" CFLAGS="-I$T/ossl/include" \
    "$PY" setup.py build_ext --enable-openssl --inplace >/dev/null )
mkdir -p "$W/vendor"
cp "$T/yara_python-4.5.4/yara.cpython-312-x86_64-linux-gnu.so" "$W/vendor/yara-openssl3.cpython-312-x86_64-linux-gnu.so"
sha256sum "$W/vendor/yara-openssl3.cpython-312-x86_64-linux-gnu.so"
python3 "$W/tools/check-glibc.py" "$W/vendor/yara-openssl3.cpython-312-x86_64-linux-gnu.so" || {
  echo "The module needs a newer glibc than Ubuntu 22.04 has. Build it with tools/build-yara-u2204.sh." >&2; exit 1; }
