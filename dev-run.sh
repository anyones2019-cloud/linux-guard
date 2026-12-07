#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# dev runner: run Linux Guard from source with a throw-away HOME (default /tmp/lg-home)
W=/workspace/linux-guard
export HOME=${LG_HOME:-/tmp/lg-home}; mkdir -p "$HOME"
export LG_CLAM_DIR=$W/work/clamav LG_BUNDLED_DB=$W/work/bundled-db PYTHONPATH=$W/src
exec ${PY:-$W/work/python/bin/python3} -c 'import sys; from linuxguard.cli import main; sys.exit(main())' "$@"
