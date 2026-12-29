#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# Try this branch's Outbound Watch next to an installed Linux Guard.
HERE="$(cd "$(dirname "$0")" && pwd)"
export PYTHONPATH="$HERE/src"
unset PYTHONHOME
export PYTHONDONTWRITEBYTECODE=1
exec python3 "$HERE/test-outbound-run.py" "$@"
