#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# Runs the test-suite with the dev Python (has yara-python + PySide6) and the real ClamAV engine.
W=$(cd "$(dirname "$0")/.." && pwd)
exec "${PY:-$W/work/python/bin/python3}" "$W/tests/test_linux_guard.py" "$@"
