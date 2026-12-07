#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only WITH OpenSSL-exception
# Copyright (C) 2026 David Watters
# Runs the generated harden + undo scripts against a REAL firewalld inside a private network
# namespace (does not touch this machine's real network). Needs root, firewalld, dbus-daemon.
#   sudo tests/firewalld-netns-test.sh
set -e
W=$(cd "$(dirname "$0")/.." && pwd)
cd "$W/src" && python3 -c "
from linuxguard import firewall as f
sc={k:f.read_sysctl(k) for k in f.SYSCTLS}
open('/tmp/lg-h.sh','w').write(f.harden_script('public','off',[],False,False,sc).replace('systemctl is-active','true ||'))
open('/tmp/lg-u.sh','w').write(f.undo_script({'prev_zone':'public','prev_log':'off','nm':[],'prev_sysctl':sc}))"
unshare -n bash -c '
ip link set lo up; ip link add dummy0 type dummy; ip link set dummy0 up
mkdir -p /run/dbus; rm -f /run/dbus/pid; DBP=$(dbus-daemon --system --fork --print-pid)
firewalld --nofork --nopid >/tmp/lg-firewalld.log 2>&1 & FW=$!
for i in $(seq 20); do firewall-cmd --state >/dev/null 2>&1 && break; sleep 1; done
bash /tmp/lg-h.sh; H=$?; [ "$(firewall-cmd --get-default-zone)" = linux-guard ] || H=9
firewall-cmd --zone=linux-guard --list-all
bash /tmp/lg-u.sh; U=$?; [ "$(firewall-cmd --get-default-zone)" = public ] || U=9
firewall-cmd --get-zones | grep -qw linux-guard && U=8
kill $FW; kill $DBP
echo "harden=$H undo=$U"; [ $H = 0 ] && [ $U = 0 ]'
