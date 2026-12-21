#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# Works with the stand-alone scripts this plugin replaces (opnsense-proton-pq,
# opnsense-mullvad-pq), so that a tunnel is never managed twice. Other scripts of
# yours: one "<list file> <lock file>" per line in $EXTRA; a list has the device
# first on each line.
#
# standalone.sh list         JSON: devices they manage, certificates they use
# standalone.sh taken        devices taken from them
# standalone.sh take <wgX>   comment the tunnel out; exit 1 when there was nothing
# standalone.sh give <wgX>   undo take
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin
PROTON=/usr/local/etc/pq-proton
EXTRA=/usr/local/etc/tunnelguard-standalone.conf
LISTS="$PROTON/tunnels.conf $(awk '!/^#/ && NF {print $1}' "$EXTRA" 2>/dev/null)"
MULLVAD=/usr/local/opnsense/scripts/pq-mullvad/pq-all.sh
MARK='#tunnelguard#'
case ${2:-wg0} in wg[0-9]|wg[0-9][0-9]|wg[0-9][0-9][0-9]) ;; *) exit 64 ;; esac
files() { for f in $LISTS "$MULLVAD"; do [ -f "$f" ] && echo "$f"; done; }
# "wg1 ..." in the lists, ".../pq-upgrade.sh wg1 ..." in the Mullvad script
line() { echo "\\([^#[:space:]]*pq-upgrade\\.sh[[:space:]][[:space:]]*\\)\\{0,1\\}$1\\([[:space:]].*\\)\\{0,1\\}"; }
devices() { files | while read -r f; do sed -n "s/^$1$(line '\(wg[0-9]*\)')\$/\\2/p" "$f"; done | sort -u; }
case ${1:-} in
taken) devices "$MARK" ;;
take)
	r=1
	for f in $(files); do
		grep -q "^$(line "$2")\$" "$f" || continue
		sed -i '' "s/^$(line "$2")\$/$MARK&/" "$f"; r=0
	done
	[ $r -eq 0 ] || exit 1
	# a run that had already read its list must end before the peer is touched
	for l in $(awk '!/^#/ && NF > 1 {print $2}' "$EXTRA" 2>/dev/null) /var/run/pq-proton.lock /var/run/pq-mullvad.lock; do
		lockf -s -k -t 100 "$l" true
	done
	;;
give) for f in $(files); do sed -i '' "s/^$MARK\\($(line "$2")\\)\$/\\1/" "$f"; done ;;
list)
	devices '' | /usr/local/bin/python3 -c '
import json, os, sys
certs = {}
root = sys.argv[1]
try:
    for line in open(root + "/tunnels.conf"):
        item = line.replace(sys.argv[2], "").split()
        if len(item) > 1 and not item[0].startswith("#"):
            path = item[1] if item[1].startswith("/") else root + "/" + item[1]
            try:
                text = open(path).read()
            except OSError:
                continue
            if text.count("-----BEGIN") == 1 and "-----BEGIN CERTIFICATE-----" in text:
                certs[item[0]] = text.strip()
except OSError:
    pass
print(json.dumps({"managed": sys.stdin.read().split(), "certs": certs}))' "$PROTON" "$MARK"
	;;
*) exit 64 ;;
esac
