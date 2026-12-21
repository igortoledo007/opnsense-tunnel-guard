#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# identify.sh <wgX,wgY,...>: asks the server at the other end of each tunnel who it
# is and prints JSON {"wg1": {"provider": "proton", "node": "..."}}. A tunnel that
# is down, or whose server proves nothing, is left out: that is "unknown", not "generic".
# Peers and interfaces are not touched. The probes use a routing table of their own.
DIR=$(dirname "$0")
dev=identify
. "$DIR/common.sh"
case ${1:-} in ''|*[!wg0-9,]*) exit 64 ;; esac
[ "${LOCKED:-}" ] || LOCKED=1 exec lockf -s -k -t 60 /var/run/tunnelguard-identify.lock "$0" "$1"
# first table that no managed tunnel uses, kept to the probes while this runs
used=" $(awk '$1 == "tunnel" {printf "%s ", $4}' "$TG_ETC/tunnelguard.conf" 2>/dev/null)$(awk '!/^#/ && $3 {printf "%s ", $3}' /usr/local/etc/pq-proton/tunnels.conf 2>/dev/null)"
TG_FIB=1; while case $used in *" $TG_FIB "*) true ;; *) false ;; esac; do TG_FIB=$((TG_FIB + 1)); done
[ "$(sysctl -n net.fibs)" -gt "$TG_FIB" ] || sysctl net.fibs=$((TG_FIB + 1)) >/dev/null
export TG_FIB
sep=; printf '{'
for TG_DEV in $(echo "$1" | tr ',' ' '); do
	h=$(hs_of "$TG_DEV" 2>/dev/null); [ "${h:-0}" -gt 0 ] && [ $(($(now) - h)) -le 180 ] || continue
	TG_SRC=$(ifconfig "$TG_DEV" | awk '/inet /{print $2; exit}'); TG_ADDRESS=$TG_SRC
	TG_ENDPOINT=$(wg show "$TG_DEV" endpoints | awk '{print $2; exit}')
	export TG_DEV TG_SRC TG_ADDRESS TG_ENDPOINT
	for p in "$DIR"/providers/*/identify; do
		n=$(basename "$(dirname "$p")")
		TG_CA=$TG_ETC/certs/$TG_DEV.ca.pem; [ -r "$TG_CA" ] || TG_CA=$DIR/providers/$n/root.pem
		export TG_CA
		node=$("$p" < /dev/null 2>/dev/null | head -1 | tr -cd 'A-Za-z0-9.:-') && [ -n "$node" ] || continue
		printf '%s"%s": {"provider": "%s", "node": "%s"}' "$sep" "$TG_DEV" "$n" "$node"; sep=', '
		break
	done
done
echo '}'
