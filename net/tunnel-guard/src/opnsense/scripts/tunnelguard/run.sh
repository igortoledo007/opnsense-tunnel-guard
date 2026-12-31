#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# run.sh run [wgX]        one pass over the tunnels, or over one (the monitor, "Check now")
# run.sh configure        export certificates, give back tunnels no longer listed
# run.sh classical <wgX>  recreate the peer of one managed tunnel
# run.sh reroute <wgX>    delete a stale route that leads to the server through the tunnel itself
# run.sh release          give every tunnel back (before removing the package)
#
# Always called through configd under one lock (actions_tunnelguard.conf). The
# generated configuration is read line by line, never sourced.
DIR=$(dirname "$0")
dev=-
. "$DIR/common.sh"
CONF=$TG_ETC/tunnelguard.conf

tunnels() { [ -r "$CONF" ] && awk '$1 == "tunnel" && NF == 8 && $2 ~ /^wg[0-9]+$/ {$1 = ""; print}' "$CONF"; }
listed() { tunnels | awk -v d="$1" '$1 == d {f = 1} END {exit !f}'; }
give_back() {
	dev=$1
	if ifconfig "$dev" >/dev/null 2>&1 && [ -r "$WG_ETC/$dev.conf" ] && ours; then
		event action "$2: recreating the peer (back to classical)"
		classical
	fi
	for _x in mark fail down state loop; do rm -f "${TG_RUN:?}/${dev:?}.$_x"; done
	forget_losses
}

case ${1:-} in
run)
	L=$(tunnels)
	[ -n "$L" ] || exit 0
	echo "$L" | while read -r d provider fib stale retry service server; do
		[ -z "${2:-}" ] || [ "$2" = "$d" ] || continue
		"$DIR/tunnel.sh" "$d" "$provider" "$fib" "$stale" "$retry" "$service" "$server" < /dev/null
	done
	;;
configure|release)
	# the generated file is only replaced here, under the lock: a pass that is running
	# never sees a list that was not applied yet
	if [ "$1" = configure ] && [ "$(configctl template reload OPNsense/TunnelGuard 2>/dev/null)" != OK ]; then
		event error "the configuration could not be generated, nothing applied"
		exit 2
	fi
	[ "$1" = release ] || "$DIR/export_certs.php" || event error "certificate export failed"
	# the stand-alone scripts let go of what is ticked and get the rest back
	for d in $("$DIR/standalone.sh" taken); do
		[ "$1" = configure ] && listed "$d" && continue
		dev=$d; event info "handed back to the stand-alone scripts"
		give_back "$d" "no longer managed"
		"$DIR/standalone.sh" give "$d"
	done
	[ "$1" = release ] || for d in $(tunnels | awk '{print $1}'); do
		"$DIR/standalone.sh" take "$d" || continue
		dev=$d; event info "taken over from the stand-alone scripts"
		# their key is in use: start over, so that the next pass negotiates ours
		if ! static_psk "$d" && ! ours && [ "$(psk_of "$d")" != "(none)" ]; then classical; fi
	done
	dev=-
	for f in "$TG_RUN"/wg*.mark "$TG_RUN"/wg*.state; do
		[ -e "$f" ] || continue
		d=$(basename "$f"); d=${d%%.*}
		[ "$1" = configure ] && listed "$d" && continue
		give_back "$d" "no longer managed"
	done
	# kill switch tables: ready before the firewall rules are loaded
	# Lockdown switched off: the block rules stay until the firewall is reloaded, right
	# after this. Opened meanwhile, so that nothing is cut; removed once no rule uses it.
	for t in $(pfctl -q -s Tables 2>/dev/null | grep '^tg_pq_wg'); do
		dev=${t#tg_pq_}; strict && continue
		if pfctl -q -s rules 2>/dev/null | grep -q "<$t>"; then pfctl -q -t "$t" -T add 0.0.0.0/1 128.0.0.0/1 ::/1 8000::/1 2>/dev/null
		else pfctl -q -t "$t" -T kill 2>/dev/null; fi
	done
	for dev in $(awk '$1 == "strict" {print $2}' "$CONF" 2>/dev/null); do
		if ours; then gate_open; else gate_close "no post-quantum key"; fi
	done
	dev=-
	# changed settings deserve a try now, not after the back-off
	rm -f "${TG_RUN:?}"/wg*.fail
	;;
classical)
	case ${2:-} in wg[0-9]*) ;; *) exit 64 ;; esac
	case ${2#wg} in *[!0-9]*) exit 64 ;; esac
	listed "$2" || exit 1
	dev=$2
	static_psk "$dev" && exit 1
	event action "peer recreated on request"
	classical; rm -f "$TG_RUN/$dev.fail"
	state classical "peer recreated on request"
	;;
reroute)
	# only on request, from the page. The address is never taken from the caller: it is
	# looked up again here, and only a route that nothing in the configuration asks for goes.
	case ${2:-} in wg[0-9]*) ;; *) exit 64 ;; esac
	case ${2#wg} in *[!0-9]*) exit 64 ;; esac
	listed "$2" || exit 1
	dev=$2
	read -r kind addr gw <<-EOF
	$(loop_of "$dev")
	EOF
	[ "$kind" = stale ] || { event info "route repair requested, but there is no stale route to delete"; exit 3; }
	case $addr in *:*) af=-inet6 ;; *) af=-inet ;; esac
	route -n delete "$af" -host "$addr" >/dev/null 2>&1
	if [ -n "$(loop_of "$dev")" ]; then
		event error "the route to $addr through the tunnel could not be deleted"
		exit 4
	fi
	event action "on request: deleted the stale route to the server $addr through the tunnel itself ($gw)"
	rm -f "$TG_RUN/$dev.fail" "$TG_RUN/$dev.down" "$TG_RUN/$dev.loop"
	static_psk "$dev" && exit 0
	classical
	state classical "stale route deleted, peer recreated"
	;;
*)
	echo "usage: $0 run | configure | classical <wgX> | reroute <wgX> | release" >&2
	exit 64
	;;
esac
exit 0
