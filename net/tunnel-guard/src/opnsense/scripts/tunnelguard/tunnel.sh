#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# tunnel.sh <wgX> <provider> <fib> <stale> <retry> <service> <server name>
# ("-" for an empty value). One pass over one tunnel, called by run.sh.
#
# Everything that touches the interface is here. The provider's "negotiate" only
# talks to the provider and prints what it got (see providers/README).
DIR=$(dirname "$0")
dev=${1:?interface}; provider=${2:?provider}
. "$DIR/common.sh"
case $dev in wg[0-9]*) ;; *) exit 64 ;; esac
case $provider in *[!a-z0-9_-]*) exit 64 ;; esac
P=$DIR/providers/$provider
conf=$WG_ETC/$dev.conf
fib=$(num "${3:-}" 0)
STALE=$(num "${4:-}" "$(manifest "$provider" stale 300)")
RETRY=$(num "${5:-}" "$(manifest "$provider" retry 300)")
WAIT=$(num "$(manifest "$provider" wait)" 30)
RENEW=$(num "$(manifest "$provider" renew)" 0)
service=${6:--}; [ "$service" = - ] && service=$(manifest "$provider" service)
server=${7:--}; [ "$server" = - ] && server=
FAIL=$TG_RUN/$dev.fail          # "time wait kind" of the last failed negotiation
FIRST=30                        # first wait after a failure that left the tunnel alone; doubles up to RETRY
FIRST_APPLY=120                 # the same after one that cost the tunnel its traffic
DOWN=$TG_RUN/$dev.down          # "since last-recreate attempts" while there is no handshake

[ -r "$P/manifest" ] || { state failed "unknown provider $provider"; exit 0; }
[ -r "$conf" ] || { state down "instance has no configuration (disabled?)"; exit 0; }
ifconfig "$dev" >/dev/null 2>&1 || { state down "interface not present"; exit 0; }
static_psk "$dev" && { forget_losses; state skipped "a static pre-shared key is configured on the peer"; exit 0; }
n=$(wg show "$dev" peers | grep -c .)
if [ "$n" -eq 0 ]; then
	[ ! -e "$TG_RUN/$dev.mark" ] || lost "the peer was removed, $(lost_why)"
	event action "no peer on the interface: loading the configuration"
	classical; state classical "peer was missing, loaded again"
	exit 0
fi
[ "$n" -eq 1 ] || { state skipped "$n peers on the instance, exactly one is needed"; exit 0; }

t=$(now); h=$(hs_of "$dev"); age=$((t - h)); renewing=
[ "$h" -gt 0 ] && seen="no handshake for ${age}s" || seen="no handshake yet"

if [ "$(psk_of "$dev")" != "(none)" ]; then
	if [ "$h" -gt 0 ] && [ "$age" -le "$STALE" ]; then
		rm -f "$DOWN"
		if ! ours; then
			state skipped "a key set by something else is in use"
			exit 0
		fi
		applied=$(num "$(cut -d ' ' -f 2 "$TG_RUN/$dev.mark")" "$t")
		[ "$h" -ge "$applied" ] && gate_open && has_key
		[ "$RENEW" -gt 0 ] && [ $((t - applied)) -ge "$RENEW" ] || exit 0
		renewing=1
	elif [ "$h" -eq 0 ] && ! ours; then
		# just set by something else: give it the time of a dead session
		since=$(num "$(cut -d ' ' -f 1 "$DOWN" 2>/dev/null)" "$t")
		[ -s "$DOWN" ] || echo "$t 0 0" > "$DOWN"
		[ $((t - since)) -ge "$STALE" ] || exit 0
	fi
	if [ -z "$renewing" ]; then
		! ours || lost "$seen, starting over"
		event action "key set and $seen: recreating the peer (back to classical)"
		classical; echo "$t $t 1" > "$DOWN"
		state classical "$seen with the key, peer recreated"
		exit 0
	fi
else
	gate_close "no post-quantum key"
	[ ! -e "$TG_RUN/$dev.mark" ] || lost "$(lost_why)"
	unmark
	if [ "$h" -eq 0 ] || [ "$age" -gt 180 ]; then
		# Tunnel down without a key. The stand-alone scripts left here silently
		# and could stay like this until somebody restarted the instance.
		if [ ! -s "$DOWN" ]; then
			echo "$t 0 0" > "$DOWN"
			event detect "$seen, waiting for it to come back"
		fi
		read -r since last tries < "$DOWN"
		since=$(num "$since" "$t"); last=$(num "$last" 0); tries=$(num "$tries" 0)
		loop=$(loop_of "$dev")
		if [ -n "$loop" ]; then
			# recreating the peer cannot help: the handshake never leaves the firewall
			[ -e "$TG_RUN/$dev.loop" ] || event detect "the route to the server leads into the tunnel itself (${loop#* }): see the Monitor tab"
			: > "$TG_RUN/$dev.loop"
			state down "the route to the server leads into the tunnel itself"
			exit 0
		fi
		rm -f "$TG_RUN/$dev.loop"
		if [ "$(keepalive_of "$dev")" = off ]; then
			state down "no handshake; set a keepalive on the peer, an idle tunnel cannot be told from a dead one"
		elif { [ $((t - since)) -ge "$STALE" ] || { [ "$h" -gt 0 ] && [ "$age" -ge "$STALE" ]; }; } && [ $((t - last)) -ge "$RETRY" ]; then
			tries=$((tries + 1))
			event action "$seen: recreating the peer (attempt $tries)"
			classical; echo "$since $t $tries" > "$DOWN"
			[ "$tries" -eq 3 ] && event error "still down after 3 attempts: check the server, the key and the account"
			state down "peer recreated $tries times, still no handshake"
		else
			state down "no handshake, waiting"
		fi
		exit 0
	fi
	if [ -e "$DOWN" ]; then
		event ok "tunnel is up again"; rm -f "$DOWN" "$TG_RUN/$dev.loop"
		# a negotiation that failed over a dead tunnel says nothing about a live one.
		# Not after a failed apply: that one took the tunnel down itself, and would loop.
		[ "$(cut -d ' ' -f 3 "$FAIL" 2>/dev/null)" != n ] || rm -f "$FAIL"
	fi
fi

if [ "$(manifest "$provider" negotiate no)" != yes ]; then
	state monitor "tunnel up, the provider has no key exchange"
	exit 0
fi
# back-off: FIRST seconds after the first failure, twice as long after each one, RETRY at most.
# A file with the time only (0.4.3 and older) waits RETRY.
last=0; hold=0
[ -s "$FAIL" ] && read -r last hold _kind < "$FAIL"
last=$(num "$last" 0); hold=$(num "$hold" "$RETRY")
[ $((t - last)) -ge "$hold" ] || exit 0

T=$(mktemp -d /tmp/tunnelguard.XXXXXX) || exit 1
trap 'rm -rf "${T:?}"' EXIT
trap 'exit 1' INT TERM
# failed <text> <n|a>: n, the tunnel was not touched; a, the key was applied and taken back
failed() {
	_w=$(($(num "$(cut -d ' ' -f 2 "$FAIL" 2>/dev/null)" 0) * 2))
	if [ "$2" = a ]; then _b=$FIRST_APPLY; else _b=$FIRST; fi
	[ "$_w" -ge "$_b" ] || _w=$_b
	[ "$_w" -le "$RETRY" ] || _w=$RETRY
	echo "$(now) $_w $2" > "$FAIL"
	_m="$1, next try in ${_w}s"
	event error "$_m"
	if [ -n "$renewing" ]; then state active "renewal failed, keeping the current key: $_m" "$node"; else state failed "$_m" "$node"; fi
}
node=
export TG_DEV="$dev" TG_CONF="$conf" TG_FIB="$fib" TG_SERVICE="$service" TG_SERVER="$server" TG_TMP="$T" TG_DB TG_LIBEXEC
TG_SRC=$(ifconfig "$dev" | awk '/inet /{print $2; exit}')
TG_ENDPOINT=$(wg show "$dev" endpoints | awk '{print $2; exit}')
TG_CERT=$TG_ETC/certs/$dev.pem
TG_CA=$TG_ETC/certs/$dev.ca.pem; [ -r "$TG_CA" ] || TG_CA=$P/root.pem
export TG_SRC TG_ENDPOINT TG_CERT TG_CA
# timeout: a provider that hangs must not hold the lock and stop every tunnel
n0=$(ms)
timeout -k 5 60 "$P/negotiate" > "$T/out" 2> "$T/err" < /dev/null; rc=$?
took=$(($(ms) - n0))         # the whole exchange with the server, network included
get() { sed -n "s/^$1=//p" "$T/out" | head -1; }
psk=$(get psk); key=$(get private-key); node=$(get node); detail=$(get detail)
valid() { printf '%s' "$1" | grep -Eq '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'; }
if [ $rc -ne 0 ] || ! valid "$psk" || { [ -n "$key" ] && ! valid "$key"; }; then
	failed "negotiation failed: $(clean "$(tail -2 "$T/err")") (exit $rc)" n
	exit 0
fi

event action "applying a new post-quantum key"
peer=$(wg show "$dev" peers)
# a handshake of this very second would be taken for one with the new key
[ "$(hs_of "$dev")" -ge "$(now)" ] && sleep 1
t0=$(now); h0=$(ms)
printf '%s\n' "$psk" > "$T/psk"
if [ -n "$key" ]; then
	# ephemeral key registered on the server: swap key and PSK together
	printf '%s\n' "$key" > "$T/key"
	# and turn the keepalive off and on again: that sends a packet, so the handshake
	# does not wait for traffic or for the next keepalive (an idle tunnel takes 25 s)
	ka=$(keepalive_of "$dev")
	wg set "$dev" private-key "$T/key" peer "$peer" preshared-key "$T/psk" persistent-keepalive 0 &&
		wg set "$dev" peer "$peer" persistent-keepalive "$(num "$ka" 25)" &&
		{ [ "$ka" != off ] || wg set "$dev" peer "$peer" persistent-keepalive 0; }
else
	# the key comes from a file: an argument would show in the process list
	awk 'NR == FNR {k = $0; next} {print} /^PublicKey/ {print "PresharedKey = " k}' "$T/psk" "$conf" > "$T/conf"
	recreate "$T/conf"
fi || { renewing=; failed "could not apply the key, back to classical" a; classical; exit 0; }
mark "$psk" "$t0"
rm -f "$T/psk" "$T/key" "$T/conf" "$T/out"; psk=; key=
# the handshake only counts if the key is still there: OPNsense or a person may
# have loaded the plain configuration while we waited
if wait_hs "$t0" "$WAIT" && hs=$(($(ms) - h0)) && ours; then
	rm -f "$FAIL"
	gate_open
	has_key
	event ok "post-quantum key active${node:+ ($node)}: $detail, key exchange in ${took} ms, handshake ${hs} ms later"
	state active "$detail" "$node" "$took" "$hs"
else
	renewing=
	failed "no handshake with the new key, back to classical" a
	classical
fi
exit 0
