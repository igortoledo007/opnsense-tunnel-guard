#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# Sourced by run.sh and tunnel.sh. $dev is the WireGuard device in use.
#
# NOTHING in this plugin may destroy or restart a WireGuard interface (no
# "configctl wireguard ...", no "ifconfig ... destroy"): doing it while the
# interface forwards traffic can panic the kernel. Only the peer is recreated.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin
TG_ETC=/usr/local/etc/tunnelguard
TG_RUN=/var/run/tunnelguard
TG_DB=/var/db/tunnelguard
TG_LIBEXEC=/usr/local/libexec/tunnelguard
WG_ETC=/usr/local/etc/wireguard
umask 077
mkdir -p "$TG_RUN" "$TG_DB"

# event <detect|action|ok|error|info> <text>: syslog and the activity list of the
# interface (epoch, device, kind, text; tab separated). Never pass a key here.
EVENTS=$TG_DB/events.tsv
event() {
	_t=$(clean "$2")
	logger -t tunnelguard "$dev: [$1] $_t"
	printf '%s\t%s\t%s\t%s\n' "$(now)" "$dev" "$1" "$_t" >> "$EVENTS"
}
now() { date +%s; }
ms() { echo $(($(date +%s%N) / 1000000)); }
num() { case ${1:-} in ''|*[!0-9]*) echo "$2" ;; *) echo "$1" ;; esac; }
# clean <text>: one line of printable ASCII without <>& (provider error text reaches the GUI and syslog)
clean() { printf '%s' "$1" | LC_ALL=C tr '\n\r\t' '   ' | LC_ALL=C tr -cd ' -~' | LC_ALL=C tr -d '<>&' | cut -c 1-300; }

# state <result> <detail> [node] [negotiate ms] [handshake ms]: the last result, for the status page.
# active: key negotiated by us in use. classical: no key. monitor: provider without
# key exchange, tunnel up. down: no handshake. failed: negotiation failed.
# skipped: not ours to manage. An unchanged result keeps its time.
state() {
	_f=$TG_RUN/$dev.state
	_new=$(printf 'result=%s\ndetail=%s\nnode=%s\nnegotiate_ms=%s\nhandshake_ms=%s' "$1" "$(clean "$2")" "$(clean "${3:-}")" "$(num "${4:-}" "")" "$(num "${5:-}" "")")
	[ "$(grep -v '^time=' "$_f" 2>/dev/null)" = "$_new" ] && return 0
	printf '%s\ntime=%s\n' "$_new" "$(now)" > "$_f.tmp" && mv "$_f.tmp" "$_f"
}

psk_of() { wg show "$1" preshared-keys | awk '{print $2; exit}'; }
hs_of() { wg show "$1" latest-handshakes | awk '{if ($2 > m) m = $2} END {print m + 0}'; }
keepalive_of() { wg show "$1" persistent-keepalive | awk '{print $2; exit}'; }
hash_of() { printf '%s' "$1" | sha256 -q; }
static_psk() { grep -qi '^PresharedKey' "$WG_ETC/$1.conf"; }

# The mark holds the hash of the key we negotiated and when. "Has a key" is not
# "has OUR key": another tool, or a static key, may have put one there.
mark() { printf '%s %s\n' "$(hash_of "$1")" "$2" > "$TG_RUN/$dev.mark"; }
unmark() { rm -f "${TG_RUN:?}/${dev:?}.mark"; }
ours() {
	_k=$(psk_of "$dev")
	[ "$_k" != "(none)" ] && [ -r "$TG_RUN/$dev.mark" ] && [ "$(hash_of "$_k")" = "$(cut -d ' ' -f 1 "$TG_RUN/$dev.mark")" ]
}

# pf states of the tunnel's UDP port (addr:port, or addr[port] for IPv6): a stale one can keep the new handshake
# from leaving, or send it out through the wrong WAN.
kill_states() {
	pfctl -vvss 2>/dev/null | awk -v p="$1" '/^[a-z]/ {h = ($2 == "udp" && $0 ~ ("^[^>]*(:" p "[ )]|\\[" p "\\])"))}
		h && /id:/ {for (i = 1; i <= NF; i++) {if ($i == "id:") a = $(i+1); if ($i == "creatorid:") print a "/" $(i+1)}}' |
	while read -r _id; do pfctl -k id -k "$_id" >/dev/null 2>&1; done
}

# recreate <configuration file>: drop the peer, load the file. Retries once from
# the file OPNsense generated, so a failure does not leave the interface empty.
recreate() {
	_port=$(wg show "$dev" listen-port)
	for _p in $(wg show "$dev" peers); do wg set "$dev" peer "$_p" remove; done
	kill_states "$_port"
	wg syncconf "$dev" "$1" && return 0
	event error "wg syncconf failed, loading the WireGuard configuration again"
	sleep 1
	wg syncconf "$dev" "$WG_ETC/$dev.conf"
	return 1
}
classical() { gate_close "going back to classical"; recreate "$WG_ETC/$dev.conf"; unmark; }

# Kill switch. The rules (tunnelguard_firewall) block everything on the interface
# except to addresses in the table tg_pq_<wgX>. An empty table is the closed state,
# so a boot, a crash or a plugin that does nothing leaves the tunnel blocked. Open
# means the two halves of each address family, because tables take no /0.
strict() { awk -v d="$dev" '$1 == "strict" && $2 == d {f = 1} END {exit !f}' "$TG_ETC/tunnelguard.conf" 2>/dev/null; }
gate_is_open() { [ -n "$(pfctl -q -t "tg_pq_$dev" -T show 2>/dev/null)" ]; }
# gate_close <why>: may be called without the lock. gate_open: only with it.
gate_close() {
	strict || return 0
	_was=; gate_is_open && _was=1
	pfctl -q -t "tg_pq_$dev" -T flush 2>/dev/null
	pfctl -q -i "$dev" -F states 2>/dev/null
	[ -z "$_was" ] || event detect "lockdown: traffic blocked, $1"
}
gate_open() {
	strict || return 0
	gate_is_open && return 0
	pfctl -q -t "tg_pq_$dev" -T add 0.0.0.0/1 128.0.0.0/1 ::/1 8000::/1 || { event error "lockdown: could not open"; return 1; }
	event ok "lockdown: traffic released, post-quantum key in use"
}

# loop_of <wgX>: "kind address gateway" when the route to the server leads into the
# tunnel itself, nothing otherwise (see loop.py)
loop_of() {
	"$DIR/loop.py" "$1" | sed -n 's/^{"address": "\([^"]*\)", "gateway": "\([^"]*\)", "kind": "\([^"]*\)"}$/\3 \1 \2/p'
}

# wait_hs <since> <seconds>
wait_hs() {
	_i=0
	while [ $_i -lt $(($2 * 5)) ]; do
		[ "$(hs_of "$dev")" -ge "$1" ] && return 0
		sleep 0.2; _i=$((_i + 1))
	done
	return 1
}

# manifest <provider> <key> [default]
manifest() {
	_v=$(sed -n "s/^$2=//p" "$DIR/providers/$1/manifest" 2>/dev/null | head -1)
	echo "${_v:-${3:-}}"
}
