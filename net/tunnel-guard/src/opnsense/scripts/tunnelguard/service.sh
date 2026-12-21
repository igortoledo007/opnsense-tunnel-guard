#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# service.sh start | stop | restart | status | watch
# service.sh close <wgX>   kill switch, called by the monitor
# watch is the cron job: it starts the monitor when it should be running and is
# not, and replaces one that stopped reporting.
DIR=$(dirname "$0")
dev=monitor
. "$DIR/common.sh"
PID=$TG_RUN/monitor.pid
# one at a time: the cron job may come in the middle of a restart
case ${1:-} in start|stop|restart|watch) [ "${SERVICE_LOCKED:-}" ] || SERVICE_LOCKED=1 exec lockf -s -k -t 60 /var/run/tunnelguard-service.lock "$0" "$@" ;; esac
running() { [ -s "$PID" ] && ps -o command= -p "$(cat "$PID")" 2>/dev/null | grep -q 'tunnelguard/monitor\.py'; }
wanted() { grep -q '^tunnel ' "$TG_ETC/tunnelguard.conf" 2>/dev/null; }
start() {
	running && return 0
	wanted || return 0
	# -r: started again if it dies, after 3 s; the pid file is of the supervisor
	daemon -f -r -R 3 -P "$PID" "$DIR/monitor.py" run
}
stop() {
	running && {
		p=$(cat "$PID"); kill "$p"
		i=0; while running && [ $i -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
		running && kill -9 "$p"
	}
	# a supervisor the pid file does not know, and a monitor that outlived its supervisor
	pkill -f '^daemon: .*/tunnelguard/monitor\.py' && sleep 1
	pkill -9 -f '^[^ ]*python[^ ]* .*/tunnelguard/monitor\.py run$'
	rm -f "$PID" "$TG_RUN/monitor.json"
}
case ${1:-} in
start) start ;;
stop)
	stop
	# nobody is watching any more: what requires a post-quantum key is closed
	for dev in $(awk '$1 == "strict" {print $2}' "$TG_ETC/tunnelguard.conf" 2>/dev/null); do gate_close "monitor stopped"; done
	;;
restart) stop; start ;;
status) if running; then echo "tunnelguard is running as pid $(cat "$PID")."; else echo "tunnelguard is not running."; fi ;;
watch)
	# no report for 5 minutes, or none at all a minute after the start: replace it
	if running; then
		_f=$TG_RUN/monitor.json; [ -e "$_f" ] || _f=$PID
		if [ $(($(now) - $(num "$(stat -f %m "$_f" 2>/dev/null)" 0))) -gt $([ "$_f" = "$PID" ] && echo 60 || echo 300) ]; then
			event error "monitor stopped reporting: starting it again"
			stop
		fi
	fi
	if running; then wanted || stop; else start; fi
	# Backstop of the kill switch, independent of the monitor: whatever happened to
	# it, a tunnel that requires a post-quantum key is not left open without one
	# for more than a minute. Closing needs no lock; only run.sh opens.
	for dev in $(awk '$1 == "strict" {print $2}' "$TG_ETC/tunnelguard.conf" 2>/dev/null); do
		ours || gate_close "no post-quantum key in use (cron check)"
	done
	;;
close) dev=${2:?}; gate_close "no post-quantum key in use" ;;
*) exit 64 ;;
esac
exit 0
