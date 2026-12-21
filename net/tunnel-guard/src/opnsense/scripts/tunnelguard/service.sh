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
	# -r: started again after a second if it dies; the pid file is of the supervisor
	daemon -f -r -P "$PID" "$DIR/monitor.py" run
}
stop() {
	running && {
		p=$(cat "$PID"); kill "$p"
		i=0; while running && [ $i -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
		running && kill -9 "$p"
	}
	# a supervisor the pid file does not know
	pkill -f '^daemon: .*/tunnelguard/monitor\.py' && sleep 1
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
	if running && [ -e "$TG_RUN/monitor.json" ] && [ $(($(now) - $(stat -f %m "$TG_RUN/monitor.json"))) -gt 300 ]; then
		event error "monitor stopped reporting: starting it again"
		stop
	fi
	if running; then wanted || stop; else start; fi
	;;
close) dev=${2:?}; gate_close "no post-quantum key in use" ;;
*) exit 64 ;;
esac
exit 0
