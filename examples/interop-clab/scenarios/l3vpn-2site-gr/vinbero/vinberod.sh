#!/bin/bash
# vinberod.sh start | restart <SIGNAL>
#
# start runs vinberod in the background, appending to /var/log/vinberod.log,
# and returns once its RPC server answers. restart sends SIGNAL (TERM or
# KILL) to the running daemon, waits for it to exit and starts a new one.
# /var/run/vinberod.started holds the start time of the current daemon.
set -euo pipefail
PID=/var/run/vinberod.pid

start() {
    date +%s.%N > /var/run/vinberod.started
    setsid /usr/local/bin/vinberod --bgp-enabled -c /etc/vinbero/vinbero.yaml \
        >> /var/log/vinberod.log 2>&1 < /dev/null &
    echo $! > "$PID"
    for _ in $(seq 1 60); do
        if /usr/local/bin/vbctl locator list >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    echo "vinberod did not start" >&2
    return 1
}

stop() {
    local pid
    pid=$(cat "$PID")
    kill -"$1" "$pid"
    for _ in $(seq 1 400); do
        kill -0 "$pid" 2>/dev/null || return 0
        sleep 0.05
    done
    echo "vinberod $pid did not exit" >&2
    return 1
}

case ${1:-} in
start) start ;;
restart) stop "${2:-TERM}" && start ;;
*) echo "usage: $0 start | restart <SIGNAL>" >&2; exit 2 ;;
esac
