#!/bin/bash
# vinberod.sh start | stop <SIGNAL> | restart <SIGNAL>
#
# start launches vinberod in the background, appending to /var/log/vinberod.log,
# and waits until its Connect RPC server answers. stop sends SIGNAL (TERM or
# KILL) and waits until the process exits or turns zombie.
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

gone() {
    [ ! -e "/proc/$1" ] || grep -q '^State:[[:space:]]*Z' "/proc/$1/status" 2>/dev/null
}

stop() {
    local pid
    pid=$(cat "$PID")
    kill -"$1" "$pid"
    for _ in $(seq 1 400); do
        gone "$pid" && return 0
        sleep 0.05
    done
    echo "vinberod $pid did not exit" >&2
    return 1
}

case ${1:-} in
start) start ;;
stop) stop "${2:-TERM}" ;;
restart) stop "${2:-TERM}" && start ;;
*) echo "usage: $0 start | stop <SIGNAL> | restart <SIGNAL>" >&2; exit 2 ;;
esac
