#!/usr/bin/env bash
# Restarts PE2's vinberod while a pod on PE1 pings a pod on PE2 every 2 ms,
# with settings.graceful_restart on both PEs, and counts the pings lost.
# Three SIGTERM and three SIGKILL restarts must lose none; PE2 must take its
# devices over and sweep what it kept within 10 s of starting; the service
# SID PE1 encapsulates to must not change. The same SIGTERM restart without
# graceful restart is run last, to show the probe does see an outage.
# GRST_TERM_RESTARTS and GRST_KILL_RESTARTS change the number of restarts.
# GRST_UPGRADE_FROM names an older vinberod: both PEs start on it and each
# restart of PE2 starts this build, so the first restart is an upgrade; the
# pinned maps the older build made are then migrated, which must lose no
# ping either.
set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/common.sh"
check_root
UPGRADE_FROM=${GRST_UPGRADE_FROM:-}
for binary in "$VINBEROD_BIN" "$VINBERO_BIN" "$CNI_BIN" ${UPGRADE_FROM:+"$UPGRADE_FROM"}; do
    [[ -x "$binary" ]] || { print_error "Missing $binary; build first: make build"; exit 1; }
done
for dep in jq timeout ping; do command -v "$dep" >/dev/null; done

CNI_PLUGIN_DIR=${CNI_PLUGIN_DIR:-}
if [[ -z "$CNI_PLUGIN_DIR" ]]; then
    for dir in /opt/cni/bin /usr/lib/cni; do
        [[ -x "$dir/host-local" ]] && CNI_PLUGIN_DIR=$dir && break
    done
fi
[[ -x "${CNI_PLUGIN_DIR:-}/host-local" ]] || {
    print_error "host-local IPAM plugin not found; install the CNI reference plugins or set CNI_PLUGIN_DIR"
    exit 1
}
for ns in "$PE1" "$PE2"; do
    [[ -z "$(ip netns pids "$ns")" ]] || { print_error "$ns is already in use"; exit 1; }
done

work=$(mktemp -d /tmp/vinbero_grst.XXXXXX)
# The daemon logs are read while the daemons append to them. Keep them in a
# tmpfs: on a shared filesystem such as 9p, appended lines can be lost to a
# concurrent reader.
mounted_work=0
if [[ "$(stat -f -c %T "$work")" != tmpfs ]]; then
    mount -t tmpfs tmpfs "$work"
    mounted_work=1
fi
# Both PEs pin their maps and links. `ip netns exec` mounts a fresh /sys, so
# the pins go on a bpffs of their own.
pin_root=/run/vinbero_grst_bpffs.$$
mkdir -p "$pin_root"
mount -t bpf bpf "$pin_root"
cni_path="$work/cni-bin"
mkdir -p "$cni_path"
cp "$CNI_PLUGIN_DIR/host-local" "$CNI_BIN" "$cni_path/"
mv "$cni_path/vinbero-cni" "$cni_path/vinbero"

declare -A pids=()
probe_pid=""
sent=0
lost=0
gap_ms=0
cleanup() {
    local rc=$?
    trap - EXIT
    [[ -n "$probe_pid" ]] && kill "$probe_pid" 2>/dev/null || true
    for node in "${!pids[@]}"; do kill -TERM "${pids[$node]}" 2>/dev/null || true; done
    for node in "${!pids[@]}"; do wait "${pids[$node]}" 2>/dev/null || true; done
    # The links and maps a graceful stop left pinned go with their pins.
    rm -rf "${pin_root:?}"/*
    umount "$pin_root" 2>/dev/null || true
    rmdir "$pin_root" 2>/dev/null || true
    if ((rc != 0)); then
        for log in "$work"/*.log; do echo "--- $log"; tail -80 "$log"; done
        for log in "$work"/pe*.log; do cp "$log" "/tmp/vinbero_grst_$(basename "$log")"; done
    fi
    if ((mounted_work)); then umount "$work"; fi
    echo "Daemon logs: $work (copied to /tmp/vinbero_grst_*.log on failure)"
    exit "$rc"
}
trap cleanup EXIT

started=0
upgraded=0
# start_pe <node> <graceful_restart> [binary]: start a PE's vinberod, this
# build's unless another binary is given.
start_pe() {
    local node=$1 gr=$2 binary=${3:-$VINBEROD_BIN}
    sed -e "s|__STATE_PATH__|$work/pe$node-state.json|" \
        -e "s|__PIN_PATH__|$pin_root/pe$node|" \
        -e "s|__GRACEFUL_RESTART__|$gr|" \
        "$EXAMPLE_DIR/vinbero_pe$node.yaml" > "$work/pe$node.yaml"
    started=$(date +%s.%N)
    ip netns exec "grst-pe$node" "$binary" --bgp-enabled -c "$work/pe$node.yaml" >> "$work/pe$node.log" 2>&1 &
    pids[$node]=$!
    wait_for "grst-pe$node RPC ready" ctl "grst-pe$node" locator list
}

stop_pe() {
    local node=$1 sig=${2:-TERM}
    kill -"$sig" "${pids[$node]}"
    wait "${pids[$node]}" 2>/dev/null || true
    unset "pids[$node]"
}

PASS=0
FAIL=0
pass() { print_success "$1"; PASS=$((PASS + 1)); }
fail() { print_error "$1"; FAIL=$((FAIL + 1)); }
check() {
    local desc=$1; shift
    if "$@" > /dev/null 2>&1; then pass "$desc"; else fail "$desc"; fi
}
eventually() {
    local desc=$1; shift
    if wait_for "$desc" "$@"; then PASS=$((PASS + 1)); else FAIL=$((FAIL + 1)); fi
}

netconf() {
    cat <<JSON
{
  "cniVersion": "1.0.0",
  "name": "tenant-a",
  "type": "vinbero",
  "server": "127.0.0.1:8084",
  "vrf": "tenant-a",
  "tableId": 100,
  "dataDir": "$work/cni-pe$1",
  "ipam": {
    "type": "host-local",
    "dataDir": "$work/ipam-pe$1",
    "ranges": [[{"subnet": "10.100.$1.0/24"}]],
    "routes": [{"dst": "10.100.0.0/16"}]
  }
}
JSON
}

cni_add() {
    local node=$1 pod=$2
    netconf "$node" | ip netns exec "grst-pe$node" env \
        CNI_COMMAND=ADD CNI_CONTAINERID="$pod" CNI_NETNS="/var/run/netns/$pod" \
        CNI_IFNAME=net1 CNI_PATH="$cni_path" "$cni_path/vinbero" > "$work/$pod.json"
}

pod_ip() {
    jq -r '.ips[0].address | split("/")[0]' "$work/$1.json"
}

# sid_of <node> <ip>: the service SID the PE encapsulates ip/32 to in tenant-a.
sid_of() {
    ctl "grst-pe$1" --json headend-v4 list --vrf tenant-a |
        jq -r --arg p "$2/32" 'first(.[]? | select(.trigger_prefix == $p) | .segments[0]) // empty'
}

# headend_to <node> <ip>: the PE encapsulates ip/32 to the other PE's locator.
headend_to() {
    local sid
    sid=$(sid_of "$1" "$2")
    [[ "$sid" == "fd00:$((3 - $1)):"* ]]
}

ping_once() {
    ip netns exec "$POD1" ping -c 2 -W 2 "$ip2"
}

# probe_start <seconds> <name>: ping pod2 from pod1 every 2 ms, for that
# long when every echo is answered. A count, not a deadline (-w): with a
# deadline ping stops at the first ICMP error, which is what an outage
# without graceful restart produces. -D stamps each reply, -O reports each
# echo left unanswered.
probe_start() {
    ip netns exec "$POD1" ping -D -O -i 0.002 -W 1 -c $(($1 * 500)) "$ip2" > "$work/ping-$2.txt" 2>&1 &
    probe_pid=$!
}

# probe_lost <name>: wait for the probe, then set sent, lost (echoes without
# a reply; ICMP errors do not count as replies) and gap_ms, the longest time
# between two replies. It runs in the shell that started the probe: only
# that shell can wait for it.
probe_lost() {
    local f="$work/ping-$1.txt" tx rx
    wait "$probe_pid" || true
    probe_pid=""
    tx=$(grep -oE '[0-9]+ packets transmitted' "$f" | awk '{print $1}' || true)
    rx=$(grep -oE '[0-9]+ received' "$f" | awk '{print $1}' || true)
    sent=${tx:-0}
    lost=$((${tx:-0} - ${rx:-0}))
    gap_ms=$(awk -F'[][]' '/time=/ { if (p) { g = $2 - p; if (g > m) m = g } p = $2 } END { printf "%.0f", m * 1000 }' "$f")
    if [[ -z "$tx" ]]; then tail -5 "$f"; fi
}

# wait_sweep <from_line>: wait up to 40 s for PE2's sweep after line
# from_line of its log, and print the seconds since the daemon started and
# the time the daemon itself reports (from its BGP start).
wait_sweep() {
    local from=$1 line
    for ((i = 0; i < 800; i++)); do
        line=$(tail -n +"$from" "$work/pe2.log" | grep -m1 'removed the forwarding state of the earlier run' || true)
        if [[ -n "$line" ]]; then
            awk -v s="$started" -v n="$(date +%s.%N)" 'BEGIN { printf "%.2f ", n - s }'
            grep -oE '"after": [^,}]*' <<< "$line" | sed 's/"after": //; s/"//g'
            return 0
        fi
        sleep 0.05
    done
    return 1
}

# restart_pe2 <signal> <n>: one probed restart of PE2 with graceful restart.
restart_pe2() {
    local sig=$1 n=$2 name="gr-$1-$2" from sweep resync after sid_before
    sid_before=$(sid_of 1 "$ip2")
    probe_start 10 "$name"
    sleep 1
    stop_pe 2 "$sig"
    from=$(($(wc -l < "$work/pe2.log") + 1))
    start_pe 2 true
    if sweep=$(wait_sweep "$from"); then
        read -r resync after <<< "$sweep"
    else
        resync=timeout after=-
    fi
    probe_lost "$name"
    echo "RESULT graceful_restart=on signal=$sig n=$n sent=$sent lost=$lost max_gap_ms=$gap_ms resync_s=$resync daemon_after=$after"
    if ((sent > 1000 && lost == 0)); then pass "$sig restart $n: no ping lost ($sent sent)"; else fail "$sig restart $n: $lost of $sent pings lost"; fi
    if [[ "$resync" != timeout ]] && awk -v r="$resync" 'BEGIN { exit !(r <= 10) }'; then
        pass "$sig restart $n: PE2 swept the earlier state ${resync}s after it started"
    else
        fail "$sig restart $n: no sweep within 10 s (${resync})"
    fi
    check "$sig restart $n: PE2 took over its devices" \
        grep -q 'programs now run on the devices taken over.*"devices": 2' <(tail -n +"$from" "$work/pe2.log")
    check "$sig restart $n: PE1 still encapsulates to the same PE2 SID" test "$(sid_of 1 "$ip2")" = "$sid_before"
    if [[ -n "$UPGRADE_FROM" ]] && ((!upgraded)); then
        check "upgrade: PE2 recreated the maps the older build pinned" \
            grep -q 'recreated maps an earlier build pinned with BPF_F_RDONLY_PROG' <(tail -n +"$from" "$work/pe2.log")
        upgraded=1
    fi
    eventually "$sig restart $n: PE2 has pod1's route again" headend_to 2 "$ip1"
}

echo "=========================================="
echo "vinberod graceful restart"
echo "=========================================="

start_pe 1 true "${UPGRADE_FROM:-$VINBEROD_BIN}"
start_pe 2 true "${UPGRADE_FROM:-$VINBEROD_BIN}"
check "ADD pod1 on PE1" cni_add 1 "$POD1"
check "ADD pod2 on PE2" cni_add 2 "$POD2"
ip1=$(pod_ip "$POD1")
ip2=$(pod_ip "$POD2")
echo "pod1 $ip1, pod2 $ip2"
eventually "PE1 imported pod2's /32" headend_to 1 "$ip2"
eventually "PE2 imported pod1's /32" headend_to 2 "$ip1"
eventually "pod1 -> pod2 across the PEs" ping_once

for ((n = 1; n <= ${GRST_TERM_RESTARTS:-3}; n++)); do restart_pe2 TERM "$n"; done
for ((n = 1; n <= ${GRST_KILL_RESTARTS:-3}; n++)); do restart_pe2 KILL "$n"; done

echo "--- the same restart without graceful restart"
stop_pe 1
stop_pe 2
start_pe 1 false
start_pe 2 false
check "a start without graceful restart detached the pinned links" \
    test -z "$(ls -A "$pin_root/pe2/links" 2>/dev/null)"
eventually "PE1 imported pod2's /32 again" headend_to 1 "$ip2"
eventually "PE2 imported pod1's /32 again" headend_to 2 "$ip1"
eventually "pod1 -> pod2 across the PEs" ping_once
probe_start 10 nogr
sleep 1
stop_pe 2 TERM
start_pe 2 false
probe_lost nogr
echo "RESULT graceful_restart=off signal=TERM n=1 sent=$sent lost=$lost max_gap_ms=$gap_ms"
if ((lost > 0)); then pass "without graceful restart the probe sees the outage ($lost of $sent lost)"; else fail "the probe lost nothing without graceful restart: it cannot see an outage"; fi

echo ""
echo "Passed: $PASS"
echo "Failed: $FAIL"
((FAIL == 0))
