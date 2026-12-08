#!/bin/bash
# Compare BGP -> builtin/builtin-idle/cplane/cplane-native/relay/direct -> forwarding, with
# fixed kernel End.DT4 endpoints. Requires make bench-rq1-build; run with sudo MODE=cplane
# ./run_bgp.sh. LOAD_RATE or LOAD_BURST turns each trial into one step of the update ladder.
# MODE=fault is a ladder step with a second, failing plugin beside the cplane one (make
# bench-faulty); FAULT selects the failure.
set -euo pipefail

# Parse the whole driver before starting a long run. Bash otherwise reads
# later commands from the file again, so an edit can change an active trial.
main() {
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../../.." && pwd)"
export REPO_ROOT
SOURCE_METADATA="${SOURCE_METADATA:-}"
AFFINITY_FILE="${AFFINITY_FILE:-}"
cd "$REPO_ROOT"
MODE="${MODE:-builtin}"
[[ "$MODE" != inproc ]] || MODE=builtin
case "$MODE" in builtin|builtin-idle|cplane|cplane-native|relay|direct|composition-native|composition-wasm|fault) ;; *) echo "MODE must be builtin, builtin-idle, cplane, cplane-native, relay, direct, composition-native, composition-wasm or fault" >&2; exit 2 ;; esac
export RQ1_COMPOSITION=0 RQ1_BUILTIN_PROBE=0
if [[ "$MODE" == composition-* ]]; then export RQ1_COMPOSITION=1; fi
if [[ "$MODE" == fault ]]; then export RQ1_BUILTIN_PROBE=1; fi
TRIALS="${1:-10}"
RATE="${RATE:-100000}"
[[ "$TRIALS" =~ ^[1-9][0-9]*$ && "$RATE" =~ ^[1-9][0-9]*$ ]] || { echo "TRIALS and RATE must be positive integers" >&2; exit 2; }
# Compare decimal text before arithmetic, leaving room for the final trial++
# in Bash's signed 64-bit loop counter.
if (( ${#TRIALS} > 19 )) || { (( ${#TRIALS} == 19 )) && [[ "$TRIALS" > 9223372036854775806 ]]; }; then
    echo "TRIALS exceeds the supported loop counter range" >&2
    exit 2
fi
if (( ${#RATE} > 10 )) || (( RATE > 1000000000 )); then
    echo "RATE exceeds nanosecond pacing resolution" >&2
    exit 2
fi
# The update ladder: LOAD_RATE updates/s (0 moves only the sentinel) or one
# LOAD_BURST, over LOAD_PREFIXES VPNv4 /32s, for LOAD_SECONDS.
LOAD_RATE="${LOAD_RATE:-}"
LOAD_BURST="${LOAD_BURST:-}"
LOAD_PREFIXES="${LOAD_PREFIXES:-512}"
LOAD_SECONDS="${LOAD_SECONDS:-20}"
LOAD_LOG_UPDATES="${LOAD_LOG_UPDATES:-1}"
RELAY_BATCH="${RELAY_BATCH:-1}"
RELAY_BATCH_WINDOW="${RELAY_BATCH_WINDOW:-0s}"
MAPWATCH_INTERVAL="${MAPWATCH_INTERVAL:-1ms}"
CRITERIA_REF="${CRITERIA_REF:-}"
LADDER=0
if [[ -n "$LOAD_RATE" || -n "$LOAD_BURST" ]]; then
    LADDER=1
    [[ -z "$LOAD_RATE" || -z "$LOAD_BURST" ]] || { echo "LOAD_RATE and LOAD_BURST are exclusive" >&2; exit 2; }
    case "$MODE" in builtin|builtin-idle|cplane|cplane-native|relay|direct|fault) ;; *) echo "the update ladder supports builtin, builtin-idle, cplane, cplane-native, relay, direct and fault" >&2; exit 2 ;; esac
    [[ "$LOAD_PREFIXES" =~ ^[1-9][0-9]{0,3}$ && "$LOAD_SECONDS" =~ ^[1-9][0-9]{0,2}$ ]] && (( LOAD_SECONDS <= 300 )) || { echo "LOAD_PREFIXES must be 1..4096 and LOAD_SECONDS 1..300" >&2; exit 2; }
    if [[ -n "$LOAD_RATE" ]]; then
        # The builtin applier tracks 4,096 VPN destinations: the load and the sentinel.
        [[ "$LOAD_RATE" =~ ^(0|[1-9][0-9]{0,5})$ ]] && (( LOAD_RATE <= 100000 && LOAD_PREFIXES <= 4095 )) || { echo "LOAD_RATE must be 0..100000 with at most 4095 prefixes" >&2; exit 2; }
    else
        [[ "$LOAD_BURST" =~ ^[1-9][0-9]{0,5}$ ]] && (( LOAD_BURST <= 1000000 && LOAD_PREFIXES <= 4096 )) || { echo "LOAD_BURST must be 1..1000000 with at most 4096 prefixes" >&2; exit 2; }
    fi
    [[ "$RELAY_BATCH" =~ ^[1-9][0-9]{0,4}$ && "$RELAY_BATCH_WINDOW" =~ ^[0-9]+(ns|us|ms|s)$ && "$MAPWATCH_INTERVAL" =~ ^[1-9][0-9]*(us|ms)$ ]] || { echo "invalid RELAY_BATCH, RELAY_BATCH_WINDOW or MAPWATCH_INTERVAL" >&2; exit 2; }
    [[ "$LOAD_LOG_UPDATES" == 0 || "$LOAD_LOG_UPDATES" == 1 ]] || { echo "LOAD_LOG_UPDATES must be 0 or 1" >&2; exit 2; }
fi
# The fault run: V (the cplane plugin) carries the sentinel and the load; F,
# the fault-injection plugin, owns 10.99.0.0/16 and fails as FAULT says once
# rq1mupload advertises its trigger route FAULT_AT seconds into the window.
# The builtin applier keeps 10.0.3.0/24 on PE A, probed at BUILTIN_RATE.
FAULT="${FAULT:-none}"
FAULT_BACKEND="${FAULT_BACKEND:-wasm}"
FAULT_AT="${FAULT_AT:-5}"
FAULT_DURATION_MS="${FAULT_DURATION_MS:-}"
FAULT_DETECT_BUDGET_MS="${FAULT_DETECT_BUDGET_MS:-}"
BUILTIN_RATE="${BUILTIN_RATE:-10000}"
# A cgroup v2 memory.max for the daemon, such as 2G, for faults that grow it.
DAEMON_MEMORY_MAX="${DAEMON_MEMORY_MAX:-}"
if [[ "$MODE" == fault ]]; then
    [[ -n "$LOAD_RATE" ]] || { echo "MODE=fault runs as a step of the update ladder with the sentinel: set LOAD_RATE" >&2; exit 2; }
    case "$FAULT" in none|spin|busy|trap|panic|oom|allocbomb|quota|crashloop|logflood) ;; *) echo "FAULT must be none, spin (busy), trap (panic), oom (allocbomb), quota, crashloop or logflood" >&2; exit 2 ;; esac
    [[ "$FAULT_BACKEND" == wasm || "$FAULT_BACKEND" == native ]] || { echo "FAULT_BACKEND must be wasm or native" >&2; exit 2; }
    [[ "$FAULT_AT" =~ ^[1-9][0-9]{0,2}$ ]] && (( FAULT_AT < LOAD_SECONDS )) || { echo "FAULT_AT must be 1 to LOAD_SECONDS-1 seconds" >&2; exit 2; }
    [[ -z "$FAULT_DURATION_MS" || ( "$FAULT_DURATION_MS" =~ ^[1-9][0-9]{0,6}$ && ( "$FAULT" == spin || "$FAULT" == busy ) ) ]] || { echo "FAULT_DURATION_MS (1..9999999) applies to spin and busy only" >&2; exit 2; }
    if [[ -z "$FAULT_DETECT_BUDGET_MS" ]]; then
        # A loop is found only when the call timeout (2 s by default) expires.
        FAULT_DETECT_BUDGET_MS=2000
        [[ "$FAULT" != spin && "$FAULT" != busy ]] || FAULT_DETECT_BUDGET_MS=2500
    fi
    [[ "$FAULT_DETECT_BUDGET_MS" =~ ^[1-9][0-9]{0,5}$ && "$BUILTIN_RATE" =~ ^[1-9][0-9]{0,5}$ ]] || { echo "invalid FAULT_DETECT_BUDGET_MS or BUILTIN_RATE" >&2; exit 2; }
fi
[[ -z "$DAEMON_MEMORY_MAX" || "$DAEMON_MEMORY_MAX" =~ ^[1-9][0-9]{0,12}[KMG]?$ ]] || { echo "DAEMON_MEMORY_MAX must be bytes with an optional K, M or G suffix" >&2; exit 2; }
(( ${#CRITERIA_REF} <= 200 )) || { echo "CRITERIA_REF is limited to 200 characters" >&2; exit 2; }
[[ "$EUID" == 0 ]] || { echo "run with sudo after make bench-rq1-build" >&2; exit 2; }

default_vinberod="${REPO_ROOT}/out/bin/vinberod"
# Only a daemon built with -tags faultinject links the native fault controller.
if [[ "$MODE" == fault && "$FAULT_BACKEND" == native ]]; then default_vinberod="${REPO_ROOT}/out/bench/vinberod-faultinject"; fi
VINBEROD="${VINBEROD:-$default_vinberod}"
VBCTL="${VBCTL:-${REPO_ROOT}/out/bin/vinbero}"
PROBE="${REPO_ROOT}/out/bench/rq1probe"
CHURN="${REPO_ROOT}/out/bench/rq1bgp"
RELAY="${REPO_ROOT}/out/bench/rq1relay"
LOADGEN="${REPO_ROOT}/out/bench/rq1mupload"
MAPWATCH="${REPO_ROOT}/out/bench/rq1mapwatch"
default_wasm="${REPO_ROOT}/sdk/examples/cplane-custom-behavior/plugin.wasm"
if [[ "$RQ1_COMPOSITION" == 1 ]]; then default_wasm="${REPO_ROOT}/out/cplane-route-composition.wasm"; fi
WASM="${WASM:-$default_wasm}"
FAULTY_WASM="${FAULTY_WASM:-${REPO_ROOT}/out/bench/faulty.wasm}"
for bin in "$VINBEROD" "$VBCTL" "$PROBE" "$CHURN" "$RELAY" "$LOADGEN" "$MAPWATCH"; do
    [[ -x "$bin" ]] || { echo "missing executable $bin; run make bench-rq1-build" >&2; exit 2; }
done
if [[ ( "$MODE" == cplane || "$MODE" == builtin-idle || "$MODE" == composition-wasm || "$MODE" == fault ) && ! -r "$WASM" ]]; then echo "missing WASM: $WASM" >&2; exit 2; fi
if [[ "$MODE" == fault && "$FAULT_BACKEND" == wasm && ! -r "$FAULTY_WASM" ]]; then echo "missing fault plugin WASM: $FAULTY_WASM; run make bench-faulty" >&2; exit 2; fi
if [[ -n "$DAEMON_MEMORY_MAX" ]] && ! grep -qw memory /sys/fs/cgroup/cgroup.subtree_control; then
    echo "DAEMON_MEMORY_MAX needs the cgroup v2 memory controller" >&2; exit 2
fi
for command in ip python3 ethtool timeout flock ping6 git cp; do command -v "$command" >/dev/null; done

umask 077
# Readiness waits read logs that other processes append to. On 9p (a VM's
# view of a host directory) a concurrent read can lose appended lines.
work_parent="$(dirname -- "$(realpath -m -- "${WORK:-/tmp/vinbero-rq1.x}")")"
if [[ "$(stat -f -c %T -- "$work_parent")" == v9fs ]]; then
    echo "WORK must not be on a 9p filesystem, where concurrent reads lose appended log lines; use a local tmpfs" >&2
    exit 2
fi
WORK="$(python3 - "${WORK:-}" <<'PY'
import os, stat, sys, tempfile
from pathlib import Path
path = Path(os.path.abspath(sys.argv[1])) if sys.argv[1] else Path('/tmp/unused')
# A private leaf is insufficient when another user can replace its parent.
# Root-owned sticky directories such as /tmp protect root-owned children.
for parent in reversed(path.parents):
    info = parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
            (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
        raise SystemExit('WORK requires trusted root-owned parents without symlinks: ' + str(parent))
if sys.argv[1]:
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        raise SystemExit('WORK must be a new directory: ' + str(path))
else:
    path = Path(tempfile.mkdtemp(prefix='vinbero-rq1.', dir='/tmp'))
print(path)
PY
)"
OUT="$(python3 - "$WORK" "${OUT:-${WORK}/results.csv}" <<'PY'
import os, sys
work, out = sys.argv[1], os.path.abspath(sys.argv[2])
if out == work or os.path.commonpath([work, out]) != work:
    raise SystemExit('OUT must be inside WORK')
first = os.path.relpath(out, work).split(os.sep)[0].casefold()
if first in {'run.json', 'status.json', 'affinity.json', 'instrument', 'bin', 'topology-owned'} or first.startswith('trial-'):
    raise SystemExit('OUT conflicts with a reserved artifact path')
print(out)
PY
)"
[[ ! -e "$OUT" && ! -L "$OUT" ]] || { echo "refusing to overwrite $OUT" >&2; exit 2; }
mkdir -p "$(dirname "$OUT")"
# Hold the exclusively-created file open for the whole run. Replacing its
# pathname later must not redirect privileged appends to another file.
set -o noclobber
exec 8>"$OUT"
set +o noclobber
export TOPO_NS_PREFIX="${TOPO_NS_PREFIX:-b$(printf '%x' "$$")-}"
[[ "$TOPO_NS_PREFIX" =~ ^[a-zA-Z0-9-]{1,9}$ ]] || { echo "invalid namespace prefix" >&2; exit 2; }
# Serialise uses of a chosen prefix, including across trials. The setup also
# refuses namespaces that predate this run.
python3 - <<'PY'
import os, stat
path = '/run/vinbero-rq1'
try:
    os.mkdir(path, 0o700)
except FileExistsError:
    pass
info = os.lstat(path)
if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
    raise SystemExit('unsafe lock directory: ' + path)
PY
exec 9>"/run/vinbero-rq1/${TOPO_NS_PREFIX}.lock"
flock -n 9 || { echo "namespace prefix is already in use" >&2; exit 2; }
ns_src="${TOPO_NS_PREFIX}src"
ns_rt="${TOPO_NS_PREFIX}rt"
ns_pea="${TOPO_NS_PREFIX}pea"
ns_peb="${TOPO_NS_PREFIX}peb"
export TOPOLOGY_OWNED_FILE="$WORK/topology-owned"
pids=()
completed=0
daemon_cgroup=""
trial_dir=""

cleanup_trial() {
    # A signal can arrive between launching an asynchronous command and saving
    # $! in pids. Bash's own job table already owns that child at this point.
    while read -r pid; do
        [[ " ${pids[*]} " == *" $pid "* ]] || pids+=("$pid")
    done < <(jobs -p)
    # Every PID was started by this shell. Never kill by process name: another
    # lab or measurement may be using the same daemon binary.
    for pid in "${pids[@]}"; do kill -TERM "$pid" 2>/dev/null || true; done
    for attempt in {1..50}; do
        alive=false
        for pid in "${pids[@]}"; do if kill -0 "$pid" 2>/dev/null; then alive=true; fi; done
        if ! "$alive"; then break; fi
        sleep 0.1
    done
    for pid in "${pids[@]}"; do kill -KILL "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; done
    pids=()
    if [[ -n "$daemon_cgroup" && -d "$daemon_cgroup" ]]; then
        cp "$daemon_cgroup/memory.events" "$trial_dir/daemon-memory.events" 2>/dev/null || true
        rmdir "$daemon_cgroup" || return 1
    fi
    daemon_cgroup=""
    if [[ -s "$TOPOLOGY_OWNED_FILE" ]]; then
        "$SCRIPT_DIR/teardown.sh" >/dev/null || return 1
    fi
    rm -f -- "$TOPOLOGY_OWNED_FILE"
    return 0
}
finish() {
    local status=$?
    trap - EXIT INT TERM
    cleanup_trial || { if (( status == 0 )); then status=1; fi; }
    printf '{"exit_code":%d,"completed_trials":%d,"requested_trials":%d}\n' "$status" "$completed" "$TRIALS" > "$WORK/status.json"
    echo "artifacts: $WORK" >&2
    exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir "$WORK/instrument"
cp "$SCRIPT_DIR/"{setup.sh,teardown.sh,check.py,sample.py,vinbero-bgp.yml,run_bgp.sh,composition-config.json,composition-policy.json} "$WORK/instrument/"
cp "$REPO_ROOT/examples/common/netns.sh" "$WORK/instrument/netns.sh"
cp "$REPO_ROOT/bench/rq1/affinity.py" "$WORK/instrument/affinity.py"
SCRIPT_DIR="$WORK/instrument"
export NETNS_HELPER="$SCRIPT_DIR/netns.sh"
if [[ -n "$AFFINITY_FILE" ]]; then
    cp -- "$AFFINITY_FILE" "$SCRIPT_DIR/affinity.json"
    AFFINITY_FILE="$SCRIPT_DIR/affinity.json"
    python3 "$SCRIPT_DIR/affinity.py" validate "$AFFINITY_FILE" > "$WORK/affinity.json"
fi
if [[ -n "$SOURCE_METADATA" ]]; then
    cp -- "$SOURCE_METADATA" "$SCRIPT_DIR/source.json"
    SOURCE_METADATA="$SCRIPT_DIR/source.json"
fi
mkdir "$WORK/bin"
# A later build must not change subsequent trials or invalidate the hashes,
# so a standalone run copies: its checkout may be rebuilt while it runs.
# suite.py runs every trial from the session's frozen, root-owned snapshot
# and sets LINK_EXECUTABLES to that snapshot, which must be the tree this
# script runs from; a trial then hard-links the snapshot's files. A link
# that fails is an error, because the suite's disk check counts one copy.
snapshot_executable() {
    if [[ -z "${LINK_EXECUTABLES:-}" ]]; then
        cp --reflink=auto -- "$1" "$2"
        return
    fi
    local tree file
    tree=$(readlink -f -- "$REPO_ROOT")
    file=$(readlink -f -- "$1")
    if [[ "$LINK_EXECUTABLES" != "$REPO_ROOT" || "$file" != "$tree"/* ]]; then
        echo "LINK_EXECUTABLES must name the snapshot this script runs from ($REPO_ROOT), which must hold $1" >&2
        exit 2
    fi
    ln -- "$file" "$2" || { echo "cannot hard-link $1 into the trial" >&2; exit 2; }
}
snapshot_executable "$VINBEROD" "$WORK/bin/vinberod"
snapshot_executable "$VBCTL" "$WORK/bin/vinbero"
snapshot_executable "$PROBE" "$WORK/bin/rq1probe"
snapshot_executable "$CHURN" "$WORK/bin/rq1bgp"
snapshot_executable "$RELAY" "$WORK/bin/rq1relay"
snapshot_executable "$LOADGEN" "$WORK/bin/rq1mupload"
snapshot_executable "$MAPWATCH" "$WORK/bin/rq1mapwatch"
VINBEROD="$WORK/bin/vinberod"
VBCTL="$WORK/bin/vinbero"
PROBE="$WORK/bin/rq1probe"
CHURN="$WORK/bin/rq1bgp"
RELAY="$WORK/bin/rq1relay"
LOADGEN="$WORK/bin/rq1mupload"
MAPWATCH="$WORK/bin/rq1mapwatch"
if [[ "$MODE" == cplane || "$MODE" == builtin-idle || "$MODE" == composition-wasm || "$MODE" == fault ]]; then
    snapshot_executable "$WASM" "$WORK/bin/plugin.wasm"
    WASM="$WORK/bin/plugin.wasm"
fi
if [[ "$MODE" == fault && "$FAULT_BACKEND" == wasm ]]; then
    cp --reflink=auto -- "$FAULTY_WASM" "$WORK/bin/faulty.wasm"
    FAULTY_WASM="$WORK/bin/faulty.wasm"
fi
export LADDER LOAD_RATE LOAD_BURST LOAD_PREFIXES LOAD_SECONDS LOAD_LOG_UPDATES RELAY_BATCH RELAY_BATCH_WINDOW MAPWATCH_INTERVAL CRITERIA_REF
export FAULT FAULT_BACKEND FAULT_AT FAULT_DURATION_MS FAULT_DETECT_BUDGET_MS BUILTIN_RATE DAEMON_MEMORY_MAX
python3 - "$WORK/run.json" "$MODE" "$RATE" "$TRIALS" "$TOPO_NS_PREFIX" "$SOURCE_METADATA" "$VINBEROD" "$VBCTL" "$PROBE" "$CHURN" "$RELAY" "$LOADGEN" "$MAPWATCH" "$WASM" "$FAULTY_WASM" "$SCRIPT_DIR/"* <<'PY'
import hashlib, json, os, platform, re, subprocess, sys
from pathlib import Path
out, mode, rate, trials, prefix, source, *artifacts = sys.argv[1:]
if source:
    provenance = json.loads(Path(source).read_text())
    if (not re.fullmatch(r'[0-9a-f]{40,64}', provenance['commit']) or
            type(provenance['dirty']) is not bool):
        raise SystemExit('invalid snapshot provenance')
else:
    provenance = dict(commit=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
                      dirty=bool(subprocess.check_output(['git', '--no-optional-locks', 'status', '--porcelain'], text=True).strip()))
def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
data = dict(mode=mode, rate=int(rate), trials=int(trials), namespace_prefix=prefix,
            kernel=platform.release(), machine=platform.machine(), cpu_affinity=sorted(os.sched_getaffinity(0)),
            kernel_cmdline=Path('/proc/cmdline').read_text().strip(),
            source_commit=provenance['commit'], source_dirty=provenance['dirty'],
            endpoint_behavior='MUP ST1+ISD / GTP4 argument SID' if mode.startswith('composition-') else ('0x8001' if mode in ('cplane', 'cplane-native', 'fault') else '0x0013'),
            sink_profile='synthetic kernel End.DT4, no GTP/UPF conversion' if mode.startswith('composition-') else 'kernel End.DT4',
            endpoint='kernel End.DT4', xdp_mode='generic', persistence=False,
            loadavg=list(os.getloadavg()), criteria_ref=os.environ['CRITERIA_REF'],
            artifacts={str(Path(p).resolve()): digest(p) for p in artifacts if Path(p).is_file()})
if os.environ['LADDER'] == '1':
    env = os.environ
    data['ladder'] = dict(load_rate=int(env['LOAD_RATE']) if env['LOAD_RATE'] else None,
                          load_burst=int(env['LOAD_BURST']) if env['LOAD_BURST'] else None,
                          load_prefixes=int(env['LOAD_PREFIXES']), load_seconds=int(env['LOAD_SECONDS']),
                          sentinel=not env['LOAD_BURST'], log_updates=env['LOAD_LOG_UPDATES'] == '1',
                          relay_sink={'relay': 'rpc', 'direct': 'map'}.get(mode), relay_batch=int(env['RELAY_BATCH']),
                          relay_batch_window=env['RELAY_BATCH_WINDOW'], mapwatch_interval=env['MAPWATCH_INTERVAL'])
if mode == 'fault':
    env = os.environ
    data['fault'] = dict(kind=env['FAULT'], backend=env['FAULT_BACKEND'], at_s=int(env['FAULT_AT']),
                         duration_ms=int(env['FAULT_DURATION_MS']) if env['FAULT_DURATION_MS'] else None,
                         detect_budget_ms=int(env['FAULT_DETECT_BUDGET_MS']), builtin_probe_rate=int(env['BUILTIN_RATE']),
                         trigger_prefix='10.99.200.0/24', fixed_prefix='10.0.3.0/24', plugin_scope='10.99.0.0/16')
if env_memory := os.environ['DAEMON_MEMORY_MAX']:
    data['daemon_memory_max'] = env_memory
Path(out).write_text(json.dumps(data, indent=2) + '\n')
PY
if [[ "$LADDER" == 1 ]]; then
    python3 "$SCRIPT_DIR/check.py" ladder-header >&8
else
    echo "trial,mode,latency_us,lost,misdelivered,sample_gap_us" >&8
fi

ctl() { timeout 5 ip netns exec "$ns_rt" "$VBCTL" -s http://127.0.0.1:18081 "$@"; }
check() { ip netns exec "$ns_rt" python3 "$SCRIPT_DIR/check.py" wait --mode "$MODE" "$@"; }
launch() {
    local role=$1 name=$2 ns=$3
    shift 3
    # Always called in the background: exec preserves the PID owned by the
    # driver through namespace entry, affinity assignment and program startup.
    if [[ -n "$AFFINITY_FILE" ]]; then
        exec ip netns exec "$ns" python3 "$SCRIPT_DIR/affinity.py" exec \
            --config "$AFFINITY_FILE" --role "$role" --record "$trial_dir/$name-affinity.json" -- "$@"
    fi
    exec ip netns exec "$ns" "$@"
}
wait_receiver() {
    local pid=$1 log=$2
    for attempt in {1..300}; do
        if grep -qx ready "$log"; then return; fi
        kill -0 "$pid" || return 1
        sleep 0.1
    done
    echo "probe did not become ready: $log" >&2
    return 1
}
wait_child() {
    local child=$1 status=0
    wait "$child" || status=$?
    local remaining=()
    for pid in "${pids[@]}"; do
        [[ "$pid" == "$child" ]] || remaining+=("$pid")
    done
    pids=("${remaining[@]}")
    return "$status"
}

# The same custom-behavior controller, as the WASM example or its native
# catalog build. builtin-idle registers the WASM on a disjoint family and scope.
register_plugin() {
    local family=vpnv4 artifact=(--wasm "$WASM") scope=()
    if [[ "$MODE" == builtin-idle ]]; then
        family=vpnv6
        scope=(--headend-prefix 10.0.254.0/24)
    else
        for prefix in "$@"; do scope+=(--headend-prefix "$prefix"); done
    fi
    [[ "$MODE" != cplane-native ]] || artifact=(--native custom-behavior --native-version 1)
    ctl plugin cplane register --name rq1-receiver "${artifact[@]}" \
        --behavior 0x8001 --family "$family" --capability headend \
        "${scope[@]}" --tick-ms 1000 > "$trial_dir/register.log"
}
# F of the fault run: the fault-injection plugin, armed by its trigger route.
register_faulty() {
    local artifact=(--wasm "$FAULTY_WASM")
    [[ "$FAULT_BACKEND" != native ]] || artifact=(--native faulty)
    python3 - "$trial_dir/fault.json" "$FAULT" "$FAULT_DURATION_MS" <<'PY'
import json, sys
path, kind, duration = sys.argv[1:]
config = {"schema_version": 1}
if kind != "none":
    config["fault"] = {"kind": kind, "trigger_prefix": "10.99.200.0/24"}
    if duration:
        config["fault"]["duration_ms"] = int(duration)
open(path, "w").write(json.dumps(config) + "\n")
PY
    ctl plugin cplane register --name rq1-faulty "${artifact[@]}" --behavior 0x80FA --family vpnv4 \
        --capability headend --headend-prefix 10.99.0.0/16 --tick-ms 1000 --config "$trial_dir/fault.json" > "$trial_dir/register-faulty.log"
}
# The daemon's start time in clock ticks (field 22 of /proc/PID/stat), or
# nothing once it has exited.
start_ticks() {
    local stat
    stat=$(cat "/proc/$1/stat" 2>/dev/null) || return 0
    stat=${stat##*) }
    set -- $stat
    [[ "$1" != Z && "$1" != X ]] || return 0
    echo "${20}"
}
# daemon-end.json: whether the daemon is still the one this trial started.
# Fails once it has exited, including when its PID now names another
# process (a different start time).
daemon_end() {
    local ticks alive=false
    ticks=$(start_ticks "$daemon_pid")
    [[ "$ticks" != "$daemon_ticks" ]] || alive=true
    printf '{"alive":%s,"starttime_ticks":%s,"initial_starttime_ticks":%s}\n' \
        "$alive" "${ticks:-null}" "$daemon_ticks" > "$trial_dir/daemon-end.json"
    [[ "$alive" == true ]]
}
# The final state checks of a ladder step, which need the daemon. Called in
# a condition, where errexit does not apply, so every step is chained.
state_checks() {
    wait_file "$trial_dir/drain.json" 45 "$mapwatch_pid" &&
        kill -0 "$daemon_pid" "$load_pid" &&
        { [[ -z "$relay_pid" ]] || kill -0 "$relay_pid"; } &&
        ip netns exec "$ns_rt" python3 "$SCRIPT_DIR/check.py" final --mode "$MODE" --expected "$trial_dir/expected.json" \
            --previous "$trial_dir/initial.json" --out "$trial_dir/final.json" &&
        ip netns exec "$ns_rt" python3 "$SCRIPT_DIR/check.py" mapcompare --mapwatch "$MAPWATCH" --pid "$daemon_pid" \
            --vbctl "$VBCTL" --cli-out "$trial_dir/cli-v4.json" "$trial_dir/cli-v6.json" --out "$trial_dir/mapcompare.json"
}
# relay writes through the RPC; direct writes headend_v4_map itself. The
# ladder holds a full queue in the speaker instead of failing the run.
start_relay() {
    local flags=(-neighbor fd00:12::2 -rpc 127.0.0.1:18081 -batch "$RELAY_BATCH" -batch-window "$RELAY_BATCH_WINDOW")
    [[ "$MODE" != direct ]] || flags+=(-sink map -daemon-pid "$daemon_pid")
    [[ "$LADDER" != 1 ]] || flags+=(-queue 65536 -on-overflow block)
    launch daemon relay "$ns_rt" "$RELAY" "${flags[@]}" > "$trial_dir/relay.log" 2>&1 &
    relay_pid=$!; pids+=("$relay_pid")
}
wait_file() {
    local path=$1 seconds=$2 pid=${3:-}
    for ((attempt = 0; attempt < seconds * 10; attempt++)); do
        if [[ -e "$path" ]]; then return; fi
        if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then echo "process $pid exited before $path appeared" >&2; return 1; fi
        sleep 0.1
    done
    echo "timed out waiting for $path" >&2
    return 1
}
# The arm never reached the initial state. With the generator still running
# that is the arm's result, recorded as a failing cell; a dead generator is
# an instrument failure.
not_ready() {
    cat "$trial_dir/readiness.log" >&2
    kill -0 "$load_pid" || { echo "the load generator exited before the initial state was reached" >&2; return 1; }
    ip netns exec "$ns_rt" python3 "$SCRIPT_DIR/check.py" not-ready --mode "$MODE" --readiness "$trial_dir/readiness.log" \
        --daemon-log "$trial_dir/daemon.log" --daemon-pid "$daemon_pid" ${relay_pid:+--relay-pid "$relay_pid"} \
        --load-rate "${LOAD_RATE:-0}" --load-burst "${LOAD_BURST:-0}" --prefixes "$LOAD_PREFIXES" --out "$trial_dir/not-ready.json"
    # Still waiting at its start barrier: the generator was healthy throughout.
    kill -0 "$load_pid" || { echo "the load generator exited while the arm was not ready" >&2; return 1; }
    cleanup_trial
    python3 "$SCRIPT_DIR/check.py" ladder --trial "$trial_dir" --out "$trial_dir/verdict.json" \
        --row 8 --trial-number "$trial" --mode "$MODE"
    echo "initial_ok=False $(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["reason"])' "$trial_dir/not-ready.json")" > "$trial_dir/summary.txt"
}
# One step of the update ladder. rq1mupload offers LOAD_PREFIXES VPNv4 /32s
# moving between PE A and PE B at LOAD_RATE (or one LOAD_BURST) on the same
# session as the sentinel 10.0.2.0/24, which moves once per second and
# carries the probes. rq1mapwatch and the sampler observe from their own CPU.
ladder_trial() {
    local behavior=0 sentinel=1 load_flags=() wait_flags=(--load-prefixes "$LOAD_PREFIXES" --load-base 10.1.0.0)
    [[ -z "$LOAD_BURST" ]] || sentinel=0
    case "$MODE" in cplane|cplane-native|fault) behavior=32769 ;; esac
    relay_pid=""
    case "$MODE" in
        cplane|cplane-native|builtin-idle) register_plugin 10.0.2.0/24 10.1.0.0/16 ;;
        fault) register_plugin 10.0.2.0/24 10.1.0.0/16; register_faulty ;;
        relay|direct) start_relay ;;
    esac
    if (( sentinel )); then
        load_flags=(-rate "$LOAD_RATE" -sentinel-prefix 10.0.2.0/24)
        wait_flags+=(--sid fd00:a::100)
    else
        load_flags=(-burst "$LOAD_BURST" -sentinel=false)
        wait_flags+=(--no-sentinel)
    fi
    if [[ "$MODE" == fault ]]; then
        # 0x80FA (33018) is F's behavior; the fixed route takes the family
        # default, which the builtin applier serves.
        load_flags+=(-fixed-prefix 10.0.3.0/24 -trigger-prefix 10.99.200.0/24 -trigger-behavior 33018 -trigger-after "${FAULT_AT}s")
    fi
    local log_updates=true
    [[ "$LOAD_LOG_UPDATES" == 1 ]] || log_updates=false
    # A garbage collection stalled the generator's one CPU for over 0.3 ms,
    # past a 3,000/s slot, so a step of at most 400,000 updates runs without
    # GC: it holds about 8 KB per update (700 MB for 30 s at 3,000/s, 2.4 GB
    # at 10,000/s) and exits after the step. A larger step keeps the GC and
    # may skip slots.
    local offered=$(( LOAD_BURST ? LOAD_BURST : LOAD_RATE * LOAD_SECONDS ))
    (
        if (( offered <= 400000 )); then export GOGC=off GOMEMLIMIT=4GiB; fi
        launch bgp bgp "$ns_pea" "$LOADGEN" -family vpnv4 -neighbor fd00:12::1 -next-hop fd00:12::2 \
            -prefixes "$LOAD_PREFIXES" -base-address 10.1.0.0 -behavior "$behavior" "${load_flags[@]}" \
            -duration "${LOAD_SECONDS}s" -log-updates="$log_updates" -start-file "$trial_dir/start-at" \
            -log "$trial_dir/events.jsonl" -expected "$trial_dir/expected.json" -stop-file "$trial_dir/stop-load" \
            -ready-timeout 180s -hold 300s
    ) > "$trial_dir/loadgen.log" 2>&1 &
    load_pid=$!; pids+=("$load_pid")
    local ready=0
    check "${wait_flags[@]}" --timeout 120 --out "$trial_dir/initial.json" 2> "$trial_dir/readiness.log" || ready=$?
    if (( ready == 3 )); then
        not_ready
        return
    elif (( ready != 0 )); then
        cat "$trial_dir/readiness.log" >&2
        return "$ready"
    fi
    local targets=(daemon="$daemon_pid")
    [[ -z "$relay_pid" ]] || targets+=(relay="$relay_pid")
    launch observer sampler "$ns_rt" python3 "$SCRIPT_DIR/sample.py" --hz 10 --host --out "$trial_dir/samples.jsonl" \
        --stop-file "$trial_dir/stop-observe" "${targets[@]}" > "$trial_dir/sampler.log" 2>&1 &
    sampler_pid=$!; pids+=("$sampler_pid")
    launch observer mapwatch "$ns_rt" "$MAPWATCH" watch -pid "$daemon_pid" -interval "$MAPWATCH_INTERVAL" \
        -log "$trial_dir/maps.jsonl" -stop-file "$trial_dir/stop-observe" -expected "$trial_dir/expected.json" \
        -result "$trial_dir/drain.json" -match-timeout 30s > "$trial_dir/mapwatch.log" 2>&1 &
    mapwatch_pid=$!; pids+=("$mapwatch_pid")
    if [[ "$MODE" == fault ]]; then
        launch observer observe "$ns_rt" python3 "$SCRIPT_DIR/check.py" observe --daemon-log "$trial_dir/daemon.log" \
            --stop-file "$trial_dir/stop-observe" --out "$trial_dir/fault-observe.jsonl" > "$trial_dir/observe.log" 2>&1 &
        observe_pid=$!; pids+=("$observe_pid")
        launch receiver_a builtin_receiver "$ns_pea" "$PROBE" recv -bind 0.0.0.0:9998 -name pe-a -duration 0 -out "$trial_dir/builtin-pea.csv" > "$trial_dir/builtin-pea.log" 2>&1 &
        pid_builtin=$!; pids+=("$pid_builtin")
        wait_receiver "$pid_builtin" "$trial_dir/builtin-pea.log"
        launch sender builtin_sender "$ns_src" "$PROBE" send -target 10.0.3.2:9998 -rate "$BUILTIN_RATE" -duration "$((LOAD_SECONDS + 2))s" -tag 2 \
            -start-file "$trial_dir/send-at" -schedule "$trial_dir/builtin-schedule.json" -out "$trial_dir/builtin-sent.csv" > "$trial_dir/builtin-sender.log" 2>&1 &
        pid_builtin_s=$!; pids+=("$pid_builtin_s")
        wait_receiver "$pid_builtin_s" "$trial_dir/builtin-sender.log"
    fi
    if (( sentinel )); then
        launch receiver_a receiver_a "$ns_pea" "$PROBE" recv -bind 0.0.0.0:9999 -name pe-a -duration 0 -out "$trial_dir/pea.csv" > "$trial_dir/pea.log" 2>&1 &
        pid_a=$!; pids+=("$pid_a")
        launch receiver_b receiver_b "$ns_peb" "$PROBE" recv -bind 0.0.0.0:9999 -name pe-b -duration 0 -out "$trial_dir/peb.csv" > "$trial_dir/peb.log" 2>&1 &
        pid_b=$!; pids+=("$pid_b")
        wait_receiver "$pid_a" "$trial_dir/pea.log"
        wait_receiver "$pid_b" "$trial_dir/peb.log"
        launch sender sender "$ns_src" "$PROBE" send -target 10.0.2.2:9999 -rate "$RATE" -duration "$((LOAD_SECONDS + 2))s" -tag 1 \
            -start-file "$trial_dir/send-at" -schedule "$trial_dir/sender-schedule.json" -out "$trial_dir/sent.csv" > "$trial_dir/sender.log" 2>&1 &
        pid_s=$!; pids+=("$pid_s")
        wait_receiver "$pid_s" "$trial_dir/sender.log"
        kill -0 "$pid_a" "$pid_b"
    fi
    # Probes start a second before the load and end a second after it.
    local start_at=$(( $(date +%s%N) + 2000000000 ))
    if (( sentinel )); then
        printf '%s\n' "$((start_at - 1000000000))" > "$trial_dir/send-at.tmp"
        mv "$trial_dir/send-at.tmp" "$trial_dir/send-at"
    fi
    printf '%s\n' "$start_at" > "$trial_dir/start-at.tmp"
    mv "$trial_dir/start-at.tmp" "$trial_dir/start-at"
    if (( sentinel )); then
        wait_child "$pid_s"
        [[ "$MODE" != fault ]] || wait_child "$pid_builtin_s"
        sleep 2 # receive drain, as in the single-move trial
        kill -0 "$pid_a" "$pid_b"
        kill -TERM "$pid_a" "$pid_b"
        wait_child "$pid_a"
        wait_child "$pid_b"
        if [[ "$MODE" == fault ]]; then
            kill -0 "$pid_builtin"
            kill -TERM "$pid_builtin"
            wait_child "$pid_builtin"
        fi
    fi
    wait_file "$trial_dir/expected.json" $((LOAD_SECONDS + 60)) "$load_pid"
    # A fault may stop or kill the daemon: that is the run's result, and the
    # state checks that need the daemon are skipped.
    local daemon_alive=1
    if [[ "$MODE" == fault ]]; then
        daemon_end || daemon_alive=0
    fi
    if (( daemon_alive )) && ! state_checks; then
        # Only a fault run's daemon may die here; it is that run's result.
        [[ "$MODE" == fault ]] && ! daemon_end || return 1
        daemon_alive=0
    fi
    if (( ! daemon_alive )); then
        # Reap it now: a PID left in pids could name another process by the
        # time cleanup signals it.
        wait_child "$daemon_pid" || true
        kill -0 "$load_pid"
        printf '{"final_ok":false,"error":"vinberod exited during the trial","daemon_exited":true}\n' > "$trial_dir/final.json"
    fi
    # The generator only checks that the file exists; the time it holds
    # bounds which map changes a fault run counts. Read the clock before the
    # file exists, so what the stop causes always comes after that time.
    local stop_ns
    stop_ns=$(date +%s%N)
    printf '%s\n' "$stop_ns" > "$trial_dir/stop-load"
    wait_child "$load_pid"
    : > "$trial_dir/stop-observe"
    if [[ "$MODE" == fault ]]; then
        # rq1mapwatch stops with an error once the daemon is gone, which a
        # fault may do at any point.
        wait_child "$mapwatch_pid" || true
    else
        wait_child "$mapwatch_pid"
    fi
    wait_child "$sampler_pid"
    if [[ "$MODE" == fault ]]; then
        wait_child "$observe_pid"
        # Again at the end: a daemon that died while the trial wound down
        # is the result too. Reap it before cleanup can signal its PID.
        if ! daemon_end && [[ " ${pids[*]} " == *" $daemon_pid "* ]]; then
            wait_child "$daemon_pid" || true
        fi
    fi
    cleanup_trial
    python3 "$SCRIPT_DIR/check.py" ladder --trial "$trial_dir" --out "$trial_dir/verdict.json" \
        --row 8 --trial-number "$trial" --mode "$MODE"
    if [[ "$MODE" == fault ]]; then
        python3 "$SCRIPT_DIR/check.py" fault --trial "$trial_dir" --kind "$FAULT" --detect-budget-ms "$FAULT_DETECT_BUDGET_MS" \
            --out "$trial_dir/fault-verdict.json"
    fi
    python3 - "$trial_dir/verdict.json" > "$trial_dir/summary.txt" <<'PY'
import json, sys
from pathlib import Path
v = json.load(open(sys.argv[1]))
print(' '.join(f'{k}={v.get(k)}' for k in ('updates_ok', 'updates_skipped', 'sentinel_latency_max_us', 'sentinel_lost',
                                          'old_after_first_new', 'drain_us', 'burst_us', 'final_ok', 'cpu_per_1k_s', 'quality_flags')))
fault = Path(sys.argv[1]).with_name('fault-verdict.json')
if fault.exists():
    f = json.loads(fault.read_text())
    print(' '.join(f'{k}={f.get(k)}' for k in ('kind', 'impact', 'detect_ms', 'restart_ms', 'stop_ms', 'builtin_lost', 'window_short')))
PY
}

for ((trial=1; trial<=TRIALS; trial++)); do
    trial_dir="$WORK/trial-$trial"
    mkdir "$trial_dir"
    "$SCRIPT_DIR/setup.sh" > "$trial_dir/setup.log" 2>&1
    python3 - "$SCRIPT_DIR/vinbero-bgp.yml" "$trial_dir/vinbero.yml" "$TOPO_NS_PREFIX" "$trial_dir/state.json" "$MODE" <<'PY'
import json, sys
from pathlib import Path
source, target, prefix, state, mode = sys.argv[1:]
import os
config=Path(source).read_text().replace('@PREFIX@', prefix).replace("'@STATE_PATH@'",json.dumps(state))
native = '    enabled: false\n    native_enabled: true\n  pin_maps:'
if os.environ.get('RQ1_COMPOSITION')=='1':
    config=config.replace('        - vpnv4','        - mup_ipv4').replace('    enabled: false\n  pin_maps:', native)
elif mode == 'cplane-native' or (mode == 'fault' and os.environ['FAULT_BACKEND'] == 'native'):
    config=config.replace('    enabled: false\n  pin_maps:', native)
if os.environ['LADDER'] == '1':
    # Room for every load prefix and the sentinel. The builtin applier puts
    # each VPN prefix in its own ECMP group, so it needs as many groups.
    capacity = max(1024, int(os.environ['LOAD_PREFIXES']) + 64)
    config=config.replace('    headendv4:\n      capacity: 1024', f'    headendv4:\n      capacity: {capacity}')
    config=config.replace('  entries:\n', f'  entries:\n    ecmp_group:\n      capacity: {capacity}\n', 1)
Path(target).write_text(config)
PY
    bgp_flags=()
    [[ "$MODE" == relay || "$MODE" == direct ]] || bgp_flags+=(--bgp-enabled)
    launch daemon daemon "$ns_rt" "$VINBEROD" --config "$trial_dir/vinbero.yml" "${bgp_flags[@]}" > "$trial_dir/daemon.log" 2>&1 &
    daemon_pid=$!; pids+=("$daemon_pid")
    if [[ -n "$DAEMON_MEMORY_MAX" ]]; then
        daemon_cgroup="/sys/fs/cgroup/vinbero-rq1-${TOPO_NS_PREFIX}daemon"
        mkdir "$daemon_cgroup"
        echo "$DAEMON_MEMORY_MAX" > "$daemon_cgroup/memory.max"
        if [[ -e "$daemon_cgroup/memory.swap.max" ]]; then echo 0 > "$daemon_cgroup/memory.swap.max"; fi
        echo "$daemon_pid" > "$daemon_cgroup/cgroup.procs"
    fi
    daemon_ticks=$(start_ticks "$daemon_pid")
    check --out "$trial_dir/empty.json"
    ctl locator create --name LOC1 --prefix fd00:100::/48 --block-len 32 --node-len 16 --function-len 16 --argument-len 64 --behavior classic > "$trial_dir/locator.log"
    if [[ "$LADDER" == 1 ]]; then
        ladder_trial
        completed=$trial
        echo "trial $trial ($MODE ladder): $(cat "$trial_dir/summary.txt")"
        continue
    fi

    behavior=0
    relay_pid=""
    initial_sid=fd00:a::100
    changed_sid=fd00:b::100
    initial_base=$initial_sid
    changed_base=$changed_sid
    churn_flags=()
    if [[ "$RQ1_COMPOSITION" == 1 ]]; then
        initial_base=fd00:a:0:100::
        changed_base=fd00:b:0:100::
        initial_sid=fd00:a:0:1ac:1000:124:0:100
        changed_sid=fd00:b:0:1ac:1000:124:0:100
        artifact_flags=(--native mup-composition --native-version 1)
        if [[ "$MODE" == composition-wasm ]]; then artifact_flags=(--wasm "$WASM"); fi
        ctl plugin cplane register --name rq1-receiver "${artifact_flags[@]}" \
            --family mup_ipv4 --family mup_ipv6 --capability headend --capability mup \
            --headend-prefix 10.0.2.0/24 --input-policy "$SCRIPT_DIR/composition-policy.json" \
            --config "$SCRIPT_DIR/composition-config.json" --tick-ms 1000 > "$trial_dir/register.log"
        churn_flags=(-mup -rd 65000:7 -rts 65000:7)
    elif [[ "$MODE" == cplane || "$MODE" == cplane-native || "$MODE" == builtin-idle ]]; then
        [[ "$MODE" == builtin-idle ]] || behavior=32769
        register_plugin 10.0.2.0/24
    elif [[ "$MODE" == relay || "$MODE" == direct ]]; then
        start_relay
    fi
    launch bgp bgp "$ns_pea" "$CHURN" -neighbor fd00:12::1 -next-hop fd00:12::2 \
        -initial-sid "$initial_base" -change-to "$changed_base" -behavior "$behavior" "${churn_flags[@]}" \
        -change-file "$trial_dir/change-at" -ready-timeout 90s -hold 30s > "$trial_dir/churn.log" 2>&1 &
    churn_pid=$!; pids+=("$churn_pid")
    check --sid "$initial_sid" --out "$trial_dir/initial.json"

    launch receiver_a receiver_a "$ns_pea" "$PROBE" recv -bind 0.0.0.0:9999 -name pe-a -duration 0 -out "$trial_dir/pea.csv" > "$trial_dir/pea.log" 2>&1 &
    pid_a=$!; pids+=("$pid_a")
    launch receiver_b receiver_b "$ns_peb" "$PROBE" recv -bind 0.0.0.0:9999 -name pe-b -duration 0 -out "$trial_dir/peb.csv" > "$trial_dir/peb.log" 2>&1 &
    pid_b=$!; pids+=("$pid_b")
    wait_receiver "$pid_a" "$trial_dir/pea.log"
    wait_receiver "$pid_b" "$trial_dir/peb.log"
    launch sender sender "$ns_src" "$PROBE" send -target 10.0.2.2:9999 -rate "$RATE" -duration 3s -tag 1 \
        -start-file "$trial_dir/send-at" -schedule "$trial_dir/sender-schedule.json" -out "$trial_dir/sent.csv" > "$trial_dir/sender.log" 2>&1 &
    pid_s=$!; pids+=("$pid_s")
    wait_receiver "$pid_s" "$trial_dir/sender.log"
    kill -0 "$pid_a" "$pid_b"
    change_at=$(( $(date +%s%N) + 2000000000 ))
    printf '%s\n' "$((change_at - 1000000000))" > "$trial_dir/send-at.tmp"
    mv "$trial_dir/send-at.tmp" "$trial_dir/send-at"
    printf '%s\n' "$change_at" > "$trial_dir/change-at.tmp"
    mv "$trial_dir/change-at.tmp" "$trial_dir/change-at"
    wait_child "$pid_s"
    # Leave the same two-second receive drain as the old seven-second window.
    sleep 2
    kill -0 "$pid_a" "$pid_b"
    kill -TERM "$pid_a" "$pid_b"
    wait_child "$pid_a"
    wait_child "$pid_b"
    kill -0 "$daemon_pid" "$churn_pid"
    if [[ -n "$relay_pid" ]]; then kill -0 "$relay_pid"; fi
    check --sid "$changed_sid" --previous "$trial_dir/initial.json" --timeout 5 --out "$trial_dir/final.json"
    change_ns="$(sed -n 's/^change_ns=//p' "$trial_dir/churn.log")"
    [[ "$change_ns" =~ ^[0-9]+$ ]] || { echo "missing change timestamp" >&2; exit 1; }
    python3 "$SCRIPT_DIR/check.py" capture --sent "$trial_dir/sent.csv" \
        --recv "$trial_dir/pea.csv" "$trial_dir/peb.csv" --change-ns "$change_ns"
    "$PROBE" analyze -sent "$trial_dir/sent.csv" -recv "$trial_dir/pea.csv,$trial_dir/peb.csv" \
        -change-ns "$change_ns" -old pe-a -new pe-b > "$trial_dir/verdict.txt"
    cleanup_trial
    python3 - "$trial_dir/verdict.txt" "$trial" "$MODE" <<'PY'
import csv, os, sys
from pathlib import Path
verdict, trial, mode = sys.argv[1:]
fields = dict(word.split('=', 1) for word in Path(verdict).read_text().split())
if fields.get('detected') != 'true':
    raise SystemExit('convergence not detected')
with os.fdopen(os.dup(8), 'a', newline='') as stream:
    csv.writer(stream).writerow([trial, mode] + [fields[k] for k in ('latency_us', 'lost', 'misdelivered', 'sample_gap_us')])
PY
    completed=$trial
    echo "trial $trial ($MODE): $(cat "$trial_dir/verdict.txt")"
done
echo "wrote $OUT"
}

main "$@"
