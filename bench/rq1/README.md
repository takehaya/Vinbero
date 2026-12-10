# Same-controller native/WASM measurements

`make bench-cplane-build` builds the daemon, probe/speaker tools, fresh standard-Go writing/observation WASM artifacts, and an encoded-call benchmark executable.
The daemon statically links the same `sdk/go/cplane/mupcontroller` source used by those WASM entrypoints.
Native execution is enabled by default; the measurement driver also sets `settings.cplane_plugins.native_enabled: true` explicitly in its private configuration.

## Encoded calls

From the repository root, run each mode separately:

```sh
cd pkg/cplane/native
VINBERO_CPLANE_BACKEND=native ../../../out/bench/cplane-runtime.test \
  -test.run '^$' -test.bench '^BenchmarkCompositionEncodedUpdates$' -test.benchtime=10000x
VINBERO_CPLANE_BACKEND=wasm ../../../out/bench/cplane-runtime.test \
  -test.run '^$' -test.bench '^BenchmarkCompositionEncodedUpdates$' -test.benchtime=10000x
```

Each call changes the service SID of one ISD joined with a fixed ST1.
Input event bytes, controller code, output encoding and SDK transaction transport are shared.
The host sink checks that every timed update committed a real declaration and that the final output contains one forwarding headend.
Queueing, host authorization and real BPF operations are excluded from this instrument.
`init-ns` separately measures constructor/compile/instantiate/configure work; it excludes process startup, reading the module, replay and warmup.
Go runs an untimed one-iteration pilot before the fixed iteration count, so this initialization is for a fresh instance after that harness pilot, not a cold process.
`B/op` and `allocs/op` count Go host allocations, which can include allocation of backing storage when WASM linear memory grows.
They do not count guest allocations one for one and do not measure total or peak memory.

## BGP-to-packet convergence

Run from the repository root after loading the usual namespace/VRF dependencies:

```sh
sudo MODE=composition-native RATE=10000 WORK=/tmp/rq1-mup-native-new \
  ./bench/rq1/topo/run_bgp.sh 1
sudo MODE=composition-wasm RATE=10000 WORK=/tmp/rq1-mup-wasm-new \
  ./bench/rq1/topo/run_bgp.sh 1
```

Each new WORK directory must have trusted root-owned parents.
The driver snapshots executable code and instruments, owns fresh namespaces and cleans up only its own processes/resources.
Receiver and sender readiness precede scheduling the capture window.
Every trial checks initial/final forwarding and plugin state, plus packets on the initial path before the change.

Both modes receive the same MUP ST1 and ISD, then update the ISD service SID.
The measured interval starts immediately before the speaker's ISD advertise API call and ends at the first packet on the new path.
Both modes use the same worker, input policy, scopes, PluginOps and headend maps.
The endpoints use kernel End.DT4 as a **synthetic sink** for the generated argument SIDs.
This isolates control-plane/path-switch behavior; it does not verify a remote End.M.GTP4.E implementation or GTP/UPF interoperability.
Startup, initial convergence and module compilation are outside this interval.

The original `builtin`, `cplane` and `relay` modes remain available.
They have different implementations and must not stand in for this same-controller comparison.
Repeated trials should freeze source/toolchains/binary hashes, balance mode order, retain failures, record achieved probe rate and host load, and avoid concurrent measurement jobs.
Shared-host CI smoke timings are functional checks, not performance regression thresholds.

## Supported controller input profiles

`BenchmarkCompositionBehaviorUpdates` compares the existing shared controller with
`VINBERO_CPLANE_CASE` set to one of these values:

| Case | Input and output |
| --- | --- |
| `downlink-gtp4-v4` | IPv4 ST1 + IPv4 ISD; IPv4 H.Encaps trigger with a GTP4 argument SID |
| `downlink-gtp4-v6` | IPv6 ST1 + IPv4 ISD; IPv6 H.Encaps trigger with a GTP4 argument SID |
| `uplink-dt4` | IPv4 ST2 + DSD advertising End.DT4; GTP4 uplink declaration |
| `uplink-dt6` | IPv4 ST2 + DSD advertising End.DT6; GTP4 uplink declaration |
| `uplink-dt46` | IPv4 ST2 + DSD advertising End.DT46; GTP4 uplink declaration |

For example, after `make bench-cplane-build`, run from `pkg/cplane/native`:

```sh
VINBERO_CPLANE_BACKEND=native VINBERO_CPLANE_CASE=uplink-dt6 \
  ../../../out/bench/cplane-runtime.test -test.run '^$' \
  -test.bench '^BenchmarkCompositionBehaviorUpdates$' -test.benchtime=1000x
```

Use `VINBERO_CPLANE_BACKEND=wasm` with the same case for the WASM arm.
Both A and B outputs are checked before timing; the commit count and final expected
output are checked afterward.
`VINBERO_CPLANE_TRACE_DIR` preserves config, replay, both updates and final output
for byte comparison between arms.

These are control-plane input profiles, not measurements of endpoint instructions.
The three uplink profiles emit the same declaration schema and do not execute
End.DT4/6/46 packet decapsulation or the host's endpoint headend gate.
IPv6 payload in the downlink profile still uses a GTP4 transport endpoint.
GTP6 and ST2+ISD are unsupported by this controller.
EVPN has SDK builders but no shared native/WASM controller in this comparison.
The existing packet-convergence fixture covers only the IPv4 downlink profile.

## Scale and cost boundaries

`BenchmarkCompositionScale` holds N IPv4 ST1 routes and one shared IPv4 ISD.
Set `VINBERO_CPLANE_SESSIONS` to N, `VINBERO_CPLANE_CHANGE` to `st1` (change
TEIDs in a fixed session set) or `isd` (change the shared service SID), and
`VINBERO_CPLANE_BATCH` to the number of ST1 updates per call (ISD requires 1).
`VINBERO_CPLANE_STAGE` selects `core`, `native`, `wasm`, `decode`, or `encode`.
The first three measure typed controller execution, the native encoded adapter,
and the WASM encoded adapter respectively; all use the same semantic fixture.
Core still decodes GoBGP NLRI and attributes inside the View.
`decode` measures SDK event-envelope decoding with structural checks, and
`encode` measures SDK desired-set encoding/transport from prebuilt typed outputs.
These independent diagnostics are not an additive time breakdown.

Run `make bench-cplane-build` first, then from `pkg/cplane/native`, for example:

```sh
VINBERO_CPLANE_SESSIONS=512 VINBERO_CPLANE_CHANGE=st1 \
VINBERO_CPLANE_BATCH=1 VINBERO_CPLANE_STAGE=wasm \
  ../../../out/bench/cplane-runtime.test -test.run '^$' \
  -test.bench '^BenchmarkCompositionScale$' -test.benchtime=20x
```

A/B output values and counts are checked outside timing, as are total commits and
final expected output; `VINBERO_CPLANE_TRACE_DIR` saves inputs and final output.
All non-decode stages must produce identical bytes for equal iteration counts.
The sink is in memory: no manager queue, authorization, BGP transport or real BPF
is included, and changing batch width does not measure an offered arrival rate.
Keep resource limits fixed and report failed cases rather than reducing N or
raising limits after seeing results.

N may be up to 65,536, but the controller's route view holds at most 4,096
paths, so 4,095 sessions and the ISD is the largest fixture it accepts; a
larger N fails the replay as input incomplete.
`VINBERO_CPLANE_MEMORY_PAGES` sets the WASM linear-memory limit in 64 KiB pages,
for this benchmark and `BenchmarkCompositionEncodedUpdates`/`BehaviorUpdates`.
Unset, they use 1,024 pages (64 MiB), fixed in the benchmark rather than taken
from the runtime's default, and the WASM runs report `pages` and `max-pages`.
Linear memory never shrinks, so `pages` is the instance's high-water mark over
the replay, the checks and every timed iteration.
A replay that runs out of memory fails the benchmark with the guest's report.

## Fault injection

[`plugins/faulty`](plugins/faulty/README.md) is a control-plane plugin that
injects one selected fault, built as WASM and as a native controller from one
source, for measuring how far the failure of one plugin reaches.

`MODE=fault` runs it as one step of the [update ladder](#the-update-ladder)
(so `LOAD_RATE` is required) with three parties on one daemon:

- V, the `cplane` plugin, carries the sentinel and the load as in a `cplane`
  ladder step.
- F, `rq1-faulty`, claims `0x80FA` with the scope `10.99.0.0/16` and the fault
  `FAULT`: `none`, `spin` (`busy`), `trap` (`panic`), `oom` (`allocbomb`),
  `quota`, `crashloop` or `logflood`. `FAULT_BACKEND=native` registers the
  native controller and defaults `VINBEROD` to `out/bench/vinberod-faultinject`;
  `FAULT_DURATION_MS` bounds `spin` and `busy` (a bound below the call
  timeout, 2 s by default, makes a slow call that returns, not a failure).
- The builtin applier keeps `10.0.3.0/24` on PE A for the whole trial;
  `rq1mupload -fixed-prefix` advertises it with the initial routes, and a
  second probe stream (`BUILTIN_RATE`, default 10,000 packets/s, to
  `10.0.3.2:9998`) checks that its forwarding never stops.

`rq1mupload -trigger-prefix 10.99.200.0/24` advertises F's trigger route
`FAULT_AT` seconds (default 5) into the load window and records the start of
the advertise call in `expected.json`. From the start barrier on, `check.py
observe` reads the plugin counters ten times a second and follows the daemon
log on its own thread a hundred times a second (`fault-observe.jsonl`); each
log line is stamped when it is first read, because the daemon's own
timestamps have whole seconds only.
`DAEMON_MEMORY_MAX` (for example `2G`) puts the daemon in a cgroup with that
`memory.max` for faults that grow the daemon's own memory; the cgroup's
`memory.events` is kept as `daemon-memory.events`. A daemon that exits during
the trial is the trial's result: the state checks that need it are skipped
and `final.json` records `daemon_exited`.

`check.py fault` writes `fault-verdict.json`:

- `detect_ms`: from the trigger's advertise call to the first record of F's
  failure, whichever comes first of a change in F's `since`, `restarts`,
  `dead`, `pendingDeclarations` or `outputFailure` (`stats_detect_ms`) and a
  daemon log line naming F with a failure message (`log_detect_ms`,
  `first_record`). A stats record is stamped when its answer arrived, and
  the baseline is the last one that arrived before the trigger.
  `restart_ms`, `last_restart_ms` and `stop_ms` are when F was first and last
  running again and when it was stopped. `detected_in_budget` compares `detect_ms` with
  `FAULT_DETECT_BUDGET_MS` (default 2,000; 2,500 for `spin` and `busy`, which
  only the 2 s call timeout ends).
- The isolation window runs from the trigger to 5 s after F was stopped, or
  else after its last new instance (after the detection when it did
  neither); `builtin_window_lost` and `sentinel_window_lost` count the probes
  sent in it that were lost, and `window_short` says the builtin probes
  ended more than one probe interval before it did. `builtin_lost` and `sentinel_lost_after` count the losses from the
  trigger on; losses before it (`*_lost_before`) set the quality flag
  `loss_before_trigger`, as the trial was not clean before the fault.
- `impact`, the widest of: `node` (the daemon exited or was replaced),
  `dp` (a builtin probe sent after the trigger was lost, or `rq1mapwatch`
  saw an entry change that belongs neither to F nor to the moving sentinel
  and load), `cp` (the RPC stopped answering in the window, or V was
  restarted or stopped), `f+v` (from the trigger on, V's sentinel lost a
  probe, delivered one to the old PE after the new one or to neither PE, or
  a move never took effect; `misdelivered` is reported only, as in the
  ladder) and `f`. Map changes count from the trigger until
  the driver stops the generator, which withdraws every route; a change counts
  only when the sweep that saw it and the one before it both fall within
  that span, so one made right at either end can be left out.

```sh
make bench-rq1-build bench-faulty
sudo MODE=fault FAULT=trap RATE=10000 LOAD_RATE=0 LOAD_PREFIXES=64 LOAD_SECONDS=15 \
  WORK=/tmp/rq1-fault-trap ./bench/rq1/topo/run_bgp.sh 5
```

## Concurrent update source

`make bench-rq1-build` also builds `out/bench/rq1mupload`, which holds one BGP
session and offers bounded updates on it. With `-family mup` (the default) it
advertises 64 or 512 IPv4 ST1 routes and one fixed ISD; with `-family vpnv4`
it advertises `-prefixes` N consecutive VPNv4 /32s (up to 65,536) from
`-base-address`, each starting on `fd00:a::100` (PE A) and moving between that
SID and `fd00:b::100` (PE B) with every successful update. Both families
also advertise a VPNv4 sentinel, which moves between the same two SIDs once per
second on the same session: `10.250.0.1/32` for MUP, `-sentinel-prefix` for
VPNv4 (it must not overlap a load prefix). `-behavior` sets the endpoint
behavior of the VPNv4 routes (default the custom `0x8001`; 0 uses the family
default) and `-sentinel=false` leaves the sentinel out.
Run it inside a prepared speaker namespace, for example:

```sh
ip netns exec "$speaker_ns" out/bench/rq1mupload \
  -neighbor fd00:12::1 -next-hop fd00:12::2 -sessions 64 \
  -rate 50 -duration 10s -start-file "$work/start-at" \
  -log "$work/events.jsonl" -expected "$work/expected.json" \
  -stop-file "$work/stop"
```

After the initial `ready` message, gate the receiver's complete forwarding maps
before atomically publishing a future Unix nanosecond timestamp in `start-at`.
`-rate` offers 1 to 100,000 updates per second, one prefix after another, for
`-duration` (at most 300 s and 3,000,000 slots); `-rate 0` without a burst
moves only the sentinel. `-burst N` offers N updates at once instead; the MUP
burst profile keeps the sentinel active for three seconds, the VPNv4 one for
`-duration`. Waits shorter than 3 ms spin on the clock and longer ones wake
3 ms early, because a Go timer can wake more than a millisecond late, which
would skip slots at the higher rates; give the generator its own CPU. A ladder step of at most 400,000 updates
runs it with `GOGC=off GOMEMLIMIT=4GiB`, because a collection stalled its CPU
past a slot; it holds about 8 KB per update (700 MB for 30 s at 3,000/s,
2.4 GB at 10,000/s) until the trial ends. A larger step keeps the GC and may
skip slots. A slot that is already past when the generator
reaches it is recorded as skipped and is not replayed as a catch-up burst:
skipped slots mean the generator could not keep up, and `expected.json`
counts them.
Each successful MUP update alternates between two TEIDs distinct from the
initial value, with an independent version counter for every prefix.
The primary RT remains `65000:7`; updates also alternate the test-only RT
`65000:1000`/`65000:1001` according to that successful per-prefix version.
This forces GoBGP to announce replacements: its ST1 key excludes TEID, and
its path-attribute comparison excludes the MP_REACH_NLRI carrying the TEID.
The additional RT does not grant controller authorization or change its match.
The instrument does not withdraw routes between versions.
Real TCP BGP tests check that the receiving RIB contains exactly one current
path per prefix, with the expected TEID or SID and the behavior intact.

The JSONL records planned times, API call bounds, versions, errors and skips;
`-log-updates=false` keeps only the initial routes, the sentinel and failed
updates. `expected.json` records the final speaker-accepted state with the
counts of successful, failed and skipped updates and the call bounds of the
first and the last successful update. It is not a receiver RIB export, and
`complete: true` does not imply zero skipped slots. For VPNv4 it is also an
`rq1mapwatch` expected set: `entries` lists every load prefix and the sentinel
with its final SID, and `reference_unix_ns` is the start of the last
successful update of either.
The BGP session remains alive until the driver creates `stop`, allowing final
map and packet checks before withdrawal.
All event times describe the source API boundary; they do not establish the
receiver's enqueue rate or prove that every intermediate version was applied.

For a receiver restart, `-graceful-restart SEC` offers the Graceful Restart
capability with that Restart Time (1 to 4,095 s). When the receiver offers it
too, every establishment of the session is followed by the whole table and then
End-of-RIB, so the receiver can tell a resent route from one that is gone.
`-reconnect` reads the session state every 10 ms and logs each change as a
`session` record with the new `state`. When an established session goes down,
it deletes and re-adds the neighbor and logs a `reconnect` record. Without the
re-add, GoBGP would wait out its idle hold timer (30 s and growing) before
dialing the restarted receiver. Routes offered while the session is down stay
in the speaker's table and go out on the new session. Neither option changes
a run that does not set it.

## Relay sinks and batching

`rq1relay` is the speaker outside the daemon. `-sink=rpc` (the default) writes
every learned VPNv4 route through `Headendv4Create` / `Headendv4Delete`.
`-sink=map -daemon-pid PID` writes `headend_v4_map` of that daemon itself,
through its map file descriptors, with the entry the RPC would build; that
skips the RPC and the daemon's owner tags and encapsulation-neighbour hook,
so it bounds the cost of an external writer from below. The bench topology
resolves its neighbours before any trial, so the missing hook does not change
forwarding there.

`-batch B` lets one write carry up to B route events. With `-batch-window 0`
(the default) the writer takes only what is already queued, so batching never
adds waiting; `-batch-window D` keeps collecting for D after the first event
of a batch (Go timers make that at least about a millisecond). Events of one
batch are reduced to the last one per prefix and go out as one Delete and one
Create RPC, or as one batch map update and delete. LPM tries accept
`BPF_MAP_UPDATE_BATCH` from Linux 5.13 (the generic implementation, which
writes the elements one at a time inside the syscall and is not atomic); on an
older kernel the map sink falls back to one element per syscall. `-queue`
bounds the events waiting for the writer; `-on-overflow fail` (the default)
ends the run when it is full, `block` holds the speaker's callback instead.
On exit the relay prints `relay_stats` with the batches, events, entries and
calls it made and whether batch map updates were used.

## The update ladder

`run_bgp.sh` turns each trial into one step of an update ladder when
`LOAD_RATE` (0 to 100,000 updates/s) or `LOAD_BURST` is set. It supports
`builtin`, `builtin-idle`, `cplane`, `cplane-native`, `relay`, `direct` and
[`fault`](#fault-injection).
`cplane-native` registers the native catalog build of the same
custom-behavior controller that `cplane` runs as WASM; `direct` is `relay`
with `-sink=map`. Every trial uses fresh namespaces and a fresh daemon:

1. `rq1mupload -family vpnv4` advertises `LOAD_PREFIXES` (default 512) /32s
   from `10.1.0.0` and, for a rate, the sentinel `10.0.2.0/24`, which carries
   the probes exactly as in the single-move trial. A burst runs without the
   sentinel: the builtin applier tracks at most 4,096 VPN destinations and the
   data plane holds 4,096 ECMP groups, so 4,096 prefixes leave no room for it.
   The plugin modes get the scope `10.0.2.0/24` and `10.1.0.0/16`.
2. Once the node forwards every initial route, `topo/sample.py` and
   `rq1mapwatch watch` start on the `observer` CPUs, the receivers and the
   sender start, and the load starts two seconds later. Probes run from one
   second before the load until one second after it (`RATE` packets/s; use at
   least 10,000).
3. The load runs for `LOAD_SECONDS` (default 20). The sentinel moves once per
   second, so a 20 s cell has 20 moves.
4. `rq1mapwatch` waits for `expected.json` and records when the tables first
   matched it. The trial then records the final RPC state (`final.json`),
   requires `rq1mapwatch snapshot` and
   `vinbero --json headend-v4|v6 list --all-vrfs` (`cli-v4.json`,
   `cli-v6.json`) to equal the RPC listing read before and after them
   (`mapcompare.json`), and tears the topology down. Tables that keep moving
   are recorded as unstable, not as a difference. The analysis then
   invalidates the cell (`mapcompare_unstable`) only when the final state
   was reached (`final_ok`); an arm that never converged explains the moving
   tables and fails the cell on `final_ok`.

`RELAY_BATCH` and `RELAY_BATCH_WINDOW` set the relay's batching;
`MAPWATCH_INTERVAL` (default `1ms`) its sweep interval; `LOAD_LOG_UPDATES=0`
drops the per-update log lines; `CRITERIA_REF` is copied into `run.json`.
In the ladder the relay blocks instead of failing on a full queue.

```sh
sudo MODE=direct RATE=10000 LOAD_RATE=1000 WORK=/tmp/rq1-direct-1k \
  ./bench/rq1/topo/run_bgp.sh 1
```

`check.py ladder` derives each trial's `verdict.json` and its `results.csv`
row from the raw records alone:

- Per sentinel move: the latency from the start of the advertise call to the
  first probe on the new PE; `lost`, probes sent between this move and the
  next that reached no PE; `misdelivered`, those that reached the old PE before
  the first new arrival (reported, not judged); `old_after_first_new`, those
  that reached the old PE after it; and `other_endpoint`, deliveries to a PE
  that was neither (including the new PE before the first move). Deliveries to
  an unexpected PE are counted, not treated as invalid captures. The sentinel
  alternates between two SIDs, so an arrival names the PE, not the version:
  once a move has not taken effect within its own window (a probe sent and
  received before the next move reached the new PE), a later arrival may
  come from that late version, and the remaining moves of the cell are
  unmeasurable (`sentinel_unmeasurable`; no latency, not undetected). The cell
  fails through the undetected move, which counts as infinitely late in the
  pooled statistics. A move also counts only arrivals of probes sent after the
  probe that showed the previous move in effect, since earlier ones may still
  have taken the older path. A move first seen after the next move started did
  not take effect within its window: it counts as undetected, and its late
  latency is kept as `late_latency_us`.
- `drain_us`: the first `rq1mapwatch` sweep that matched every expected entry,
  minus the start of the last successful load update. `burst_us` uses the
  start of the first update instead. The resolution is the sweep interval or
  the sweep duration, whichever is larger (`drain_resolution_us`).
- `cpu_s` and `cpu_per_1k_s`: CPU seconds of the daemon and the relay from the
  load start until the drain sweep (or the end of the load window), and the
  same per 1,000 successful updates.
- `final_ok`: the RPC state equals the generator's final state, and a plugin
  is alive without pending declarations. Its dropped events, restarts,
  quarantined events and resync snapshots during the measurement are recorded
  beside it (`plugin_dropped`, `plugin_snapshots`): a plugin that falls behind
  drops events and recovers from a fresh snapshot, which shows in the drain.
- `quality_flags`: `generator_skipped_slots`, `matched_before_reference` (the
  tables matched before the update they should reflect, as with a burst of two
  rounds over the same prefixes) and the probe flags of the single-move trial.
  A flagged cell is invalid.

An arm that cannot keep up does not fail the trial; only instrument failures
(setup, a load generator that exits or whose call fails, inconsistent
captures, a listing mismatch, a daemon whose RPC stops answering) do. An arm
whose state is read but never reaches the initial routes within 120 s while
the generator runs (for example a plugin that runs out of memory and
restarts) ends the trial early with `initial_ok: false`,
`not-ready.json` (the readiness error, whether the daemon and relay were
alive, the plugin's statistics and any guest error in the daemon log) and a
failing cell. The per-trial daemon configuration raises the `headendv4` and
`ecmp_group` capacities above `LOAD_PREFIXES`: the builtin applier puts each
VPN prefix in its own ECMP group, and the default of 1,024 groups would refuse
the 1,025th prefix.

## Ladder suites and the pass rule

`suite.py` measures any selection of modes with `--modes` (default
`builtin,builtin-idle,cplane`). A block runs every cell once. `--design
balanced` (the default) uses all orders of up to three cells and a Williams
design from four on (every cell in every position equally often, and every
cell after every other equally often), so `--blocks` must be a multiple of the
design size; `--design shuffled` draws an independent seeded order per block.
The latency comparison uses the first mode as the reference.

`--load-rates 0,100,300,1000,3000,10000` makes the cells modes x rates, and
`--load-burst 4096` adds one burst cell per mode (`--burst-prefixes`,
`--burst-seconds`). A performance ladder needs `--thresholds`, a JSON pass
rule; `ladder-thresholds.example.json` shows the format with example values:

- `cell`: limits a valid rate cell must meet: a number is a maximum, a boolean
  must match. A metric that is missing fails, except the drain of a cell
  without load updates. `sentinel_latency_max_us` is required, since it is what
  fails a cell whose sentinel move never took effect, and must stay below the
  1 s move interval, the range in which a move's latency belongs to its own
  advertisement. `final_ok: true` is required in `cell` and `burst.cell`,
  since it is what fails a cell whose arm never converged. The limits may
  name `sentinel_latency_max_us`,
  `sentinel_lost`, `old_after_first_new`, `other_endpoint`, `drain_us`,
  `burst_us`, `final_ok` and `initial_ok`; `sentinel_misdelivered` and the CPU
  cost are reported only.
- `r_star`: R* is the highest rate R above 0 such that R and every lower rate
  above 0 each have at least `min_valid_blocks` valid blocks of which at least
  `min_pass_fraction` pass; the rate-0 cell (the sentinel alone) is reported
  but does not bound R*. A rate with fewer valid blocks cannot be decided; the
  result then says `limited_by: instrument`.
- `burst.cell` and `burst.min_passing`: the burst cell passes in at least that
  many valid blocks.

`analysis.py` validates every trial from its raw records and writes
`trials.csv`, `summary.json` and `report.md`. Per mode and rate it reports the
valid, invalid and passing blocks (with a Wilson interval), the unmet limits,
the sentinel latency median and p99 over every measurable move of every valid
block (nearest rank; with fewer than 100 moves only the maximum, marked
`n_below_min`; an undetected move counts as infinitely late) with the number of
unmeasurable moves beside them, the drain, burst
and CPU medians, and block-bootstrap 95% intervals from 10 blocks on.
`--criteria-ref` is copied into every `run.json`.

```sh
python3 bench/rq1/affinity.py suggest --daemon-cores 2 > /tmp/rq1-affinity.json
sudo python3 bench/rq1/suite.py --affinity /tmp/rq1-affinity.json \
  --modes direct,relay,builtin,cplane-native,cplane --design shuffled --blocks 20 --warmups 0 \
  --load-rates 0,100,300,1000,3000,10000 --thresholds bench/rq1/ladder-thresholds.example.json \
  --work /tmp/rq1-ladder1
```

`affinity.py` accepts an optional `observer` role and `suggest` assigns it;
the ladder requires it. The relay runs on the daemon's CPUs.

To compare daemon builds in the same blocks, add `--build NAME=PATH` for each
other `vinberod` (absolute path) and name the checkout's own build with
`--build-name` (default `current`). The modes in `--build-modes` (default all)
then run as one cell per build, `mode@build`, interleaved with the others in
every block; the remaining modes run on the checkout's build only. Each added
build is copied into the session and hashed like the other executables, and a
trial is validated against the build it was scheduled on. The summary reports
cells, R* and the burst per `mode@build`. Only `vinberod` differs between
builds; the WASM module and the instruments are the checkout's.

```sh
sudo python3 bench/rq1/suite.py --affinity /tmp/rq1-affinity.json \
  --modes builtin,cplane-native,cplane --build-name before --build after=/opt/vinberod-after/vinberod \
  --build-modes cplane-native,cplane --design shuffled --blocks 20 --warmups 0 \
  --load-rates 0,100,300,1000 --thresholds /path/to/thresholds.json --work /tmp/rq1-builds1
```

## Reading the daemon's headend tables

`make bench-rq1-build` also builds `out/bench/rq1mapwatch`, a read-only
observer of one running vinberod. It opens the maps through the daemon's own
file descriptors (`/proc/<pid>/fdinfo`, shared with `vinbero-ecmpdemo` in
`bench/rq1/daemonmap`), so several daemons on one kernel cannot be confused.
It needs root.

It reads `headend_v4_map` and `headend_v6_map` of every VRF; the MUP downlink
entries that a composition plugin builds from ST1 and ISD routes live there
too. The MUP uplink tables are not read. An entry that references an ECMP
group is reported with the group's member slots (`paths`, from
`ecmp_group_map` and `ecmp_path_map`) and its liveness bitmap
(`ecmp_live_map`). `forwarding` lists the distinct segment lists the data
plane can use for the entry, following its path selection: live members with
a nonzero weight, every member with a nonzero weight when none is live, and
the trigger's own segments when the group is missing or unusable, has no
weight, or a selected member slot is empty.

```sh
sudo out/bench/rq1mapwatch snapshot -pid "$daemon_pid"
sudo out/bench/rq1mapwatch watch -pid "$daemon_pid" -interval 1ms \
  -log "$work/maps.jsonl" -stop-file "$work/stop" \
  -expected "$work/expected.json" -result "$work/drain.json"
sudo out/bench/rq1mapwatch wait -pid "$daemon_pid" -expected "$work/expected.json" -timeout 30s
```

`snapshot` prints the entries once, with the fields `vinbero headend-v4 list`
shows plus the group members. `watch` appends one JSONL record per change
(`set` with the new entry, `del` with the key), framed by `start` and `stop`
records that carry the poll interval, sweep counts and the longest sweep.
Every change record carries the bounds of the sweep that first saw it, as
CLOCK_REALTIME (`*_unix_ns`, comparable with the other instruments) and
CLOCK_MONOTONIC (`*_mono_ns`) nanoseconds. The tables are read element by
element, with `BPF_MAP_LOOKUP_BATCH` where the kernel offers it for the map
type (LPM tries from Linux 5.13) and `GetNextKey` + `Lookup` otherwise, so a
sweep is not an atomic snapshot; `read_method` records which was used. The
interval is the time between sweep starts. A sweep longer than the interval
delays the next one, counted as an overrun, and missed sweeps are not caught
up. The resolution of every reported time is therefore the larger of the
interval and the sweep duration.

The expected set is a JSON file that may appear while `watch` runs:

```json
{"match": "subset", "reference_unix_ns": 1765000000000000000,
 "entries": [{"table": "headend_v4", "vrf": 0, "prefix": "10.1.0.0/32",
              "segments": ["fd00:b::100"]}]}
```

`entries` is required, so a file without it cannot match by accident; other
fields are ignored. Write the file with a rename; one that does not parse is
retried for a second before the run fails. An entry matches when its
`forwarding` is exactly that one segment list; the other fields of the entry
are not compared. `subset` ignores keys that are not listed; `exact` also
requires them to be absent. Once every entry matches, the result names the
first sweep from which the tables have matched without interruption, even when
the file arrived later than that. A change to a field other than the
forwarding is logged but does not move that sweep. `drain_ns` is that sweep's end minus
`reference_unix_ns`, an upper bound; `drain_lower_ns` uses the start of the
previous sweep instead. A set that has not matched within `-match-timeout`
(`-timeout` for `wait`) of being loaded is reported with `matched: false`, the
number of mismatched keys and a sample of them. `wait` exits 3 in that case.

The observer stops with an error when the daemon exits (watched through a
pidfd, so a reused PID is not mistaken for the daemon), because the handles it
holds would keep showing the last state of maps nobody writes any more.
With `-follow PIDFILE`, `watch` goes on instead: it logs an `exit` record,
closes the old handles, and polls `PIDFILE` for a different PID whose maps
open. It then logs a `reopen` record with the new and the previous PID, the
gap (`gap_ns`, monotonic) and the number of attempts, and sweeps the new
daemon's maps with the state it already had. The first sweep after a restart
therefore reports, as `set` and `del`, every entry that differs from the last
sweep before it. The driver writes the new daemon's PID to the file after
starting it. No sweep runs during the gap, so a change that is undone within
the gap is not seen. Without a successor within `-follow-timeout` (default
1 minute) the run fails. The
handles bypass the daemon's owner bookkeeping; `rq1mapwatch` never writes.

## Process CPU and memory sampler

`bench/rq1/topo/sample.py` records the cumulative user and system CPU seconds
of all threads (`/proc/<pid>/stat`), the thread count and `VmRSS` / `VmHWM`
(`/proc/<pid>/status`) of named processes:

```sh
sudo python3 bench/rq1/topo/sample.py --hz 10 --out "$work/samples.jsonl" \
  --stop-file "$work/stop" daemon="$daemon_pid" relay="$relay_pid"
```

Each tick writes one line per process with wall and monotonic nanoseconds. A
late tick is skipped rather than bunched. A process that exits, or whose PID
starts to name another process (detected by its start time), gets one
`exited` line and is not sampled again. CPU time comes in clock ticks
(usually 10 ms). `sample.cpu_between()` interpolates the CPU seconds used in a
wall-clock interval that lies inside the sampled period, so the error is about
one tick per endpoint.
