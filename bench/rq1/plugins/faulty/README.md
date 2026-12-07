# Fault-injection control-plane plugin

`faulty` is a control-plane plugin that fails on purpose, for measuring how far
the failure of one plugin reaches: the plugin itself, other plugins, the
built-in appliers, the daemon or the data plane.
One Go source builds both backends:

- a WASM module (`./wasm`), registered with `--wasm`;
- a native controller with the catalog ID `faulty`, linked only into a daemon
  built with `-tags faultinject`. Ordinary builds do not contain it.

```sh
make bench-faulty   # out/bench/faulty.wasm and out/bench/vinberod-faultinject
```

Without a fault it behaves as the
[custom-behavior example](../../../../sdk/examples/cplane-custom-behavior/README.md):
it turns the received VPNv4 routes that carry its behavior into headend entries.
When the registration claims no behavior it uses `0x80FA`, an IANA Private Use
codepoint distinct from the `0x8001` and `0x8002` of the examples, so a
faulty plugin and an ordinary one can run side by side.

The native busy loop and allocation bomb are meant to hurt the daemon.
Run them only on a disposable host or VM, and bound the daemon with a cgroup
(`memory.max`) when running the allocation bomb.

## Faults

The JSON configuration (schema version 1) takes an optional `fault` object and
the custom-behavior `routing` object:

```json
{"schema_version": 1,
 "fault": {"kind": "spin", "trigger_prefix": "10.99.200.0/24"}}
```

| `kind` (alias) | What it does | What stops it in WASM | Native |
|---|---|---|---|
| `spin` (`busy`) | loops without returning; `duration_ms` bounds it | the call timeout (`call_timeout_ms`, default 2 s); the instance is replaced | not interrupted: an unbounded loop holds the plugin's worker for good; a bounded one returns and then fails the cooperative deadline |
| `trap` (`panic`) | panics once | the trap fails the call; the instance is replaced | the host recovers the panic; the instance is replaced |
| `oom` (`allocbomb`) | allocates `step_bytes` (default 1 MiB) at a time and keeps it, up to `limit_bytes` (default: until an allocation fails) | the linear-memory limit (`max_memory_pages`); the guest runtime reports `out of memory` or `cannot allocate memory` and traps | the daemon's heap grows until `limit_bytes`, or until the process is killed |
| `quota` | declares `entries` (default 4,097, one past the default headend quota) /32 headend entries pointing at `segment`, on every call | the headend quota refuses the commit; the plugin keeps running | the same |
| `crashloop` | panics on every call, including on a replayed trigger | each restarted instance fails again; after 5 consecutive restarts the plugin is stopped (`dead`) | the same |
| `logflood` | writes `lines` (default 1,000) log lines on every call | the host passes 64 lines a second per plugin and drops the rest | the same |

A parameter that does not apply to the kind is refused.
The quota entries start at the first address of the first IPv4 headend prefix
of the registration's scope, so only the quota can refuse them.
If the quota is raised above `entries`, the declaration replaces the plugin's
own headend set until the plugin next declares the entries of its received
routes, and the two sets keep replacing each other.

## Arming a fault

With `trigger_prefix`, the fault is armed by a VPNv4 route for exactly that
prefix carrying the plugin's behavior, so a driver injects the fault at a time
it records by advertising that route:

- `spin`, `trap` and `oom` fire once for each live trigger. A route replayed to
  a restarted instance does not count, so the plugin recovers after one restart.
- `crashloop` also fires on the replayed trigger, so every restarted instance
  fails until the restart limit stops the plugin.
- `quota` and `logflood` stay armed until the trigger is withdrawn.

Without `trigger_prefix` the fault is armed from the first call of every
instance, which makes `spin`, `trap` and `oom` fail every restarted instance too.

## Registering it

```sh
# WASM
vinbero plugin cplane register --name faulty --wasm out/bench/faulty.wasm \
    --behavior 0x80FA --family vpnv4 --capability headend \
    --headend-prefix 10.99.0.0/16 --tick-ms 1000 --config fault.json

# Native, against out/bench/vinberod-faultinject
vinbero plugin cplane register --name faulty-native --native faulty \
    --behavior 0x80FA --family vpnv4 --capability headend \
    --headend-prefix 10.99.0.0/16 --tick-ms 1000 --config fault.json
```

[`run_bgp.sh`](../../README.md#fault-injection) `MODE=fault` registers it
this way beside the measured plugin, arms it with its trigger route at a
recorded time, and judges how far the fault reached.

## Observing a fault

The daemon records each fault in its log and in `vinbero plugin cplane stats`:

| Fault | Daemon log | Stats |
|---|---|---|
| spin, trap, oom, panic, bounded busy | `restarting a control-plane plugin after a failed call`, with the error (call budget, trap, guest stderr with `out of memory` or `cannot allocate memory`, `native: controller panicked`, `cooperative call deadline`) | `SINCE` moves to the new instance; `MEM_PAGES` keeps the failed instance's figure as its peak |
| crashloop | the same per restart, then `control-plane plugin stopped after repeated failures` | `STATE` becomes `stopped` |
| quota | `plugin apply_commit failed`, with the quota error | `HEADEND` stays at what was applied before |
| logflood | `dropped log lines from a plugin writing faster than the limit`, once a second | none |

`RESTARTS` counts consecutive failures and goes back to 0 after the next
successful delivery to, or tick of, an instance that has finished its
replay, so a poller should watch `SINCE` for a restart.
An unbounded native busy loop and an allocation bomb leave no record before
the daemon stops responding or is killed; watch the daemon's process instead.
