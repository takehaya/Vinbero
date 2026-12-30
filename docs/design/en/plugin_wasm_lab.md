# Build a Go WASM plugin to observe EVPN routes

<nav class="lab-nav" aria-label="Plugin tutorials">

[Choose](plugin_walk.md) [Try it](plugin_start.md) [C / XDP](plugin_xdp_lab.md) **Go / WASM** [Combine](plugin_pair.md) [Diagnose](plugin_debug.md) [Status](plugin_status.md)

</nav>

Read a MAC address advertised by the Osaka router from the Tokyo router.
Register the [BGP observer example](../../../sdk/examples/cplane-bgp-observer/README.md) with Tokyo’s `vinberod`, then change the Go code to add a label to each log message.
The observer only reads routes. It needs no write permissions or additional XDP plugin.

## Test the code without starting BGP

Use Go 1.26.0 with cgo enabled and a C compiler for `-race`. Run these commands from the repository root.

```sh
make cplane-bgp-observer
VINBERO_CPLANE_PARITY=1 go test -race -timeout 35m -count=1 -v \
  -run '^TestBGPObserverBackendReplay$' ./pkg/cplane
```

The [Makefile](../../../Makefile) uses `GOOS=wasip1 GOARCH=wasm` and `-buildmode=c-shared` to produce `out/cplane-bgp-observer.wasm`.
The [test](../../../pkg/cplane/observer_backend_test.go) feeds a single MUP IPv4 route to both the native and WASM implementations.
It checks that each logs one message containing `BGP family=` and leaves the IPv4 headend table empty.
This step needs neither Docker nor a live BGP peer.

## Find Osaka’s MAC address in Tokyo

Start the [two-site EVPN lab](../../../examples/interop-clab/scenarios/evpn-2site/README.md) on a dedicated Linux machine with Docker, containerlab and sudo access.
Keep using the same shell at the repository root for the rest of the lab.

```sh
make -C examples/interop-clab build-vinbero SCENARIO=evpn-2site
make -C examples/interop-clab deploy SCENARIO=evpn-2site
pe=clab-evpn-2site-pe-tokyo
docker exec "$pe" vinbero fdb list
docker exec "$pe" vinbero plugin cplane stats
```

[Tokyo’s configuration](../../../examples/interop-clab/scenarios/evpn-2site/pe-tokyo/vinbero.yml) enables `evpn` on the BGP session with `2001:db8:ff::2`.
[Osaka’s startup script](../../../examples/interop-clab/scenarios/evpn-2site/pe-osaka/start.sh) advertises the MAC address `aa:bb:cc:00:00:20`.
Repeat `fdb list` until this address appears in Tokyo’s forwarding database (FDB).
[Starting both ends together can take about 100 seconds to converge](../../../examples/interop-clab/scenarios/evpn-2site/test.sh).
If the address is still missing after about 150 seconds, inspect Tokyo’s logs with `docker exec "$pe" tail -n 50 /var/log/vinberod.log`.
Vinbero’s built-in EVPN handler has already installed the entry.

## Register the WASM module and read the received routes

Check that `stats` has no entry for `lab-evpn`. Reusing an existing name replaces that plugin.
The CLI reads the file passed to `--wasm`, so copy it into the Tokyo container first.

```sh
docker cp out/cplane-bgp-observer.wasm "$pe":/observer.wasm
docker exec "$pe" vinbero plugin cplane register --name lab-evpn \
  --wasm /observer.wasm --family evpn
docker exec "$pe" vinbero plugin cplane stats --name lab-evpn
docker exec "$pe" grep -F 'BGP family=25/70' /var/log/vinberod.log
```

`--family evpn` selects which routes the plugin receives. The BGP peer configuration stays unchanged.
After registration, `vinberod` [replays routes from the routing table](../../../pkg/bgp/demux/demux.go), excluding routes it originated locally.
Replay runs asynchronously. If the log is still empty, wait a moment and repeat `grep`.

| Where to look | What to check |
|---|---|
| `STATE`, `BACKEND` and `CAPABILITIES` in `stats` | Look for `running`, `wasm` and `-` in those fields. The code you built is running without write permissions. |
| `family=25/70` and `peer=` in the log | 25 and 70 are the AFI and SAFI for EVPN. Look for Osaka’s address. |
| `nlri=` on a line with `withdraw=false` | This field describes the destination. Look for the MAC address from the FDB in a type 2 route. |
| `QUARANTINED` in `stats` | This count rises when the plugin quarantines a route it cannot decode. |

The host [limits WASM log output](../../../pkg/cplane/wasm/host.go). Counting lines will not give you a reliable total of received routes.

## Label your own log messages

In [main.go](../../../sdk/examples/cplane-bgp-observer/main.go), `init` registers callbacks and `main` is empty.
`Configure` checks `FeatureBGPPath` to ensure the host can supply full BGP paths. This example ignores the configuration payload, so you can omit `--config`.
`Events` calls [Controller.Update](../../../sdk/go/cplane/bgpobserver/controller.go), which decodes routes into GoBGP types.
When a withdrawal carries only a path identifier, the controller logs `route_key=` in place of the destination information.

In `main.go`, replace the single line starting with `next, err := bgpobserver.New(...)` with the following three lines.
The function you pass to the controller adds `lab-v2` to the start of each message.

```go
next, err := bgpobserver.New(guest.InputFeatures(), func(level cplane.LogLevel, message string) {
    guest.Log(level, "lab-v2 "+message)
})
```

```sh
make cplane-bgp-observer
docker cp out/cplane-bgp-observer.wasm "$pe":/observer.wasm
docker exec "$pe" vinbero plugin cplane register --name lab-evpn \
  --wasm /observer.wasm --family evpn
docker exec "$pe" grep -F 'lab-v2 BGP family=25/70' /var/log/vinberod.log
```

When the replayed routes carry the `lab-v2` label, the running daemon has called your modified code.
Keep `--wasm` when registering again. If you omit it, the CLI selects the native backend.

## Unregister the plugin and restore the example

```sh
docker exec "$pe" vinbero plugin cplane unregister --name lab-evpn
docker exec "$pe" vinbero plugin cplane list
docker exec "$pe" vinbero fdb list
```

Check that `lab-evpn` has disappeared from the list and Osaka’s MAC address remains in the FDB. Then tear down the lab.

```sh
make -C examples/interop-clab destroy SCENARIO=evpn-2site
```

Restore the original line in `main.go` to `next, err := bgpobserver.New(guest.InputFeatures(), guest.Log)` and run `make cplane-bgp-observer` to rebuild the original WASM module.

To retain routes between updates, see the [Go SDK](../../../sdk/go/cplane/README.md). For decisions that depend on individual packets, see [how to combine a control plane plugin with XDP](plugin_walk.md).
