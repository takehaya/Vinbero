# Build a Go WASM plugin to observe EVPN routes

<nav class="lab-nav" aria-label="Plugin tutorials">

[Choose](plugin_walk.md) [Try it](plugin_start.md) [C / XDP](plugin_xdp_lab.md) **Go / WASM** [Combine](plugin_pair.md) [Diagnose](plugin_debug.md) [Status](plugin_status.md)

</nav>

Start logging routes learned from Osaka without restarting the Tokyo router.
Select “Replaced” to compare the same host’s MAC address in the forwarding database and in the new log message.

<div data-lab="observer">
Tokyo keeps Osaka’s <code>aa:bb:cc:00:00:20</code> in its forwarding database.
Register the plugin to see that MAC in the log.
Replace it to add <code>lab-v2</code> to each message.
Unregister it to stop new messages from this plugin.
</div>

The [BGP observer](../../../sdk/examples/cplane-bgp-observer/README.md) only reads routes, so it needs no write permissions or XDP plugin.
To change routing, see the Go code and grants for [advertising an address while a link is up](../../../sdk/examples/cplane-anycast/README.md) or [setting up primary and backup paths](../../../sdk/examples/cplane-service-chain/README.md).

## Test the code without starting BGP

[Build the observer](../../../Makefile) and replay one route locally.
You can run this check without Docker or a BGP peer.
Use Go 1.26.0 or later with cgo and a C compiler for `-race`.
Run the commands from the repository root.

```sh
make cplane-bgp-observer
VINBERO_CPLANE_PARITY=1 go test -race -timeout 35m -count=1 -v \
  -run '^TestBGPObserverBackendReplay$' ./pkg/cplane
```

Look for `PASS` on both `TestBGPObserverBackendReplay/native` and `TestBGPObserverBackendReplay/wasm`.
The test captures the log internally, so the message itself does not appear in your terminal.

<details>
<summary>Which route the test replays and what it checks</summary>

The [test](../../../pkg/cplane/observer_backend_test.go) feeds a single MUP IPv4 route to both the native and WASM implementations.
It checks that each logs one message containing `BGP family=` and leaves the IPv4 headend table empty.

</details>

## Find Osaka's MAC address in Tokyo

To see a live EVPN route in the log, use the [Tokyo and Osaka lab](../../../examples/interop-clab/scenarios/evpn-2site/README.md).
Use a dedicated Linux machine with Docker, containerlab and sudo access.
Make sure you have run `make cplane-bgp-observer` there.
Stay in the same shell at the repository root for the remaining steps.

First check Tokyo's forwarding database (FDB) before registering the plugin.

```sh
make -C examples/interop-clab build-vinbero SCENARIO=evpn-2site
make -C examples/interop-clab deploy SCENARIO=evpn-2site
pe=clab-evpn-2site-pe-tokyo
docker exec "$pe" vinbero fdb list
docker exec "$pe" vinbero plugin cplane stats
```

[Tokyo's configuration](../../../examples/interop-clab/scenarios/evpn-2site/pe-tokyo/vinbero.yml) enables `evpn` on the BGP session with `2001:db8:ff::2`.
[Osaka's startup script](../../../examples/interop-clab/scenarios/evpn-2site/pe-osaka/start.sh) advertises the MAC address `aa:bb:cc:00:00:20`.
Repeat `fdb list` until this address appears in Tokyo's FDB.
[Starting both ends together can take about 100 seconds to converge](../../../examples/interop-clab/scenarios/evpn-2site/test.sh).
If the address is still missing after about 150 seconds, inspect Tokyo's logs with `docker exec "$pe" tail -n 50 /var/log/vinberod.log`.

Tokyo's built-in EVPN handler installed this entry.

## Register the WASM module and read the received routes

Check that `stats` has no entry for `lab-evpn`.
Reusing an existing name replaces that plugin.

The build uses `GOOS=wasip1 GOARCH=wasm` and `-buildmode=c-shared` to produce the module.
Copy it into the Tokyo container so the CLI can read the file passed to `--wasm`.

```sh
docker cp out/cplane-bgp-observer.wasm "$pe":/observer.wasm
docker exec "$pe" vinbero plugin cplane register --name lab-evpn \
  --wasm /observer.wasm --family evpn
docker exec "$pe" vinbero plugin cplane stats --name lab-evpn
docker exec "$pe" grep -F 'BGP family=25/70' /var/log/vinberod.log
```

Look for **`[mac:aa:bb:cc:00:00:20]`** in the log and compare it with the FDB.
You can see it before Osaka sends another advertisement because `vinberod` [replays received routes to the plugin](../../../pkg/bgp/demux/demux.go) after registration.
Replay runs asynchronously.
If the log is still empty, wait a moment and repeat `grep`.

`--family evpn` selects which routes the plugin receives.
The BGP peer configuration stays unchanged.
The plugin receives no routes originated by Tokyo itself.

- The **source** `peer=2001:db8:ff::2` identifies Osaka.
  In `family=25/70`, 25 and 70 are the AFI and SAFI for EVPN.
- To check the **destination**, look for `nlri=` on a line with `withdraw=false`.
  A type 2 route contains the host’s MAC address.
- To check **plugin status**, look for `running` under `STATE`, `wasm` under `BACKEND` and `-` under `CAPABILITIES` in `stats`.
  The module is running without write permissions.
- The `QUARANTINED` count rises when the plugin **quarantines** a route it cannot decode.

The host [limits WASM log output](../../../pkg/cplane/wasm/host.go).
Counting lines will not give you a reliable total of received routes.

## Label your own log messages

In [main.go](../../../sdk/examples/cplane-bgp-observer/main.go), replace the line that calls `bgpobserver.New` with the following three lines.
The function adds `lab-v2` to each message before calling `guest.Log`.

```go
next, err := bgpobserver.New(guest.InputFeatures(), func(level cplane.LogLevel, message string) {
    guest.Log(level, "lab-v2 "+message)
})
```

Rebuild and register under the same name.
Keep `--wasm` when registering again.
If you omit it, the CLI selects the native backend.

```sh
make cplane-bgp-observer
docker cp out/cplane-bgp-observer.wasm "$pe":/observer.wasm
docker exec "$pe" vinbero plugin cplane register --name lab-evpn \
  --wasm /observer.wasm --family evpn
docker exec "$pe" grep -F 'lab-v2 BGP family=25/70' /var/log/vinberod.log
```

When `lab-v2 BGP family=25/70` and the same MAC appear on one line, the running daemon has called your modified code.
If the line is missing, wait a moment and repeat `grep`.

<details>
<summary>How the Go code receives a route</summary>

In `main.go`, `init` registers callbacks and `main` is empty.
`Configure` checks `FeatureBGPPath` to ensure the host can supply full BGP paths.
This example ignores the configuration payload, so you can omit `--config`.

`Events` calls [Controller.Update](../../../sdk/go/cplane/bgpobserver/controller.go), which decodes routes into GoBGP types and passes each message to your function.
When a withdrawal carries only a path identifier, the controller logs `route_key=` in place of the destination information.

</details>

## Unregister the plugin and restore the example

```sh
docker exec "$pe" vinbero plugin cplane unregister --name lab-evpn
docker exec "$pe" vinbero plugin cplane list
docker exec "$pe" vinbero fdb list
```

Check that `lab-evpn` has disappeared from the list and Osaka's MAC address remains in the FDB. Then tear down the lab.

```sh
make -C examples/interop-clab destroy SCENARIO=evpn-2site
```

Restore the original line in `main.go` to `next, err := bgpobserver.New(guest.InputFeatures(), guest.Log)` and run `make cplane-bgp-observer` to rebuild the original WASM module.

To retain routes between updates, see the [Go SDK](../../../sdk/go/cplane/README.md).
For per-packet decisions, [combine the control plane with XDP](plugin_pair.md) and change which sources the router accepts.
