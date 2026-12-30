# Announce a service address while its link is up

The anycast controller advertises one IPv6 `/128` while the service interface reports `up`.
When the interface goes down, disappears or changes name, the controller submits an empty advertisement set.
Use an interface whose operational state follows the service.
A process failure that leaves the link up will leave the route advertised.

Run these commands from the repository root with BGP enabled on `vinberod`.
Replace `svc0`, the next hop and the service address with values for the local node.
The next hop must be reachable from the other routers, and the service address must lie outside every registered locator.

```sh
make cplane-anycast
printf '%s\n' 2001:db8::1 > out/anycast-next-hop
vinbero plugin cplane register --name edge-service \
  --wasm out/cplane-anycast.wasm --config out/anycast-next-hop \
  --capability advertise --advertise-prefix 2001:db8:10::1/128 \
  --observe link:svc0 --tick-ms 1000
vinbero plugin cplane stats --name edge-service
```

Check the grants in the scope table and the advertised route count in the statistics.
Expect one route when `ip -br link show svc0` reports an operational state of `UP`.
A dummy interface can show `UNKNOWN` even after `ip link set svc0 up`.
In that state, the controller logs the link state and advertises no route.
When the link goes down, expect zero routes after withdrawal succeeds.
To run the same controller natively, replace `--wasm out/cplane-anycast.wasm` with `--native anycast`.

For a service that installs a kernel route when ready, replace `link:svc0` with `route:global:192.0.2.1/32`.
Choose a health route independent of the address being advertised.
The controller waits for the end of the topic replay before acting on a missing key.
The periodic tick retries a refused declaration.

The [controller](../../go/cplane/anycast/controller.go) is shared by both backends.
Keep this directory while the WASM build and parity tests use it.

## Clean up

```sh
vinbero plugin cplane unregister --name edge-service
```
