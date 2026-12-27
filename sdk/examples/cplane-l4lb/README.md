# Balance an IPv4 service across BGP backends

Run this from the repository root with a configured, running vinberod and the CLI on PATH.

```sh
make l4lb
```

This builds and registers [the XDP program](../plugin-l4lb/README.md) in headend_v4 slot 16
and its WASM controller, then directs 198.51.100.1/32 to the slot. Use an unused slot and trigger.
The native controller uses the same code. With native execution enabled, replace the controller with
`vinbero plugin cplane register --name l4lb --family ipv6_unicast --tick-ms 1000 --capability map --headend-v4-slot 16 --map headend_v4:16/maglev`.

Advertise one IPv6 /128 per backend in 2001:db8:7::/120 from trusted BGP peers.
The last byte of the IPv6 address becomes the last byte of 02:00:00:00:00:xx.
The service address stays IPv4. The backend for 2001:db8:7::7 must have MAC 02:00:00:00:00:07 on the ingress link
and accept the service IP locally without answering ARP for it. Use a dedicated interface
for this example. The XDP program sends the frame back out that interface with XDP_TX.
The backend replies directly to the client. The controller builds a 257-bucket Maglev
table from the distinct addresses at replay end and on ticks after changes.
A withdrawal removes the backend once its last path disappears. With no backends the program drops packets.

By default each backend gets an equal turn.
To adjust weights on ticks, register again with one extra grant.

```sh
vinbero plugin cplane register --name l4lb --wasm out/cplane-l4lb.wasm --family ipv6_unicast --tick-ms 1000 --capability map --headend-v4-slot 16 --map headend_v4:16/maglev --observe map:headend_v4:16/maglev
```

On ticks without route changes the controller reads packet counts by bucket.
A backend above the mean increase gets half as many turns in the next table.
Rewriting a bucket can reset its counter, so the deltas are approximate.
For native execution omit `--wasm out/cplane-l4lb.wasm`.

To remove the example, run the following commands.

```sh
vinbero headend-v4 delete --trigger-prefix 198.51.100.1/32
vinbero plugin cplane unregister --name l4lb
vinbero plugin unregister --type headend_v4 --index 16
```

Keep this directory while building the example or running the native and WASM parity test.
