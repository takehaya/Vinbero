# Balance an IPv4 service across BGP backends

Run this from the repository root with a configured, running vinberod and the CLI on PATH.

```sh
make l4lb
```

This builds and registers [the XDP program](../plugin-l4lb/README.md) in headend_v4 slot 16
and its WASM controller, then directs 198.51.100.1/32 to the slot. Use an unused slot and trigger.
The native controller uses the same code. With native execution enabled, replace the controller with
`vinbero plugin cplane register --name l4lb --family ipv4_unicast --tick-ms 1000 --capability map --headend-v4-slot 16 --map headend_v4:16/maglev`.

Advertise one IPv4 /32 per backend in 192.0.2.0/24 from trusted BGP peers.
The backend for 192.0.2.7 must have MAC 02:00:c0:00:02:07 on the ingress link
and accept the service IP locally without answering ARP for it. Use a dedicated interface
for this example. The XDP program sends the frame back out that interface with XDP_TX.
The backend replies directly to the client. The controller builds a 257-bucket Maglev
table from the distinct addresses at replay end and on ticks after changes.
A withdrawal removes the backend once its last path disappears. With no backends the program drops packets.

```sh
vinbero headend-v4 delete --trigger-prefix 198.51.100.1/32
vinbero plugin cplane unregister --name l4lb
vinbero plugin unregister --type headend_v4 --index 16
```

Keep this directory while building the example or running the native and WASM parity test.
