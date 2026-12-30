# Fail over an IPv4 service chain

Send traffic for `192.0.2.0/24` through a primary service function and keep a backup ready.
The host switches paths as probe results change, even between plugin calls.
The native `service-chain` implementation and the WASM module share one [controller](../../go/cplane/servicechain/controller.go).
Keep this example while the native and WASM parity tests build it.

## Configure the two paths

Edit [config.json](config.json) for the local SRv6 network.
Use the node's outer IPv6 source and list each chain's SIDs in visit order.
The example sends both chains to the same final service SID via different first hops.

```json
{
  "prefix": "192.0.2.0/24",
  "source": "2001:db8:1::1",
  "primary": {"segments": ["2001:db8:2::1", "2001:db8:4::d4"], "probe": "2001:db8:4::1"},
  "backup": {"segments": ["2001:db8:3::1", "2001:db8:4::d4"], "probe": "2001:db8:4::1"}
}
```

Set `prober.enable` to `true`, start `vinberod` with `--bgp-enabled` and configure a [probe source](../../../docs/design/en/configuration.md#prober) on a local interface.
The echo request visits the first hop and ends at `2001:db8:4::1`.
An echo reply confirms reachability through that hop.
The terminal service SID itself does not receive the probe.

## Register and check the result

Run these commands from the repository root.
Match the two grants to the prefix and probe address in the configuration.

```sh
make cplane-service-chain
vinbero plugin cplane register --name service-chain \
  --wasm out/cplane-service-chain.wasm --capability headend \
  --headend-prefix 192.0.2.0/24 --probe-dst 2001:db8:4::1/128 \
  --config sdk/examples/cplane-service-chain/config.json
vinbero prober status
```

To run the linked implementation with native plugins enabled, omit `--wasm out/cplane-service-chain.wasm`.
Register without an input policy.
Expect two paths in the probe status.
Once the primary is down, the host uses the backup until the primary recovers.
This example sets `FailClosed`, so the host drops packets while both paths are down.
With probing disabled the host considers both paths up and keeps using the primary.

## Clean up

```sh
vinbero plugin cplane unregister --name service-chain
```
