# Shortest paths from BGP-LS

Use `srpce` to see which links a BGP-LS peer reports and how much it costs to reach each router from a chosen root.
The plugin logs the directed links and the shortest-path tree.
It needs no write capabilities and installs no SR Policy.

## Start the example

Suppose a BGP-LS speaker at `192.0.2.1` exports one OSPF area and the root has router ID `10.0.0.1`.
With BGP already running, add this new peer and load the WASM module from the repository root.

```sh
vinbero bgp peer add --neighbor 192.0.2.1 --peer-asn 65001 --families ls
make cplane-srpce
vinbero plugin cplane register --name srpce --family ls --tick-ms 1000 \
  --input-policy sdk/examples/cplane-srpce/policy.json \
  --config sdk/examples/cplane-srpce/root.txt --wasm out/cplane-srpce.wasm
```

For an existing peer, add `ls` to its family list and retain the other families.
Changing that list can restart the session.
To run the same controller natively, omit `--wasm out/cplane-srpce.wasm` on a daemon that permits native plugins.
Both builds require a host with `FeatureLS`.

[policy.json](policy.json) grants the `area` context only the LS routes from this peer.
For 1,000 nodes and about 8,000 paths, set `max_paths` to at least 16,384 to leave room for growth.
Count every peer and ADD-PATH path separately.
[root.txt](root.txt) contains the root's IGP Router-ID octets in hex, including the pseudonode ID when present.
For example, `10.0.0.1` becomes `0a000001`.

## Read the tree

Suppose the root has links to routers 2 and 3 with metrics 2 and 9, and router 2 has a link to router 3 with metric 3.
The daemon logs the following tree and link metrics.

```text
srpce nodes=3 links=3 root=0a000001 0a000001=0 via=0a000001 0a000002=2 via=0a000001 0a000003=5 via=0a000002 0a000001->0a000002=2 0a000001->0a000003=9 0a000002->0a000003=3
```

Follow `via` backwards from router 3 to recover the path through router 2.
If the peer withdraws the link from 2 to 3, the next tick shows cost 9 via the root.
The plugin rebuilds once at the end of a BGP replay and once per tick with changes.
Without `--tick-ms`, live changes appear only at the next replay.

The [shared controller](../../go/cplane/srpce/controller.go) runs Dijkstra on the default topology.
It uses directed Link paths with an IGP metric and matching Node advertisements at both ends.
It distinguishes nodes by protocol, routing domain and complete node descriptor.
Use one area with unique router IDs so the log identifies each node unambiguously.
A missing or ambiguous root stops that calculation.
Prefix and SID advertisements count toward the input limit but add no edges.
The daemon can suppress log lines above its rate limit.
