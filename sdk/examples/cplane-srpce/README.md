# Shortest paths from BGP-LS

Use `srpce` to see which links a BGP-LS peer reports and how much it costs to reach each router from a chosen root.
The plugin logs the directed links and the shortest-path tree.
A hex root ID needs no write capability.
With JSON intents and an SR Policy grant, the same controller computes transport segments for colored VPN routes.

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

## Steer color 100 around group 3

Reserve color 100 across all VRFs on this node.
The [intent file](intents.json) asks for the lowest TE cost to `2001:db8::7` after excluding links with bit 3 set in the administrative group.
Use the same peer and input policy as above.
If the read-only example is running, unregister it first with `vinbero plugin cplane unregister --name srpce`.

```json
{
  "root": "0a000001",
  "intents": [
    {"color": 100, "endpoint": "2001:db8::7", "metric": "te", "exclude": ["3"], "preference": 90}
  ]
}
```

```sh
make cplane-srpce
vinbero plugin cplane register --name srpce --family ls --tick-ms 1000 \
  --input-policy sdk/examples/cplane-srpce/policy.json \
  --config sdk/examples/cplane-srpce/intents.json --wasm out/cplane-srpce-policies.wasm \
  --capability sr_policy --sr-policy-color 100 --sr-policy-endpoint 2001:db8::7/128
vinbero sr-policy list
```

The host checks WASM imports before reading the configuration, so the build produces separate modules for reading and writing.
For native execution, omit the `--wasm` option and its argument.
Each color and endpoint pair must be unique and within the registration's grants.
Use a nonzero color and preference, a global IPv6 unicast endpoint and either `igp` or `te`.
Links missing the chosen metric are ineligible.
The optional `exclude` array lists bit numbers as strings from `"0"` (least significant) through `"31"`.

The longest matching IPv6 Prefix NLRI identifies the destination node.
Use a complete default topology with a unique root, a single origin for that prefix and consistent advertisements across peers.
The controller uses algorithm 0 End SIDs from SRv6 SID NLRIs.
At each waypoint it selects the farthest node with a SID whose unique IGP shortest path follows exactly the chosen links.
If even the next hop cannot be forced by a node SID, for example because of parallel links, it uses the chosen link's algorithm 0 End.X SID.
The controller skips SIDs shared by multiple nodes or links and End.X SIDs marked as adjacency sets.
To compute a second path, add `"weights": [3, 1]` to the intent.
The first weight applies to the selected metric and the second to the other metric (IGP or TE), with the same exclusions.
If both produce the same list or only one path is available, the controller sends one list.

The controller runs Dijkstra at most once per requested metric and at most once per waypoint, independently of the number of VPN routes.
It reuses the first tree if the intent leaves every reachable IGP cost unchanged.

Check the candidate with preference 90 in `vinbero sr-policy list`.
If it wins, matching VPN routes use its transport segments before the service SID.
The plugin logs changes in availability and omits any path missing a node or required SID or exceeding nine transport segments.
With no active candidate, traffic goes straight to the service SID.
Replay ends with a full declaration, even for an empty set.
Live changes are batched until the next tick, which also retries refused or waiting declarations.

In `BenchmarkSRPCETick`, a dirty tick averaged 22 ms natively and 285 ms in WASM over five iterations with `-race` and `GOMAXPROCS=2` on an Intel Core i9-12900K.
Both fit the default 2 s call limit for this case.
The graph had 1,000 nodes, 4,000 directed links and 50 intents with one segment each.
All intents shared one IGP tree because their exclusions matched no links.
The metric change left the candidates unchanged.
The timings exclude compilation, replay and event delivery.
More waypoints require more shortest-path runs.

## Clean up

```sh
vinbero plugin cplane unregister --name srpce
```
