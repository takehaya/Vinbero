# ECMP path groups and fast reroute

## Overview

This document describes the data plane design of ECMP path groups, which spread a headend's traffic over several paths. An entry in a headend map can hold only one segment list. When several PEs advertise the same VPN prefix, the entry points to an ECMP path group, and traffic is spread over a weighted set of up to 8 paths. The design also lets a userspace prober reflect the liveness of each path with a single one-word write.

This document covers the data plane (the eBPF maps, the selection logic in XDP and the `pkg/bpf` API), and what sits on top of it: path aggregation from BGP, EVPN aliasing, and the prober that detects the liveness of each path.

## Maps

A group is defined across three maps. Giving each writer its own map makes each update an atomic replacement of a value.

| Map | Key | Value | Writer |
|------|------|------|------|
| ecmp_group_map | group_id (u32) | num_paths + weight[8] + primary + flags | control plane |
| ecmp_path_map | {group_id, path_index} | headend_entry (the complete encap definition of one path) | control plane |
| ecmp_live_map | group_id (u32) | u64 liveness bitmap (bit i = path i up) | prober |
| ecmp_group_owner_map | group_id (u32) | owner tag | control plane (userspace only) |

`headend_entry` has gained a `group_id` field. 0 is the sentinel, and such an entry works as a single-path entry, as before. If it is non-zero, the dispatcher resolves the group and sends the `headend_entry` of the chosen path into the usual tail call. Entries on the path side have `group_id` forced to 0 when written, so a group never refers to another group.

Each ECMP member carries its own mode, src_addr, policy_id and service SID folding information in `headend_entry`.
The applier records this information even before the policy arrives and rewrites the member and fallback entry when a change in SID Structure changes the values.
After member selection, `resolve_sr_policy` checks whether the service SID fits in that policy's last [C-SID container](usid.md).
Changing the policy leaves the group and its routes in place.
Probes still target the PE address, so a probe can carry an SRH even when the data packet has none.

A service folded into the only NEXT container changes the outer destination. For an on-link underlay route, the [neighbour keeper](vrf.md) needs the neighbour for that exact address. A headend write supplies the combined address if the policy is present. If the policy arrives or changes later, the keeper discovers the new address at its next full resync, which runs every 30 seconds. Until the neighbour is known, the L3 headend returns `XDP_PASS`. The kernel resolves the neighbour and forwards the packet without waiting for the resync.

## Selection logic

The dispatcher (`process_headend_v4/v6`) hashes the inner flow of a packet that hit the headend map with jhash. The input is the 5-tuple; for fragments, unknown protocols and IPv6 with extension headers it falls back to the 3-tuple {src, dst, proto}. For TCP, UDP, UDP-Lite, SCTP and DCCP, the first 4 bytes are {sport, dport}, so they are all read the same way.

For [plugin headends](cplane-plugin.md#failover-for-a-headend), XDP intersects the live bitmap with the tier 0 mask (`primary`).
If any primary is up, only live primaries participate. Otherwise all live paths participate.
A missing bitmap means all paths are up.
If the bitmap marks every path down, bit 0 of `flags` makes a plugin headend drop the packet.
With the bit clear, selection includes all paths in both tiers.
Ordinary groups leave both fields clear.

XDP takes the flow hash modulo the total eligible weight and selects a path by cumulative weight. Changing the eligible set or its weights can move even a flow whose path is still up.

VPN group IDs start at 1, plugin IDs at `0x40000000` and EVPN IDs at `0x80000000`. At startup the plugin allocator also skips IDs found in pinned groups, owner records and headends, including older VPN allocations. After `0x7fffffff`, the allocator searches again from `0x40000000`, skipping IDs still in use or reserved.

Group resolution is centralized in `ecmp_resolve_headend`. When a group cannot be resolved (there is a group_id but no `ecmp_group_map` entry, or a path slot is missing), it falls back to the parent entry's own segment list. If the parent has no segments and is a pure group reference, it returns NULL and the caller drops the packet. Because the resolver owns this contract, later callers (such as EVPN aliasing) cannot forget to write the drop check.

## Outer flow label entropy

For encapsulated traffic between the same pair of PEs, the outer {src, dst} is identical for every flow, so ECMP at intermediate nodes in the underlay sticks to one path. To avoid this, the dispatcher writes the inner flow hash it computed into the outer IPv6 flow label (20 bits), following RFC 6437. Linux's IPv6 multipath hash includes the flow label by default, so intermediate nodes spread the traffic without any configuration.

The flow hash is computed for every packet that goes through a headend, whether or not a group is involved, and the H.Encaps-family and GTP-family headends put it into the flow label through `headend_ctx_flow_label`. The GTP family also mixes in the TEID, because when the GTP-U ports are fixed, the outer 5-tuple is a single constant per eNB and UPF pair and the per-session entropy is lost. BUM copies in both TC and XDP keep a flow label of 0. The hash is folded so that a non-zero hash always gives a non-zero label, so intermediate nodes never confuse labeled and unlabeled flows.

The service programming return path carries a label for the same reason. On the return paths of End.AS and End.AD, the outer {src, dst} of the proxy circuit is fixed, so the hash is re-derived from the inner flow with `ecmp_flow_hash_l3` and put in the label. The End.AM return path forwards the packet's own outer header as is, so it does not re-derive. For Ethernet circuits, the inner packet is an L2 frame and no hash is computed, so the label stays 0. For details see [service programming](service_programming.md).

This is a change in on-the-wire behavior on upgrade. The outer flow label used to be always 0, but from this version on, L2 encapsulation (known remote unicast and `bd_id=0` circuits), L3 and GTP encapsulation and the End.AS and End.AD return paths carry a non-zero label. External checks or tests that assume the label bytes match exactly need to be updated.

The data plane's own IPv6 FIB lookups for a packet it forwards pass the packet's flow label to `bpf_fib_lookup` as `flowinfo`, so the kernel's multipath hash spreads flows over a route with several next hops just as it does for packets the kernel forwards itself. These are the transit lookups (End, End.X, End.T, uN, uA, uT), the outer lookup of an encapsulation, and the lookup of a decapsulated IPv6 packet. Outer lookups use the computed label above, while H.Insert uses the packet's own label and End.B6.Encaps writes label 0. On upgrade, existing flows may move once to another member of a multipath route.

The lookups of BUM copies keep `flowinfo` at 0 because the control plane's uplink probe runs the same lookup and must pick the same uplink; see [bum_mode.md](bum_mode.md). The VRF lookup of IRB routing also keeps `flowinfo` at 0. Traffic Class is not passed either: passing it would make these lookups match the `dscp` and `tos` selectors of ip rules, changing which routing table a DSCP rule selects.

## Atomicity of updates

No double buffering is used; a convention on the order of writes absorbs inconsistencies during an update.

- Replacing one path is a single Put into `ecmp_path_map`, and replacing a value in a HASH map is atomic under RCU (`SetEcmpPath`).
- To grow a group, the paths are written first and `ecmp_group_info` is updated afterwards, so that a reader that sees the new num_paths never misses a path.
- To shrink a group, `ecmp_group_info` is updated first, and the surplus path slots are deleted afterwards.
- Even if a path lookup misses in the gap of an update, the dispatcher falls back to the parent entry, so only a few packets take the fallback path.
- Reflecting liveness is the replacement of a single 8-byte value in `ecmp_live_map`. The prober and the control plane never write the same element.
- When a group is redefined with `PutEcmpGroup`, the liveness bitmap is deleted and the group returns to the fail-open default. The bit positions in the bitmap refer to the old path set, and keeping them would starve the new paths until the prober's next write. The prober registers again after a group change.
- Before a group is deleted, the headend entries that refer to it are deleted first or rewritten to have no group. A pure group reference with no fallback segments drops traffic by design once the group is gone, and this layer does not track reverse references.

## Persistence and restart

`ecmp_group_map`, `ecmp_path_map` and `ecmp_group_owner_map` are pinned. Entries in the pinned headend maps keep referring to a group_id, so the group definitions have to survive with them. `ecmp_live_map` is deliberately not pinned. Until the prober registers again, a miss counts as fail open, so that stale liveness verdicts from before the restart cannot blackhole paths.

## pkg/bpf API

- `PutEcmpGroup(groupID, paths []EcmpPath, owner)` installs and updates a whole group. `EcmpPath` bundles a path's encap definition and its weight in one struct, so the indexes of parallel slices cannot drift apart. `group_id` 0 is rejected, and so is a path with weight 0 because 0 marks an unused slot.
- `SetEcmpPath(groupID, pathIndex, entry, owner)` atomically replaces one path of an existing group. An index outside num_paths is rejected.
- `SetEcmpLive(groupID, bitmap)` / `GetEcmpLive` / `DeleteEcmpLive` are for the prober's fast reroute and are outside owner management.
- `DeleteEcmpGroup` checks the owner and deletes the group info, paths, liveness and owner in that order. `ForceDeleteEcmpGroup` ignores the owner.
- `GetEcmpGroup` / `ListEcmpGroups` are for introspection.

Vinberod records the owner of each group_id before writing the first path.
If a restart finds an owner and no group info, it clears the remaining paths before releasing the ID.
The startup log gives the group ID and path index for the first 32 paths it removes, then counts the rest.

## Capacity settings

`settings.entries.ecmp_group.capacity` in the config sets the capacity of `ecmp_group_map`, `ecmp_group_owner_map` and `ecmp_live_map`, and `ecmp_path_map` gets 8 times that capacity to hold one entry per path slot. The defaults are 1024 and 8192 respectively.
Control plane plugins share an additional limit of 1,024 groups per node. Each plugin defaults to 256 groups (`settings.cplane_plugins.quotas.max_ecmp_groups`).

## Sharing with plugins

In the plugin shared map partition, all three of `ecmp_group_map`, `ecmp_path_map` and `ecmp_live_map` are classified as read-only. Liveness is control-plane-owned state that only the userspace prober writes; letting plugins write it would let them force reroutes the prober never asked for. If an implementation that clears liveness bits on the BPF side (for example, triggered by TX errors) is added in the future, `ecmp_live_map` will be reclassified as read-write at that point.

Adding ECMP changed the sizes of `headend_entry` and `tailcall_ctx` in the SDK v4 plugin ABI break. A plugin ELF built against SDK v3 or older headers can fail the shared-map BTF check in `PluginRegister` before the `MapReplacements` value-size check, for example when an old headend key type such as `lpm_key_v4` is rejected. Recompile plugins against the current headers at `VINBERO_SDK_VERSION` 8.

## BGP path identity

Even if the data plane can hold several paths, the receiver cannot build a group unless it can tell the paths apart. gobgp delivers each PE's path for the same NLRI separately, but Vinbero's conversion threw the source away, so the advertisement from a second PE could not be told apart from an update of the first.

So `RouteEvent` now carries `PathSource{Peer, PathID}`. `Peer` is the neighbor the path was learned from, and is the zero value for paths originated by this node. `PathID` is the RFC 7911 ADD-PATH identifier, and is 0 if ADD-PATH was not negotiated. It is unique only within a peer, so paths are always identified by the pair, never by `PathID` alone.

The conversion is centralized in one place, `pathToRouteEvent`, and both the live subscription and the loc-rib snapshot go through it. Path identity therefore shows up in watch, `ListRoutes` and replay all at once.

`add_paths_receive` in the peer settings negotiates ADD-PATH receive. It is needed behind a route reflector. By default a reflector reflects only the best path per prefix, so without it the paths of the other PEs never arrive at all, and nothing the receiver does can recover them. In an iBGP full mesh each PE sends its own path directly, so it is not needed. The send direction is not enabled: Vinbero does not advertise multiple paths for its own NLRI, so it does not negotiate a capability it does not use.

## L3VPN path aggregation

Received VPN routes are aggregated into one ECMP group per `{VRF, family, prefix}`. The RD is not part of the key. Each PE advertising the same prefix uses its own RD, so with the RD in the key the second PE's route would become a separate entry and overwrite the first.

The trigger's owner does not depend on the RD either: it uses `OwnerBGPVPN` with an empty RD. A path from any PE can update the same trigger, and when one PE withdraws, the group keeps forwarding over the remaining PEs' paths.

There is one group per `{VRF, family, prefix}`. If several VRFs import the received route, each VRF has its own group and trigger, and they do not share them even for the same path set. Paths of PEs that go into different VRFs never mix in one group. Group IDs are unique across the node and are not numbered again per VRF. The limit on tracked destinations (4096) is also the total over all VRFs.

A path is identified by `{origin, rd, etag, mac, PathSource}`. The origin distinguishes L3VPN, EVPN RT5 and dual-TLV EVPN RT2 host routes for symmetric IRB. `PathSource` distinguishes peers and their ADD-PATH identifiers.

If any path lacks `LLGR_STALE`, the applier excludes all stale paths from the group. It sorts the remaining paths by SID and programs the first eight distinct SIDs. The data plane chooses a path by the remainder modulo the member count, so if the order depended on Go's map iteration order, the flows would be spread differently on every reconcile even for the same path set.
A SID gets one member so repeated advertisements do not increase its share of traffic. Paths with that SID can differ in Color or SID Structure. The first path in the order below supplies the member's policy and encapsulation mode.

The applier considers imported paths with a usable service SID. All selected members have the same weight. `LOCAL_PREF`, `AS_PATH` length, MED and the other steps of the BGP best path decision are not considered, as for the other route types in [srv6_bgp.md](srv6_bgp.md).

When PE1 advertises a prefix with `LOCAL_PREF` 200 and PE2 advertises the same prefix with `LOCAL_PREF` 50 under another RD, and both paths reach this node, about half of the flows go to PE2. With more than 8 SIDs, the cut keeps the 8 that sort first, so a preferred PE can be left out of the group. Because SIDs are sorted as text rather than numerically, `fc00:0:10::` sorts before `fc00:0:9::`. Sending traffic to one PE and keeping another as a backup works only when the backup's path does not reach this node while the primary is up:

- The PEs use the same RD, and this node receives the prefix from route reflectors that send only their best path without ADD-PATH send toward this node. The route reflector chooses by `LOCAL_PREF`, and when the primary withdraws, it sends the backup's path in its place.
- The backup PE does not advertise the prefix while the primary is up, for example because it imports the primary's route and withdraws its own.

To leave a PE out entirely, reject its routes with an import policy on this node (`vinbero bgp policy`), matching a community that PE attaches, or its neighbor address when it peers with this node directly. A rejected route is handled as a withdraw, so that PE is not used even when every other PE withdraws. Routes already received are evaluated again only after a soft reset (`vinbero bgp policy assign set --soft-reset`). Choosing members by BGP preference is not implemented.

Tracking is limited to 4096 destinations (`{VRF, family, prefix}`) across the node and 32 paths per destination. Both limits protect against a peer that sends a flood of paths. At the path limit, the first 32 paths are kept in the same deterministic order used to choose members (paths without `LLGR_STALE` first, then SID, origin, RD, Ethernet Tag, MAC, peer and ADD-PATH identifier), and paths that sort after them are discarded.

Prefixes beyond the destination limit are not stored and are discarded. When a withdraw frees a slot, Vinbero re-receives the loc-rib of the discarded route's family (`vpnv4` or `vpnv6` for L3VPN, `evpn` for RT5 and RT2 host routes) and imports the routes anew; see [Retrying failed writes](srv6_bgp.md#retrying-failed-writes). To batch these requests, Vinbero tracks a sample of up to 64 distinct destinations refused at the destination limit. When a withdraw frees enough slots for all sampled destinations to fit, Vinbero requests a replay. An UPDATE that installs a sampled destination removes it from the sample, whereas withdrawing it leaves it in the sample.

Destinations refused while the sample was full are not counted toward the threshold, so a replay can start before all refused destinations fit. Vinbero waits at most 10 seconds after the withdraw, then requests a replay even if the table has filled up again, because a discarded path for an already-installed prefix needs no new slot. Only another withdraw starts a new wait; until then, discarded prefixes stay out even as slots free up, and new prefixes may take free slots meanwhile. The first discarded route is logged with its prefix, and the rest are counted in one line logged when the loc-rib is received again.

Besides the `group_id`, the trigger entry also holds the segments of the first member. When the data plane cannot resolve the group it falls back to the trigger's own segments, so in the window during a reconcile, forwarding degrades to a single path instead of dropping. Startup removes the previous BGP triggers and VPN groups. With BGP and graceful restart both enabled, it retains those owned by the same local ASN until refreshed or swept. See [vrf.md](vrf.md#removing-bgp-entries-at-startup).

VPN group IDs are rebuilt on restart. The owner tag must fit in 64 bytes, and with the prefix in it an IPv6 tag would overflow, so there is no record of which group belonged to which prefix. Vinbero sweeps the groups it owns at startup or in the graceful restart sweep, which keeps orphans from piling up generation after generation, and resumes numbering above the IDs that remain, so as not to collide with groups held by other owners. The ID of its own group whose delete failed and the ID of a group that another owner took over before the retry are skipped one by one, so that one stale group at a high ID does not use up the range. VPN numbering also resumes above IDs below `0x40000000` referenced by surviving triggers of any owner. If such an ID is in the range of the EVPN segment groups (`0x80000000` and above), segment group numbering resumes above it. A group can be gone while its trigger remains, for example after a graceful restart cleanup, and if that ID were assigned to another prefix, the trigger's traffic would be sent to that prefix's SID.

## Multipath in the kernel FIB

IPv4 and IPv6 unicast routes learned over BGP are injected into the kernel FIB from `pkg/fib`. A `Route` can now hold several next hops, and when it has two or more they are passed to netlink as `MultiPath`. Even if several peers advertise the same prefix, the BGP applier writes only one route; see [srv6_bgp.md](srv6_bgp.md#when-ipv4-and-ipv6-unicast-routes-arrive-from-several-peers).

With a single next hop, the route is written as an ordinary gateway route rather than a multipath route. The kernel normalizes a one-element multipath into an ordinary route when it returns it, so a route written as multipath would no longer match itself after a round trip.

Weights are handled as natural values starting at 1 and converted at the netlink boundary. On the wire, `rtnh_hops` is one less than the weight, so passing the weight through unchanged would give every next hop one share too many. Because the boundary absorbs this, higher-level code does not need to be aware of the difference. A weight of 0 is read as 1, since no caller means a next hop with a zero share.

## Removing a VPN group

When the last path of a built-in VPN is removed, the group is deleted only after the trigger has been deleted successfully, and the group ID is reused only after both deletions have succeeded. If deleting the trigger fails, the group and its bookkeeping are kept, so that a stale trigger cannot point to a group belonging to another prefix. If deleting the group fails, the ID also stays reserved.
A failed deletion can be retried by a later withdraw of the same prefix. If the same route is advertised again, the group and trigger are rebuilt rather than skipped on the strength of the earlier record of a successful write.

## Observation API

Groups can be read through `HeadendGroupService`. `vinbero headend-group list` lists the groups, and `vinbero headend-group get <group-id>` returns each member's segment list, weight, policy and liveness. The service lists groups created by BGP and control plane plugins. It has no write API.

The prefix is not recorded on the group side, so it is found by scanning `headend_v4_map` and `headend_v6_map` for triggers whose `group_id` matches. EVPN aliasing groups referenced only by `bd_peer_map` have no prefix in this output. This does not depend on the applier's in-memory state, so the answer is the same no matter who wrote the group, and it can still be found after a restart wipes the applier's state. Conversely, for a group whose trigger has not been written yet, the prefix can be empty. The scan covers every VRF. Triggers in the global VRF are shown as just the prefix, and triggers in other VRFs include the VRF name, as in `10.2.0.0/24 vrf tenant-a`. If a `vrf_id` has no existing VRF, it is shown as `vrf_id=N`.

Liveness distinguishes "the prober has not reported yet" from "all paths really are alive". The data plane uses all paths in both cases, so the behavior is the same, but the meaning differs when you are investigating why traffic moved.

## Weighted segment lists in SR Policy

Under RFC 9256 §2.11, the active candidate shares flows across its usable segment lists in proportion to their weights. For example, weights 1 and 3 give the first list about a quarter of the flows. Following RFC 9256 §2.2, an omitted BGP Weight sub-TLV defaults to 1. RFC 9830 §2.4.4.1 makes the sub-TLV optional and rejects an explicit zero on the wire. For local and plugin input, zero means the default of 1.

Use `--segments` for one list or repeat `--list` for weighted local steering.
The following policy sends about three quarters of its flows through two transport SIDs.

```sh
vinbero sr-policy create --color 100 --endpoint 2001:db8::7 \
  --list 1@fd00::1 --list 3@fd00::2+fd00::3
vinbero sr-policy list
```

`WEIGHT` and `INSTALLED` show the effective share and installation status of each list.
`INVALID_LISTS` explains exclusions, including BGP segments the host cannot resolve.
Vinbero packs each transport separately, leaving room for the service SID after up to nine packed entries.
It uses the first 16 usable lists, logging a warning for excess lists.
A candidate with no usable list cannot win.
If an update fails and no current candidate matches the policy still in use, rows marked `retained` show its packed transports and weights.
The weighted form does not support `--advertise`.

XDP selects a live VPN or headend group member first.
The hash `sr_policy_map` holds the first installed list in input order.
Only a marker for multiple lists triggers a lookup in `sr_policy_lists_map`, a trie keyed by all 32 bits of the policy ID.
A trie miss falls back to the hash entry. If the trie refuses a write, the first list still works and the CLI explains why the others are waiting for retry.
With multiple lists, XDP uses the existing inner flow hash to select a weighted interval.
Each installed list gets at least one nonzero hash value.
The policy trie reserves one extra slot so policies can be replaced at the configured capacity even on older kernels.
Reordering the same installed lists and weights leaves flows in place.
If the lists differ in length, size the underlay MTU for the longest encapsulation.
The PE probe follows the first usable list in input order and does not measure the other lists separately.

## Decoding EVPN RT1

EVPN RT1 (Ethernet A-D) routes carry two different claims under one NLRI type, distinguished by the Ethernet Tag:

- per-ES (`tag = MAX-ET`): a claim about the whole segment. Its withdraw is the mass withdraw signal defined in RFC 7432 §8.2, so traffic can converge away from the failed link without waiting for MACs to be withdrawn one by one.
- per-EVI (any other tag): a claim about one broadcast domain. Its SRv6 SID makes aliasing possible so traffic can be spread across PEs even for MACs learned only from other PEs.

The Single-Active bit is read from the ESI Label extended community of the per-ES route. When it is set, aliasing is forbidden for the whole segment, whichever PE's route sets it. In single-active mode only the DF forwards, so spreading traffic over the PEs advertising the ES would black-hole the share that reaches a non-DF. A segment whose PEs disagree (one says Single-Active, another All-Active, as while the segment changes mode) is not aliased either: a group of the All-Active PEs alone would also take the MACs of the Single-Active PE, and send them to PEs that may not forward on the segment. Each MAC goes to the PE that advertised it.

The two forms also take the transposition from different places. Per-EVI takes it from the MPLS label of the NLRI, like RT2, whereas under RFC 9252 per-ES sets that label to 0 and carries the Argument in the 24-bit label of the ESI Label extended community. gobgp decodes both as 3-byte raw values, so the units match.

### Advertising

For manual advertisement, use `vinbero bgp advertise-evpn-ad`. The Ethernet Tag selects the form. With `MAX-ET` the route is per-ES and carries the ESI Label extended community with the Single-Active bit set by `--single-active`; with any other tag it is per-EVI and carries this PE's End.DT2U SID in the SRv6 L2 Service TLV.
On the CLI, use `--per-es` for MAX-ET.
If you also supply `--sid`, the CLI warns that the per-ES advertisement omits the SID.
For per-EVI, supply `--sid` and optionally a numeric `--ethernet-tag` (default 0). Each invocation advertises one form.

To build aliasing, the receiver needs both forms from the same PE, so an all-active PE advertises the two as a pair. The per-EVI route carries label 0 and the full 128-bit SID without transposition. The SID Structure of the locator that allocated the SID (or, if there is no record, of the longest registered locator that contains the SID) is attached, or omitted if the allocating locator is not registered yet. The Argument length is zero unless an exact End.DT2 service prefix covering all arguments is already installed for that SID.

With `es create --auto-esi-routes`, the per-ES route uses MAX-ET, NLRI label zero, an all-active ESI Label community with label `0x000030` and an End.DT2M L2 Service TLV with SID `::`.
It carries the union of up to 256 distinct EVPN export targets. Above that limit the exporter keeps RT4, withdraws the A-D routes and retries without splitting them across RDs.
The affected MAC and MAC+IP RT2s carry ESI zero until the per-ES A-D route covers the domain again. A missing per-EVI route prevents aliasing through that PE.
The per-EVI route uses tag zero, the domain's export targets and the same full End.DT2U SID and SID Structure as its RT2s.
These per-EVI routes and the corresponding RT2s use `0x000030` for every label, without transposition.

### Aliasing

Using the SIDs carried by per-EVI A-D routes, forwarding to a multi-homed segment becomes an ECMP group over the PEs per RFC 7432 §8.4.

The group is placed by reusing the existing `bd_peer` mechanism. One synthetic ES peer is created per `{bridge domain, ESI}`, and its `headend_entry` holds the `group_id`. The FDB entries of the MACs learned on the segment point to this ES peer instead of the `bd_peer` of the advertising PE. The FDB hit side in `l2_headend.c` only goes through `ecmp_resolve_headend` before the tail call, so there are no side tables and no new maps. The ES peer is placed outside the flood slots (`0..MAX_BUM_NEXTHOPS-1`), in the Ethernet Segment peer range (index 32 to 63, see [bum_mode.md](bum_mode.md#flood-slots-and-the-number-of-nodes-in-a-bd)), and is also marked flood-exclude, so BUM replication structurally cannot see it. MAC learning does not rewrite FDB entries that point into this range either.

Up to 32 segments per bridge domain (the size of this range) and 1024 in all can be aliased. A segment that does not fit stays on per-PE forwarding, which is logged once when it starts waiting. When another segment of the same bridge domain loses its last member, dissolves its group and frees an index, the waiting segments are tried in ESI order up to the first that does not take it. A segment refused by the overall bound is tried the same way, in bridge domain and ESI order, when any segment loses its last member or a segment waiting for its retry gives up the slot it was to take again; this walk continues past any segment whose per-BD range has filled since it was refused.
RT1 tracking has a separate node-wide limit of 4,096 per-EVI and 8,192 per-ES NLRIs. Additional paths for the same NLRI do not consume another slot.
If either table refuses a new NLRI, Vinbero schedules an EVPN replay when a slot opens in that table.
A slot opens when an NLRI loses its last path.
Vinbero batches these requests with MUP retries and reads the current EVPN loc-rib once per batch.
The wait starts at 10 seconds. If the same table refuses routes again on replay, its next wait doubles, up to 5 minutes. A replay that fits restores the 10-second wait.
Even if the table fills up again, an additional path for an NLRI admitted in the meantime can still fit.

A segment that took its group down after a failed write, or dissolved it for want of the source locator, does not hand its place to a waiting segment then and forms again on its own retry. If another segment leaves before that retry, the walk that follows may give the free place to a waiting segment, and if the segment loses its last member before that retry, its place goes to waiting segments. When a waiting segment takes a place on a retry or otherwise, the next waiting segment is tried too, since more than one place may be free.

While a segment waits, its routes do not read `bd_peer_map` again unless it is pending for a retry. The EVPN route replays that the daemon runs outside RPCs (after a binding or bridge change, after the source locator is registered, after the restart sweep removes peers of the earlier run, or after room is freed in another table) do look again. When the sweep removes ES peers of the earlier run, that replay forms the segments at the freed indexes. Removing an operator-placed peer in this range asks for no replay, so the segment waits for the next replay. When the index could not be checked because `bd_peer_map` could not be read, or no group ID could be allocated, the segment is retried like a failed write.

The group members are the per-EVI SIDs of the PEs that advertise per-EVI A-D and are attached to the segment by a per-ES A-D. If a per-ES A-D of the segment from any PE says Single-Active, there are no members and the segment is not aliased. When the same per-EVI route is received from several neighbors, every PE they point to is a candidate. The member set is derived from the route state (the `eviAD` and `esAD` ledgers) on every reconcile, sorted deterministically by SID, deduplicated for identical SIDs (anycast), and capped at the data plane limit of 8. This is the same decision as for `vpngroup` in L3VPN. `group_id` values from `0x80000000` up are set aside for EVPN so they do not collide with the L3VPN allocator. The owner is `OwnerBGPEVPNGroup`; on restart, the groups of the previous generation are swept and then rebuilt by the RIB replay.

Having the FDB point to a segment rather than a particular PE also fixes the withdraw defect for the same MAC on multiple PEs. In all-active mode, several PEs advertise the same MAC, each with its own RD, but the data plane has only one key `{bd, MAC}`. Contributions are counted per `{bd, MAC}`, and the FDB entry is deleted only when the last contribution goes away. When several PEs advertised the same MAC without aliasing (ESI zero, or no A-D), and the contribution that wrote the FDB entry goes away, the FDB entry is reinstalled from the surviving contribution whose advertisement arrived last.

L2 routes compute a flow hash via `ecmp_flow_hash_l2` in `try_l2_headend`. If the payload is IP, it hashes the inner 5-tuple after stripping up to two VLAN tags to find the L3 offset; for non-IP frames such as ARP it falls back to the MAC pair and EtherType. This hash is used both for path selection and for the outer flow label, so H.Encaps.L2 encapsulation stamps an outer flow label as well and underlay ECMP can spread traffic between a pair of PEs.

### Mass withdraw

Under RFC 7432 §8.2, a withdraw of a per-ES A-D route is a claim that the whole segment has been lost from that PE. If Vinbero waited for per-MAC withdraws, a segment carrying thousands of MACs would stay black-holed until all of them were withdrawn, so this signal enables immediate convergence.

On a segment where aliasing is in effect, the withdraw first removes that PE's member from the group. Convergence takes a single rewrite of the group, and the MACs' FDB entries keep pointing to the ES peer, because the surviving PEs can still forward. However, if the RT2 for the same NLRI has also been received from another neighbor as a route pointing to a different PE, the MAC switches to that route. The withdrawing PE's RT2 ledger is drained contribution by contribution as the later RT2 withdraws arrive. If the group is torn down later, the withdrawing PE's remaining MACs are removed at that point. When no group remains (aliasing was never built, or this was the last PE), the MACs that PE taught are removed together using the `{ESI, PE}` reverse index.

A real BGP withdraw carries only the NLRI (`{RD, ESI}`) in MP_UNREACH and has no next hop attribute. The PE that a withdraw names is therefore looked up from the per-ES routes received from that neighbor. A withdraw of a route that was never received is a no-op when it has no next hop.

Whether a PE is attached to a segment is decided by the number of per-ES routes pointing to `{ESI, PE}` (`esAD`). With two route reflectors, or when a PE advertises several per-ES routes with a per-VRF RD, mass withdraw does not take effect until the last of them is withdrawn. If the Single-Active bit is set on even one per-ES route of the segment, from whichever PE, the segment is not aliased.

Single-homed MACs (ESI all zero) are not indexed. They belong to no segment, so a per-ES withdraw can never be a claim about such a MAC. A per-EVI withdraw is not treated as a mass withdraw; it only removes one member from the group. When the members run out, the group and the ES peer are torn down and the FDB entries go back to the `bd_peer` of the advertising PE.

After a mass withdraw, Vinbero marks the departed `{ESI, PE}` in `esWithdrawn`.
While the mark remains, a delayed RT2 or a loc-rib replay cannot restore direct forwarding over that attachment.
If an aliasing group forms, Vinbero looks up the marked PEs with RT2 paths on that ESI and forwards their MACs through the group.
When the per-ES route returns, Vinbero clears the mark and restores the MACs from the RT2 paths it still holds, without waiting for another advertisement.

An attachment with even one RT2 path keeps its mark, including when the path is an unused alternative.
Vinbero queues only marks without RT2 paths, in the order they lost their last path or were created without one.
This history covers a route that returns when a plugin releases its claim.
The first RT2 path removes the mark from the queue and protects it again.

At 8,192 marks or more, a new departure evicts the oldest queued mark if one exists.
If every mark still protects an RT2, Vinbero keeps the new mark too.
Above 8,192, a mark that loses its last RT2 path is discarded immediately.
Memory use therefore grows with the number of departed attachments that still have RT2 paths.
When the total exceeds 8,192, at most one mark has no RT2 path.
Once a mark is discarded, a late RT2 can restore direct forwarding before the per-ES route returns.

## Prober

`pkg/prober` detects the liveness of each group member and writes an 8-byte bitmap into `ecmp_live_map`. The prober is the fast mask and the BGP withdraw is the slow truth. With the defaults (interval 100ms, multiplier 3), detection takes about 300ms, so degraded paths can be removed two orders of magnitude faster than the BGP hold time.

The probe is an SRv6 self-probe. It sends an ICMPv6 echo request with the transport part of the member's segment list in the SRH, with the routable address of the advertising PE (the BGP next hop) as the final destination. The remote side needs only the kernel's ICMPv6 reply, and `seg6_enabled` when the probe carries an SRH as described below; no peer implementation such as BFD is required. The member's terminal segment is the remote service SID, so it is not part of the probe's path. A service SID is not End, so a packet with an SRH whose segments left is non-zero is dropped there and the probe cannot work. A member whose next hop cannot be determined is unprobeable and is pinned up. Taking a path down because it cannot be probed would turn a mere lack of information into a reroute.

A probe carries an SRH when at least one transport entry precedes the PE address.
Linux drops a packet with an SRH before it reads Segments Left unless `seg6_enabled` is set both in `net.ipv6.conf.all` and on the interface the packet arrives on. A Vinbero PE hands the probe to the kernel too, because its destination is the PE's loopback, not a SID. On a PE where `seg6_enabled` is 0, the kernel default, such probes get no reply (unless a segment before the PE removes the SRH, as End with PSP does) and the prober takes a healthy path down. A waypoint that is a plain address of a Linux node, processed by the kernel's own SRH handling rather than a seg6local route, needs the same. On the PEs probed through such SR Policies, set `sysctl -w net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.<interface>.seg6_enabled=1` for each interface the probes can arrive on, and `net.ipv6.conf.default.seg6_enabled=1` for interfaces created later. Put them in the host's sysctl configuration so that they survive a reboot.

On the send side, the prober builds IPv6 + SRH + ICMPv6 itself on an `IPPROTO_RAW` socket, computing the checksum for the final destination per RFC 8200. On the receive side, a kernel filter on the ICMPv6 raw socket lets only echo replies through. A reply is matched by its source address and by a random cookie per probe (the echo payload), so pings from unrelated processes and spoofed replies cannot keep a dead path up. The verdict folds in whether the previous round got a reply at send time, and also counts a late reply to the previous round's probe as alive, so paths with an RTT of less than 2 intervals can be handled. It has hysteresis: multiplier consecutive misses take a path down, and the same number of consecutive replies bring it back up.

At startup, the prober uses `bgp.global.next_hop` if set. Only when it is unset does the prober use the base of `bgp.global.source_locator`. Echo replies return over plain IPv6, so the selected address must be assigned to a local interface. Otherwise the prober stays disabled. Re-registering the locator with another prefix does not change the probe source. A link-local next hop cannot carry a zone, so it is treated as unprobeable and pinned up.

Each time the applier writes a group, it replaces the member set with `Register(groupID, targets)`, and calls `Unregister` when it tears the group down. A replacement carries over the state of identical targets (paths whose destination and transport segments match), so membership churn cannot revive a dead path. New paths are registered as up, and from then on the bitmap is rewritten only when a state changes. The L3VPN side puts the next hop in `vpnPath` and takes it from the member, and the EVPN side uses the PE that advertised the per-EVI A-D. Changes of next hop are part of the fingerprint, so a target is registered again even if its SID stays the same.

The settings are `prober: {enable, interval_ms, multiplier}`, and they require `--bgp-enabled` and a local probe source. The state can be viewed with `ProberService` / `vinbero prober status`, which shows the up/down state, miss streak and RTT of each path.

An SR Policy probe checks the path to the advertising PE's loopback. It does not test the PE's own SID. On Linux, including Linux with routes installed by FRR, an End or next-csid End on the PE drops an echo it would have to forward to its own loopback. For every policy, the applier therefore omits the last transport SID before packing the probe's waypoints. A one-SID policy sends a plain echo without an SRH. For longer lists, the last packed container can differ from the one used for traffic. For example, with two uN SIDs, the probe visits the first uN and then goes to the PE's loopback. The PE address is also the destination used for the ICMPv6 checksum. Differences in the SRH and flow label can lead probes and traffic down different ECMP paths.

The applier packs the waypoints once per policy change. All groups using the policy share that list. The next probe round uses the new list and starts changed paths as up. A failed policy write leaves probes on the previous path. Interop testing verifies this with failure injection in `sr-policy-2site`, marking the path down when the waypoint End SID is deleted and up again when it is restored.

The probe destination is the PE's loopback, not the service SID (under the locator) itself. The member entries of L3VPN and EVPN have a single service SID, so the probe of a member that is not steered degenerates into a plain echo. As a result, a failure in which the underlay still has a route to the loopback but has lost only the route to the locator prefix cannot be detected. This shared-fate assumption (the loopback and the locator follow the same underlay path) holds for common PE designs, but in networks that separate them on purpose the prober's guarantee is weaker. An extension that probes a routable address under the locator is left for later.

## Limitations and future work

- The values of `mup_uplink_v4/v6_map` are also `headend_entry`, but they are looked up inside the behavior program and do not go through group resolution. `CreateMupUplinkV4/V6` forces `group_id` to 0 when writing.
- The hash seed is fixed. Path selection only needs to be stable per flow within a node, and a fixed seed makes BPF_PROG_TEST_RUN tests reproducible.
