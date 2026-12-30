# SRv6 Service Programming

## Overview

This document describes the design of service programming, which puts SR-unaware and SR-aware services into an SRv6 chain. The specification is draft-ietf-spring-srv6-service-programming, and Vinbero implements four of its behaviors.

| Behavior | Kind | Forward path | Return path |
|---|---|---|---|
| End.AS | Static proxy | Strip the SR encap and send to the service | Re-encap with the statically configured CACHE |
| End.AD | Dynamic proxy | Strip the SR encap and send to the service; cache the outer headers | Prepend the cached outer headers |
| End.AM | Masquerading proxy | Disguise the DA as the last segment; keep the SRH | Restore the DA from the SRH in the packet |
| End.AN | SR-aware native | Same as End (the service understands the SRH) | None |

SR-unaware services do not understand SRv6, so a proxy behavior splits one SID into two directions. The forward path takes the SRv6 packets addressed to the SID and hands them to the service; the return path rebuilds SRv6 around the bare packets that come back from the service and sends them to the next segment.

## Separating the forward and return paths

The forward path rides on the existing `sid_endpoint_progs` dispatch. Packets addressed to the SID are processed by the tail-call target of their endpoint slot (AS=14, AM=15, AD=24, AN=25), and after the decap or DA rewrite they are redirected to the service through IFACE-OUT.

The return path enters through `try_service_return`, placed in the front door of `vinbero_main`. It is called after `resolve_ingress_vrf` and before `try_l2_headend`, and looks up `service_ingress_map` by `{ifindex, vlan}`. On a hit, it tail-calls into the dedicated PROG_ARRAY `service_return_progs`. On a miss it returns -1 and lets the packet through to the existing pipeline, so non-proxy traffic pays one hash lookup.

The `bpf_tail_call` into `service_return_progs` is kept at a single site inside `try_service_return`. There is a known problem where XDP_REDIRECT silently drops packets when the same PROG_ARRAY has two or more lexical call sites. Any behavior added later must keep this invariant.

A pass through the proxy and its service spends one hop of each lifetime the packet carries on. End.AD and End.AM advance the segment list on the forward path, so they check and decrement the outer Hop Limit there as End does: a packet whose Hop Limit is 1 or less is dropped and counted under `HOP_LIMIT_DROP`. End.AD caches the decremented header, and End.AM sends it to the service. The End.AM return path forwards the header the service hands back; when it hands the packet to the kernel, which decrements it again, it gives that hop back.

The return paths of End.AS and End.AD encapsulate the packet the service sends back, so they decrement its TTL (the Hop Limit for IPv6) by 1, as a headend does; see [forwarding_model.md](forwarding_model.md). A packet whose TTL or Hop Limit is 1 or less is dropped and counted under `HOP_LIMIT_DROP` instead of being handed to the kernel, because IFACE-IN is a dedicated line. End.AS builds a new outer header with Hop Limit 64 on every return, and End.AD replays the cached hop limit while it stays within the update-skip margin. Without this decrement, a chain misconfigured to loop back to the same proxy would circulate for as long as the service left the TTL alone.

Frames on an Ethernet circuit have no IP lifetime and are left alone. The forward path does not decrement the payload it sends to the service, in static MAC mode or in FIB mode. In FIB mode, a payload handed to the kernel because the service-facing neighbour is unresolved is decremented by the kernel, so until the neighbour is resolved such a packet spends two hops.

## IFACE-IN circuit

IFACE-IN is the attachment circuit that receives traffic coming back from the service, and it is dedicated to one proxy segment. As the draft says, the control plane enforces this 1:1 relationship. `CreateServiceIngress` binds `service_ingress_map` with `UpdateNoExist`, and the kernel's atomic existence check rejects a double bind. Only a re-bind for the same SID is allowed, as an update, and it returns the old value for rollback.

A binding whose SID is no longer a proxy SID on that circuit is taken over the same way by the next proxy SID that binds the circuit, and its End.AD cache row is dropped. Such a binding is left when vinberod stops between the bind and the SID write, or when the unbind of a deleted or moved SID fails and is only logged. Because `service_ingress_map` is pinned, the circuit would otherwise stay refused permanently.

When the trigger_prefix of a proxy SID is moved to another circuit or recreated with a non-proxy action, `createOneSidFunction` unbinds the old circuit. The front door runs before `try_l2_headend`, so if the old binding were left in place it would become an orphan and turn that port into a permanent black hole. `SidFunctionServer` serializes create / delete / flush with a mutation mutex so that the capture-then-delete order does not race with a concurrent unbind.

flush works through per-prefix, owner-scoped deletes. Collecting the circuits of the SIDs of every owner and unbinding them all at once would take the circuit away from a live BGP-owned proxy SID, and decapsulated cleartext would leak to the kernel through a front-door miss.

## Maps

| Map | Key | Value | Writer |
|---|---|---|---|
| service_ingress_map | {ifindex, vlan} | behavior + inner type mask + owning SID + End.AS static CACHE | control plane |
| ad_cache_map | {ifindex, vlan} | dynamic outer cache of End.AD (with a seqlock) | data plane (forward path) |
| service_return_progs | SVC_RET_* | return-path tail-call targets | control plane |

`service_ingress_map` is written by the control plane and read by the data plane, so it is registered in the read-only partition; `ad_cache_map` is written by the forward-path BPF, so it is registered in the read-write partition. `service_return_progs` is not in `ValidTailCallMaps`, so that plugins cannot tail-call into it. `settings.entries.service_ingress.capacity` sets the capacity of both maps together.

`service_ingress_map` is pinned. `ad_cache_map` is not pinned, so that stale cached headers are not replayed into a chain that changed across a restart. For the same reason, a re-create of a proxy SID drops its circuit's row once the new SID entry is written.

The row is kept if the entry it replaced was the same action on the same circuit with the same inner type, because that row was learned from the forward packets of that entry. The decision uses the replaced entry rather than the binding, so it also holds when an earlier create stopped between the bind and the SID write and left the new binding with the old entry. An identical re-apply keeps the row so End.AD does not drop return packets while relearning. A failed re-create keeps the row too: it puts the old binding back, and the old entry stays live with its row.

## End.AS static proxy

The forward path strips the SR encap and redirects to IFACE-OUT. The decap does not require `SL == 0`: the chain's state lives in the CACHE, and a proxy sits in the middle of a chain. Three inner types are supported: IPv4, IPv6 and Ethernet.

End.AS on an Ethernet circuit sends frames back in the shape of H.Encaps.L2, so its CACHE takes at most 9 segments, matching an H.Encaps.L2 circuit in [bridge_domain.md](bridge_domain.md). End.AD replays the cached header. On an Ethernet circuit, a cached SRH with 10 segment addresses needs 222 bytes including the outer Ethernet and IPv6 headers. With 216 bytes of usable XDP headroom, End.AD drops each return frame and counts it as `SERVICE_PROXY_DROP`. H.Encaps.L2.Red with 10 segments puts only 9 addresses in the SRH, so the headers fit in 206 bytes.

Delivery to the service has two modes. If `service_mac` is set, the MAC is rewritten statically (the source MAC is resolved from the oif device at create time); if it is left out, the inner destination is looked up in the FIB.

The return path re-encapsulates with the `headend_entry` (outer src + segment list) embedded directly in `service_ingress_entry.encap`. One lookup is enough to hand it to `tailcall_ctx_write_headend`. The `payload_len` of the outer IPv6 header is built from the L3 length on the wire, not from the value the service declares. The service on IFACE-IN is outside the trust boundary, and accepting an overstated length would inject malformed SR packets into the domain.

## End.AD dynamic proxy

The structure is the same as End.AS, but the CACHE is learned from forward-path packets instead of being configured statically. The forward path applies the standard endpoint processing (decrement SL, update DA) to the outer headers, then stores the finished outer IPv6 + SRH, ready to prepend, in `ad_cache_map` per IFACE-IN circuit. The return path only prepends the cache and recomputes `payload_len`.

`SL == 0` and reduced encap (no SRH) are dropped: there is either no next segment or the DA would be the proxy SID itself, so no valid return state can be built. The SRH is limited to segments only. It is checked with `hdrlen == (first_segment + 1) * 2`, and an SRH with TLVs or padding is dropped before the cache is touched. Letting an SRH with TLVs through on a range check alone would be a one-packet DoS: the copy fails after the cache row has been invalidated, and the return path stops for good.

A packet whose SRH Next Header is not the payload type the SID serves (4 for IPv4, 41 for IPv6, 143 for Ethernet) is also dropped before the cache is touched. Decapsulation would drop it anyway, and writing its header into the cache would make the return path drop valid service packets until a good forward packet seeds the cache again. The return path in turn drops any packet that does not match the Next Header of the cached SRH: on an L3 circuit, one whose IP version does not match because the front door checks only the EtherType; on an Ethernet circuit, any frame unless the cached Next Header is 143.

### update-skip

To avoid rewriting the cache line of a stable chain on every packet, the update is skipped when every byte of the outer IPv6 + SRH matches and the hop limit differs by no more than a margin. The fields left out of the comparison are payload_len, Traffic Class and flow label, which change per packet. A chain change in which a deeper segment changes while the DA stays the same does refresh the cache.

### seqlock

The forward path (writer) and the return path (reader) can run on different CPUs, and copying the 208-byte header is not atomic. To detect torn reads, `ad_cache_val` carries a seq. An even seq means stable; an odd seq means a writer is updating.

`ad_cache_map` is an ordinary HASH, so the forward path can update the same row from several CPUs at once. A writer claims the row by flipping seq from even to odd with a 64-bit compare-and-swap. Only the one writer that wins the CAS updates; writers that lose skip. The BPF v1 ISA has no 32-bit atomics, so seq is a u64. `ad_cache_val` is not packed, so that the CAS target is naturally aligned. The field order fits exactly into an 8-byte header, so the layout does not change.

The reader reads seq before the copy and drops if it is odd; after the copy it reads seq again and drops if it changed. A compiler barrier fixes the store order. BPF has no release/acquire fence that is portable to the oldest supported kernel, so on weakly ordered CPUs the guarantee is that a torn read is detected and dropped, not that a torn read is never observed.

## Re-deriving the flow label on the return path

The outer {src, dst} of a proxy circuit is fixed. If the outer flow label on the return path stayed 0, every flow the circuit returns would collapse onto a single ECMP path, because downstream transit routers can only spread traffic by flow label. To avoid this, the return path re-derives entropy from the inner flow of the packets the service outputs and puts it in the outer flow label, with the same jhash and RFC 6437 20-bit fold as the headend encap. The shared helper is `ecmp_flow_hash_l3` in `core/srv6_ecmp.h`.

The aim of the re-derivation is spreading in the underlay, not symmetry that would keep the forward and return paths on the same route. jhash is not symmetric in src and dst, so the forward and return directions of the same conversation get different values.

The flow label is re-derived only for L3 circuits. For Ethernet circuits, or when the hash cannot read the inner packet, the label stays 0 and a forwarded packet goes out unlabeled. On an L3 circuit, End.AS drops an inner packet that is not valid IPv4 or IPv6. The inner packet is read before the encap grows the headroom. AD does the folding in its return-path target and writes the label into the outer header after prepending, because it prepends the cached outer header itself, so it does not go through the headend's encap path. AS seeds `tctx->flow_hash`, which the shared headend encap reads. End.AM forwards the packet's own outer header as is, label included, so it does not re-derive.

The inner packet comes from the service and is outside the trust boundary. Before this change the label was always 0, so a service could not influence the underlay path of its own return traffic. After the re-derivation, it can choose its own return path with its own 5-tuple. That puts it in the same position as user traffic behind a headend, and the effect is limited to its own traffic, so this is accepted. The read itself only computes ECMP entropy, and the hash helper does the bounds checks.

## End.AM masquerading proxy

The forward path decrements SL, rewrites the DA to Segment List[0] (the last segment), and hands the packet to the service with the SRH still in place. Only L3 inner packets are supported. Delivery requires a static MAC: after masquerading, the DA points at the final destination of the chain, so a FIB lookup would skip the service.

The return path restores the DA to `Segment List[SL]` from the SRH in the packet and hands it to the FIB. SL is not changed. The restored DA is decided per packet from the SRH and is in no map, so vinberod cannot make the neighbour of the underlay next hop for this DA a managed one; see [vrf.md](vrf.md#neighbours-of-encap-next-hops). If IFACE-IN is enslaved to the VRF device of a closed VRF table, a packet whose neighbour is unresolved stops in the VRF table even after it is handed to the kernel. The neighbour of that next hop must already have been resolved by other traffic.

Before the rewrite, the DA is checked to be `Segment List[0]`. The forward-path masquerade always writes `DA = Segment List[0]`, so a packet with any other DA did not pass through this proxy. The check refuses only a packet that is not in the masqueraded form; it does not protect against the service. The service writes both values it compares, so a service that sends `DA = Segment List[0] = V` with SL 0 (or any segment list it likes) passes the check, and the packet is forwarded to `Segment List[SL]` in the SR domain, including another tenant's SID.

End.AM therefore trusts its service for the restored DA. Where the service cannot be trusted, use End.AS or End.AD, whose return path takes the segment list from the SID's configuration or the cache instead of the packet, or filter the SIDs the circuit's packets may reach.

## Fail-closed policy

Every return-path target returns XDP_DROP on !ctx, a failed bounds check, an unimplemented slot or a failed ctx write. A failed tail call in the front door also falls through to a drop. IFACE-IN is a dedicated line, and raw frames must not leak into the normal pipeline.

FIB misses are handled differently for AS / AD and for AM. AS and AD build a new outer encapsulation on the return path, so a FIB miss is always XDP_DROP: handing an already built SR packet to the kernel stack on the service side is not an intended path. AM only rewrites the DA of a well-formed SRv6 packet that came from the service and builds nothing new, so handing it to the kernel for routing on a FIB miss is reasonable.

## Next segment on this node

The segment after the proxy can be a SID of the same node, for example a firewall in front of the VPN decap on the egress PE: `[End.AS, End.DT4]` on one PE. Looking that SID up in the FIB would drop the packet because of no route, a local address, or a blackhole, or send it out of the node still encapsulated via a covering route.

Before the FIB lookup, the return path therefore looks the new DA up in `sid_function_map` and, on a hit, runs that SID's behavior in the same pass, as End does; see [forwarding_model.md](forwarding_model.md#the-forwarding-lookup-chain). End.AS and End.AD build the outer header first, and End.AM restores the DA first. From there the next SID's behavior decides what happens to the packet, including what a FIB miss of its own does: End hands such a packet to the kernel, while the return path of AS and AD drops it. A next SID held for removal, or a hand-off that fails due to the kernel's tail-call limit or a slot without a program, drops the packet as `LOCAL_HANDOFF_DROP`.

This applies only to an IFACE-IN in the global VRF. On an IFACE-IN that is an AC of a tenant VRF, the return path looks the next segment up in the FIB as before, so a tenant circuit reaches no local SID through it; see [vrf.md](vrf.md#local-sids-and-acs). Put the next segment of such a chain on another node.

In the global VRF, End.AS takes the next segment from the operator's static CACHE, and End.AD takes it from the header it cached from an SRv6 packet that reached the proxy SID from the SR domain. End.AM takes it from the SRH of the packet the service hands back. Because the service writes that SRH and the DA check binds only `Segment List[0]`, which the service writes too, it can name any SID, including one of this node's. That is the same reach the global VRF gives every port that is not a proxy circuit, because such a port runs local SIDs. Put a service that must not have that reach on an AC of a tenant VRF.

The front door hands frames that do not match the circuit's payload type (such as ARP on an IPv4 circuit) to the kernel. On an L3 circuit, the following packets are handed to the kernel even when they match the payload type. Dropping Neighbor Discovery and packets to link-local or multicast addresses, or encapsulating them toward the proxy, would make it impossible to maintain the circuit's neighbour state and routing protocols. The reserved IPv4 range `240.0.0.0/4` is not used as a unicast destination, so it is handed to the kernel too.

- IPv6: Neighbor Discovery messages (ICMPv6 types 133 to 137, including unicast Neighbor Solicitations to the gateway's global address) and packets to multicast (`ff00::/8`) and link-local (`fe80::/10`) addresses. The check is the same as in the headend lookup in [forwarding_model.md](forwarding_model.md).
- IPv4: destinations of `224.0.0.0` and above, covering multicast, the reserved `240.0.0.0/4` range, and limited broadcast.

Packets to IPv4 link-local (`169.254.0.0/16`) addresses and to subnet directed broadcast addresses go into the proxy like any other unicast.

## Trust boundary

The service on IFACE-IN is treated as outside the trust boundary. The length clamp on the return path rests on this assumption, and so does End.AD's check of the returned payload against the cached Next Header, because the service writes the IP version. The DA check of AM does not: End.AM trusts its service for the restored DA; see [End.AM](#endam-masquerading-proxy). In addition, proxy SIDs are assumed to be reachable only from inside the SR domain. End.AD caches the entire outer header from forward-path packets, so anyone who could deliver packets addressed to a proxy SID from outside the domain could overwrite the cache with an arbitrary segment list. Operation assumes domain-boundary filtering as in RFC 8754, which drops external traffic addressed to the SID prefix.

## End.AN SR-aware native

An SR-aware service understands the SRH itself, so packet processing is the same as End. The dedicated slot 25 exists for per-SID statistics and as an anchor for future integration with service liveness. The aux carries NF catalog metadata (`service_name`, up to 63 printable ASCII characters), which makes `SidFunctionList` and `SidFunctionGet` the service registration point for NF discovery. There is no circuit in either direction and no proxy state.

## Return-path slot statistics

The number of return-path invocations per behavior is recorded in the `slot_stats_service_return` `PERCPU_ARRAY`. The index is the return-path slot number (`SVC_RET_AS`=0, `SVC_RET_AD`=1, `SVC_RET_AM`=2), and the tail-call epilogue adds 1 when it detects `DISPATCH_SERVICE_RETURN`. As with the per-slot statistics of endpoint and headend, this is gated by `enable_stats`, and when stats are off the verifier removes the increment code. `vinbero stats slot show --type service_return` formats them with behavior names, and `vinbero stats slot reset --type service_return` clears them. `service_return` is for builtin slots only, so it is not offered as a plugin `--type` choice.

## Tests

`BPF_PROG_TEST_RUN` fixes `ingress_ifindex` to loopback (1), so the tests separate circuits by VLAN to keep forward-path SRv6 packets from being captured by the front door. The forward path is checked byte by byte for the decap and DA rewrite, and the return path byte by byte for the encap output.

The negative cases confirm drops for the following malformed packets:

- Inner type mismatch, and an overstated length in End.AS
- An unseeded End.AD cache, an SRH with TLVs, an odd `hdrlen`, and an odd `seq`
- End.AM with `SL=0`, no SRH, and a foreign DA

The server tests check the circuit lifecycle (orphan cleanup, owner-scoped flush, unbind on delete) and field scopes against live maps. The E2E tests are in `examples/end-{as,ad,am,an}/`; they bring up an SR-unaware service in a netns and run traffic through the chain.
