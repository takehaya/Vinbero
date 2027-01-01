# BUM replication mode (settings.l2.bum_mode)

This setting chooses the hook at which the BUM (broadcast, unknown unicast, multicast) frames of a Bridge Domain (BD) are replicated. See [bridge_domain.md](bridge_domain.md) for what a BD is.

| Mode | Where frames are replicated | Local flood | Default |
|---|---|---|---|
| `tc` | `bpf_clone_redirect` in TC ingress (once per remote PE) | The kernel bridge | Yes |
| `xdp` | XDP devmap broadcast (`BPF_F_BROADCAST`) | XDP (the same devmap) | |

`tc` behaves as it always has, apart from the copy device below. Unless you set `xdp`, the instructions of the xdp mode do not run either: when the `bum_xdp_enabled` constant is 0, the verifier removes the xdp mode branches.

tc mode clones each remote copy of a BUM frame into the ingress of the copy device (`vinbero-bum`) that vinberod makes, where it is encapsulated and sent to the uplink. The copy device has no XDP program, so a copy never passes the XDP program a second time. tc reads a copy's request from `skb->cb` only on the copy device, or on the source AC the request names, where copies go without a copy device, and clears it before it sends the copy on, so two nodes on a direct veth do not take each other's copies for requests, also in generic XDP. See [fdb_vrf.md](fdb_vrf.md#bum-forwarding) for how it works and what happens when the copy device cannot be set up.

Native XDP gives successive BUM frames on each CPU different metadata so GRO keeps them separate before tc encapsulates them.
If a copy still reaches tc as a GSO packet, tc drops that remote copy and counts it in `BUM_TC_COPY_DROP`.
Otherwise segmentation on the uplink could leave each segment with the IPv6 Payload Length of the entire packet.
Local delivery continues.

With generic XDP, the kernel combines frames before XDP runs, so tc drops the remote copy of every aggregate in a flooded TCP stream, even if a veth uplink could carry it whole.
To avoid these drops, use native XDP or disable both GRO and TSO on the AC port and its peer.

## Flood slots and the number of nodes in a BD

The remote PEs of a BD go into `bd_peer_map` under `{bd_id, index}`. The index range decides each peer's role.

| index | Role | What goes there |
|---|---|---|
| 0-31 | Flood slots (where BUM copies go) | Peers from EVPN RT3 (End.DT2M), peers from `vinbero peer create`, plugin flood peers |
| 32-63 | Ethernet Segment peers (synthetic peers for EVPN aliasing, see [ecmp.md](ecmp.md)) | Peers that the BGP applier creates |
| 64-127 | Peers used only for known unicast | Peers from EVPN RT2 (End.DT2U), plugin unicast-only peers |

In both modes, BUM replication looks only at the flood slots (0-31). RT2 peers do not use flood slots. The number of nodes a BD can hold is therefore set by the number of flood slots.

- A BD can have up to 32 remote PEs, or 33 nodes including the local PE. Each remote PE uses one slot per RT3 peer.
- Peers from `vinbero peer create` and plugin flood peers use the same 32 slots. Every manual peer you create leaves room for one PE fewer. Repeating a `peer create` with the same values keeps the one slot.
- A BD can have up to 64 RT2 peers, one per End.DT2U SID of a remote PE.
- When no slot is free, `peer create` returns an error. A BGP route is not written, and a warning goes to the log. When a peer in the same range of that BD goes away and frees a slot, vinberod reinstalls all the EVPN routes it has received and writes the routes that did not fit before.

Replication walks only the slots that the BD uses. TC mode looks up `bd_flood_slots_map`, which holds per BD the bit set of slots that have a peer, and xdp mode looks up `bum_slots_map`, described in the next section. A BD with 2 remote PEs costs the work of 2 slots, not of all 32. The control plane sets a bit in `bd_flood_slots_map` before it writes the peer and clears it after deleting the peer. This map is not pinned, so it is rebuilt from `bd_peer_map` at startup.

For how many local AC devices and flood slot uplinks one BD can hold in xdp mode, see [Requirements and limitations](#requirements-and-limitations).

## The xdp mode path

Sending side (BUM that enters from an AC):

1. The XDP L2 headend learns the source MAC as usual. If the destination is multicast or misses in the FDB, it broadcasts the frame through the BD's devmap (`bum_flood_map[bd_id]`).
2. The devmap members are the local ACs, keyed by ifindex, and the remote flood slots, keyed by `0x80000000 | build number << 8 | index`. The value of a slot entry is the ifindex of the uplink toward that peer plus an egress program. All entries share one egress program, `bum_remote_egress`. If k peers sit behind the same uplink, that uplink has k entries, and the broadcast makes k copies for it. Local AC entries get the same egress program too, in generic and native XDP: it drops the copy back to the source AC in step 4, and in native XDP every entry needs it anyway, as explained in the Native XDP section below.
3. Right before the broadcast, the ingress program writes the frame's replication plan (called the plan below) into a per-CPU ring; see the next section for its layout.
4. It broadcasts with `bpf_redirect_map(BPF_F_BROADCAST)`, without `BPF_F_EXCLUDE_INGRESS`, so the input port gets a copy too, and the egress program drops it. That flag would also leave out the upper devices of the input port: a VLAN device on the port that is another AC of the BD, or that is an uplink. With more than 8 such devices, the kernel refuses the whole broadcast in `get_upper_ifindexes` and every copy of the frame is lost, which a trunk with a VLAN device per tenant reaches at 9 VLANs. Each BUM frame from an AC therefore costs one more copy, the one to its own port. In generic XDP each local copy also passes the egress program, so the kernel gives the copy a buffer of its own instead of a clone. The broadcast uses the same devmap that was looked up when the plan was written, so even while the control plane is replacing the devmap, the plan and the broadcast never see different versions.
5. For each copy, the egress program finds its own uplink's item in the plan and takes the next slot from it, applies H.Encaps.L2 or H.Encaps.L2.Red toward the peer in `bd_peer_map[{bd_id, slot}]`, and rewrites the MACs from the FIB result.

Local known unicast skips the bridge and uses `xdp_redirect_dev_as_arrived` to reach the FDB's output port. If the port requires a handoff, XDP first tries TC. Otherwise native XDP uses `bum_tx_map`, falling back to `bpf_redirect` on a miss. A frame whose output port is its input port is dropped. A BD with no devmap passes local known unicast to the bridge.

Receiving side (after End.DT2 or End.DT2M decap): on an FDB miss, instead of a redirect to the bridge, the frame is broadcast through `bum_local_map[bd_id]`, which holds local ACs only. Its entries carry the egress program too, which sends these copies as they are: in native XDP they carry no BUM metadata, and in generic XDP the ingress program writes a plan for the flood that marks it as `decap`. The DF and RX split horizon checks come before this and do not change. In a BD that mixes ports on no segment with ports on a segment, or that has ports on several segments, a flood that leaves out some ports is handed to tc as in tc mode, and tc sends it to the remaining ports; see [srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon).

The control plane rebuilds the devmap from `headend_l2_map`, `bd_peer_map` and the BD's mode, on every HeadendL2 create and delete and every BdPeer create, update and delete in the flood slots, at startup, and when routes change. A peer of the Ethernet Segment or unicast range (an RT2's or a segment's) is never flooded to, so writing it does not rebuild the devmap. It creates a new inner map and then replaces the entry in the outer map. The inner map's size is the number of entries it will hold (local AC devices plus slots) rounded up to a power of 2, with a minimum of 4. A broadcast walks every bucket of the DEVMAP_HASH, so a small BD gets by with a small devmap.

Each build gets a number, and the slot keys include it. Before the replacement, the control plane writes the set of slots that build put into the devmap, along with the number, to `bum_slots_map[bd_id]`. A frame read during a rebuild may get the number and the set from different builds, and even then it is never sent to the wrong place. If the number is not in the devmap, the key is not found and the frame takes the tc mode path. If the set is smaller, copies for the slots missing from it have no item in the plan, and the egress program drops them in step 3 below.

The ingress program looks up in the devmap only the slots in this set, with keys of that number. If even one is missing, the devmap it got belongs to another build, either because a replacement is in progress or because the kernel removed an entry when a device was unregistered, so the frame takes the tc mode path and counts `BUM_XDP_FALLBACK`. This keeps it from broadcasting copies for slots that have no plan item. A BD whose set is empty broadcasts through `bum_local_map[bd_id]`, which has no slot entries. A BD with no devmap, before one is created or when the BD has no local AC, falls back to the TC mode path and counts `BUM_XDP_FALLBACK`. The build skips an AC whose device is already gone and logs its BD ID and ifindex once per disappearance.
If a device disappears while its AC or uplink slot is being inserted, the build logs a warning, omits that entry and continues. When a device that exists cannot be added, the build fails instead, as described under [ECMP underlay](#ecmp-underlay).

For BDs that xdp mode cannot handle correctly, the control plane creates no devmap. There are five such cases.

- A BD with an IRB gateway (`vinbero vrf irb-attach`). Hosts resolve the anycast gateway by ARP/ND through the bridge, and xdp mode delivers BUM nowhere near it.
- A BD whose ACs do not all have the same VLAN ID. As explained below, xdp mode sends a frame with its VLAN tag as it is.
- A BD with more than 256 AC devices and slots in total.
- A BD whose flood slot peers sit behind 9 or more uplinks. As described in the next section, the plan holds up to 8 uplinks.
- A BD in which the uplink for a peer comes out differently depending on the AC; see [ECMP underlay](#ecmp-underlay).

Such a BD sends both BUM and known unicast through the same path as TC mode, that is, TC replication and the bridge, and its BUM is counted in `BUM_XDP_FALLBACK`. The reason is logged as a warning once, when the state changes. Once the configuration is fixed, the next build puts the BD back into xdp mode. MAC learning notifications keep coming from XDP learning in the meantime.

In an xdp mode BD, the kernel bridge does not learn MACs, so XDP learning and local frames whose source MAC has a remote entry are reported through a ring buffer (`fdb_event_rb`) and used for automatic EVPN RT2 advertisement. To keep a MAC flapping between two ports from filling the ring, move notifications are limited to 64 per second per CPU, and local hits on a remote entry are limited to once per second per MAC and 64 per second per CPU. See [srv6_bgp.md](srv6_bgp.md). FDB notifications from that BD's bridge are ignored, and reconciliation recovers missed adds and moves from `fdb_map` every FDB aging period.

In tc mode, including fallback, the watcher reads `fdb_event_rb` even when the bridge refreshes a returning host's entry silently.
The AC port itself must belong to the BD's bridge.
On an Ethernet Segment, XDP reports a source held by an RT2 only if `--auto-esi-routes` is enabled and the RT2 has the same nonzero ESI.
With this option, a local frame can also reclaim a dynamic remote entry learned from the core in either mode.
A missed report needs another eligible frame or live bridge learn.

Aging differs between modes as well. In a tc mode BD, local MACs the bridge holds are removed by the bridge's own aging (300 seconds by default), and that notification withdraws the RT2. MACs the bridge does not hold, which XDP relearned for hosts that talk only to remote ones, are removed once they go unused for 300 seconds, even with `fdb_aging_seconds: 0`, and their RT2 is withdrawn. MACs of an xdp mode BD never reach the bridge, so with `fdb_aging_seconds: 0` vinberod removes, every 30 seconds, the local MACs of that BD that have gone unused for 300 seconds and withdraws their RT2, making up missed events at the same time.

### Replication plan

Copies of the same frame have the same contents, and copies toward the same uplink also have the same output device. From a copy alone, the egress program cannot tell which peer it is meant for. So right before the broadcast, the ingress program writes a plan for each frame.

| map | Type | Contents |
|---|---|---|
| `bum_seq` | `PERCPU_ARRAY` (1 entry, u64) | A per-CPU sequence number. `seq = (*p)++` for each BUM frame that enters from an AC, and in generic XDP for each flood after decap too (its plan only says `decap`) |
| `bum_plan_ring` | `PERCPU_ARRAY` (1024 entries, 128 bytes each) | The frame's plan, at position `seq & 1023` |

A plan contains the following.

- `seq` (for matching), the source AC's ifindex and `vrf_id`, `bd_id` and the frame length
- An item for each uplink, up to 8: the uplink's ifindex, the set of slots to send to (32 bits, bit i for slot i, handed out in ascending order), their count `n`, the number handed out so far `next_idx`, and a `local` flag indicating whether the device is also a local AC of this BD, set to 0 if it is the source AC itself. An item is made for every uplink that has a slot entry in the devmap, even when there are 0 slots to send to.
- `ctx->data` at ingress, used to detect shared buffers as described later

The slots to send to are decided at ingress. They are the slots that are in the `bum_slots_map` set, have an entry in the devmap (that entry's ifindex is used as the uplink), have a peer in `bd_peer_map`, do not have `HEADEND_FLAG_FLOOD_EXCLUDE`, and are not in the same Ethernet Segment as the source AC under RFC 9252 split horizon. The rules are the same as in `tc_dispatch_bum_clones` in TC mode, and slots removed by split horizon are counted in `SPLIT_HORIZON_TX`. The encap headers are not in the plan; the egress program looks them up in `bd_peer_map`. Putting the headers in the plan would need room for the number of CPUs × 1024 × 32 slots.

The egress program does the following.

1. It decides which `seq` and source AC it is handling. In generic XDP, they are this CPU's latest seq (`bum_seq` − 1) and `ctx->ingress_ifindex`. In native XDP, it reads them from the metadata the copy carries, as described below.
2. It looks up `bum_plan_ring[seq & 1023]` and checks that the plan's `seq`, source AC and frame length match the copy. If they do not, it drops the copy and counts `BUM_PLAN_STALE`.
3. It finds the uplink's item by `ctx->egress_ifindex` and sets `idx = next_idx++`. If there is no item, the device has no slot entry, which means the copy is for a local AC, and it sends the copy as is with `XDP_PASS`. But if the device is the source AC, the copy is its own frame back and is dropped without a count. If the device is not a local AC of the BD (a key of the flood devmap), it drops the copy and counts `BUM_PLAN_SURPLUS`. That copy belongs to a slot that the plan missed because it read the slot set during a rebuild, and it must not leave on the uplink without encap.
4. If `idx < n`, it encapsulates the copy toward the peer of the `idx`-th slot in the set, checks that the FIB output matches the entry's uplink, and sends it with `XDP_PASS`.
5. If `idx == n` and `local` is 1, it sends the copy as is with `XDP_PASS` as the copy for that device's local AC. All the copies are identical, so it does not matter which one serves the local AC.
6. Otherwise it drops the copy and counts `BUM_PLAN_SURPLUS`. The devmap has one entry for each peer behind the uplink, so a copy is left over for every slot that ingress removed through split horizon or `HEADEND_FLAG_FLOOD_EXCLUDE`. When the input port is also an uplink, its first copy past the slots is the source AC's own (`local` is 0 there), and it is dropped without a count.

### Why "the latest seq" is enough

A generic XDP broadcast runs the devmap program of each copy in turn, right after the ingress program returns, on the same CPU and within the same call chain: `do_xdp_generic` → `xdp_do_generic_redirect` → `dev_map_redirect_multi` → `dev_map_generic_redirect`. BH is disabled in this section: it runs in the NAPI or backlog softirq, or under `local_bh_disable` in threaded NAPI, tun and so on. The ingress program of another frame cannot cut in on the same CPU, so the latest seq of this CPU, as the egress program of a copy sees it, is always the seq of that copy's frame. Generic XDP does not pass metadata to devmap programs, so the seq cannot travel with the frame.

PREEMPT_RT kernels are the exception. Without `CONFIG_PREEMPT_RT_NEEDS_BH_LOCK`, BH-disabled sections can take turns on the same CPU, and the assumption breaks. On a kernel where `/sys/kernel/realtime` is 1, vinberod refuses to start in xdp mode, generic or native. The update of `bum_seq` also assumes that BH-disabled sections do not take turns.

The address in `ctx->data` cannot identify a frame. On kernels with the fix described in [Kernels where copies share a buffer](#kernels-where-copies-share-a-buffer), each copy that has an egress program is duplicated into its own buffer, and its address does not match the one at ingress. Matching against the plan therefore uses the source AC and the frame length in addition to the seq.

### Native XDP (driver mode)

Native XDP collects redirected frames in bulk queues per CPU and output device, and runs the devmap programs in one batch at the flush at the end of the NAPI poll via `bq_enqueue` and `bq_xmit_all`. By then, this CPU's latest seq may belong to a later frame. Right before the broadcast, the ingress program writes 16 bytes of `struct bum_xdp_meta` (a marker, the source AC and the seq) in front of the frame. A broadcast copy (`xdpf_clone`) duplicates the frame with its headroom, so every copy carries the same metadata. The egress program reads the seq and source AC from it and removes the metadata before encap. The flush runs on the same CPU in the same poll, and the number of frames in one poll (the NAPI budget) is far below the ring's 1024 entries, so a plan is used before it is overwritten. If it ever is overwritten, the seq check gives `BUM_PLAN_STALE`.

Which slot of its uplink's item a copy takes is decided by the plan's `next_idx`. The plan is per CPU and the item is per uplink, so this is state per CPU and output device. Copies for the same uplink go into the same bulk queue and are processed in order on the same CPU.

The native XDP bulk queue has one more property. After a flush, `bq_enqueue` records the devmap program of the first frame that enters the queue, and runs that program on every frame in the queue until the end of the poll. If a frame with no program enters first, the BUM copies to that device in that poll skip the egress program, and the copies for remotes go out without encap. In the other direction, local copies that land in a queue with a program have to be told apart from remote copies. To prevent these problems, when xdp mode runs on native XDP, the egress program always runs in the queues of the devices that the BD devmaps send to.

- Every entry of the two BD devmaps (`bum_flood_map`, `bum_local_map`), local AC entries included, gets the egress program. The program sends a frame without BUM metadata, a flood copy after decap, as it is. Copies with metadata are sorted out by the plan. A copy to a device with no slot entry is for that device's local AC, so the program removes the metadata and sends it as is.
- Every redirect to a device that a BD devmap sends to, local ACs and slot uplinks alike, goes through `bum_tx_map`, which maps ifindex to `{device, bum_remote_egress}`. Every redirect in the main program uses `xdp_redirect_dev`, which sends through this map to output devices listed in `bum_tx_map` and with `bpf_redirect` to the rest. A device that takes no XDP redirect is handed to tc before this map is looked up; see [forwarding_model.md](forwarding_model.md#redirects-to-devices-that-take-no-xdp-redirect). A frame handed to tc enters no queue. The egress program sends frames without metadata, which are unicast, as they are. The control plane adds the devices a BD devmap sends to into `bum_tx_map` before it installs that devmap. Devices once added are never removed; a frame to a device that no BD uses any more only passes through the egress program once.
- The ingress program first replaces the metadata of an arriving frame with 4 zero bytes of its own ([forwarding_model.md](forwarding_model.md)), because a frame redirected from native XDP on another host can arrive still carrying that program's metadata.
- Thanks to these rules, even when one device is both an AC and an uplink, in the same BD or in different BDs, every frame that enters that device's queue goes through the egress program. Whatever order the BDs are built in, no copy without the program gets mixed in.
- When it adds a new device to `bum_tx_map`, the control plane waits 10 ms before installing the BD devmap, so that any NAPI poll that redirected to that device without a program just before the addition can finish. When it rebuilds all BDs, it adds the devices of every BD first and waits only once. Before the XDP program is attached, during the build at startup, it does not wait.
- A BD whose devices cannot be added to `bum_tx_map` (256 entries) gets no devmap and runs in tc mode, with a warning and `BUM_XDP_FALLBACK`.

In native XDP every copy has its own buffer, so the problem described in the next section does not arise, and the startup check is skipped.

### Kernels where copies share a buffer

On kernels without "bpf: Run generic devmap egress prog on private skb", the copies of a generic XDP broadcast (`skb_clone`) all share one packet buffer. A header that the egress program writes in front of the frame lands in the shared part, so every copy waiting to be sent carries the header written last. xdp mode writes a header for a different peer into each copy, so it cannot work on such kernels.

vinberod checks for this at startup by trying it out.

1. It creates a throwaway network namespace and puts a veth pair in it.
2. It attaches a generic XDP program to one end. The program broadcasts each frame it receives to two devmap entries that point to the same veth. The egress programs of the two entries each write a different value into one byte of the frame.
3. It sends 3 frames from the other end through an ordinary AF_PACKET socket and compares the values in the copies that come back. If the two copies of one frame carry different values, the copies are in separate buffers.

The check takes about 40 ms. The namespace and the veth in it are removed when the check ends.

If the copies shared a buffer, or if the check itself failed, for example because a network namespace could not be created, vinberod runs the BDs configured for xdp mode in tc mode. It logs a warning with the reason (`xdp BUM replication unavailable on this kernel`) and counts those BDs' BUM frames in `BUM_XDP_FALLBACK`. Local flooding and MAC learning are left to the kernel bridge, as in tc mode.

The egress program also detects sharing, as a safeguard. If a copy's `ctx->data` is the same as the ingress address recorded in the plan, the copy is taken to sit on a shared buffer. On a shared buffer only the first copy is encapsulated, and the second and later copies are dropped and counted in `BUM_SHARED_BUFFER`.

## Requirements and limitations

- xdp mode runs on generic XDP or native XDP, configured with `internal.bpf.device_mode: generic` or `driver`. Offload is not supported.
- It cannot be used on PREEMPT_RT kernels; vinberod refuses to start.
- Generic XDP needs a kernel that gives each broadcast copy its own buffer. On other kernels the BDs run in tc mode, as described in [Kernels where copies share a buffer](#kernels-where-copies-share-a-buffer).
- Native XDP needs two things. The AC's driver must handle XDP metadata, which is the same condition as for the VNBU marker of tc mode. With a driver that cannot, BUM frames take the tc mode path and count `BUM_XDP_META_FAIL`, and as in tc mode no remote copies are made, leaving only the bridge's local flood. And every device that frames are redirected to must accept XDP redirects: its driver must have `ndo_xdp_xmit`, and for veth, the peer must have an XDP program or GRO enabled. The BD devmap sends in XDP only; the hand-over to tc for devices that take no XDP redirect ([forwarding_model.md](forwarding_model.md#redirects-to-devices-that-take-no-xdp-redirect)) does not apply to it. Unicast redirects to the devices a BD devmap sends to, ACs and uplinks, also go through the egress program once, which makes them a little slower.
- In native XDP, do not `bpf_redirect` to a device that a BD devmap sends to from any XDP program on the same host other than vinbero's. A redirect that skips `bum_tx_map` breaks the rules above. vinbero plugins cannot call `bpf_redirect`, since the load-time check rejects it, so they are not a concern.
- Only the ACs registered with the BD's HeadendL2 are flooded. Other ports of the bridge and the bridge itself do not receive the frames.
- The AC's VLAN tag is carried as it is in local copies, known unicast and remote copies. If all ACs of the BD have the same VLAN ID, the result is the same as with the bridge when the bridge members are the ports themselves. Do not make the VLAN devices of the ACs bridge members: a frame from a remote PE keeps the AC's tag, and a VLAN device it leaves through adds a second one; see [bridge_domain.md](bridge_domain.md#setups-the-data-plane-cannot-serve). In xdp mode this happens only to the frames that fall back to the bridge (`BUM_XDP_FALLBACK`), and in tc mode to every BUM frame the bridge floods and to a known unicast while the FDB entry the bridge learned points at the VLAN device. In a BD that mixes ACs with different VLAN IDs, how a frame should look on the other ACs depends on the bridge configuration, and different VLANs on the same port reach each other only through the bridge. Such BDs therefore run in tc mode.
- A devmap holds up to 256 entries per BD, counting local AC devices and up to 32 remote slots. A BD can have up to 8 flood slot uplinks, and there can be up to 4096 xdp mode BDs. BDs that do not fit run in tc mode.
- `bum_plan_ring` uses 128 KiB per CPU, which is 128 bytes × 1024 entries. `bum_slots_map` (512 KiB) and `bd_flood_slots_map` (256 KiB) do not depend on the number of CPUs.
- The egress program cannot change the output device. A copy whose FIB result differs from the devmap's uplink is dropped and counted in `BUM_UPLINK_MISMATCH`. See [ECMP underlay](#ecmp-underlay) for how the control plane picks the uplink and follows changes.
- The egress program cannot hand a copy whose next hop has an unresolved neighbour entry to the kernel to resolve it, as the main program does with `XDP_PASS`. So every time it builds a devmap, the control plane makes the next hop of each slot's uplink (the route's gateway, or the peer itself when it is on-link) a managed neighbour entry using `NTF_EXT_MANAGED`, shown as `managed extern_learn` in `ip neigh`. The kernel resolves such an entry even with no traffic and keeps it resolved. While the next hop does not answer, the kernel keeps trying to resolve it periodically; `extern_learn` is set so that the neighbour GC does not remove an entry that is failing. Static entries (permanent, noarp) and entries already marked `NTF_EXT_MANAGED` are left as they are. Entries that the BUM manager marks as managed carry protocol 241 (`ip neigh show proto 241`) and remain when no slot uses them any more and after vinberod stops. Copies whose neighbour is not resolved yet are dropped and counted in `BUM_EGRESS_NO_NEIGH`.
- Make the uplink MTU at least "inner frame + outer IPv6 + SRH", because the devmap's MTU check uses the length before encap.
- In generic XDP, a broadcast through a devmap stops at the first member the kernel refuses: a device that is down (no `IFF_UP`), or one whose MTU is smaller than the frame. The members after it in the devmap get no copy, while `BUM_XDP_FLOOD` still counts the frame. So in generic XDP the control plane leaves an AC or a slot's uplink that is down out of the BD's devmaps, and puts it back when the device watch sees it come up; a slot left out this way is logged like one whose uplink cannot be resolved. While vinberod is stopped under `graceful_restart`, nothing rebuilds the devmaps, so a member that comes up during the outage gets its copies from the next start, and one that goes down during it ends the broadcast for the members after it until then. A carrier loss alone does not stop the broadcast. The MTU cannot be handled that way: give every AC of a BD the same MTU, and set the uplinks to at least that much plus the encapsulation overhead. When a member has a smaller MTU than one of the BD's ACs, vinberod logs one warning that names both. Native XDP passes over a refused member, so only that member misses the frame; there the devmaps keep a member that is down.
- In native XDP, the remote copies of one BUM frame, one per slot, enter the uplink's XDP transmit queue together. The kernel wakes the receiving side at the flush at the end of the NAPI poll, so when one poll receives many BUM frames, some copies may not fit in the destination's queue. The receive ring of a veth holds 256 frames, which is 8 BUM frames for a BD with 32 slots. The kernel drops the copies that do not fit and counts them in `tx_queue_<n>_xdp_xmit_errors` of `ethtool -S` on the sending veth. In vinbero's stats they remain counted in `BUM_EGRESS_TX`, where the egress program encapsulated them.
- A BD's flood devmap has the egress program on its remote slots, and the egress program uses `bum_flood_map`, so they refer to each other in a cycle. For devmaps and maps of maps, the kernel has no mechanism like the one for `PROG_ARRAY` that empties a map when its last user reference goes away. Left alone, the maps and programs would remain after vinberod exits, about 2 MB each time including the per-CPU `bum_plan_ring`. vinberod empties `bum_flood_map` when it stops, which breaks the cycle. With `pin_maps` enabled, it pins the `bum_flood_map` of each load under `<pin_maps.path>/links/progs/<id>/`, so the next startup also empties and removes the ones left by a vinberod that crashed. The pin is made before the flood devmap is created, so that it can be found before the cycle forms. A load whose pin failed creates no flood devmap and replicates even xdp mode BDs through the tc path, counted in `BUM_XDP_FALLBACK`. If `pin_maps` is disabled and vinberod crashes, they remain until the host reboots. With `graceful_restart`, the program stays attached after vinberod stops and keeps flooding through the devmap, so the map is not emptied. The next vinberod empties it once that load's program no longer runs on any device: after the program has been replaced, at a startup with `graceful_restart` disabled, and at a startup where none of the pinned links uses that load, which covers loads from a startup that failed partway; see [persistence.md](persistence.md#attaching-the-xdp-program). The pins of a load that could not be emptied are kept, and the next startup tries again.

## ECMP underlay

Even when the routes to a peer are split across several uplinks (ECMP), xdp mode sends one copy to each peer over a single path. As in tc mode, the BUM flow label is 0, and the path to each peer does not change from frame to frame. The load is spread over the uplinks per peer.

Kernel multipath picks a next hop by a hash of the source, destination, flowinfo and L4 ports. The egress program's `bpf_fib_lookup` passes the peer's encap source as the source, the first segment as the destination, and 0 for everything else. So when the control plane looks up the uplink for the same peer, it gets the same answer only if it calls the same helper with the same arguments. The answer of `ip route get` with only a destination does not match, because the hash inputs differ. The uplink is therefore decided as follows.

- An XDP program without maps, `bum_uplink_probe`, is run with `BPF_PROG_TEST_RUN`. It calls `bpf_fib_lookup` through the same function as the egress program (`srv6_fib_lookup_v6_params`). The inputs are the BD's AC in `fib_params.ifindex`, the encap source in `ipv6_src` and the first segment in `ipv6_dst`. The AC's `vrf_id` is passed too, read from `ingress_vrf_map` as the front door does. If it is not 0, the main table is looked up directly, as the egress program does; see [vrf.md](vrf.md#outer-route-of-an-encap).
- The output `fib_params.ifindex` is the uplink and `ipv6_dst` is the next hop, which stays the destination if the route has no gateway. Both are known even with `BPF_FIB_LKUP_RET_NO_NEIGH`, so they are used as they are. The managed neighbour entry is made for this next hop. When more peers choose other next hops of the same ECMP, entries for those peers are added.
- If the BD has several ACs, the lookup is done per AC. The hash does not use the input device, but the choice of table (ip rules on iif for the AC, or a VRF) depends on the AC. ACs of a tenant VRF look up the main table directly and are not affected by ip rules. A BD in which the answer differs by AC, including one where only some ACs have a route, cannot be expressed by one devmap. Like a BD whose VLAN IDs differ, it gets no devmap and runs on the tc mode path, with a warning and `BUM_XDP_FALLBACK`. The tc mode path looks up the FIB on the AC for each frame, so it sends according to each AC's table. The tc mode path also drops copies whose neighbour is unresolved, so even for such a BD the control plane manages the neighbour entry of every next hop that any of the ACs chose. When the ACs' answers agree again at a rebuild, the BD returns to xdp mode. An AC whose device has disappeared is ignored. When different ACs choose different next hops on the same uplink, the neighbour entry of each of those next hops is managed.

The route watcher batches the following triggers for 200 ms before rebuilding the devmaps of all BDs.

- Route notifications, and notifications for nexthop objects (`RTNLGRP_NEXTHOP`) and IPv6 ip rules (`RTNLGRP_IPV6_RULE`), because some changes, such as removing a group member or `nexthop_compat_mode=0`, produce no route notification.
- A route notification the netlink library could not decode (a seg6 encapsulation with an HMAC TLV, for example), which the subscription skips and reports. A message that another process sends to the route group, which the subscription also skips and reports, changes no route and triggers no rebuild.
- The egress program counting `BUM_UPLINK_MISMATCH` or `BUM_EGRESS_NO_NEIGH`, or counting a copy whose FIB lookup did not succeed in `BUM_EGRESS_DROP`; all of these are checked every second. A peer's next hop can change without any notification. Examples are a change to the hash fields of `fib_multipath_hash_policy` 3 or to the hash seed, the neighbour of a gateway in a hash-threshold nexthop group going FAILED or INCOMPLETE (that next hop stops being chosen until it comes back), carrier changes, and nexthops deleted when a device goes down. The rebuild looks up the uplink and next hop again and recreates the neighbour entries. A neighbour flush, for example on a carrier change, is recovered from here too. BD peers are also destinations for the keeper of encap next hops, so for an entry whose next hop is the same as an encap destination's, the keeper also recreates it about 200 ms after the flush and resolves it again as soon as the carrier returns; see [vrf.md](vrf.md#neighbours-of-encap-next-hops). This resync monitor (`bum_uplink_resync`) runs whether or not `enable_stats` is set.
- A retry every 30 seconds, made only while some slot is left out because its uplink could not be looked up, some BD runs in tc mode because its ACs' answers differ, some BD's build failed, an AC or uplink is left out of a devmap because its device is gone, or a slot's next hop could not be made managed, continuing until marking it succeeds or ten rebuilds in a row did not try it. Most of these produce no copies, so the counters cannot show them, and fixing the cause, such as an AC's forwarding sysctl, may emit no notification. For a left-out slot, the log gets one warning when the slot is left out and one when its cause changes, and debug-level messages during the retries.

These changes trigger a rebuild without the 200 ms delay.

- The start of these subscriptions at startup. A change between the first build at startup and the start of the subscriptions sends no notification to receive.
- Changes to the front door classification in `ingress_vrf_map` and `ingress_policy_map`. When an AC's `vrf_id` changes, the FIB lookup for copies from that AC changes.
- Changes to IRB gateways or policy also rebuild all BDs. A member link state or MTU change rebuilds only the affected BDs.

When building a BD's devmaps fails (creating a map, adding an AC or an uplink that exists to a devmap, reading the maps they are built from or the ingress VRF maps, running the uplink probe, or swapping the devmaps in), the BD's devmaps are removed and its BUM is replicated on the tc-mode path, because the old devmaps may still hold an AC that left the BD or miss a peer that joined. The tc-mode path reads the maps for every frame. The next hops of the slots the build resolved before it failed are still made managed. The 30-second retry above builds the BD again. A missing device is left out of the devmaps until the 30-second retry finds it again.
When a rebuild of every BD cannot read the maps it builds from (`headend_l2_map`, the IRB maps, the outer devmap maps), every BD's devmaps are removed and retried the same way.

For a BD whose devmap contents do not change in a rebuild, and whose entries are still in the actual devmap, the map is not replaced and only the neighbour entries are maintained. Unregistering a device makes the kernel remove its entries from the devmap, so the rebuild checks for that. Even if drops with a cause that does not go away continue, such as from an unresponsive gateway, the per-second rebuild costs no more than this. The retry of left-out slots works the same way.

Copies dropped before a rebuild are lost. Right after a route change, a few frames may be counted in these counters and dropped.

## Bridge features lost in xdp mode

| Feature | In xdp mode | Reason |
|---|---|---|
| STP / RSTP | Not available | BPDUs are flooded through the devmap too, and the bridge does not receive them |
| IGMP / MLD snooping | Not available | All multicast is flooded to the whole BD |
| Bridge netfilter (nftables bridge family, ebtables) | Has no effect | Frames do not pass through the bridge |
| Visibility in `bridge fdb show` | Not visible | Learned MACs are only in `fdb_map` (check them with `vinbero fdb list`) |
| An IP the operator puts on the bridge | Not available | BUM addressed to the host does not reach the host either |
| Vinbero's EVPN IRB gateway | The BD runs in tc mode | BUM falls back to tc so ARP and ND reach the bridge. In either mode, XDP checks the gateway MAC and can pass frames for local destinations to Linux |

Keep BDs that need these features in `tc` mode.

## Configuration example

```yaml
internal:
  bpf:
    device_mode: driver       # native XDP (generic also works)
settings:
  enable_stats: true          # to see the BUM_* counters
  l2:
    bum_mode: xdp             # default for all BDs (tc if omitted)
    bridge_domains:           # per-BD overrides
      - bd_id: 200
        bum_mode: tc          # this BD uses bridge features
```

The mode is set by the configuration at startup and cannot be changed while vinberod is running.

## Statistics counters

`vinbero stats show` (with `enable_stats: true`) shows the following additional counters.

| Counter | Meaning |
|---|---|
| `BUM_XDP_FLOOD` | BUM from an AC was broadcast through the devmap |
| `BUM_XDP_LOCAL_FLOOD` | A flood after decap was broadcast to the local ACs |
| `BUM_XDP_FALLBACK` | An xdp mode BD used the TC / bridge path (no devmap, a devmap from a different build than `bum_slots_map`, a BD configuration that xdp mode cannot handle, or xdp mode unavailable on this kernel) |
| `BUM_EGRESS_TX` | The egress program encapsulated a remote copy |
| `BUM_EGRESS_DROP` | The egress program dropped a copy (the peer disappeared after the plan was written, or encap or the FIB failed) |
| `BUM_UPLINK_MISMATCH` | The FIB output was not the devmap's uplink (dropped, and the devmap is rebuilt) |
| `BUM_PLAN_STALE` | The copy's seq, source AC or length did not match the plan (dropped) |
| `BUM_PLAN_SURPLUS` | The copy found no slot left in its uplink's plan item (dropped) |
| `BUM_SHARED_BUFFER` | The copy shared a buffer with other copies (the second and later copies dropped) |
| `BUM_EGRESS_NO_NEIGH` | The neighbour entry for the uplink's next hop was unresolved, and the copy was dropped (a rebuild resolves it) |
| `BUM_XDP_META_FAIL` | In native XDP, the AC's driver did not let the program write metadata, and the BUM frame took the tc mode path (also counted in `BUM_XDP_FALLBACK`) |

Copies dropped by split horizon are counted in `SPLIT_HORIZON_TX`, as in TC mode.

tc mode counts the copies it loses in two counters. `BUM_TC_CLONE_FAIL` counts the clones that `bpf_clone_redirect` did not make or deliver. `BUM_TC_COPY_DROP` counts the copies that tc dropped on the copy device or back on their source AC.

The main causes counted in `BUM_TC_COPY_DROP` are:

- A BD or slot out of range, or no peer in the slot.
- A peer excluded from flooding by `HEADEND_FLAG_FLOOD_EXCLUDE` or by sharing the source AC's Ethernet Segment.
- A copy tc did not take ([fdb_vrf.md](fdb_vrf.md#bum-forwarding)), a GSO packet, or a frame with more than two VLAN tags.
- No room for the outer headers, or no route or no resolved neighbour for the outer header.

Each clone of tc mode goes through the per-CPU backlog of the kernel (`netif_rx`), which holds `net.core.netdev_max_backlog` packets (1000 by default) for all devices of that CPU. One frame takes one place per flood peer, so a burst of 64 frames in a BD with 32 peers asks for 2048 places. The kernel drops what does not fit, and `BUM_TC_CLONE_FAIL` counts those clones. While the backlog is full, frames of other devices on that CPU that share the same backlog (veth, tun, or a NIC with RPS) are lost with them and counted in the second column of `/proc/net/softnet_stat`. With 16 or more flood peers, raise `netdev_max_backlog` or use xdp mode.
