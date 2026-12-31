# VRF object design

## Overview

In Vinbero, a VRF is a single first-class object. The Manager in `pkg/vrf` owns its identity, and ingress classification, the kernel device, BGP policy, and the MUP uplink are all expressed as facets attached to this object. There is no separate concept such as an "IngressVRF" or an "uplink instance": a VRF is always a VRF.

A VRF consists of the following elements:

- `name`: the only join key that ties all facets together.
- `vrf_id`: the numeric ID in the data plane. 0 is reserved for the global/default VRF (the underlay), and tenant VRFs receive 1 or higher.
- ingress access circuits (ACs): each `{interface, VLAN}` pair maps to this VRF's ID in `ingress_vrf_map`.
- kernel device facet (optional): the Linux VRF device that End.DT4/DT6/DT46 use for the FIB lookup after decap, with `table_id` selecting its routing table, `members` listing its ports, and `ifindex` identifying the device. A deviceless VRF without a kernel device is also valid, such as a MUP gateway that uses only ingress classification.
- bridge facet (optional): the Linux bridge to which End.DT2/DT2M deliver decapsulated frames, together with the `bd_id` that scopes the FDB and EVPN advertisements. An L2-only EVI without a kernel device is also valid.
- IRB (optional): a configuration that routes traffic from a bridge through an L3 VRF.

A BGP binding uses the VRF name to find or create this object. It sets route targets per address family, and a receive-only binding can omit the RD.
The MUP uplink uses `vrf_id` to distinguish identical F-TEIDs across different VRFs.

## Identity and vrf_id

`vrf.Manager` assigns `vrf_id` values. A VRF is created lazily the first time anything refers to it through `Ensure`, and each of these paths reaches the same VRF:

- adding an AC with `vinbero vrf ac-add`
- creating a kernel device with `vinbero vrf create`
- attaching a bridge with `vinbero vrf bridge-attach`
- creating a BGP binding with `vinbero vrf-bgp bind`, where `Ensure` runs before the binding is published so a concurrent route apply never sees a binding without an assigned `vrf_id`
- declaring an entry in `vrfs.entries[]` in the config

Assigned `vrf_id` values increase monotonically, and the ID of a deleted VRF is never reused for another VRF. Assigned IDs run from 1 to 4294967293. Once exhausted, operations that create a new VRF (such as `vinbero vrf ac-add`) fail rather than wrapping back to 0. That ensures state keyed by a `vrf_id` that outlives its VRF never points to another tenant. Assignments are persisted in `state.json`, so each VRF keeps the same ID across restarts.

The reserved name `global` always has ID 0 and cannot be used by a tenant. Adding an AC to `global` creates an explicit `{ifindex, vlan} -> 0` entry so underlay and control interfaces pass even under default-deny. Because the global VRF represents the underlay itself, `global` cannot have a kernel device or a bridge.

## Ingress facet

At XDP ingress, the data plane sends each packet through the ingress front door exactly once. It looks up `ingress_vrf_map` (`{ifindex, vlan} -> vrf_id`) and carries the result to downstream handlers in `tailcall_ctx.vrf_id`. The front door is enabled only while at least one AC exists or default-deny is enabled; when disabled, every packet belongs to `vrf_id` 0. Configurations that do not use VRFs forward everything with the global VRF's tables.

Basic AC rules are as follows:

- An AC belongs to exactly one VRF. Adding an AC already owned by another VRF is refused so the map never gets conflicting keys.
- `vrf.Manager` is the sole writer of `ingress_vrf_map`. `Reconcile` resolves every AC, and `ReconcileDevice` only the ACs of a port about to be attached.
- With default-deny enabled, packets from ACs not classified into any VRF are dropped or passed according to `deny_action`. To let underlay or control interfaces through, add ACs to the `global` VRF.
- ACs added with `VrfAcAdd` are saved in `state.json` and restored to their VRF after a restart. Remove unneeded records with `vinbero vrf ac-remove --vrf <name> --interface <ifname>`. If the config declares the same AC, it becomes a config AC and any `remove_with_interface` mark is cleared; if the config declares it in another VRF, it moves to the config's VRF.

When an interface for an AC added with `VrfAcAdd` later disappears or is renamed, vinberod handles it as follows:

- If the interface disappears, reconcile skips that AC so a pod veth disappearing before its AC is removed does not block operations on other ACs. A warning is logged once per missing AC. The AC stays until `VrfAcRemove` (`vinbero vrf ac-remove`) and takes effect again if an interface with the same name returns. The record is not removed automatically because removing it would classify that interface name into `vrf_id` 0.
- If the interface was renamed rather than deleted (the interface with the ifindex resolved by the previous reconcile still exists and still carries vinberod's XDP link), or if this cannot be confirmed, the AC is not skipped: the entry for that ifindex stays and a warning is logged once. Skipping it would classify packets from a still-attached port into `vrf_id` 0.
- If the interface was deleted and an interface moved in from another network namespace reuses its ifindex, the kernel has detached the XDP link, so the AC is treated as missing unless vinberod has since attached that interface. An AC for an interface that vinberod has not attached is also treated as missing once that interface is renamed.
- If an AC of another VRF names the interface by its new name, that AC resolves by name and takes the port regardless of VRF name order. The old AC is skipped as missing (or removed if marked `remove_with_interface`), and a warning is logged once.
- When vinberod tracks the rename of an attached device (see [device_attach.md](device_attach.md#cleaning-up-after-interfaces-that-disappear)), runtime ACs naming that interface take the new name in memory and in `state.json`, keeping the port in its VRF across restarts; config ACs keep their original name. From then on, `VrfShow` lists the AC under the new name and `VrfAcRemove` removes it under the new name, while removing the old name succeeds as a no-op like any absent AC.
- Updated ACs are written before the device's new name so a crash between the two writes never leaves the port attached without its AC on the next start. An AC is not renamed if another AC already uses the new name on the same VLAN; a warning names the conflict and that existing AC determines the port's VRF.
- An AC whose rename has not been followed or could not be renamed keeps the port until the interface is deleted or the AC is removed with `VrfAcRemove`. After a restart, reconcile does not know the previous ifindex and treats the interface as missing, so the port leaves the VRF; remove that AC and add one under the new name. Renames while vinberod is stopped cannot be tracked either.

ACs declared in `vrfs.entries[].acs` in the config are handled as follows at startup and at runtime:

- Startup fails if a config AC's interface cannot be resolved at startup so configuration mistakes do not go unnoticed.
- If the interface is deleted after startup, vinberod logs a warning once and skips only that AC, allowing operations on other ACs and policy to continue. If an interface with the same name returns, the AC takes effect again on the next reconcile. Naming that AC in `VrfAcAdd` before the interface returns yields an error so you can tell it is inactive. Restarting while the interface is still absent causes startup to fail, so remove unused ACs from the config as well.
- When vinberod confirms that its XDP link is still on a renamed port, it keeps the entry for that ifindex and logs a warning.
  If another interface takes the old name, reconcile also programs the new port.
  The former port keeps its entry until the first full reconcile after detach, unless the AC is removed, another AC claims that VLAN on the port or vinberod restarts first.
  Before that reconcile, [reattaching under the new name](device_attach.md#renames-and-reused-ifindexes) without a replacement AC for that tenant VLAN fails.
  If vinberod cannot check the attachment and no interface has the configured name, reconcile fails and leaves `ingress_vrf_map` unchanged.

Adding `remove_with_interface` to a `VrfAcAdd` AC (`vinbero vrf ac-add --remove-with-interface`) cleans it up automatically when its interface disappears:

- On the first reconcile after the interface disappears, vinberod removes that AC from the VRF and from `state.json`, and logs an info message. Reconcile runs at startup and on every AC and policy RPC.
- This is intended for callers that re-add the AC each time they create the interface. The CNI plugin marks pod veth ACs this way; see [cni.md](cni.md#when-vinberod-is-unreachable). Because a veth name is fixed per pod and only an ADD for the same pod recreates it (adding the AC before attaching XDP), there is no window where the port classifies into `vrf_id` 0.
- An interface counts as gone only when a lookup by name returns "does not exist"; netlink errors do not remove the AC. Renaming the interface does not remove it either, unless another VRF's AC claims the port under the new name or vinberod's XDP is not attached to the interface. After a restart, an AC that was not renamed with its interface counts as gone.
- The mark appears on ACs in `VrfShow` and `VrfAcAdd` responses. Re-adding the same AC updates the mark to the request's value starting with that request's reconcile. Re-adding an already-missing AC with the mark removes it during that reconcile.
- Marked ACs are removed only after the data plane write succeeds, so a failed write leaves the AC intact.
- At restart, if an interface is missing, an unmarked AC is skipped with a warning and its record is kept, whereas a marked AC is removed.

VLAN tags and exact-match lookup follow these rules:

- The VLAN in the key is the tag present in the frame as XDP sees it. A NIC with RX VLAN offload enabled strips the tag before XDP, causing tagged frames to look up as `{ifindex, 0}` and QinQ frames stripped of their outer tag to look up by their inner tag. vinberod disables RX VLAN offload when attaching a device if the device allows it, and warns when it cannot; see [device_attach.md](device_attach.md#rx-vlan-offload).
- The front door looks up `{ifindex, vlan}` by exact match. When default-deny is enabled, any `{ifindex, vlan}` without an AC follows `deny_action`.
- When default-deny is disabled and a tagged frame's `{ifindex, vlan}` has no AC while the untagged side of the same port (`{ifindex, 0}`) is a tenant VRF AC, the frame does not enter `vrf_id` 0. Only an operator-configured service proxy return (`IFACE-IN`) or L2 headend circuit on that `{ifindex, vlan}` can accept it; otherwise XDP drops it before L3 or SID processing, preventing a tenant from entering `vrf_id` 0 by injecting an unused VLAN tag.
- When default-deny is disabled on a trunk whose untagged side belongs to the underlay (no AC, or a `global` AC), tags without an AC enter `vrf_id` 0. Untagged frames arriving on a port with only VLAN ACs also enter `vrf_id` 0; enable default-deny if you need the same isolation there.

Interface name resolution during reconcile works as follows:

- Reconcile resolves every AC's interface name to an ifindex and writes `ingress_vrf_map`. An ifindex resolved by the previous reconcile is reused only if the kernel confirms via `SIOCGIFNAME` (which does not acquire `rtnl_lock`) that the interface still carries that name. Only new or unconfirmed ACs are queried by name over netlink. Because an interface name is unique within a namespace, a confirmed ifindex matches what a netlink lookup would return; a veth recreated with the same name gets a new ifindex and is looked up again.
- When reconcile skips a config AC whose interface is missing, it resolves all ACs again and writes only if the result matches the previous pass. Because names are resolved one by one, this prevents an interface recreated or renamed mid-pass from causing an active port's AC to be skipped. If results still disagree after 10 passes, reconcile fails.

For details on how VRF classification fits into the lookup chain, see [forwarding_model.md](forwarding_model.md).

### Local SIDs and ACs

Only packets from an ingress classified into `vrf_id` 0 look up the local SID table (`sid_function_map`). An IPv6 packet from an AC of a tenant VRF does not execute a SID behavior even if its destination matches a local SID of this node. Like any other packet, it proceeds to the headend lookup and, on a miss, goes to the kernel via `XDP_PASS`. Inside the tenant's address space, an address equal to a provider SID is an ordinary tenant address, so XDP does not drop it.

There are no per-SID exceptions: SIDs never run on an interface classified as a tenant VRF AC. For instance, if you make the N3 interface an AC of a VRF, End.M.GTP6.D does not run on IPv6 GTP-U packets arriving there; they proceed to the VRF's headend lookup and then to the kernel on a miss. Leave interfaces that receive SRv6 without an AC, or assign them to the `global` VRF.

This gate protects only local SIDs processed in XDP on this node. Packets handed to the kernel are governed by the kernel's VRF table. Tables of VRFs created or adopted by Vinbero end in an unreachable default (see [Kernel device facet](#kernel-device-facet)), so destinations absent from the table stop there instead of falling through to the main table, including packets addressed to another PE's SID unless the table contains a route to the locator range. The gate does not protect against these cases:

- You add a route to the locator range (or a default route) in the VRF table, letting packets exit to the underlay and reach another PE's SID from the underlay side.
- The VRF was created with `no_unreachable_default`, or the VRF device is not managed by Vinbero, allowing unmatched lookups to fall through to the main table.
- An `ip rule` before the l3mdev rule (prio 1000) selects another table. For example, a tenant packet matching `ip rule add ... lookup main` at prio 100 is forwarded using the main table without consulting the VRF table. Because the kernel permits rules before l3mdev, Vinbero does not block them, though it logs a warning when it detects one; see [l3mdev rule](#l3mdev-rule). Do not place rules that can match tenant packets ahead of the l3mdev rule. Lookups that XDP performs directly on a VRF device (decap with a VRF specified, and End.T / uT) do not walk rules and are unaffected; see [ip rule and the cost of FIB lookups](#ip-rule-and-the-cost-of-fib-lookups).
- The interface added as an AC is not enslaved to the VRF device, so the kernel looks up its packets in the main table. Such an AC works, but headend misses reach the global table.
- A kernel `seg6local` route exists for the same SID, so the kernel executes it on packets XDP passes up.

Enslave tenant interfaces to the VRF device and add them as ACs of the same VRF. Without the AC, outer encapsulation lookups for packets from that interface stop at the VRF table; see [Outer route of an encap](#outer-route-of-an-encap).

### Outer route of an encap

The outer IPv6 header of an encapsulated packet belongs to the underlay, so `bpf_fib_lookup` looks it up in the main table. How that lookup runs depends on the ingress `vrf_id`:

- Packets with `vrf_id` 0 are looked up on the ingress interface through `ip rule`, so underlay policy routing applies.
- Packets from a tenant VRF AC look up the main table (table 254) directly with `BPF_FIB_LOOKUP_DIRECT | BPF_FIB_LOOKUP_TBID` instead of using the ingress interface. If the ingress is enslaved to a VRF device, looking up on the ingress would follow the l3mdev rule into the VRF table and either hit the unreachable default or follow a tenant route covering the SID. Because this lookup skips `ip rule`, neither policy routing nor alternate tables selected by `ip rule` apply to the outer header of tenant packets, even when the ingress is not enslaved to a VRF device.

This direct lookup requires `BPF_FIB_LOOKUP_TBID` in `bpf_fib_lookup`, available in Linux 6.5 and backported to stable kernels such as 6.1.192. Before loading programs, vinberod checks kernel support and operates in one of two modes:

- Kernels supporting TBID: tenant packets look up the main table directly, and managed VRF tables are closed with an unreachable default; see [Kernel device facet](#kernel-device-facet).
- Kernels without TBID: every packet is looked up on the ingress interface. Because a closed table would drop encapsulated packets from an enslaved ingress, VRF tables stay open: no unreachable defaults are added, any defaults added by an earlier run are removed at startup, and a one-line warning is logged at startup. Tenant packets that miss the VRF table fall through to the main table.

Setting `internal.bpf.fib_lookup_tbid: "off"` (the default is `"auto"`) forces the second mode even on kernels that support TBID.

This outer lookup applies to the following encapsulation paths:

- H.Encaps and H.Encaps.Red (IPv4 and IPv6), and H.Insert and H.Insert.Red
- The H.Encaps.L2 family, MUP's H.M.GTP4.D and GTP6 headends, and service proxy returns (End.AS, End.AD, and End.AM)

The `vrf_id` selected by the front door travels in the tail-call context, so outer lookup adds no extra map lookup per encapsulation.

BUM replication (TC clones and devmap egress in `xdp` mode) looks up the outer header the same way using the source AC's `vrf_id` read from `ingress_vrf_map`: once when planning replication in `xdp` mode, and once per clone in TC. The control plane probe that chooses the uplink for flood destinations (see [bum_mode.md](bum_mode.md#ecmp-underlay)) uses the same per-AC value so probing and replication agree. As with unicast encapsulation, `ip rule` does not apply to the outer header of BUM from a tenant VRF AC.

L2 headend circuits interact with closed VRF tables. BUM replication looks up on the source L2 headend circuit's port, and if the circuit's `vrf_id` is 0, that lookup walks `ip rule`. If that port is enslaved to a VRF device with a closed table, both unicast encapsulation and BUM copies stop at the VRF table.

Whether a VRF is closed is determined per routing table. If even one Vinbero-managed VRF without `no_unreachable_default` uses a table, every VRF on that table is closed, including opted-out VRFs and unmanaged VRF devices sharing the table. Ports of VRFs whose table is used only by unmanaged or opted-out VRFs remain unrestricted.

For closed VRFs only, the following operations are refused regardless of the circuit's `vrf_id`, including circuits that are also ACs of the VRF:

- Creating a circuit with `HeadendL2Create` on a port of a closed VRF.
- Placing a port that has a circuit into a VRF that closes via `VrfCreate`. Besides the requested members, this checks ports already enslaved on an adopted device, and when closing a previously open table it also checks ports of other VRF devices using that table, unmanaged devices included.

If startup finds an L2 headend circuit on a port whose table a managed VRF would close, vinberod leaves that table open for the rest of the run rather than aborting startup, logging one warning naming the table, port, and circuit. `vinbero vrf show` (`table_held_open` in `VrfShow`) reports that the table is open and identifies the circuit holding it open. To close the table, delete the circuit and restart; if keeping it open is intended, opt out every managed VRF sharing that table, which also silences the warning.

This check runs in `pkg/netresource` when creating or adopting VRF devices, before adding unreachable defaults or enslaving ports to a closed table:

- Checked ports include all current ports of every VRF device using the table, recorded members of managed VRFs using the table, config-declared members for those VRFs, and members about to be enslaved. Because this set is identical regardless of VRF processing order, the per-table decision is order-independent.
- All route additions and enslavements go through this check, so neither startup reconcile nor `vrfs:` in the config can bypass it. API-created circuits are restored from state into `headend_l2_map` beforehand (see [persistence.md](persistence.md#l2-headend-circuits)), so they participate even when maps are not pinned.
- Because startup has no RPC caller to refuse, any table with a circuit is held open instead of closed; vinberod removes routes it previously added to that table and continues booting.
- A table counts as open only after the unreachable default is gone. If removal fails or an externally added unreachable default remains, the table stays marked closed, an error is logged once, the record is kept, and the next create or startup retries.
- Any post-startup create that would produce this conflict is refused. If a port with a circuit is enslaved outside Vinbero to a closed VRF after startup, the next startup holds that table open as described above.

An interface enslaved to a closed VRF device without being added as an AC gets `vrf_id` 0, so its outer encapsulation lookup runs on the ingress interface and is dropped by the VRF table's unreachable default. Fix this by adding the interface as an AC of the VRF (`vinbero vrf ac-add` or `vrfs.entries[].acs`) or setting `no_unreachable_default` on the VRF.

Warnings for members of closed VRFs work as follows:

- At startup, after attaching XDP, vinberod warns about each member of a closed VRF that XDP classifies but no AC of that VRF covers, including VLAN subinterfaces of XDP ports; for example, AC `{eth1, 100}` covers `eth1.100`. Members outside XDP such as dummy devices, bridges, and SVIs are skipped. Creating a VRF with members and then adding ACs does not trigger this warning.
- `VrfAcRemove` checks closed VRF members after releasing its lock, skipping ports known to have no Vinbero XDP attachment. Because Linux can reuse saved ifindexes, it identifies the VRF device by name or altname and table, skipping the check if the device is not found.
- For an untagged AC with a known ifindex, it checks only that port. For a tagged AC, it inspects VRF members and VLAN parents to find the ports covered by the removed AC. If attachment state is uncertain and the ifindex is unknown, it checks all members even for an untagged AC, so warnings for other members can recur.
- `vinbero vrf show` lists affected ports in `members_without_ac`. `VrfShow` reads all host interfaces unless the request sets `skip_member_check`, which the CNI plugin sets on pod ADD so the list is empty in that response.

A local SID without a VRF also accepts packets arriving on ports enslaved to a VRF device. Because only `vrf_id` 0 packets look up local SIDs, an enslaved port with no covering AC still sends packets with `vrf_id` 0 to the SID table. A SID without a VRF performs its FIB lookup on the ingress port where XDP runs, hitting the VRF table if an l3mdev rule exists or the main table if not, depending on host state that Vinbero does not control.

vinberod warns about ports where XDP runs that are enslaved to a managed VRF device and receive `vrf_id` 0 packets. ACs and ports are matched by ifindex just like in the data plane, using each AC's last ifindex successfully written to `ingress_vrf_map`: an AC skipped by reconcile covers no port until the next reconcile writes it even if an interface with that name returns, and an AC specified by altname covers its port. VLAN subinterfaces are excluded because XDP and its lookup run on the parent port. Such `vrf_id` 0 packets arrive in two cases:

- The `global` VRF owns any AC on the port, for any VLAN.
- No VRF owns the untagged AC `{port, 0}` and default-deny is disabled.

Local SID warnings apply to both open and closed VRFs:

- At startup, vinberod warns once per affected port, skipping ports already covered by the closed VRF member warning.
- When `SidFunctionCreate` creates a SID that looks up routes on the ingress port, vinberod reports the affected ports and SIDs in one warning. SIDs added by config, BGP, or plugins do not trigger this check.
- Removing an AC triggers only the separate closed VRF member check above. `members_without_ac` also includes ports flagged by the local SID warning. Neither warning blocks operations; fix the setup by adding the port as an AC of its VRF or releasing it from the VRF device.

Which SIDs look up on the ingress port depends on behavior:

- `End.T`, `End.DT4` / `DT6` / `DT46`, `uT`, and `End.T(REP)` look up on the ingress port only when `vrf_name` is omitted; with `vrf_name`, they look up on that VRF device. Other behaviors do not use `vrf_name`.
- `End.AS` and `End.AD` look up on the ingress port only when the inner packet is IPv4 or IPv6 and `service_mac` is unset.
- `End.DX2`, `End.DX2V`, `End.DT2`, and `End.DT2M` forward without a FIB lookup and are excluded. The route they look up for a no-SRH IPv4 or IPv6 payload only decides whether to drop it or hand it to the kernel.
- `End.AM` sends to a static MAC and is excluded. `End.M.GTP6.D.Di`, `End.BM`, `End.S`, and `End.BPF` hand packets to the kernel and are excluded.
- Every other behavior, including plugin SIDs, is included.

Vinbero identifies a VRF's device as the link whose name or altname matches the VRF name and whose table matches the VRF's table, because vinberod creates devices under that name and adopts existing links looked up by that name. Startup restore and VRF deletion also look up the device by name. If you rename the device outside Vinbero without preserving the VRF name as an altname, Vinbero treats the device as missing: neither the closed VRF member warning nor the local SID port warning reports its ports, and the next startup creates a new device under the VRF name.

When a VRF's device cannot be found by name, vinberod checks the link matching the ifindex stored in the VRF record. If that link is a VRF device with the VRF's table and its name does not match any other managed VRF with a device, vinberod logs a warning that the device cannot be found by name. This warning fires at startup, after `VrfAcRemove` on a closed VRF, and when creating a SID that looks up on the ingress port. To resolve it, rename the device back or add the VRF name as an altname.

### ip rule and the cost of FIB lookups

On Linux, once an `ip rule` is added in a network namespace (netns), every non-direct FIB lookup in that netns walks the rule list before consulting a routing table. Deleting the rule does not revert this state; it persists until the netns is destroyed, which in the initial netns means until reboot.

This state is tracked separately for IPv4 and IPv6: IPv6 enters it when an IPv6 rule is added, and IPv4 enters it when an IPv4 rule is added or deleted. Creating the first VRF device in a netns has the same effect because the kernel installs l3mdev rules for both families. Deleting the VRF device leaves the l3mdev rules behind, and deleting those rules still does not revert the state. After the rules are deleted, `ip rule` output looks identical to the default list, so `ip rule` cannot reveal whether the netns has entered this state.

With `BPF_FIB_LOOKUP_DIRECT`, `bpf_fib_lookup` looks up a single table directly without reading rules; without it, the lookup runs as a normal FIB lookup and walks rules. Vinbero's lookups break down as follows. In a family whose rule-walk state is active, lookups with flags 0 walk the rules.

| lookup | Called from | flags | Walks rules |
|---|---|---|---|
| Outer header of an encap (`srv6_fib_lookup_outer()`), ingress vrf_id 0 | H.Encaps, H.Insert, L2 headend, GTP headend, service proxy returns (End.AS / End.AD / End.AM), BUM replication and the uplink probe (XDP and tc) | 0 | yes |
| Same lookup, ingress vrf_id other than 0 (AC of a tenant VRF) | Same as above | `DIRECT \| TBID` (main table) | no |
| Same lookup, when TBID is unavailable | All of the paths above with a non-zero vrf_id | 0 | yes |
| Lookup on a VRF device | End.DT4 / DT6 / DT46, End.T and uT with a VRF on the SID, and their USD decap; the built-in decap entered through a plugin's `decap_vrf` (the VRF in `plugin_endt_vrf_map`) | `DIRECT` (the VRF's table) | no |
| IPv6 forwarding | End, End.T, uN, uT, End.B6, End.M.GTP6.D and .E, forwarding after IPv6 decap (End.DT6 and so on), service proxy forwarding | 0 | yes |
| IPv6 adjacency resolution | End.X, uA, USD of the End.X family | 0 | yes |
| IPv4 forwarding (`srv6_fib_lookup_and_update_v4()`) | IPv4 after decap by End.DT4 and so on, End.M.GTP4.E | 0 | yes |

The IPv6 and IPv4 forwarding rows cover SIDs without a VRF and lookups on interfaces that are not VRF devices. A SID whose VRF points to a non-VRF device also falls under these rows.

TBID is unavailable when the kernel does not accept `BPF_FIB_LOOKUP_TBID`, when the startup check fails, or when `internal.bpf.fib_lookup_tbid: "off"` is set.

When a VRF is configured on the SID, End.DT4 / DT6 / DT46 and End.T / uT look up using that device as the ifindex. When vinberod creates the SID, it checks whether that device is a VRF device and, if so, sets `vrf_device` to 1 in the SID's aux. A SID with `vrf_device` set to 1 uses `BPF_FIB_LOOKUP_DIRECT` with no table ID. A plugin's `decap_vrf` is always a Vinbero-managed VRF device, so it always uses these flags. Because the kernel queries only that VRF's table without reading `ip rule`, none of the following affects the lookup:

- A missing l3mdev rule. The kernel installs the rule only for the first VRF device in a netns and does not restore a deleted rule; vinberod restores it only in the cases described in [l3mdev rule](#l3mdev-rule).
- A rule placed before the l3mdev rule that selects another table.
- An open VRF table caused by `no_unreachable_default` or a kernel without TBID.

Destinations missing from the VRF's table are dropped without consulting the main table, even where a kernel lookup would fall through to main. Dropped packets count under `DROP` when `enable_stats: true`. Decapsulated packets also increment a specific counter: `DECAP_NOT_HANDED` when an open table has no route, or `DECAP_FIB_DROP` when matching the unreachable default; see [forwarding_model.md](forwarding_model.md#forwarding-after-decap). End.DT4 / DT6 / DT46 without a VRF look up on the ingress interface. A SID whose VRF is set to a non-VRF device looks up on that device and walks `ip rule`.

To intentionally send traffic out of a VRF, install a route leak in the VRF's table pointing to a device not enslaved to the VRF. For example, adding `ip route add 198.51.100.0/24 via 192.0.2.1 dev eth2 table 100` causes packets to `198.51.100.0/24` decapsulated in table 100's VRF to redirect to `192.0.2.1` on `eth2`, even without an l3mdev rule.

Walking rules adds a few tens of nanoseconds per lookup. Keep these operational points in mind:

- On a node that has ever had a VRF device or an `ip rule`, paths marked "yes" in the table above are slightly slower per packet than on a node that never had either. Decapsulating into a tenant VRF with End.DT4 requires a VRF device, so there is no need to avoid VRF devices.
- When comparing forwarding performance between nodes or runs, ensure they share the same rule history.
- Only a reboot or a fresh netns returns to a state with no rule history.
- To avoid rule-walk overhead, you can enable `internal.bpf.fib_lookup_global: "auto"`, described next.

#### Direct lookup in the global VRF (`fib_lookup_global`)

`internal.bpf.fib_lookup_global` controls how the `vrf_id` 0 lookups with flags 0 in the table above run, excluding tenant encap fallback when TBID is unavailable. Under the default `"rules"`, all of them keep flags 0. Under `"auto"`, vinberod monitors its netns state and switches a family's lookups to `BPF_FIB_LOOKUP_DIRECT` (no table ID) only while it can verify that the result matches a full lookup with flags 0.

A direct lookup consults one table without reading rules: the VRF's table if the lookup device is a VRF device or enslaved to one, and the main table otherwise. This covers every flags 0 row in the table above, including `vrf_id` 0 outer encap, IPv6 and IPv4 forwarding, adjacency resolution, and the BUM uplink probe in both XDP and tc. Lookups on a VRF device always use `DIRECT` regardless of this setting, and tenant encap continues to query the main table with `DIRECT | TBID`.

`"auto"` depends on table ID lookups. If either of the following holds, VRF tables stay open so the eligibility conditions below cannot be satisfied, and vinberod logs a one-line warning at startup and falls back to `"rules"`:

- The kernel does not accept `BPF_FIB_LOOKUP_TBID`.
- The startup check fails, or `fib_lookup_tbid: "off"` is configured.

vinberod enables direct lookups for a family only while all of the following conditions hold:

- Every rule in the family has the standard kernel shape: it matches every packet with no selectors (no source, destination, `iif`, `oif`, `fwmark`, `uidrange`, `ipproto`, port, TOS, or `not`), its action is a table lookup, and it has no `suppress_prefixlength` or similar attributes. Allowed tables are local, main, default (IPv4 only), or the l3mdev rule added by VRF devices. A rule looking up main must exist, and any l3mdev rule must precede the main rule. The position of the local rule does not matter, so moving local to 32765 for VRFs is supported. Rules with attributes unknown to vinberod are treated as non-standard.
- The local table (255) contains only single-address routes (local addresses, broadcast, anycast) plus the kernel-installed `127.0.0.0/8` (IPv4) and `ff00::/8` (IPv6) routes, with at most 8192 single-address routes. Any prefix route such as `local 10.0.0.0/8` (AnyIP) disqualifies that family.
- For IPv4, the default table (253) contains no routes.
- When VRF devices exist, the family's l3mdev rule exists, and every VRF table has an unreachable, blackhole, or prohibit default route with no source, TOS, or nexthop object. For IPv4, VRF tables must also have neither throw routes nor routes via a blackhole nexthop object, which dumps cannot tell apart from throw routes. Tables created or adopted and closed by Vinbero meet this requirement; any VRF with `no_unreachable_default` disqualifies that family.

Even in direct mode, the data plane falls back to a full lookup for packets whose destination hits a local table route: the single addresses above, `127.0.0.0/8`, and `ff00::/8`. vinberod mirrors the local table's single-address routes into `fib_local_v4_map` and `fib_local_v6_map`.

While these conditions hold, destinations outside the local table consult the exact same table under both full and direct lookups: the VRF table for a VRF device or its slave, and the main table otherwise. Multipath selection and neighbour checks match as well, and IPv6 source-conditioned routes plus blackhole, unreachable, prohibit, and throw routes behave identically within the table. Return values, next hops, output interfaces, and neighbour outcomes all match.

In a netns where no rule has ever been added, a full lookup uses the kernel's rule-skipping shortcut. The shortcut differs from a direct lookup in only one case: in IPv4, when a destination hits a blackhole, unreachable, or prohibit route in the main table while an empty default table (253) remains from previously added and deleted routes, the shortcut queries the default table, returns `NOT_FWDED`, and passes the packet to the kernel, whereas direct lookup drops it immediately. Because the kernel also discards the packet via the same shortcut, the only difference is whether the kernel sends an ICMP unreachable.

vinberod monitors rules, routes, and links in the netns over a single netlink socket subscribed to `RTNLGRP_IPV4_RULE`, `RTNLGRP_IPV6_RULE`, `RTNLGRP_IPV4_ROUTE`, `RTNLGRP_IPV6_ROUTE`, and `RTNLGRP_LINK`:

- Upon receiving a rule addition or deletion, a route change in the local or default table, a change to default or throw routes in a VRF table, or a VRF device addition or deletion, vinberod immediately switches the affected family back to full lookups.
- 200 ms after the last change, it rereads rules, VRF devices, and relevant tables and returns to direct lookups if all conditions hold. Route changes in the main table and other tables trigger no action.
- Both families stay on full lookups when the subscription breaks (for example after a receive buffer overflow), when a reread or map write fails, immediately after startup, and during shutdown. vinberod reconnects with exponential backoff from 1 second up to 30 seconds and rereads all state before re-enabling direct lookups.

Operational limitations are as follows:

- Switching back has a brief window. Between adding a rule and vinberod reading the netlink notification and updating the map, the new rule does not take effect. If vinberod is starved of CPU, this window can grow with no guaranteed upper bound, so keep `"rules"` on nodes that rely on policy routing.
- During direct lookups, only state checked by the conditions above is inspected. Any change breaking those conditions triggers a notification and switches back to full lookups, so rules are never ignored indefinitely, only during that initial window.
- Any family failing the conditions falls back to full lookups across the board. Even one open VRF table keeps that family on full lookups on all devices.
- Every change to a VRF table's default or throw routes rereads that table. Large VRF tables take longer to reread and remain on full lookups until the reread completes.

vinberod logs the active lookup mode whenever a family's state changes, reporting `global VRF FIB lookups: direct lookup` or `full lookup` along with the reason.

While `"auto"` uses direct lookups, forwarding speed no longer depends on the netns's rule history. For IPv6, skipping the local table in favor of a map check is also faster than the kernel's shortcut in a netns that never had custom rules, while IPv4's shortcut already queries local and main together so the difference is minimal. Under `"rules"`, the BPF verifier eliminates the direct-lookup branch, leaving only the minimal cost of reading the setting.

### Neighbours of encap next hops

When the neighbour of the outer next hop is unresolved (`NO_NEIGH`), XDP hands the encapsulated packet to the kernel so the kernel resolves it. However, a packet handed up from an enslaved ingress is looked up in the VRF table, hits the unreachable default, and fails to trigger resolution. L2 and service proxy returns drop such packets.

vinberod therefore turns every underlay next hop used by encapsulation into a managed neighbour, setting `NTF_EXT_MANAGED`, which appears as `managed extern_learn` in `ip neigh`. The kernel resolves managed neighbours even without traffic and keeps them resolved. This uses the same mechanism as BUM flood destination next hops (see [bum_mode.md](bum_mode.md)) and covers `vrf_id` 0 encapsulations as well.

Managed destinations and periodic resync work as follows:

- Covered destinations are L3 headends (IPv4 and IPv6, MUP sessions, and each ECMP path), the first transport SID of each SR Policy, L2 headend circuits, BD peers, End.B6 and End.B6.Encaps policies, service proxy return encapsulations, and End.AD cache entries. Each map write notifies the keeper of its destination, and the keeper resolves only destinations it does not yet track.
- At startup and every 30 seconds, the keeper reads all maps and reconciles its destination set. At startup, it subscribes to routes, neighbours, and links before the initial resync so changes mid-resync are not missed. This also discovers writes that emit no notification, such as plugins writing maps directly or the data plane populating the End.AD cache.
- Dropping destinations is conservative: an unused destination is removed only after two consecutive complete resyncs do not see it. A partial read failure adds destinations without dropping any, and destinations written during a read count as seen. A destination written after a resync is resolved on the next pass as a new destination. Dropping a destination does not delete its next hop's neighbour entry.
- The set is re-resolved when nexthop objects or `ip rule` entries change, or when a route changes in a table read by resolution (local, main, default, and tables named by IPv6 `ip rule` entries) whose prefix contains a tracked destination. This shares the BUM route subscription. While a default route covers every destination, changes to pod veth link-local routes, unrelated `/128` host routes, IPv4 routes, or VRF tables not named by any rule do not trigger re-resolution. Destinations currently being resolved are included before routes are read so concurrent route changes are not missed.
- Whenever a tracked next hop's neighbour entry disappears, the keeper marks it managed again regardless of what originally created it.

Retry handling, link flaps, and lost subscriptions are designed as follows:

- When resolution triggered by a write or route change fails partway (such as reading the main table, looking up a route, or reading, setting, or re-probing a neighbour), the keeper records the unresolved destinations and unchecked devices and retries after 1 second, doubling the delay on consecutive failures up to 30 seconds and resetting to 1 second on success without waiting for the next event or 30-second resync. Destinations whose lookup failed or whose nexthop object cannot be read keep their prior next hops alongside any newly discovered ones. A full resync whose map read fails partway still resolves queued writes and route-change triggers while retrying the resync itself on the same backoff.
- When a device loses carrier, the kernel deletes its neighbours including managed ones. The keeper sees the deletion and recreates managed entries for tracked next hops after about 200 ms, whether the keeper or BUM flood tracking originally created them. Without carrier, entries transition to `FAILED`. When carrier returns (device up with `IFF_LOWER_UP`), the keeper re-marks the device's unresolved managed (`extern_learn`) entries as managed, causing the kernel to re-resolve `FAILED` entries immediately so encapsulation resumes after roughly the 200 ms debounce plus gateway response time.
- If carrier was down for less than about 3 seconds (three solicitations) and the entry stays `INCOMPLETE`, it resolves on the kernel's next retransmission within 1 second by default. An entry whose last solicitation went out before carrier returned transitions to `FAILED` after the retransmission interval; if an entry becomes `FAILED` within 10 seconds of carrier return, the keeper re-marks that device's unresolved entries once per device. If carrier returned while the link subscription was down, resubscription treats every device that is up with carrier as having just regained carrier.
- The keeper maintains three subscriptions: routes, neighbours, and links. If any ends (for example on a receive buffer overflow), it reconnects with exponential backoff from 1 second to 30 seconds while write notifications, the other two subscriptions, and the 30-second resync continue uninterrupted. After reconnecting, it recovers missed events by re-resolving the set for routes, verifying and recreating missing next-hop entries for neighbours, and running carrier recovery for links, falling back to all tracked devices if device listing fails.
- Subscription logs emit only on state transitions: `netlink subscription ended; ...` and `netlink subscription: cannot subscribe; retrying` (only when the error changes) at warning level, and `netlink subscription restored; resyncing` at info level, with the `subscription` field naming the stream such as `encap next hops: neighbours`. Userspace messages sent to a subscribed group are skipped by the netlink library at debug level without interrupting the subscription.
- For subscriptions requesting a larger receive buffer (1 MiB, or 4 MiB for the FIB lookup mode watch), vinberod first tests whether `SO_RCVBUFFORCE` can exceed `net.core.rmem_max`, which requires `CAP_NET_ADMIN`. If the test or subscription fails, it falls back to `SO_RCVBUF` capped at `rmem_max`, which is 212992 bytes on many distributions. FDBWatcher always uses `SO_RCVBUF`.

Route resolution details and neighbour entry lifecycle are as follows:

- Each destination's next hops are computed using both data plane lookup methods and both results are kept: direct main-table lookup for tenant encap and host route lookup through `ip rule` for `vrf_id` 0 encap. Reading the main table uses strict checking so the kernel returns only main-table IPv6 routes, matching auto-advertise; see [srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal).
- vinberod parses only the forwarding attributes of each route (device, gateway, metric, and multipath members) and skips encapsulation attributes so a single route with an unsupported encapsulation (such as seg6 with an HMAC TLV) does not break the entire netlink dump. Lookups through `ip rule` are parsed the same way. If the route subscription skips an unreadable notification, the keeper re-resolves the whole set. If the main table cannot be read, the keeper keeps prior next hops and still applies `ip rule` lookups. Multipath routes cover every member, on-link routes without a gateway use the destination itself as next hop, and blackhole, prohibit, or unreachable routes produce no next hop without logging an error or warning.
- For routes using nexthop objects when `net.ipv4.nexthop_compat_mode=0` (which also affects IPv6), vinberod cannot read the next hop from the route. Unknown next hops for that destination cannot be kept resolved while prior ones remain, and a warning is logged once. Keep `net.ipv4.nexthop_compat_mode=1`, the default.
- Static entries (`permanent` and `noarp`) and entries that are already managed are left untouched. Each resync reads the neighbour table once per device and family.
- vinberod never deletes managed entries while running. An entry no longer referenced by any destination stays until its device disappears, the kernel flushes it (such as on carrier loss), or an operator removes it; the keeper simply stops recreating it. Because the keeper cannot tell whether lookups outside its scope (BUM flood destinations, `iif` `ip rule` matches, or VRF-routed AC encaps) still use the entry, deleting active entries would blackhole traffic until re-resolved. A leftover entry costs only one neighbour slot and periodic kernel solicitations.
- Keeper-managed entries carry protocol 240, and BUM flood entries carry protocol 241, inspectable with `ip neigh show proto 240`. Re-marking on carrier return preserves the protocol and does not create vanished entries; the next pass creates vanished entries with protocol 240. Entries left from a prior vinberod run also stay at startup because the protocol identifies the creator rather than active use; remove unneeded entries with `ip neigh del`.
- The next destination of an End.AM return exists only inside the packet's SRH and cannot be read from maps, so End.AM return next hops are outside the keeper's scope and must be resolved by other traffic; see [service_programming.md](service_programming.md).

## VRFs of headend entries

The L3 headend tables (`headend_v4_map` and `headend_v6_map`) are keyed by `{vrf_id, prefix}`. The same trigger prefix in different VRFs creates separate entries with independent owners. Each writer handles VRFs as follows:

- Operator RPCs and CLI (`vrf_name` in `Headendv4Create` and similar RPCs, or `vinbero headend-v4 create --vrf X`): omitting the name or specifying `global` selects the global VRF (`vrf_id` 0). Any other name must refer to an existing VRF; unknown names are refused so a typo never creates an unreachable entry by implicitly creating a VRF.
- Control plane plugin declarations (`PluginHeadendEntry.vrf`): the global VRF requires no grant, while any other VRF must appear in the plugin's scoped VRF list; see [cplane-plugin.md](cplane-plugin.md#headend-vrfs-and-prefixes).
- BGP applier: received VPN routes (`vpnv4` and `vpnv6`) are written into every VRF whose import RT matches. Because each VRF has its own ECMP groups and triggers, identical prefixes in different VRFs stay isolated and paths from different PEs never mix. While no binding declares RTs for a family, that family stays in default-allow and writes to the global VRF; RTs in either direction count, so an export-only binding also ends default-allow. MUP sessions (T1ST downlinks and T2ST gates) are written into the single VRF whose import RT matches, picking the lowest VRF name if multiple match; see [srv6_bgp.md](srv6_bgp.md).

Omitting `vrf_name` targets the global VRF across all operations, including listing (`Headendv4List`, `vinbero headend-v4 list`) and flushing (`vinbero headend-v4 flush --yes`). Pass `all_vrfs` (`--all-vrfs`) to cover all VRFs; it cannot be combined with `vrf_name`. Each listed entry includes its VRF, with `vrf_name` empty for the global VRF and `vrf_id` carrying the numeric ID. Create accepts either an omitted `vrf_id` or the ID matching `vrf_name` so listed entries can be replayed unchanged, and refuses a mismatched ID.

Flush deletes RPC entries and ownerless entries in the selected VRF or across all VRFs, along with orphaned RPC owner records whose entries have disappeared. It does not delete plugin or BGP entries.

If a control plane plugin declares a non-existent VRF, that set is refused. For plugins with an input policy (such as composition) and for sets declared before publication, the host retains the set and retries on the next event; sets from other plugins are not retained and must be re-declared once the VRF exists.

The data plane looks up headend tables using the `vrf_id` decided by the front door from the ingress AC. Packets in a tenant VRF match only entries of that VRF and go to the kernel with `XDP_PASS` on a miss without retrying the global VRF. Packets from an ingress without an AC look up the global VRF.

### Connected prefixes and own addresses

A default route or an aggregate in the headend table can cover a subnet connected to the VRF or an address of the node itself.
For these local prefixes, XDP passes the packet unchanged to the kernel (`XDP_PASS`) even when the operator installed the covering entry.
For example, a symmetric IRB gateway can answer a ping to its own address and forward packets to another local bridge domain through its SVI.

XDP checks the local map only when the matching headend entry has `HEADEND_FLAG_COVERS_LOCAL` set.
In that case it compares the longest matching headend prefix with the longest matching local prefix in the same VRF.
The longer prefix wins, so an EVPN RT2 host route inside a connected subnet still sends traffic to the remote host.
On a tie, an operator entry, plugin entry, or MUP gate takes precedence, followed by the local prefix, then a BGP import.
To encapsulate traffic addressed to the node itself, install an operator entry matching that exact address.

BGP sets `HEADEND_FLAG_YIELDS_LOCAL` on imported VPN routes, EVPN RT5 and RT2 host routes, and MUP T1ST downlinks.
That flag lets the local gateway answer even when another PE advertises the same anycast address.
An entry retained from an older build without the flag wins a tie until BGP rewrites it.

Whenever vinberod writes a headend entry, it checks the VRF's prefix index and sets `HEADEND_FLAG_COVERS_LOCAL` if the route contains any local prefix, including an exact match. Before adding a local prefix to the map, vinberod sets the flag on all covering entries, including entries retained across a restart:

- vinberod checks one prefix per prefix length from `/0` through the local prefix itself. Removing the last local prefix under a route leaves the flag set until the next route write; in the meantime XDP performs one extra lookup and forwards identically.
- On a kernel that refuses to modify entries in a full LPM trie (see [getting_started.md](getting_started.md#prerequisites)), a full headend map rejects setting the flag. The covering entry stays intact and continues forwarding, and the local prefix is not added. vinberod retries every 5 seconds and logs one warning (`local prefix not written; retrying`); until space frees up in the headend map, packets to the local prefix follow the covering entry.

vinberod reads the main and local tables for the global VRF and the device's table for each VRF with a device. If multiple VRFs share a kernel table, each gets its own copy of the local prefixes. Included routes are local, broadcast, and anycast routes plus kernel-generated connected routes that have one output device and no gateway. Because XDP already passes IPv6 link-local and multicast traffic to the kernel, the maps omit those destinations, while IPv4 link-local addresses are included. Other kernel routes, such as static routes to a CE, still consult the headend table first.

vinberod stores local prefixes keyed by VRF and prefix in `local_prefix_v4_map` and `local_prefix_v6_map`. Each holds 16,384 entries by default, configurable via [`settings.entries.local_prefix.capacity`](configuration.md#settingsentriescapacity), and allocates memory as entries are added. An IPv4 interface address typically adds three entries: the subnet, the address itself, and the directed broadcast. When a map fills up, vinberod logs a single warning naming the first prefix that did not fit and installs waiting prefixes as space opens; until then lookups use the installed entries. Entry counts appear in `vinbero_bpf_map_entries{map}`. Local prefixes consume no headend capacity, are excluded from headend listing and Flush RPCs, and do not block VRF deletion.

At startup, vinberod restores VRFs and populates these two unpinned maps before attaching programs, or before taking over devices during graceful restart. If initial table listing fails, startup aborts before attach. vinberod tracks route and link updates over netlink, loads each new VRF's table, and removes a VRF's prefixes on deletion. Because Linux can silently remove IPv4 routes when a device goes down or disappears, vinberod indexes routes by device and table so it can inspect just the affected device's routes.

### What a tenant can reach

A packet entering from an AC of a tenant VRF can reach only two sets of destinations:

- SIDs pointed to by that VRF's headend entries, written by operators or plugins or imported by BGP according to the VRF's import RTs.
- Destinations in the kernel's table for that VRF (behind that VRF's ports on this node) when no headend entry matches or a local prefix wins the comparison above. The kernel looks up the packet in the ingress port's table, which is the VRF's table only when the ingress port is enslaved to the VRF device; see [Local SIDs and ACs](#local-sids-and-acs).

It cannot reach headend entries of the global VRF or other VRFs, local SIDs on this node (see [Local SIDs and ACs](#local-sids-and-acs)), or routes in the main table. Isolation from the main table holds when the managed VRF's table ends in an unreachable default and the ingress is enslaved to the VRF device; exceptions are listed in [Local SIDs and ACs](#local-sids-and-acs). When the kernel does not accept `BPF_FIB_LOOKUP_TBID`, or when `internal.bpf.fib_lookup_tbid: "off"` is set, the table also has no unreachable default; see [Outer route of an encap](#outer-route-of-an-encap).

Because tables are separated per VRF, tenants can use overlapping prefixes and addresses. BGP decides which VRF receives a route strictly by RT, using RD only to distinguish routes. Routes advertised by this node carry the advertising VRF's RD, so assign distinct RDs to VRFs that advertise the same prefix.

### Bindings without access circuits

A BGP binding imports routes into a VRF.
To classify incoming packets directly into that VRF, configure an access circuit (AC).
Making a port a member of the Linux VRF device does not create an AC.

At startup, vinberod warns once per VRF that has an L3VPN or MUP import RT and no AC.
The warning concerns direct ingress and does not halt startup.
EVPN-only bindings are excluded from this check.
Bindings added via RPC are checked on the next startup; use `vinbero vrf show` to inspect ACs in the meantime.

```text
VRF BGP binding has no access circuits; imported L3 routes are installed in this VRF, but no ingress is classified to it; configure vrf ac-add or vrfs.entries[].acs
  vrf=tenant-a vrf_id=7 families=[vpnv4]
```

For direct ingress, configure tenant ports with `vinbero vrf ac-add --vrf X --interface I` or `vrfs.entries[].acs`.
With symmetric IRB, frames addressed to a bridge domain's gateway MAC can already use the L3 VRF's imported routes even when that VRF has no AC.

### Removing BGP entries at startup

Before attaching the data plane, vinberod deletes from every VRF the entries written by this node's BGP applier in the previous run:

- Headend entries (VPN triggers and MUP downlinks) and MUP uplink F-TEID entries.
- EVPN state: FDB entries and bridge domain peers owned by the applier (`OwnerBGPEVPN`), peers in the Ethernet Segment peer index range (used exclusively by the applier) along with FDB entries pointing to them, and segment ECMP groups. FDB entries are deleted first, peers second, and groups only after both are gone.

Operator, plugin, and MUP gate entries are distinguished by owner and preserved; an uplinkless gate forwards nothing. If any entry cannot be deleted, startup aborts. Entries in pinned maps survive restarts, so if bindings changed while vinberod was stopped, stale routes would stay in VRFs that no longer import them and encapsulate packets toward another tenant's PE. Because routes are rewritten as BGP re-receives them, BGP-derived forwarding pauses across a restart even with `pin_maps` enabled, except under graceful restart as described below.

When vinberod starts with a different `bgp.global.local_asn`, it likewise deletes entries written by the previous ASN's applier: headend entries, MUP uplinks, VPN ECMP groups, and EVPN FDB entries, peers, and segment ECMP groups. Each owner tag records its ASN. Because the applier modifies and deletes only entries matching its own ASN, leaving older-ASN entries behind would cause owner mismatches on re-received prefixes or MACs, prevent withdrawals from removing them, and continue forwarding on stale entries. For each purged ASN, vinberod logs:

```text
removed the entries an earlier run's BGP applier wrote under another ASN; BGP installs them again as routes arrive
  earlier_asn=65000 local_asn=65001 entries=12
```

When vinberod starts without `--bgp-enabled`, it deletes entries written by the previous applier regardless of ASN, including VPN ECMP groups. Leaving them would keep encapsulating to previous PEs with no BGP session to withdraw them, and operator `headend-v4 delete` or `flush` commands cannot remove them. Just as with BGP enabled, learned remote MACs pointing to non-existent peers are also deleted every time in case a prior run failed right after removing the applier's peers and left no owner tag. For each purged ASN, vinberod logs:

```text
removed the entries an earlier run's BGP applier wrote: BGP is disabled, so nothing would update or withdraw them
  earlier_asn=65000 entries=12
```

When starting with both `--bgp-enabled` and `settings.graceful_restart.enabled`, entries belonging to the same ASN are kept instead of deleted: VPN triggers and ECMP groups, MUP downlinks and uplinks, and EVPN FDB entries, bridge domain peers, and segment ECMP groups. They continue forwarding until routes arrive again, and entries not refreshed are removed after End-of-RIB from all neighbors or after `restart_time_sec`. If bindings changed while stopped, forwarding follows the prior bindings until that sweep; see [srv6_bgp.md](srv6_bgp.md#graceful-restart). Entries from a different ASN have nothing to sweep them later and are still deleted at startup, as are Ethernet Segment peers written in the flood peer range by an earlier version along with FDB entries pointing to them; see [persistence.md](persistence.md#evpn-entries-under-graceful-restart).

### Routing when a plugin slot is empty

With [`settings.empty_plugin_slots`](configuration.md#settingsempty_plugin_slots) set to `auto` (the default), an initial SID or global L3 headend checks the ingress port’s FIB. It cannot see a VRF behind a VLAN device, bridge or macvlan. For example, Linux may own the SID in the bridge’s VRF while a forwarding route in the main table makes the port drop the packet. A tenant L3 headend passes directly to Linux outside IRB.

Use `drop` to discard the packet or `linux` to pass it directly to Linux without trying a covering headend. Both bypass the port lookup. Linux selects a table by device and IP rules. A miss in an open VRF can reach the main table. An unreachable default closes the table, but a more specific route can still forward the packet without the tunnel.

## Kernel device facet

End.DT4/DT6/DT46 look up the per-VRF FIB after decap with `bpf_fib_lookup(ifindex=VRF device)`, so they require a Linux VRF device whose lifecycle the VRF object owns.

Creation and adoption basics are as follows:

- Creation uses `VrfService/VrfCreate`, with CLI `vinbero vrf create --name X --table-id N [--members ...] [--enable-l3mdev-rule[=false]] [--no-unreachable-default]`. `pkg/netresource` is the mechanism layer carrying out netlink operations and JSON state persistence, driven by `vrf.Manager` through the `DeviceOps` interface just as `Programmer` and `bpf.MapOperations` separate the ingress facet.
- If a device with the same name already exists, it is adopted only when the link is a real VRF device with a matching routing table, so a regular NIC is never taken over by name alone. Adoption brings the device up, enslaves missing members, and adds the l3mdev rule when `enable_l3mdev_rule: true`.
- Names containing `%` are refused whenever creating a new VRF or bridge device is needed because the kernel interprets `%d` and similar tokens as format templates and assigns a different name. An existing interface that already carries that name as an altname is allowed for adoption. If a saved device with such a name disappears, neither create nor startup reconcile recreates it. To repair it, assign the name again as an altname on a matching device, using the recorded table for a VRF. To drop the VRF or bridge instead, remove it from the config, run `vinbero vrf irb-detach` for each IRB using it, and run `vinbero vrf delete` or `vinbero vrf bridge-detach`. If startup reconcile refuses to boot, remove the device record together with any IRB records referencing it from the state file; removing only the VRF record causes the next boot to stop when resolving the IRB's L3 VRF.

Running `VrfCreate` on a VRF that has a `vrf-bgp` binding behaves as follows:

- `VrfCreate` passes the binding to auto-advertise again; if the binding and device ifindex match what is already advertised, auto-advertise makes no changes.
- When an adopted device has a different ifindex than recorded (for example after external recreation), `VrfCreate` records the new ifindex, auto-advertise recreates its End.DT4/DT6/DT46 SIDs on the new ifindex, and it re-sends the VRF's routes once just like a repeated `vrf-bgp bind`.
- IRB facets using this VRF as their L3 VRF are re-applied on the new device like a repeated `vrf irb-attach`: their bridge is re-enslaved, data plane IRB gateways are updated with the new ifindex, and their End.DT4/DT6/DT46 SIDs are recreated. On failure, `VrfCreate` returns the VRF along with the error; repeat `vrf irb-attach`.
- SIDs created with `sid create` and plugin decap grants are not rewritten; vinberod logs a warning naming one stale SID and one stale grant still bound to the old ifindex so you can recreate them.
- If auto-advertise rejects the binding after adopting a device on a different ifindex, or if rejection leaves the VRF advertised on another ifindex or unadvertised, `VrfCreate` returns the VRF together with the error; retry `VrfCreate` or `vrf-bgp bind`. Otherwise (already rejected at startup or an earlier create, or still advertising on this device), vinberod logs a warning and succeeds.

Kernel-reserved tables 253 (default), 254 (main), and 255 (local) cannot be used for a VRF. `VrfCreate` rejects them even with `--no-unreachable-default` or when adopting an existing device, and declaring such a `table_id` in the config halts startup. Host lookups depend on these tables through default `ip rule` entries, and adding an unreachable default to the local table would isolate the host from everything except its own addresses.

If state holds a record created by an earlier version using table 253 to 255, startup reconcile halts startup without adding devices or routes. Before stopping, it removes any unreachable default recorded as added by Vinbero from that table and saves the removal to state so host lookups continue uninterrupted while leaving the device and enslavements untouched. To repair it:

- Check `ip route show table <table> type unreachable` and `ip -6 route show table <table> type unreachable` for any remaining default route with metric 4278198272. Routes that failed to delete (listed in the error) or routes installed by older versions that did not track them in state may remain; if not operator-added, delete them with `ip route del unreachable default table <table> metric 4278198272` or `ip -6 route del`.
- Confirm with `ip -d link show <name>` that the link is the VRF device for that table, note its members via `ip link show master <name>`, and remove it with `ip link del <name>`.
- Update `table_id` for that entry under `vrfs` in the state file to a non-reserved table, adding any noted members missing from `members` and removing them from other entries' `members` or `runtime_members` as well as from other `vrfs.entries[]` `members` or `bridge.members` (including this entry's `bridge.members`) in the config so startup ownership resolution (see [persistence.md](persistence.md)) does not reassign masterless ports. Delete `unreachable_default_added` if present so routes in the new table are not treated as Vinbero's, update matching `table_id` in config, or remove the VRF from both state and config if unneeded.
- On the next start, reconcile recreates the device on the new table, enslaves its members, and preserves its saved `vrf_id`. With `settings.pin_maps.enabled: true`, recreate any remaining SIDs (such as End.DT4) that still reference the old ifindex.

Unreachable default routes follow these rules:

- Creation and adoption install IPv4 and IPv6 `unreachable default` routes with metric 4278198272 and protocol `boot`. The high metric lets every other route in the table win while stopping kernel lookups from falling through the l3mdev rule to the main table; XDP lookups on a VRF device never fall through to main regardless, as described in [ip rule and the cost of FIB lookups](#ip-rule-and-the-cost-of-fib-lookups). Routes are added before enslaving members so member packets never leak to main.
- Existing operator default routes or routes at the same metric are left untouched; static defaults are advertised via `redistribute: [static]`, as described in [srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal). Because protocol `boot` is used, the route watcher (`static` and `connected`) does not advertise the unreachable default. On hosts with `ipv6.disable=1`, only IPv4 is installed with a one-line log. When `BPF_FIB_LOOKUP_TBID` is unsupported or `internal.bpf.fib_lookup_tbid: "off"` is set, no unreachable default is added to any table; see [Outer route of an encap](#outer-route-of-an-encap).
- Every 10 seconds while running, vinberod verifies that tables still contain the routes it added and re-adds any missing route (for example after `ip route flush table N`) with a warning. Manually deleting the route therefore does not open a table; use `--no-unreachable-default` instead. Operator routes, opted-out VRFs, tables held open for L2 headend circuits, tables on non-TBID kernels, and metrics now occupied by another route are left untouched. Each check sends one route request per family per managed table without dumping whole tables.
- Use `--no-unreachable-default` (`no_unreachable_default: true` in config) for setups that place a kernel `seg6` encap route in the VRF table and resolve the outer SID in main, or that hairpin tenant traffic via main. Unmatched kernel lookups then fall through to main, whereas XDP decap and End.T / uT packets still drop if missing from the VRF table.
- This setting is persisted per VRF in state, returned by `VrfCreate` and `VrfShow`, and cannot be changed on an existing VRF via `VrfCreate`. `vrfs.entries[].no_unreachable_default` in config applies at the next startup reconcile before routes are added, provided the config names the same table; declaring a different table prints a warning and halts startup because a VRF's table cannot be changed in place. To change tables, start with the old table in config, remove all references, run `vinbero vrf delete --name X`, update `table_id`, and restart; deleting only the kernel device causes startup to recreate it on the old table. Legacy records without the field settle to the config value or default (add route), and switching a VRF to opt-out removes Vinbero-added routes.
- Vinbero records routes it added per family and marks each route pending (`unreachable_default_pending`) before installation so ownership survives a crash before saving the VRF record. Only routes absent from the table are marked pending; vinberod reads that family first so an existing route at that metric is never misattributed. Startup batches pending writes for all VRFs in one state write before installing and saves once at the end, keeping state-file writes constant regardless of VRF count. On a crash before settling, the next startup assigns pending routes to a non-opted-out tracked VRF on that table, keeps them pending while a VRF device of that name remains, or removes them once the device is gone. Routes a failed create could not remove also stay pending for a later create, or for removal at next startup if created with `--no-unreachable-default`. A startup that aborts mid-way saves only route additions/removals, `no_unreachable_default`, and pending entries; see [persistence.md](persistence.md). Deletion never touches operator routes or replacement routes at the same metric, and before deleting an IPv6 route vinberod reads the table's IPv6 routes to verify the route type is unreachable because the kernel ignores type during IPv6 deletion.
- On deletion, Vinbero removes the VRF's added routes after deleting the device because routes not bound to the device persist after device deletion. Routes are kept and transferred if another non-opted-out managed VRF shares the table, and kept if an unmanaged VRF device shares the table; they are removed when only opted-out VRFs remain. A device counts as managed only if its name or altname matches a VRF record on the same table. When the VRF owns routes, vinberod lists VRF devices both before device deletion and immediately before route removal, retrying interrupted dumps: if the first listing fails, the device stays intact; if the second fails, the record retains route ownership so deletion can be retried. Sharing a table between an opted-out VRF and one with routes logs a warning because routes remain in the table.

Member operations, IPv6 address preservation, and state merging follow these rules:

- All member names are resolved before mutating anything; a missing member fails without moving any port. If a later step fails (for example the kernel rejects a member), moved ports return to their prior master or are released if previously masterless, added routes are removed, and newly created devices are deleted; failed adoptions keep the device and roll back only ports and routes. If only saving state fails, devices and ports are not rolled back; see [persistence.md](persistence.md).
- Because the VRF driver cycles a port down and up when enslaving or releasing it, the kernel flushes IPv6 addresses while keeping IPv4 addresses; even with `keep_addr_on_down` enabled (`net.ipv6.conf.all.keep_addr_on_down` or per-port), link-local and finite-lifetime addresses are lost. Before each move (create, adopt, startup, rollback, VRF deletion for recorded members, IRB attach/detach moving a bridge in or out of an L3 VRF, and moving a port from a VRF to a bridge), vinberod queries that port's permanent global IPv6 addresses via strict checking (Linux 4.20+) and restores any lost ones afterward with their prefix length, preferred lifetime, and flags such as `nodad` and `noprefixroute`. Router-advertisement, temporary, link-local, site-local, and finite-lifetime addresses are not restored; manually configured link-local addresses like `fe80::1` must be re-added after the move. Any restore failure logs a warning naming the address without failing the call.
- State writes merge records: `members` is the union of recorded and requested ports minus the recorded ports that belong elsewhere now (see below), and `enable_l3mdev_rule` updates only when explicitly specified. Runtime operations only converge upward (enslave/add), so omitting a field never weakens stored state; shrinking members requires deleting and recreating the VRF just like changing tables.
- Naming a port held by another managed VRF or bridge in `VrfCreate` or `VrfBridgeAttach` moves the port and removes it from the original device's record in the same write, even if recorded by altname, so it does not bounce back at the next restart. However, if `vrfs:` in the config declares the port under the original device, the config moves it back at the next startup.
- Running `VrfCreate` on a VRF with a saved record enslaves both requested and recorded members, letting a repeated `VrfCreate` restore recorded ports after external device deletion or empty recreation. For a recorded port omitted from the request, `VrfCreate` keeps it if it already belongs to this device.
  It joins a masterless port if the config declares it as a member or no AC places it in another VRF under [the membership rules](persistence.md#a-repeated-create-or-attach).
  Otherwise it leaves the port in place, logs a warning, drops the port from the record and lists it in `dropped_members`.
  A missing port stays recorded with a warning for a later create or start. Requesting a table different from the record is refused even if the device is gone or replaced by another VRF device of the same name; delete first. Response and `VrfShow` `members` return this record.
- The l3mdev rule installs a genuine `from all lookup [l3mdev-table]` rule at prio 1000 (`FRA_L3MDEV` via raw rtnetlink); see [l3mdev rule](#l3mdev-rule) for installation conditions.

The data plane lookup key remains `ifindex` as required by the kernel FIB. Storing both `vrf_id` and `ifindex` on one VRF lets operators manage it as a single object.

The kernel inserts routes for addresses configured on VRF ports and the VRF device into this table. A BGP binding with `redistribute: [connected]` advertises those subnet routes and local address routes, including an IPv4 `/32` on the VRF device and IPv4 link-local prefixes (`169.254.0.0/16`). IPv4 broadcasts, IPv6 anycast, `ff00::/8`, and IPv6 link-local and multicast ranges (such as `fe80::/64`) are not advertised. Any prefix whose routes all exit ports without carrier is withdrawn 1 to 2 seconds after carrier loss until carrier returns, while local routes for the port's own addresses stay advertised; see [srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal).

### l3mdev rule

The l3mdev rule directs lookups on a VRF device or an interface enslaved to one into that VRF's table. The kernel installs this rule only when the first VRF device is created in a netns and never restores it if deleted. Without it, tenant AC packets handed to the kernel by XDP are forwarded using the main table.

By default, vinberod maintains the l3mdev rule for a VRF with a kernel device while it has an active AC or serves as the `l3_vrf` for an IRB bridge SVI.
On every reconcile (including startup and changes to ACs, IRB or policy), vinberod checks for a standard-shape l3mdev rule per family. Rules with selectors, `not`, or unreadable selectors match only a subset of tenant packets and do not count. If no qualifying rule exists at any priority, vinberod installs one at pref 1000 and logs an info message explaining why; a rule deleted at runtime is restored on the next reconcile.

To opt a VRF out, set `enable_l3mdev_rule: false`, which the info log also mentions. vinberod never adds, deletes, or reorders other rules, and never deletes or restores rules it installed when deleting a VRF or shutting down. At startup, rules are added after loading config and settling settings:

- `enable_l3mdev_rule: true`: also installs the rule on device creation or adoption, and reconcile maintains it even without ACs.
- `enable_l3mdev_rule: false`: does not install the rule for this VRF and logs a warning once while the VRF has an active AC or an IRB bridge SVI. Because a netns shares one rule per family, another VRF may still cause the rule to be installed.

Reconcile also inspects rules evaluated before the l3mdev rule, including rules at the same priority added earlier. Any rule that could steer tenant packets to another table is logged once as a warning in the form `pref 100 from all lookup main` without modifying rules. The following rules cannot divert tenant packets and are skipped:

- actions other than a table lookup or `goto`, such as `blackhole`
- rules targeting the local table
- rules with `oif`, except those with `not`
- rules whose `uidrange` excludes uid 0 (except those with `not`), since forwarded packet lookups run as uid 0
- rules whose `iif` matches none of the ACs, VRF devices or IRB bridge SVIs, except those with `not`
- rules that look up the only VRF table associated with their `iif`, except those with `not`

Reconcile continues even if installing the l3mdev rule or listing rules fails, logging each failure once per family as a warning.

## Bridge facet

EVPN and L2VPN bridge domains are also a facet of the VRF object. One VRF holds the Linux bridge to which End.DT2/DT2M deliver decapsulated frames (the flood target on an FDB miss) together with the `bd_id` (1 to 65535) that scopes `fdb_map` and `bd_peer_map`.

Attaching a bridge and mapping EVPN routes work as follows:

- Attachment uses `VrfService/VrfBridgeAttach`, with CLI `vinbero vrf bridge-attach --vrf X --name brN --bd-id N [--members ...]`. As with the device facet, `pkg/netresource` handles netlink and JSON state persistence via `BridgeOps` and records the owning VRF name. Attach also registers the bridge with FDBWatcher for MAC learning and EVPN RT2 generation.
- Uniqueness is enforced at attach time: each VRF has at most one bridge, and each bridge device and `bd_id` belongs to at most one VRF.
- The bridge facet is the sole source of bridge domains. BGP bindings carry no `bd_id`; received EVPN RT2 and RT3 routes are installed into the bridge domain of the matching importing VRF's facet, selecting the lowest VRF name if multiple bridged VRFs import the same RT. A binding on a VRF without a bridge facet fails closed and imports no RT2 or RT3 into any bridge domain.
- RT5 routes and RT2 host routes are L3 routes governed by their own rule; see [srv6_bgp.md](srv6_bgp.md#installing-received-l3-routes-rt5--rt2-host-routes). A VRF with a bridge facet and neither a kernel device nor ACs takes no host routes but takes imported RT5s, and like any binding carrying an EVPN RT, its binding ends default installation into the global VRF.
- Routes arriving before both binding and facet exist are dropped, but widening the import surface via attach or bind asynchronously replays a snapshot of the GoBGP loc-rib to recover them idempotently without blocking other VRF or binding RPCs, retrying failed reads or writes; see [srv6_bgp.md](srv6_bgp.md#re-evaluation-when-bindings-or-locators-change). Running `bridge-attach` before `vrf-bgp bind` remains recommended, with replay as a safety net. Narrowing the surface via unbind, RT removal, or bridge detach also re-evaluates the loc-rib and removes entries whose routes no longer resolve to a bridge domain.

Adoption, recreation, and runtime port membership work as follows:

- Adoption matches the device facet: vinberod verifies the link is a real bridge matching any recorded `bd_id` and owner, brings it up, and enslaves missing members, rolling back moved ports and newly created bridges on mid-call failure. If only saving state fails, the bridge and facet remain active with FDBWatcher and EVPN enabled and the call returns an Internal error; repeating attach retries the save.
- Re-running attach after external deletion or empty recreation restores recorded members by the same rules as the device facet. If the bridge gets a new ifindex, FDBWatcher and any IRB SVI neighbour watch move to the new ifindex and release the old one, and IRB facets are re-applied on the new bridge (anycast MAC and addresses, L3 VRF master, data plane IRB gateways); on IRB re-apply failure, attach returns an Internal error and `vrf irb-attach` should be repeated. Ports in `runtime_members` that vanished are warned about and dropped from the record too, while kernel-rejected ports stay recorded with a warning without failing attach. Requests with a mismatched `bd_id` or owner are refused even if the bridge is gone; detach first.
- Individual ports can be added or removed via `VrfService/VrfBridgeMemberAdd` and `VrfService/VrfBridgeMemberRemove`, with CLI `vinbero vrf bridge-member-add|bridge-member-remove --vrf X --interface I`. Added ports are saved in `runtime_members` and dropped silently on restart if gone. Removing a port from a VRF without a bridge facet succeeds so CNI DEL can finish after a detach or failed ADD. Adding fails with `ErrBridgeRecreated` (`FailedPrecondition`) if the bridge's ifindex changed externally, because FDBWatcher still filters on the old ifindex; re-run `vinbero vrf bridge-attach`. See [device_attach.md](device_attach.md#adding-bridge-members-at-run-time).

IRB, CNI L2 bridges, and IPv6 constraints are as follows:

- A bridge used by a vinbero CNI L2 network (carrying the ingress tc filter `vinbero_cni_drop` blocking the host stack) cannot carry an IRB: `vinbero vrf irb-attach` fails with `FailedPrecondition` naming the bridge before modifying anything. An IRB with an anycast IPv6 address is likewise refused on a bridge with `net.ipv6.conf.<bridge>.disable_ipv6=1`. CNI also refuses bridge domains that already carry an IRB; see [cni.md](cni.md).
- If startup finds a recorded or configured IRB whose bridge is in that state, it logs an error naming the bridge and continues without configuring that IRB's MAC, master, or addresses on the bridge. A recorded IRB stays on the VRF (visible in `VrfShow`, data plane gateways, and EVPN advertisements) and should be detached; an unrecorded config IRB is skipped. After a reboot recreates the bridge without the filter, the IRB attaches and subsequent L2 network ADDs are refused.
- When bridge MTU drops below 1280, the kernel removes IPv6 and `disable_ipv6` from the bridge. At startup, vinberod handles recorded and configured IRBs identically: it logs a warning naming the bridge and missing IPv6 anycast address, configures MAC, master, and IPv4 anycast addresses, and continues. An explicit RPC `vinbero vrf irb-attach` requesting an IPv6 anycast address fails and rolls back, while existing records keep the IPv6 address and apply it on the next attach or start once MTU is 1280 or higher. Detach treats an IPv6 address absent from the bridge as already removed.
- IRB turns the bridge into an L3 VRF SVI by setting its anycast MAC, enslaving it to the L3 VRF, adding anycast addresses, and saving the IRB record; startup replays the same steps. Because setting the MAC flushes bridge neighbours including permanent SVI neighbours preserved across graceful restart (see [persistence.md](persistence.md)), vinberod sets the MAC only if the bridge has a different MAC or inherits it from a port, logging a warning and skipping if `/sys/class/net` cannot determine origin.
- On mid-attach or state-write failure, attach rolls back newly added addresses (preserving pre-existing anycast addresses), MAC, and master, and restores any deleted prior anycast address. If a state write fails when re-applying identical recorded parameters, the bridge keeps the restored settings since disk already matches, and the write error is returned. A detach whose state write fails restores the IRB on the bridge and retains the record; rolled-back calls tell the caller to retry.
- While an IRB record references a bridge or L3 VRF, deleting either device is refused with an error pointing to `vinbero vrf irb-detach --vrf X` (`FailedPrecondition` on `vrf bridge-detach`, per-VRF error on `vrf delete`) so the next startup is not blocked. If startup encounters an IRB record whose bridge no longer exists or changed link type, it drops the record with a warning and continues.

Detach (`vinbero vrf bridge-detach --vrf X`) refuses while any of the following remain:

- An IRB facet is attached; run `vinbero vrf irb-detach` first.
- A non-exporter End.DT2/DT2M SID references the bridge. Because the bridge is deleted by name, both the recorded ifindex and the current ifindex of that name are checked, and lookup errors other than non-existence refuse detach.
- Runtime-added ports (such as L2 pod veths) remain on the bridge, since deleting the bridge would disconnect pods while leaving CNI records behind. Already-vanished ports are ignored.

If deletion fails, the facet and watcher remain untouched so detach can be retried. On success, detach executes these steps in order:

1. Delete the bridge and remove the bridge plus any stacked VLAN, VXLAN, or similar kernel-deleted devices from every VRF device and bridge member record with a warning so the next startup does not fail enslaving them. If the bridge was already deleted externally, replaced by another device type, or host interfaces could not be listed (for example after five interrupted dumps), delete the bridge if present and drop only the bridge name with a warning.
2. Unregister FDBWatcher and disable EVPN auto-advertise.
3. Remove unowned dynamic local MAC entries learned on the bridge itself, its ports just prior to deletion, and parent devices of VLAN subinterface ports from `fdb_map`. Because FDBWatcher no longer receives `RTM_DELNEIGH`, leaving them behind until `fdb_aging_seconds` expires (or indefinitely in `tc` mode with `fdb_aging_seconds: 0`) would cause a re-attached bridge with the same `bd_id` to forward to old ports and re-advertise stale RT2s. Other BD ports (such as non-bridge L2 circuits) and static, remote, or owned entries stay, though MACs of a same-BD circuit on a VLAN subinterface port's parent are cleared and re-learned on the next frame because `fdb_map` does not separate VLANs. If interfaces cannot be read or the bridge ifindex is already gone, entries across all ports of the BD are cleared. Even if cleanup fails, detach finishes and reports the error; `vinbero fdb flush --yes --keep-static --bd-id N` clears them along with other dynamic BD entries.
4. Remove the bridge facet.
5. If the binding carries EVPN import RTs, asynchronously request EVPN loc-rib re-evaluation without waiting in the RPC, retrying on failure; see [srv6_bgp.md](srv6_bgp.md#re-evaluation-when-bindings-or-locators-change). Without the facet, routes not imported by another bridged VRF have their RT2 FDB entries, unicast `bd_peer` entries, RT3 flood `bd_peer` entries, aliasing groups, and ES peers removed, or moved to another importing VRF's BD. RT2 routes carrying MAC, IP, and an L3 service SID then install host routes into this VRF just like any VRF without a bridge facet, while a bridged VRF with neither kernel device nor ACs takes none. Because operator `fdb flush` and `bd-peer flush` skip BGP-owned entries, this re-evaluation is the only mechanism that removes them.

When EVPN auto-advertise is enabled, RT3 advertisement and FDB replay (RT2) start as soon as both a bridge facet and a binding with an EVPN export RT exist. The coordinator looks up the facet by VRF name to obtain `bd_id` and bridge ifindex, so no numeric BD join exists anywhere.

Re-binding an EVPN export RT binding and handling failures work as follows:

- Every bind with an EVPN export RT is passed to the exporter even when unchanged. If RD, `default_locator` and its prefix, EVPN export RTs, and bridge are unchanged and the SID remains allocated on that locator, neither SID nor advertisements are recreated, and only unsent RT3 and RT2 (MAC) routes are re-sent. If a locator is force-deleted and re-registered with a different prefix or layout, the SID is re-allocated and advertisement re-enabled; re-registering with the same prefix and layout reclaims installed SIDs unchanged.
- Changing only `max_prefixes` (per-BD RT2 limit) advertises previously held-back MACs in ascending MAC order when raised, or withdraws excess MACs in descending order when lowered, retrying failed withdrawals on the next bind. Held-back MACs are tracked and promoted in ascending order as slots free up. Before advertising a MAC, the exporter verifies its local `fdb_map` entry still exists, skipping moved or vanished MACs and withdrawing them if already advertised.
- IRB host RT2s (MAC plus IP) follow the host's neighbour entry and are also withdrawn while `fdb_map` holds a remote entry for that MAC (host moved to another PE) by the periodic gone-MAC sweep (every 30 seconds when `fdb_aging_seconds: 0`, otherwise every `fdb_aging_seconds`), re-advertising once the MAC becomes local again. MACs removed by ageing or flush retain their hosts' RT2s until their neighbour entries disappear.
- A binding previously blocked by a missing locator begins advertising once the same bind is repeated after locator registration. FDB replay runs only when the exporter re-enables advertisement. The same periodic pass retries failed RT3s or RT3s rejected due to another producer holding the key, logging one warning while rejected.
- Binding a VRF with a bridge facet fails if the exporter cannot enable EVPN auto-advertise (missing RD or `default_locator`, unregistered locator, SID allocation failure, or locator deletion during allocation), leaving prior bindings and RT2/RT3 intact, or leaving nothing bound for a new binding. RD, `default_locator`, and locator presence are checked before touching other advertisements. A re-bind that recreates the SID allocates the new SID before freeing the old one, briefly using 2 extra locator functions; RD or export-RT-only edits reuse the existing SID. Binds on VRFs without a bridge facet skip this check, and failures at `bridge-attach` or startup restore log a warning and proceed.

## Lifecycle

### Creation

Use the same VRF name for facets that belong together. You can run `ac-add`, `vrf create`, `bridge-attach` and `vrf-bgp bind` in any order.

Before `irb-attach`, attach the bridge to the VRF named by `--vrf` and create the kernel device for `--l3-vrf` (defaults to `--vrf`).
Supply the anycast MAC and at least one address with a prefix length (`--anycast-ipv4`, `--anycast-ipv6` or both).
For example, when `evi-100` has the bridge and `blue` has the device, run `vinbero vrf irb-attach --vrf evi-100 --l3-vrf blue --anycast-mac 02:00:00:00:00:01 --anycast-ipv4 10.10.0.1/24`.

### Deletion

`VrfService/VrfDelete` (CLI: `vinbero vrf delete --name X`) deletes the entire VRF object. Under refuse-to-guess semantics, it refuses while even one reference remains:

1. Ingress ACs remain: refused; remove them first with `vrf ac-remove`.
2. A `vrf-bgp` binding exists: refused; remove it first with `vrf-bgp unbind`. Note that removing the last binding carrying `vpnv4` or `vpnv6` RTs returns that family to default-allow so all received routes enter; see [srv6_bgp.md](srv6_bgp.md#re-evaluation-when-bindings-or-locators-change).
3. If this VRF has an IRB facet or another VRF uses it as `l3_vrf`, run `vrf irb-detach` on each VRF with the referencing facet.
4. Detach any bridge facet with `vrf bridge-detach`.
5. Headend entries with that `vrf_id` exist: refused, because `vrf_id` is never reused and leftover entries could no longer be deleted by name. The refusal reports counts per owner and the command to remove them. Because BGP entries vanish asynchronously after unbind via loc-rib re-evaluation, retry deletion once they clear.
   - Operator entries: `vinbero headend-v4 delete --vrf X` or `headend-v4 flush --yes --vrf X`, and equivalently for v6.
   - Ownerless entries: `headend-v4 flush --yes --vrf X`.
   - Control plane plugin entries: have the plugin drop them from its declaration, or unregister the plugin with `vinbero plugin cplane unregister --name P`.
   - BGP entries: remove the `vrf-bgp` binding importing those routes.
   - Orphaned owner records whose entries disappeared are counted for operators and plugins (cleared by flush or plugin declaration updates); other orphaned owner records are not exposed by any API and are deleted alongside the VRF.

   The check synchronizes against the window between an RPC or plugin resolving a VRF name to an ID and completing its write, and once passed, name resolution refuses that VRF so half-written entries cannot slip through. Writers block only during the check, not during device teardown or state saving.
6. If an End.T, End.DT4, End.DT6, End.DT46, uT or End.T(REP) SID or a plugin decap-VRF grant references the device ifindex, delete the SID with `sid delete` or withdraw the grant first. Unreadable aux entries also fail closed. Both the recorded ifindex and the current ifindex of the VRF's name are checked because deletion acts by name and external device recreation diverges the two until adopted; lookup errors other than non-existence also refuse deletion.
7. Once all checks pass, the device is torn down along with any unreachable defaults the VRF added (see [Kernel device facet](#kernel-device-facet)) and the VRF identity is deleted without reusing its ID. If device teardown fails, the identity remains intact so deletion can be retried.

`global` and unmanaged raw kernel devices cannot be deleted; adopt an unmanaged device first with `vrf create` to bring it under management.

## Persistence and boot

VRF state is persisted in the JSON state file at `settings.state_path` and survives restarts:

- Kernel device facets, `vrf_id` assignments, and runtime-added ACs.
- Ingress policy set with `vinbero vrf policy`, plus API-created BGP bindings and locators.

IDs are saved to state before writing `ingress_vrf_map`, and both `ingress_vrf_map` and the ingress policy finish writing before XDP and TC attach, leaving no window where traffic flows unclassified. If saving fails (for example when the state path is not writable), vinberod logs a warning and continues booting, though identical ID assignments on the next restart are not guaranteed until a save succeeds.

Boot proceeds in this order:

1. Restore saved Ethernet Segments into `esi_map`. Because Ethernet Segments have no interface, no interface matching occurs. Restoring before circuits and attach ensures split horizon and DF election apply from the first frame; see [persistence.md](persistence.md#ethernet-segment).
2. Restore saved L2 headend circuits into `headend_l2_map` and the ESI table, keeping only circuits whose saved ifindex still belongs to an interface with matching name and hardware address and deleting records/entries marked for deletion or mismatched; see [persistence.md](persistence.md#l2-headend-circuits). This finishes before the next reconcile decides whether to close tables.
3. Run `netresource.Reconcile` to compare saved devices and bridges with the kernel, recreating missing ones and adopting existing ones with the same validation and convergence as Create. First it settles each entry's unreachable default setting from config (or recorded/default values), removes routes from newly opted-out entries, and installs routes on non-opted-out tables while leaving tables with L2 headend circuits open, matching the check in [Outer route of an encap](#outer-route-of-an-encap). Any entry that cannot be materialized fails closed and aborts startup with repair instructions so stale ifindexes never reach FDBWatcher, EVPN, or SID guards; state is saved before aborting so routes added earlier remain recorded as Vinbero's.
4. Reload recorded XDP plugins into their slots before attaching devices. Run `Manager.Restore` to restore saved `vrf_id` mappings, `next_vrf_id`, and runtime ACs before anything allocates IDs. Contradictory state (duplicate IDs or an ID at or above `next_vrf_id`) aborts startup rather than guessing. Allocation then advances past the highest `vrf_id` present in pinned `vrf_id`-keyed maps (headend, MUP uplink, and their owner maps) so even a lost state file never hands an occupied ID to a new VRF.
5. With `--bgp-enabled`, assign IDs to VRFs in `bgp.vrf_bindings` in config; then, regardless of BGP, inspect VRFs of API-created bindings saved in state, which normally already have IDs.
6. Run `seedVrfDevices`, `seedVrfBridges` and `seedVrfIRBs` to mirror state into first-class VRF objects with facets. Legacy bridge records lacking an owning VRF are seeded under the bridge name as a provisional VRF; setting the `vrf` field in state and restarting moves them to their real VRF and lets step 8 drop the empty provisional VRF.
7. Run `loadVRFs` to apply `vrfs:` from config, covering idempotent device/bridge adoption, ACs, and policy. If the config sets neither `vrfs.default_deny` nor `vrfs.deny_action`, restore the ingress policy saved in state from `vinbero vrf policy` before step 9 writes the data plane; see [persistence.md](persistence.md#vrf-ingress-policy).
8. Run `Manager.FinishRestore` to drop startup-created (`config`-marked) VRFs no longer declared in config that have no AC, device, bridge, IRB facet or saved binding and are not referenced as `l3_vrf`. Their IDs stay reserved. API-created VRFs stay until `vinbero vrf delete`. It then deletes headend entries and owner records for unowned `vrf_id` values regardless of owner and logs counts per ID, before the BGP applier starts and control plane plugins are restored.
9. Save state, then write `ingress_vrf_map` and policy. Reconcile drops `remove_with_interface` ACs whose interfaces are gone and saves again. Next, purge entries written by the previous BGP applier even without `--bgp-enabled`; see [Removing BGP entries at startup](#removing-bgp-entries-at-startup).
10. Attach XDP and TC to `internal.devices` and runtime-attached devices recorded in state.
11. Restore saved API bindings, skipping VRFs with a config binding. See [persistence.md](persistence.md#vrf-bgp-bindings). The BGP applier, exporter, control plane plugins and BGP sessions start afterward.
12. Register bridges from state and all bridge facets with FDBWatcher before starting the watcher so the single startup FDB dump sees every bridge; bridges registered later load their existing FDB on registration. Attempting to register before VRF restoration fails startup so reordering steps can never leave bridges unwatched.
13. Register locators in order: cplane plugin SID reservations, `bgp.locators` from config when `--bgp-enabled`, then API-registered locators saved in state (with or without BGP), so plugin functions stay reserved and config locators win on name or prefix overlap. With `--bgp-enabled`, apply `bgp.vrf_bindings` after registering the locators. The BGP applier, exporter, sessions, control plane plugin restore, auto-advertise and the RPC server all start afterward so `default_locator` and `bgp.global.source_locator` resolve from the beginning; see [persistence.md](persistence.md#locator).
14. With `--bgp-enabled`, after sessions start, re-elect DF for Ethernet Segments restored from state and, when EVPN auto-advertise is enabled, advertise RT4 for those with an RD.

Steps 5 through 7 preserve the original allocation order from before IDs were persisted, so even the first boot from a state file without `vrf_objects` assigns each VRF the same ID as the previous run.

After startup VRF creation completes, state is saved on every mutation. State write failures are handled per RPC type:

- General RPCs keep changes in memory and the data plane and return an error stating that state was not saved. `VrfCreate` and `VrfDelete` list the VRF in both `created` or `deleted_names` and `errors`. Repeating the RPC retries the save, and any later successful save writes the full state; repeating `VrfDelete` on an unsaved deleted VRF retries the save rather than reporting unknown VRF.
- Binding RPCs leave the binding unchanged and return an error on write failure; see [persistence.md](persistence.md#vrf-bgp-bindings). When a bind creates a new VRF, its ID is saved before the binding; for config-bound VRFs whose bindings are not persisted, a write failure logs a warning and the ID is written on the next successful save.
- `VrfSetPolicy` rolls back both memory and the data plane to the prior policy and returns an error on write failure. Config-owned policies are not saved; see [persistence.md](persistence.md#vrf-ingress-policy).
- Startup state save failures log only a warning so vinberod can still boot when the state path is not writable.

Config is additive: removing an entry from `vrfs.entries[]` does not delete its device, which requires an explicit `vinbero vrf delete`. A VRF with no device, bridge, or AC does not return on the next boot once removed from config, per step 8.

## Operation surface

All RPCs are grouped under `VrfService`.

| Operation | RPC | CLI |
|------|-----|-----|
| Create a kernel device (including adopt) | `VrfCreate` | `vinbero vrf create --name X --table-id N` |
| Delete the whole VRF | `VrfDelete` | `vinbero vrf delete --name X` |
| Attach a bridge (including adopt) | `VrfBridgeAttach` | `vinbero vrf bridge-attach --vrf X --name brN --bd-id N` |
| Detach a bridge | `VrfBridgeDetach` | `vinbero vrf bridge-detach --vrf X` |
| Attach an IRB gateway | `VrfIrbAttach` | `vinbero vrf irb-attach --vrf evi-100 --l3-vrf blue --anycast-mac 02:00:00:00:00:01 --anycast-ipv4 10.10.0.1/24` |
| Detach an IRB gateway | `VrfIrbDetach` | `vinbero vrf irb-detach --vrf evi-100` |
| List IRB gateways | `VrfIrbList` | `vinbero vrf irb-list` |
| Add / remove a bridge member | `VrfBridgeMemberAdd` / `VrfBridgeMemberRemove` | `vinbero vrf bridge-member-add\|bridge-member-remove --vrf X --interface I` |
| Add an AC (including lazy VRF creation) | `VrfAcAdd` | `vinbero vrf ac-add --vrf X --interface I [--vlan V] [--remove-with-interface]` |
| Remove an AC | `VrfAcRemove` | `vinbero vrf ac-remove --vrf X --interface I [--vlan V]` |
| default-deny policy | `VrfSetPolicy` | `vinbero vrf policy [--default-deny[=false]] [--deny-action drop\|pass]` (at least one is required) |
| List (all facets) | `VrfShow` | `vinbero vrf show` |

When `vrf policy` omits `--default-deny`, default-deny keeps its current value; pass `--default-deny=false` to disable it. Running `vrf policy` with no flags is refused, and omitting `--deny-action` defaults to `drop`. Because `VrfSetPolicy` replaces the entire policy, requests omitting `policy` or `default_deny` are rejected with `invalid_argument` so an omission never accidentally disables default-deny and exposes unclassified ACs. Older `vinbero` binaries that do not distinguish an omitted `default_deny` from `false` have their disable requests rejected as well, so match CLI and daemon versions.

`vrf show` prints all facets in one table, displaying `-` in columns for absent facets.

```
VRF       VRF_ID  TABLE_ID  IFINDEX  BD_ID  BRIDGE  IRB_VRF   IRB_MAC            INTERFACE  VLAN
vrf-cust  1       100       3        -      -       -         -                  -          -
evi-100   2       -         -        100    br100   vrf-cust  02:00:00:00:01:01  -          -
vpn-a     3       -         -        -      -       -         -                  eth1       0
```

## Config

```yaml
vrfs:
  default_deny: false      # whether to drop unclassified ACs (deny_action: drop | pass)
  entries:
    - name: vrf-cust
      table_id: 100        # != 0 creates a kernel device (adopt is idempotent)
      members: [eth2]      # interfaces to enslave to the device
      enable_l3mdev_rule: true
      # no_unreachable_default: true  # do not add an unreachable default to the table
      acs:                 # ingress classification (also works deviceless)
        - interface: eth1
          vlan: 100
    - name: evi-100
      bridge:              # L2 facet (adopt is idempotent)
        name: br100
        bd_id: 100
        members: [eth3]
```

List each interface in the `members` of only one VRF device or bridge.
An interface can have only one master.
If several devices list the same interface, vinberod logs a warning naming all the lists and continues startup.
The check also matches different names that resolve to the same interface index.
The last device listed for that interface takes it.
Within an entry, vinberod applies `members` before `bridge.members`.

Writing either `default_deny` or `deny_action` gives config ownership of the ingress policy even when the value matches the default: changes made with `vinbero vrf policy` are not saved and revert to the config value on restart. Writing neither preserves policy changes made via `vinbero vrf policy` across restarts.

`members`, `enable_l3mdev_rule`, and `no_unreachable_default` are device settings and are refused without `table_id`. `bgp.vrf_bindings[]` carries no `bd_id`: the old field is a tombstone where 0 means unset and any non-zero value fails Load. The `bridge` facet is the only source of EVPN bridge domains. For the full list of fields, see [configuration.md](configuration.md).

## Related documents

- [forwarding_model.md](forwarding_model.md): scope axes and the lookup chain across all forwarding tables
- [fdb_vrf.md](fdb_vrf.md): the End.DT* data plane (the consumer of the device and bridge facets)
- [bridge_domain.md](bridge_domain.md): bridge domain concepts and MAC learning
- [srv6_bgp.md](srv6_bgp.md): the BGP facet (`vrf-bgp` binding) and MUP's per-VRF uplink
- [persistence.md](persistence.md): the `state.json` persistence layer
