# Persistence and behavior on restart

This document summarizes what remains, what is lost, and what recovers automatically after the daemon (`vinberod`) stops or restarts. Use it to decide which resources operations scripts or configuration management tools such as Ansible need to reapply.

## What survives a restart

`vinberod` reloads `vinbero.yml`, including `internal.devices`, on every start. Three stores preserve state on disk: the [state file](#persistence-layer-statejson) (`state.json`), the cplane store, and the [XDP plugin records](#plugin-registration) (`xdp-plugins/`). The table assumes these files survive a host reboot. Rebooting clears all pins in bpffs.

The first two columns after the resource describe restarting only the daemon. GR means [graceful restart](#graceful-restart) with `pin_maps.enabled: true`. Start with `--bgp-enabled` when using BGP or control-plane plugins. Control-plane plugin recovery requires a readable, enabled store; check the log after startup for any records that failed to restore.

| What was created | Restart with `pin_maps` | Restart without `pin_maps` | Host reboot |
|---|---|---|---|
| [Bridges, members and VRF devices (`vrf bridge-attach`, `vrf bridge-member-add`, `vrf create`)](#persistence-layer-statejson) | Kernel devices reconciled with `state.json` | Same | Rebuilt from `state.json` |
| [VRF IDs, runtime ACs and ingress policy (`vrf ac-add`, `vrf policy`)](#vrf-ingress-policy) | From `state.json` before XDP attach, with policy overrides from config | Same | Same |
| [Runtime devices (`device attach`)](#attaching-the-xdp-program) | Reattached from `state.json` if present | Same | Same |
| [L2 circuits and ESIs (`hl2 create`)](#l2-headend-circuits) | Rewritten from the record if ifindex, name and MAC match | Same | Same |
| [Locators (`locator create`)](#locator) | From `state.json`, config wins on name or prefix | Same | Same |
| [Ethernet Segments (`es create`, `es df-set` / `df-clear`)](#ethernet-segment) | From `state.json`, GR can retain DF candidates | From `state.json` | From `state.json` |
| [VRF BGP bindings (`vrf-bgp bind`)](#vrf-bgp-bindings) | From `state.json`, config wins for the same VRF | Same | Same |
| [Auto-advertised service SIDs (End.DT4 / DT6 / DT2U / DT2M)](#auto-advertise-service-sids) | Reuse matching SIDs or rebuild from `service_sids` | Rebuild from `service_sids` | Same |
| [Operator advertisements, MUP and local SR Policies (`bgp advertise-*`, `mup create`, `sr-policy`)](#operator-bgp-advertisements-mup-and-local-sr-policies) | Restorable records from `state.json` before peers connect | Same | Same |
| [Runtime BGP peers, policies and IRBs](#runtime-bgp-peers-policies-and-irbs) | From `state.json`, some records can remain pending | Same | Same |
| [Operator SID functions, aux, owners, headends, peers, VLAN table and static FDB (`sid`, `hv4`, `hv6`, `peer`, `vt`, `fdb`)](#bpf-maps-in-memory-vs-pinned) | Kept in pinned maps | Lost, reapply via API | Lost, reapply via API |
| [SID holds](#locator) | Eligible holds restart for the full interval | Lost | Lost |
| [Received BGP routes (VPN, EVPN, MUP, SR Policy)](#graceful-restart) | Relearned from peers. GR can retain forwarding until the sweep | Relearned from peers | Relearned from peers |
| [XDP programs (`plugin register`)](#plugin-registration) | Recorded ELF reloaded into the same slot | Same | Same |
| [Control-plane plugin registrations](#persistence-layer-statejson) | Modules and registrations from the cplane store | Same | Same |
| [Plugin local SIDs](#persistence-layer-statejson) | Matching declarations take over matching entries | Matching declarations rebuild reserved SIDs | Same |
| [Plugin headends and EVPN routes](#graceful-restart) | Replay and declarations. GR takeover of EVPN only in delegated domains | Replay and declarations | Same |
| [Plugin SR Policy candidates](#plugin-sr-policy-candidates) | GR uses valid `<name>.srpolicy`, otherwise fresh declarations | Fresh declarations | GR can use the file, otherwise fresh declarations |
| [Controller map entries (`MAP`)](#controller-owned-xdp-maps) | Reopen `plugin_maps/` before load, then reconcile | Controller rebuilds from input | Same |
| [Published values (`publish`)](#persistence-layer-statejson) | Lost, readers see `pending` until redeclared | Same | Same |
| [Observations (`observe`)](#persistence-layer-statejson) | Read current values again | Same | Same |
| [Learned MACs](#evpn-entries-under-graceful-restart) | TC replays the bridge FDB, XDP reads `fdb_map` | TC replays the bridge FDB, XDP relearns | Relearned from traffic |
| [Global and per-slot statistics](#stats-values) | Reset, then counted from traffic | Same | Same |
| [XDP / TC attachment](#attaching-the-xdp-program) | Reattach or take over pinned links under GR | Reattach | Reattach |

An L3 tenant built only through the API and an L2 segment built with EVPN auto-advertise recover after a restart without reapplying anything, even with `pin_maps.enabled: false`. On the L3 side, VRF devices, ACs, device attachments, bindings, and locators recover automatically. On the L2 side, bridge facets, members, L2 circuits, and auto-advertise recover the same way. Routes and policies registered with `bgp advertise-*`, `mup create`, and `sr-policy create` are also saved in `state.json` and recover automatically on a restart with `--bgp-enabled`. By contrast, entries written directly into data-plane maps, such as `sid create`, `hv4`/`hv6 create`, `peer`, `vt`, and `fdb create`, require `pin_maps.enabled: true` to survive a restart.

By default (`pin_maps.enabled: false`), an external controller is the source of truth and the API client holds the SRv6 control state. Switching to `pin_maps.enabled: true` keeps the BPF maps in the kernel so the daemon can run statefully on its own.

## Persistence layer: `state.json`

`state.json` is stored at `settings.state_path`, defaulting to `/var/lib/vinbero/state.json`. It persists the following control state:

- Network Resources (Bridge and VRF) and devices attached at runtime
- VRF object `vrf_id` values, runtime ACs, and the VRF ingress policy
- API-created VRF BGP bindings, L2 headend circuits, locators, and Ethernet Segments
- Auto-advertised service SIDs for L3 VRFs and EVPN bridge domains
- Operator-registered local SR Policies, MUP routes, BGP advertisements, and runtime BGP peers, policies, and IRBs

Control-plane plugin modules and their registrations are saved in a separate [cplane store](cplane-plugin.md). With the store enabled, `local-sids/state.json` also holds local SID names and addresses, locator definitions, and dispatch declarations, and `local-sids.version` records that this inventory has been initialized. The allocations are reserved at startup with or without `pin_maps`. When a plugin declares the same SID again and the pinned entry matches the declaration, the entry is kept and only the decap grant is written, because the grant map is not pinned. The aux index is read from the pinned entry, and the VRF ifindex is computed again at that point. If the inventory is missing or corrupt, startup is refused. With the store disabled, SID names live only in memory. For details, see [Local SIDs and daemon restart](cplane-plugin.md#local-sids-and-daemon-restart).

A serving SID moves to a new address if its locator, argument length, `csid_flavor`, or decap VRF changes. The old SID keeps forwarding while it drains. Without a serving entry, an argument length or flavor change alone can reuse the reservation. If a pinned entry or hold shows that the decap VRF was recreated under the same name, `vinberod` reserves a new address for the SID name and removes the old entry without draining it. Other mismatches cause reinstallation.

The store keeps the registration, input policy, root, and configured intents for `srpce`. Even with GR, the plugin recomputes shortest paths from BGP-LS replay and updates. Plugins receive current observations again, while [published values](cplane-plugin.md) must be declared again.

If the store directory cannot be created, such as on a read-only file system or in a container started without the volume, `vinberod` logs a warning and runs without the store. Nothing is restored, and control-plane plugin RPCs answer `failed_precondition` with an error naming the path so no plugin is registered that a restart would lose. If an existing store directory cannot be read or written on first use, or if the path traverses a symbolic link whose target is missing (such as an unmounted volume), startup stops so existing plugins are not lost.

The ResourceManager in `pkg/netresource/manager.go` handles Network Resource recovery at startup and during operation:

1. Reads `state.json` at startup and checks the recorded Bridge and VRF devices over netlink.
   - If a record defines a VRF with table 253–255, startup stops first without resolving duplicate ports or altering recorded members. See [vrf.md](vrf.md#kernel-device-facet).
   - If two device records hold the same port, for example from state written by an earlier version that did not update the original record when a port moved, startup settles on one device and logs a warning. The port stays with whichever device currently holds it and is removed from the other records. If no device holds it, such as after a host reboot, the record of the VRF that has the port's AC wins. Without such an AC nothing indicates which record is newer, so the port stays in the last record declaring it as a member, counting bridges first and then VRFs. If no record declares it and it appears only in `runtime_members`, it stays in the first record. The warning names the device that kept the port and the devices it was removed from; if the choice is backwards, recreate or reattach the port on the intended device.
2. Recreates missing devices using the equivalent of `ip link add`.
3. Adopts existing devices with the same validation and convergence as Create: link type check, bringing the link up, enslaving missing members, setting the VRF table's unreachable default, and updating the ifindex.
   - Startup joins the recorded members as described in [Members at a start](#members-at-a-start), and is refused if one declared at create or attach time is missing from the host. During operation, Create does not reclaim members omitted from the request from another master and does not fail if they are absent from the host. See [vrf.md](vrf.md#kernel-device-facet).
   - A VRF record holds the unreachable default setting (`no_unreachable_default`) and the address families of routes that Vinbero added itself (`unreachable_default_added`). An older record without that setting is treated as undecided; at startup it is settled from the config value (or the default if config omits it) and written back.
   - Before a create, adopt, or startup reconcile adds an unreachable default route, it records the route as pending (`unreachable_default_pending`: VRF name, table, and families) if the table does not already hold it. Startup saves the pending routes of all VRFs in one write before adding any. If `vinberod` exits before saving the VRF record, the next startup assigns the pending families to the VRF record on that table.
   - If a create never saved a record, the routes stay pending while a VRF device of that name exists on the table, because lookups for its ports terminate on them. Another tracked VRF on the same table that does not opt out takes them over instead. A later create of that VRF claims them, and the first startup after the device is gone removes them under VRF delete rules. Routes that a failed create could not remove stay pending the same way. See [vrf.md](vrf.md#kernel-device-facet).
   - If startup fails partway, it saves only route ownership before stopping: routes added or removed, each VRF's `no_unreachable_default`, and pending routes. The rest of the file (members, runtime members, duplicate-port assignments, and ifindexes) stays as startup read it, and the next startup resolves it again.
4. Flushes to disk on every runtime change made with `vinbero vrf create` or `vinbero vrf bridge-attach`. Both VRF devices and bridges are managed through `VrfService` as facets of a first-class VRF object with a `vrf_id`, and each bridge state record also stores its owning VRF name.

As a result, even after `sudo reboot`, the daemon restores the bridges automatically and the BRIDGE / BD_ID columns of `vinbero vrf show` show the same bridges as before.

State durability relies on four mechanisms:

- Writes are atomic. State is written to a temp file in the same directory, fsynced, and renamed, and the directory is fsynced as well. A crash or ENOSPC partway through a write leaves the previous `state.json` intact.
- Concurrent changes are batched into a single write through group commit, and changes arriving during a write ride along with the next write. Because the full state is always written, any write that includes a change includes every earlier change. An RPC returns success only after the write containing its change finishes its fsync. A no-op RPC, such as adding an existing AC again, still waits for earlier writes to finish. `VrfAcAdd`, `VrfAcRemove`, and device attach or detach apply their change and release the VRF or device lock before waiting for the write, so continuous pod creation and deletion do not serialize behind one fsync per RPC.
- A failed save returns an RPC error. Device, bridge, and VRF RPCs do not roll back the kernel device or in-memory record; the next successful save rewrites the full state and converges. By contrast, RPCs for VRF BGP bindings, L2 headend circuits, locators, Ethernet Segments, and the VRF ingress policy fail without changing state, as detailed below.
- Boot reconciliation is fail-closed. If a state entry cannot be materialized, for example because a member NIC is gone or a link of another type took the name, startup refuses to proceed and prints the entry name along with repair steps to restore the device or delete the entry. Continuing with a stale ifindex would make the FDB watcher, EVPN, and SID reference guard act on the wrong index. An unparseable `state.json` also refuses startup so the daemon does not silently abandon managed devices by starting with empty state.

VRF objects are saved in `vrf_objects`. `next_vrf_id` is the next ID to assign, and `entries` holds the `vrf_id` and `runtime_acs` of each VRF name. Within `runtime_acs`, `remove_with_interface` marks an AC for automatic removal when its interface disappears; see [vrf.md](vrf.md#ingress-facet). VRFs without a kernel device are recorded here too. `config` marks a VRF created during startup load from the config file or a device or bridge record, and is omitted for VRFs created through the API.

```json
"vrf_objects": {
  "next_vrf_id": 3,
  "entries": [
    {"name": "tenant-a", "vrf_id": 1, "runtime_acs": [{"interface": "vb1a2b3c", "vlan": 0, "remove_with_interface": true}]},
    {"name": "tenant-b", "vrf_id": 2, "config": true}
  ]
}
```

State without `vrf_objects` can still be read; ids are then assigned at startup and recorded from the next save on. The following states refuse startup, because each could hand the id of a deleted VRF, or the reserved id 0, to another VRF:

- `vrf_objects` exists, but `next_vrf_id` (1 or more) or `entries` is missing
- `next_vrf_id` exceeds the upper limit of 4294967294
- an entry has a `vrf_id` at or above `next_vrf_id`

If pinned maps still hold state for a vrf_id that state.json does not record, for example because state.json was lost or could not be saved, startup assigns ids from above that id and deletes that id's headend entries. For the startup order and the handling of ACs whose interface disappeared, see [vrf.md](vrf.md#persistence-and-boot).

Each time `vinberod` loads `state.json`, it logs one warning per repeated top-level section it recognizes.
The warning names the section, and the next save writes only the resulting state.
Go's JSON decoder processes the sections in file order.

- A later array sets the length and updates entries by position.
  In `vrfs`, `bridges`, `irbs`, `devices`, and `unreachable_default_pending`, omitted fields keep their earlier values at that position.
  For example, a `vrfs` entry that supplies only a new `name` keeps the previous VRF's `table_id` and `members`.
  In `runtime_*` arrays and `service_sids`, each new entry replaces the entire record at that position.
- In `sr_policy_ids`, the last value for each key wins.
  In `vrf_objects`, `runtime_bgp_routes`, and `runtime_vrf_policy`, the later object replaces the entire earlier object.
- A later `null` clears the whole section.

The `state.json` format is an internal implementation detail, and hand-editing is discouraged. Operate through the `vinbero` CLI except for the repair steps above or reassigning the owning VRF of a bridge record.

### Members at a start

After a host reboot no port has a master, and startup joins every recorded member to its bridge or VRF device again.
The state file identifies a member by its name only, so a port created again for another tenant can have the name of a recorded one.
Startup therefore leaves a recorded port as it is, drops it from the record, and logs one warning in these cases:

- **The port has another master now.** The warning names that master.
- **The port has no master, and an AC that classifies its frames is in another VRF.** The warning names the VRF. These ACs are the untagged ones on the port's name and altnames, and for a VLAN device also the AC of that VLAN on its parent. For stacked VLAN devices such as `eth0.100.200`, the AC of VLAN 200 on `eth0.100` and the AC of VLAN 100 on `eth0` count; one of VLAN 200 on `eth0` does not, because XDP reads the outer tag. One of them in another VRF is enough, even when another one is in the recorded VRF.

An AC does not count as another VRF's in these cases:

- The AC's VRF and the recorded device's VRF use the same routing table.
- They are the L3 VRF and the owner of a bridge with an IRB.
- The bridge that records the port is a member of the AC's VRF. A membership made by hand (`ip link set master`) counts only while it exists, so not after a host reboot.
- The bridge was recorded by an earlier version, without its owner.

The config is applied at every start.
A member it declares is joined to the config's device, also from another master, and leaves the record of any other device with a warning.

#### A repeated create or attach

`VrfCreate` and `VrfBridgeAttach` for a device that has a record also join its recorded members, by the same rules and with the same warning.
They go by the ACs in effect at that time, including changes made by command since the start.

- A port that the rules leave out does not fail the call. The response lists it in `dropped_members`, and `vinbero vrf create` and `vinbero vrf bridge-attach` print it.
- A port that the request names is joined whatever its ACs and its master.
- A recorded port that the config declares as a member of the device is joined whatever its ACs, but only the start takes it from another master.
  Even if the port appears in `dropped_members`, `vinberod` rejoins it at the next start if the config still lists it for that device.
- `VrfBridgeAttach` names the bridge's owner, so the exception for a bridge recorded without one does not apply.

#### Joining a dropped member again

The warning has the command that joins the port to the recorded device again (`join`), and the config entry that does so at every start (`in_config`).
After startup, the `vrf create` command includes `--no-unreachable-default` if the current VRF opts out, even if its setting differs from the startup config.
A dropped member that is not joined again stays out after the next host reboot too.
`vinbero vrf show` lists dropped members (`dropped_members` in `VrfShow`) until the port joins a device again by command or config, you remove it from that bridge with `vinbero vrf bridge-member-remove`, or vinberod starts again. The list is not saved, so after that start only the log of the earlier one names them.
If you remove the last dropped bridge member during startup and the removal fails to save the change, vinberod retries the save when startup completes.
A port put back by hand (`ip link set master`) is not recorded and stays out after the next host reboot. The recorded ports are the `members` in `vinbero --json vrf show`.

While the port's AC is in another VRF, a join by command lasts only until the next host reboot. For a lasting join, do one of the following:

- Move the AC to the recorded device's VRF (in the config, if that declares the AC), then run the command.
- Declare the port as a member of the recorded device in the config. This also takes the port from another master at every start.
- If the AC's VRF is to use the bridge, declare the bridge as a member of that VRF's device, in the config or with `vinbero vrf create`, and run the command.

#### Ports joined by name only

Startup joins a port without a master by its name when nothing contradicts the record. That includes a port with:

- no AC
- only tagged ACs, such as a trunk, whichever VRFs they are in
- an AC in `global`
- only an L2 headend circuit, even in another bridge domain

If you reuse the name of a recorded member for another tenant's port, give the new port its master or its untagged AC before vinberod starts.

#### A start that does not complete

The state file keeps a dropped member until the start is complete, unless another device records the port by then. A start that fails does not lose the member, and the next start decides again.
If vinberod is killed before the start is complete and the host reboots, a port that had another master has none at the next start. It is then joined to the recorded device unless its AC is in another VRF.

A port recorded under `runtime_members` that is missing from the host leaves the record.

### VRF BGP bindings

Bindings created or changed with `vinbero vrf-bgp bind`, `vrf-bgp update`, `vrf-bgp rt add` / `rt remove`, and `vrf-bgp family add` / `family remove` (including bindings created by a CNI ADD) are saved in `runtime_vrf_bindings`. The whole binding is saved without distinguishing between L3 (vpnv4 / vpnv6 / mup_ipv4 / mup_ipv6) and L2 (evpn). `vrf-bgp unbind` removes it from here. `bgp.vrf_bindings` in the config is not saved.

```json
"runtime_vrf_bindings": [
  {
    "vrf_name": "tenant-a",
    "rd": "65100:1",
    "import_rts": ["65000:100"],
    "export_rts": ["65000:100"],
    "families": {"vpnv4": {"route_targets": [{"rt": "65000:100", "direction": "both"}]}},
    "redistribute": ["static"],
    "default_locator": "LOC1"
  }
]
```

What is saved is the in-memory binding itself. The RTs in `families` keep registration order, and each direction is `import`, `export`, or `both`. `import_rts` and `export_rts` are derived from `families`, yet saved directly so their order comes back unchanged. Families without RTs are kept as well. Startup restores bindings without re-normalizing them, so `vinbero vrf-bgp list` produces the same output before and after a restart.

If an earlier version saved an RD or RT in another notation, such as a dotted AS number, startup converts it to the [decimal form](srv6_bgp.md#writing-rd-and-rt) on restore. RTs in a notation that is no longer accepted, such as `65000:01`, are restored as saved; startup continues, though they match no route. `max_prefixes`, `mup_gtp4_source_prefix`, `endpoint_behavior` and `evpn_rt5` are also saved when set. A record whose `endpoint_behavior` is neither 0 nor in the range 0x8000 to 0xFFFE stops startup, like any other broken record.

At startup:

- If the config binds the same VRF in `bgp.vrf_bindings`, the config wins and the saved binding is discarded and removed from `state.json` with a one-line warning. Removing that binding from the config later does not bring the saved binding back.
- Changes made through the API to a config-bound VRF (rebinding, adding or removing RTs or families, or unbinding) apply to memory and the data plane without being saved. The next startup reverts to the config binding.
- Restoration runs with or without BGP and completes before BGP sessions start, routes arrive, auto-advertise runs, and plugins restore. Restored bindings govern route import from the first received route.
- A VRF named by a binding keeps its `vrf_id` even if the config no longer declares it.
- An API-registered locator named in `default_locator` is restored after the binding and before auto-advertise starts ([Locator](#locator)), so saved bindings begin auto-advertising immediately.
- A binding naming a family absent on this startup (an opaque family removed from `bgp.global.opaque_families`, or one that lost `has_rd`) is restored with that family and logs one warning. The family has no effect and is omitted from the import index, yet stays in `state.json`. `vinbero vrf-bgp list` marks it `pending` with the reason, and it activates on the first startup that defines the family again.
  - If all families on a binding are pending, startup warns once for the binding. It reserves and installs no service SIDs, redistributes no prefixes, and imports no routes for that binding, though its RD still counts in duplicate-RD checks. Adding a usable family or restoring one at startup activates the binding.
  - Other valid families and bindings without families behave as before. Remove a pending family with `vrf-bgp family remove`. Because `vrf-bgp update` resubmits the binding's entire family set, it is refused while any family is pending; remove that family first.
- If a saved binding names the legacy opaque family `ls`, `vinbero vrf-bgp list` shows `ls` as `pending`. BGP-LS cannot be bound to a VRF. To keep using the opaque family, configure it under a new name, remove `ls` from the binding, and add the renamed family with its route targets.
- A binding with a plugin codepoint in `endpoint_behavior` does not advertise routes until the plugin declares the SID again; see [srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal). Plugins are restored after bindings and before BGP neighbors are added.
- If auto-advertise cannot be enabled for a saved binding, for example because its locator lost to config and was discarded or `state.json` came from a version that did not save locators, startup logs a warning and continues. The binding stays and only auto-advertise stops. Register the locator and run `vinbero vrf-bgp bind` with the same parameters to begin advertising. For a config binding, failing to enable VPN route auto-advertise (`redistribute`) stops startup. EVPN auto-advertise logs a warning and continues for either kind of binding; see [vrf.md](vrf.md).

Binding RPCs return success only when the write to `state.json` succeeds. If a write fails, memory, the data plane, and `state.json` stay unchanged, and the RPC returns a state-file write error: per-VRF `errors` for `vrf-bgp bind` and `unbind`, and `internal` for the others. Repeating the RPC retries it.

- On bind, the binding is written to `state.json` before route import and EVPN advertisement begin using it. VPN route auto-advertise switches to the new binding before the write and reverts to the previous binding if the write fails. A VRF newly created by a failed bind is deleted if nothing else uses it.
- On unbind, the binding is removed from `state.json` before teardown. In either direction, a change that returned an error never appears after a restart. If `vinberod` stops after the write completes and before the RPC replies, it restarts with what was written.
- As an exception, if EVPN SID allocation fails after writing `state.json` and the rollback write to `state.json` also fails, the new binding remains in the file and the error reports this. The next successful binding save reconciles the file.
- If only the directory fsync fails after renaming `state.json`, the file may hold the new contents even though an error was returned. The next `state.json` write aligns it with memory.

Compatibility conditions:

- A `state.json` without `runtime_vrf_bindings` is read as having no saved bindings.
- A `state.json` whose binding records contain fields unknown to this version refuses startup, because silently dropping import restrictions written by a newer version could import another tenant's routes. Remove the field or run the version that wrote it.
- A `vinberod` version unaware of `runtime_vrf_bindings` starts without reading this field and drops it on the next write to `state.json`. Back up `state.json` before downgrading to such a version, and declare the bindings in config or rebind them after startup.
- An earlier `vinberod` version that cannot read AS numbers above 65535 in decimal advertises `70000:100` saved by this version as `65535:100`. A binding created in the dotted form `1.4464:100` also converts to decimal on the next save. Before downgrading to such a version, restore the backed-up `state.json` or rebind in dotted notation.

### L2 headend circuits

Circuits created with `vinbero hl2 create` (`HeadendL2Create`, including those created by CNI) are saved in `runtime_l2_circuits`. `hl2 delete`, `hl2 flush`, and interface deletion (where the link watcher deletes the circuit) remove them from here.

Each entry in `headend_l2_map`, `dx2v_map`, and `esi_map` belongs to the last writer through the API. CNI manages only the VLAN 0 circuit on its own host veth.

```json
"runtime_l2_circuits": [
  {
    "interface": "vb1a2b3c",
    "ifindex": 12,
    "mac": "02:5e:10:00:00:01",
    "vlan": 0,
    "mode": "SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2",
    "src_addr": "fc00:1::1",
    "segments": ["fc00:3::3"],
    "bd_id": 100,
    "esi": "00:11:22:33:44:55:66:77:88:99"
  }
]
```

A circuit is identified by ifindex and VLAN, as in `headend_l2_map`. `interface` and `mac` record the interface's name and hardware address at creation time, or after a rename detected by the daemon. At startup a circuit is restored only if the interface with the saved ifindex still has the same name and hardware address; nothing is restored by guessing.

- Interface gone, recreated with another ifindex, or ifindex reused by a different name or MAC: the circuit is not restored, the record is deleted, and a warning is logged. If an entry with that key remains in the pinned map, it is deleted too so a new interface does not inherit the old circuit. Recreate the circuit on that interface if needed.
- All three match: the entry and its ESI are written again. In pinned maps the entry remains while the ESI (`headend_l2_ext_map`) is gone, so this step restores the ESI.

Renames and hardware address changes during operation are reflected in the record by the link watcher. A circuit renamed while the daemon is stopped is not restored.

Restoration runs right after reading state and before VRF table reconciliation and XDP attach. The decision on whether to close a table inspects `headend_l2_map`, so a table with a saved circuit stays open with or without pinning; see [vrf.md](vrf.md#outer-route-of-an-encap).

RPCs return success only when both `headend_l2_map` and `state.json` are written:

- Create: writes the map, then saves. If the save fails, the map is restored to its state before the create (including any overwritten circuit) and an error is returned.
- Delete: marks the circuit record as `deleting` and saves, deletes the circuit from the map, then deletes the record and saves again. If the first save fails, nothing changes and an error is returned. If map deletion or the final save fails, the record keeps its `deleting` marker and an error is returned; repeating the delete or restarting completes cleanup. At startup, circuits marked `deleting` are not restored and their pinned map entries are removed.
- `hl2 flush`: marks all circuits as `deleting`, empties the map, and deletes the records. Failures follow the same rules as delete.
- Unresolvable interface name: deletion still succeeds if a record for that name and VLAN remains (for example before the link watcher removes it) and no interface uses its ifindex. A reused ifindex or the absence of both record and entry returns `not_found`.

As with bindings, if only the directory fsync fails after renaming `state.json`, the file may hold the new contents even though an error was returned. The next `state.json` write aligns it with memory.

If the daemon is killed between a create's map write and its save, an unrecorded entry remains in the pinned map, though the RPC did not return success. Unrecorded entries, such as those left in pinned maps by a version unaware of this field, are left untouched rather than adopted. Creating the circuit again records it.

- A `state.json` without `runtime_l2_circuits` is read as having no saved circuits.
- Records with fields unknown to this version, duplicate records for the same ifindex and VLAN, or records whose mode or ESI cannot be interpreted refuse startup.
- A `vinberod` version unaware of this field starts without reading it and drops it on the next write to `state.json`. Back up `state.json` before downgrading to such a version, and recreate the circuits after startup.

### Locator

Locators registered with `vinbero locator create` (`LocatorCreate`) are saved in `runtime_locators` in registration order. `locator delete` (including `--force`) removes them from here. `bgp.locators` in the config is not saved.

```json
"runtime_locators": [
  {
    "name": "LOC1",
    "prefix": "fd00:200::/48",
    "block_len": 32,
    "node_len": 16,
    "function_len": 16,
    "argument_len": 64,
    "behavior": "classic",
    "function_auto_start": 1,
    "function_auto_end": 65535
  }
]
```

`prefix` is stored with its host bits cleared, and `behavior` is `classic`, `usid` or `replace_csid`.

At startup:

- Restoration runs in registration order with or without BGP, after cplane plugin SID reservations and config locators are registered, and before the BGP applier, exporter, plugins, sessions, and RPC server start. Because it runs after reservations, plugin-held functions are marked in use as soon as the locator is restored. Because it runs after saved bindings restore and before config bindings apply and advertise, auto-advertise SIDs, the encap source of received routes (`bgp.global.source_locator`), and plugin locator references use the restored locators from the start.
- If config declares a locator with the same name in `bgp.locators` or with the same prefix, config wins and the saved locator is discarded and removed from `state.json` with a one-line warning. Removing it from config later does not restore the saved locator.
- A locator that could produce IPv4-mapped SIDs (inside `::ffff:0:0/96`) cannot be registered; one saved by an earlier version is discarded with a one-line warning and removed from `state.json`. A locator whose prefix covers the unspecified or loopback addresses (`::/127`), link-local addresses (`fe80::/10`), or multicast addresses (`ff00::/8`) is registered at startup and through the API with a one-line warning, because some of its SIDs may fall into ranges peers will not route and VPN, MUP, and EVPN routes carrying such SIDs are refused.
- Creating through the API a locator whose name config declares (for example when BGP is disabled), or deleting one, updates memory without saving. The name belongs to config with or without BGP.
- Among allocations from restored locators, End.DT4 / DT6 created by binding auto-advertise and End.DT2U / DT2M created by EVPN first reuse the previous SIDs recorded in `service_sids` in `state.json`; see [Auto-advertise service SIDs](#auto-advertise-service-sids). Existing functions are reserved before allocating to new VRFs or bridge domains so existing SID values never shift because of startup order or added VRFs. An L3 VRF without `default_locator` whose SIDs are used only by bridge-domain symmetric IRB keeps the locator its SIDs came from while that locator stays registered, otherwise takes the locator holding its recorded SIDs, and without a record takes the `default_locator` of the first bridge domain in VRF name order.
- A function is in use if a live entry, hold, or reservation occupies the address the locator builds. The allocator checks the `sid_function_map` key index on create, after locator registration, and after restart. Prefixes of different lengths at the same address keep the function in use until the last entry disappears, regardless of deletion order, including during plugin and exporter sweeps. Deleting an absent key leaves reservations held by writers that have yet to install their SIDs intact. Reclaiming a hold requires identity and range checks.
- Previous-run auto-advertise or EVPN exporter SIDs not taken over on this startup are deleted by the graceful restart sweep when `graceful_restart: true`, or at startup when `graceful_restart: false`. This includes any SID whose locator was deleted or given a different prefix or layout while the daemon was stopped, so it no longer belongs to any registered locator and holds no function. Starting with BGP disabled registers no config locators and therefore leaves such SIDs installed. Under `graceful_restart: true`, an End.DT2U / DT2M whose bridge domain no longer has the bridge device named by the entry is deleted at startup instead; see [Auto-advertise service SIDs](#auto-advertise-service-sids). The function of any SID whose entry could not be deleted stays in use, and deletion retries until it succeeds, including under `graceful_restart: false`, as described for [the graceful restart sweep](#graceful-restart), logging `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying`.
- Automatic allocation from a locator hands out free functions in cursor order around the auto range in laps. Freeing a function does not move the cursor, and a function freed in the current lap is skipped until the cursor wraps past `function_auto_end` and returns to it. A function among the latest 4096 freed from the locator is skipped in later laps too, so one freed right before a wrap is not immediately reused. When no free function remains up to `function_auto_end`, the cursor wraps. If every free function is among the latest 4096 freed, automatic allocation takes the one freed longest ago instead of failing. Explicit function allocations can take a freed function immediately. Neither the cursor nor the freed history is persisted, so after a restart the cursor starts at the beginning of the range and functions freed before the restart are not skipped; only installed map entries are protected across restarts.
- At startup and on `locator create`, the allocator marks functions of existing canonical SIDs in use. Eligible pinned holds restart for the full [`sid_hold_time_sec`](configuration.md#settingssid_hold_time_sec), while a setting of zero clears them. Lost holds cannot be replayed.
- When an auto-advertise SID cannot be deleted, its function stays in use without being freed, just as with EVPN SIDs.
- Changing the action at a prefix keeps the function in use. When nested locators can build the same address, force-deleting one locator leaves the installed SID protected in the remaining locators.

Create checks the SID inventory, reserves the name and prefix, and saves `state.json`. The manager releases its lock during the save so other locators can still issue SIDs. Publication and route rewrites for a source locator follow the save. Delete checks for active users and blocks allocations from that locator while saving. A failed inventory read or a write failure before rename cancels the change. If only the directory sync fails after rename, the change remains in memory and in the file; the daemon warns that the change might be lost in a crash and rewrites the file on the next save.

- A `state.json` without `runtime_locators` is read as having no saved locators.
- Startup is refused for records with fields unknown to this version; records with an empty name, unparseable prefix or behavior, or inconsistent bit lengths; duplicate names or prefixes; and records whose layout conflicts with cplane plugin SID reservations, matching API creation rules.
- A `vinberod` version unaware of this field starts without reading it and drops it on the next write to `state.json`. Back up `state.json` before downgrading to such a version, and declare the locators in config or register them again after startup.

### Ethernet Segment

The record includes `auto_esi_routes` only when true. Clear it before downgrading to a version that cannot read the field.
With this setting saved, vinberod refuses to start if BGP or `bgp.global.evpn_auto_advertise` is disabled.
To recover, start vinberod with `--bgp-enabled` and `bgp.global.evpn_auto_advertise: true`.
Repeat `vinbero es create` for each affected segment with its saved settings and `--auto-esi-routes=false`.
If it uses RFC DF election, also pass `--df-election legacy` before disabling export.
Verify the settings with `vinbero es list`, then disable export or BGP.
The segment record omits `df_link_tracking` for `auto`, the default for old and new records.
The values `on` and `off` write the key and require a build that understands it.
Before downgrading, repeat the saved settings with `--df-link-tracking auto` to remove the key.
A segment with automatic Ethernet A-D cannot use `off`.

Vinberod saves neither link state nor circuit history.
The exporter reads circuits before segments, so a tracked segment with all bridge links down sends no RT4 at startup.
With `auto`, losing the last device can remove the last known circuit and restore configuration-driven RT4. Use `on` to require a running bridge circuit.
Graceful restart leaves advertisements in place. If a link fails during the outage, peers may retain the stale RT4 until restart or expiry.
At cold start the exporter rebuilds automatic routes from segments, circuits, bindings and local learns before the first End-of-RIB.
A graceful restart reuses eligible pinned service SIDs. The automatic routes themselves are never saved.

Ethernet Segments created with `vinbero es create` (`EsCreate`) are saved in `runtime_ethernet_segments` in ESI order. `es df-set` / `es df-clear` rewrite the recorded DF, and `es delete` removes the record from here.

```json
"runtime_ethernet_segments": [
  {
    "esi": "01:00:00:00:00:00:00:00:01:00",
    "local_attached": true,
    "redundancy_mode": "ESI_REDUNDANCY_MODE_ALL_ACTIVE",
    "local_pe_src_addr": "fc00:1::1",
    "df_pe_src_addr": "fc00:2::2",
    "rd": "65000:1"
  }
]
```

The state file saves `df_election` for `rfc7432` segments and `df_id` for circuits with an override. It omits both keys for legacy segments with automatic IDs so older daemons can read the records. Before downgrading, switch back to `legacy` and clear the overrides. An attached `rfc7432` segment requires BGP, EVPN auto-advertise, and an RD at startup. An invalid restored service ID triggers a warning and a non-DF verdict. A reusable RFC entry holds the previous N and rank until the first EVPN End-of-RIB, sweep, or operator replacement. The displayed origins include this PE and the origins received so far. A link-driven RT4 withdrawal clears the rank. The PE must then wait for both the end of the hold and the DF wait after it advertises RT4 again. Without a reusable entry, the PE stays non-DF for the full wait after sending RT4. The daemon reads `bgp.global.evpn_df_wait` (default `3s`) from its configuration at startup. The state file does not store it.

In `legacy` mode, `df_pe_src_addr` is the DF set by the operator with `es create`, `df-set`, or `df-clear`. A DF chosen by BGP DF election is not recorded. At startup the recorded DF goes into `esi_map` and stays in force until BGP DF election receives an RT4 from another PE for the segment. Under graceful restart when the previous run's DF is held, the recorded DF takes effect only when the hold ends with no remote RT4 received since startup, unless the previous run already left that DF in force. As an exception, a segment with an `rd` while EVPN auto-advertise is enabled lets BGP DF election decide its DF at start as long as its ESI passes validation; see [srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon). `rd` is used for RT4 auto-advertise and is not stored in `esi_map`, so it lives only in `state.json`.

Ethernet Segments recover from `state.json` with or without `pin_maps`. With `pin_maps.enabled: true`, `esi_map` and `esi_peer_map` are pinned as `pinnedRebuiltMaps` in `pkg/bpf/bpf.go`, meaning they are rebuilt on every start. A start that does not keep them removes both pins before loading so both maps start empty while programs still attached from the previous run keep using the old maps. Restoration writes `esi_map` from `state.json` and removes unrecorded entries, while the BGP applier populates `esi_peer_map` from received RT4s.

Restoration rules:

- Restoration runs right after reading state, before L2 headend circuits are restored and before VRF table reconciliation, EVPN sweep, XDP attach, and BGP. Split horizon and DF decisions apply from the first frame of a circuit with an ESI, and BGP DF election sees local attachment from the first received RT4.
- Ethernet Segment records carry no interface, so they are restored directly without matching. Whether a circuit with an ESI returns follows circuit matching rules (ifindex, name, and MAC must match): if an interface disappears, the circuit does not return, but its Ethernet Segment stays. Deleting an interface during operation behaves the same way.
- In `legacy` mode with BGP enabled, locally attached segments re-elect their DF before peers are added, except during a graceful restart hold. Segments with an RD follow the same [RT4 link policy](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon) as `es create`.
- Startup does not stop when an Ethernet Segment or L2 headend circuit ESI in `state.json` fails the per-type ESI layout check in [srv6_bgp.md](srv6_bgp.md). Both are restored to the data plane with a warning showing the ESI, and the segment skips startup DF election and RT4 advertisement. DF election on receiving another PE's RT4 still runs because GoBGP's receiving side passes ESIs of type 6 and above. Delete the entry with `vinbero es delete` (or `hl2 delete` for circuits) and recreate it with a valid ESI.

In `legacy` mode with `pin_maps.enabled: true`, BGP, and `graceful_restart`, when the previous run's still-attached programs use these same two maps (pinned per load under `links/progs/`, see [Attaching the XDP program](#attaching-the-xdp-program)), their contents are held under the following rules:

- A locally attached segment whose entry matches its record except for the DF keeps the DF in `esi_map`, and `esi_peer_map` keeps the members written by the previous run. The hold lasts until the first EVPN End-of-RIB from any peer or until the restart sweep (`restart_time_sec`) if none arrives.
- During the hold, election counts the previous run's members and its DF (unless that DF is the operator-recorded DF) as candidates alongside this PE and received RT4s, keeping those members in `esi_peer_map`. This prevents an in-flight RT4 from making this PE the DF in place of a lower PE and preserves split horizon. Members from received RT4s are added, while a candidate whose RT4 arrives and is then withdrawn drops from both.
- Where the previous run's DF matches the operator-recorded DF, the operator rule keeps it until another PE's RT4 arrives, as on any start. Any other recorded DF stays inactive during the hold.
- When the hold ends, members not refreshed by an RT4 are removed and the DF is re-elected from received RT4s; the sweep log reports segments still held at the sweep as `evpn_segments_held`. Running `es create`, `es delete`, `es df-set`, or `es df-clear` on a segment ends its hold immediately.
- If `esi_peer_map` cannot be listed at startup, nothing is held: the DF is elected normally and the map is listed again when the hold would have ended.
- Two limitations apply during the hold. First, a candidate that left the segment while this PE was down sends no RT4 yet still counts; if it has the lowest address, no PE forwards BUM until the hold ends. Second, an End-of-RIB from a peer that does not carry every RT4 (such as a peer without a route reflector or a peer with no EVPN routes) also ends the hold; if it arrives before the real DF's RT4, brief duplicate BUM forwarding can occur, whereas waiting for every peer would risk blackholing a departed DF for up to `restart_time_sec`.
- On any other start (without graceful restart, with BGP off, or after a downgrade whose previous load did not pin these maps), startup restores the DF from `state.json` and relearns members.
- Because the held maps are the ones the previous run's attached programs forward with, a startup that keeps them and later fails leaves those programs forwarding with the restored `esi_map` and whichever members the BGP applier wrote to `esi_peer_map` before stopping. The next startup restores both again.

RPCs return success only when both `esi_map` and `state.json` are written:

- Create (including overwrite): writes the map, then saves. If the save fails, the map is restored to its prior state and a per-ESI error is returned. DF re-election and RT4 advertisement run after the save succeeds.
- Delete: deletes from the map, then saves. If the save fails, the entry is written back and an error is returned. RT4 withdrawal runs after the save succeeds.
- Cleanup after a failed create or delete: the BGP applier rereads the segment from the map because an RT4 received in between may have observed the entry before rollback. It normally skips DF election so a failed RPC does not change the DF, unless DF election ran for that segment while the save was in flight and rollback overwrote its result, in which case the applier elects again.
- `df-set` / `df-clear`: rewrite the DF in the map, then save. If the save fails, the previous DF is restored and `internal` is returned. If DF election ran in between, the applier elects again after either a failed or successful call.
- Concurrency: BGP route application continues while the state file writes; DF election waits only for the RPC map writes, not for saves. The RPCs themselves update `esi_map` and the state file sequentially, one at a time.

If the daemon is killed between the map write and the save, the next startup starts from `state.json` whether or not the map is pinned, because restoration writes every record and deletes unrecorded entries. An unacknowledged create does not return, and an unacknowledged delete is undone. Under graceful restart the DF is held, so a `df-set` that did not return success can stay in effect until its hold ends.

- A `state.json` without `runtime_ethernet_segments` is read as having no saved Ethernet Segments.
- Records with fields unknown to this version, unparseable ESIs (including all zeros), addresses, or `redundancy_mode` values, or duplicate ESIs refuse startup.
- A `vinberod` version unaware of this field starts without reading it and drops it on the next write to `state.json`. Back up `state.json` before downgrading to such a version, and recreate the Ethernet Segments after startup.

### VRF ingress policy

The ingress policy set with `vinbero vrf policy` (`VrfSetPolicy`) controls default-deny and the deny action, and is saved in `runtime_vrf_policy`. One policy applies to the entire daemon.

```json
"runtime_vrf_policy": {"default_deny": true, "deny_action": "drop"}
```

- If the config file defines `vrfs.default_deny` or `vrfs.deny_action`, the policy belongs to config even when its value equals the default. Changes made with `vrf policy` apply to memory and the data plane without being saved, and revert to the config value on the next startup. Any saved policy is discarded and removed from `state.json` with a one-line warning.
- If config omits both keys, the saved policy is restored at startup after reading config VRFs and before writing `ingress_vrf_map` and the policy, prior to XDP attach. The restored policy applies from the first packet after attach.

The RPC returns success only when both the data plane and `state.json` are written. If the save fails, memory and the data plane revert to the previous policy and `internal` is returned.

- A `state.json` without `runtime_vrf_policy` is read as having no saved policy, so the config value is used.
- Records with fields unknown to this version, or with a `deny_action` other than `drop` or `pass`, refuse startup.
- A `vinberod` version unaware of this field starts without reading it and drops it on the next write to `state.json`.

Ethernet Segment and ingress policy saves share the same directory-sync caveat as bindings: if only the directory fsync fails after renaming `state.json`, the file may hold the new contents even though an error was returned, and the next `state.json` write aligns it with memory.

### Auto-advertise service SIDs

When upgrading a REPLACE-CSID locator, the record still stores the SID address. On both ordinary and graceful restarts, the exporter takes back a matching pinned `/128`, installs the shorter prefix through the function, and removes the `/128` without leaving a hold marker, which would otherwise mask argument zero on the new prefix. If both entries survive an interruption, the next startup finishes the move. If the prefix cannot be installed for a saved SID, the exporter logs a warning and keeps the `/128` with zero argument length for that SID; resolve the conflict or free map space and restart to retry.

Before downgrading, withdraw the affected routes, let peers discard stale advertisements, and verify that the shorter service prefixes are gone before stopping the newer daemon. An older binary recognizes only `/128` entries and leaves wider pinned entries behind. While a peer retains a route with the new argument length during graceful restart, it can send a nonzero index that the old `/128` misses. Before downgrading to a version without uB6 support, also delete all `END_B6_ENCAPS_NEXT` and `END_B6_ENCAPS_REPLACE` SIDs because the older program treats their pinned entries as classic End.B6.Encaps.

The L3 End.DT4 / End.DT6 / End.DT46 and EVPN End.DT2 / End.DT2M SIDs created by the auto-advertise exporter are saved in `service_sids` in SID order together with the VRF name, plus `bd_id` for EVPN. A record is added when a SID is created and removed on an explicit disable such as a VRF unbind or bridge detach. A normal daemon shutdown such as `SIGTERM` preserves the records so the next startup assigns the same SID values to the same VRF or bridge domain regardless of `pin_maps` or `graceful_restart`.

```json
"service_sids": [
  {"sid": "fd00:1:1:10::", "vrf": "vrf-a", "behavior": "End.DT4"},
  {"sid": "fd00:1:1:11::", "vrf": "vrf-a", "behavior": "End.DT6"},
  {"sid": "fd00:1:1:12::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2"},
  {"sid": "fd00:1:1:13::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2M"}
]
```

At startup:

- Normal restart (`graceful_restart: false`): saved SIDs of active VRF bindings and bridge domains are reserved on the locator before other allocations such as new VRFs or plugin restoration, and the exporter recreates those entries. If a binding's `default_locator` changed or another fixed SID or plugin took the function, a new SID is allocated and the record is updated. Old records for VRFs or bridge domains no longer active are cleaned up automatically.
- Takeover under `graceful_restart: true`: when pinned entries remain, startup takes them over directly; when bpffs is empty, as after a host reboot, startup recreates them from saved SIDs as in a normal restart.
  - End.DT4 / End.DT6 / End.DT46 entries are taken over only when the recorded VRF name and behavior match and that VRF device's ifindex matches the entry's ifindex.
  - EVPN End.DT2 / End.DT2M entries are taken over when their bridge domain is re-enabled, provided the behavior and locator match, `service_sids` records the same behavior and `bd_id`, and the entry's `bd_id` and bridge ifindex match the bridge domain. A bridge domain finding no matching entry allocates its SID as without pinned entries, trying the saved SID first.
  - For both L3 and EVPN SIDs, if a locator is force-deleted before the sweep and recreated under the same name with a different prefix or layout, earlier SIDs no longer belonging to that locator are not taken over; new SIDs are allocated from the new locator and the sweep removes the earlier ones. Recreating a locator with the same prefix and layout adopts the remaining entries' functions so their SIDs are taken over. Device checks apply only to reservable SIDs with a matching record; unchecked entries can keep forwarding until the sweep.
- Immediate deletion of stale L2 service SIDs: on a startup with `graceful_restart: true` and pinned entries, any earlier End.DT2 / End.DT2M entry whose `bd_id` and bridge ifindex no longer match any bridge domain (for example because the bridge was recreated) is deleted before bridge domains are enabled. Deleting it ensures packets from stale peer routes are dropped rather than decapsulated into the wrong bridge, logging `graceful restart: the bridge domain an L2 service SID of the earlier run was minted for no longer has the bridge device it decaps into; removing the SID now` for each SID. Entries whose locator is no longer registered, entries without a saved record matching both behavior and `bd_id`, and other unclaimed End.DT2 / End.DT2M entries (such as a bridge domain that stopped exporting EVPN) remain until the sweep.
- Immediate deletion of stale L3 service SIDs: similarly, on a startup with `graceful_restart: true` and pinned entries, if the recorded VRF no longer exists or its device now has a different ifindex, startup deletes the SID immediately so packets are dropped instead of decapsulated into another VRF, logging `graceful restart: the VRF a service SID of the earlier run was minted for no longer has the device it decaps into; removing the SID now` for each SID. A SID that cannot be deleted remains until the sweep, and no VRF takes it over.
- Unrecorded SIDs: if `vinberod` starts from a `state.json` without `service_sids` or exited before writing the record, no VRF takes over the SID even under `graceful_restart: true`. A new SID is created and advertised, the previous SID is removed by the sweep, and `graceful restart: no record names the VRF of a service SID of the earlier run` is logged for each SID.
- Failed record writes: SID creation and deletion proceed even when saving the record fails. A warning is logged, the updated record remains in memory, and the next write to `state.json` flushes it.
- Compatibility: records with fields unknown to this version refuse startup, while records whose SID, VRF / `bd_id`, or behavior cannot be interpreted are skipped with a warning. A `vinberod` version unaware of `service_sids` starts without reading it and drops it on the next write. When downgrading to a version that reads `service_sids` but does not recognize `bd_id`, a `state.json` containing EVPN records with `bd_id` refuses startup; remove EVPN records from `service_sids` or keep a backup of `state.json` before downgrading.

With `graceful_restart: true`, while pinned entries and links remain and the daemon is stopped, the previous program keeps forwarding with the previous entries. If another VRF is created with the same ifindex in the meantime, packets to that SID are decapsulated into that VRF until vinberod starts and deletes the SID.

### Operator BGP advertisements, MUP, and local SR Policies

The following BGP control state registered through the API is saved in `state.json` with or without `pin_maps`:

- `runtime_sr_policies`: local SR Policies registered with `SrPolicyCreate` and `SrPolicyUpdate`, including `advertise: true` and route targets. Removed by `SrPolicyDelete`.
- `runtime_mup_routes`: local MUP routes (ISD, DSD, T1ST, and T2ST) registered with `MupCreate` and `MupUpdate`. Removed by `MupDelete`.
- `runtime_bgp_routes`: routes advertised manually through `BgpRouteService`, covering `bgp advertise-vpn`, `advertise-unicast`, `advertise-sr-policy`, `advertise-evpn-*`, and `advertise-mup`. Removed by the matching `bgp withdraw*`.

Behavior:

- Startup restores these records only when `vinberod` runs with `--bgp-enabled`, after the GoBGP speaker starts and locators, VRF bindings, and cplane plugins restore, and before connecting to BGP neighbors (`addBGPPeersThenListen`). Every route enters the RIB before the first Update and End-of-RIB after peers connect, and `sr-policy list`, `mup list`, and `withdraw` / `delete` RPCs keep working after a restart. Without `--bgp-enabled`, these fields are untouched and remain in `state.json`.
- Each RPC saves `state.json` once after processing all of its entries. Create and update RPCs apply each entry to the applier, GoBGP, and memory before saving; if the save fails, every modified entry is rolled back in reverse order across memory, the applier, and GoBGP, and returns an error. Delete and withdraw RPCs remove records from memory and save before withdrawing routes; if the save fails, nothing is withdrawn and each affected entry returns an error. Any entry whose withdrawal fails after the save restores its record and triggers another save.
- Within a delete or withdraw RPC, a later entry targeting the same key as an earlier entry does nothing and returns the earlier entry's result. In `SrPolicyDelete`, however, the later entry returns a not-found error when the earlier entry succeeded.
- If the client cancels a request or its deadline expires, unapplied entries are skipped with an error while already-applied entries are saved. If `vinberod` stops mid-RPC, changes from that RPC may be lost, though earlier saved state remains intact. Mutating RPCs across `MupService`, `SrPolicyService`, and `BgpRouteService` execute serially. List RPCs do not wait and may temporarily show entries that a later failed save rolls back.
- Unknown keys in these fields refuse startup, matching the other runtime records.
- Earlier versions saved one T1ST per TEID and treated T2STs differing only beyond `teid_len` as distinct records, so `runtime_mup_routes` or `runtime_bgp_routes` can hold multiple records for one `{RD, prefix}` or masked TEID. Startup restores only the last restorable record in the file (ordered by RD, prefix, gNB endpoint, and TEID), logs earlier records with the kept TEID as a warning, and removes them from `state.json` while leaving unrestorable records intact. If both `mup create` and `bgp advertise-mup` hold a route for the same key, startup keeps the `bgp advertise-mup` route if restorable, otherwise the `mup create` route, and logs and removes the other so delete RPCs stay unambiguous.
- Each MUP route record notes whether its route targets came from the request (`route_targets_from: request`, saved in `route_targets`) or from the VRF binding (`route_targets_from: binding`), in which case `route_targets` is left empty. Binding-derived routes take route targets from the binding at startup. Records from earlier versions lack this key and stored binding route targets in `route_targets`; startup classifies `route_targets` matching the current binding's export RTs as `binding` and others as `request`, then rewrites `state.json`. If explicitly specified route targets happened to match the binding, re-send them with `mup update` or `bgp advertise-mup` to pin them. Because earlier versions do not recognize `route_targets_from`, they cannot start with a `state.json` written by this version.
- A `mup create` route submitted without `next_hop` is advertised with `bgp.global.next_hop` and stores no next hop in `state.json`, so restarting with a new `bgp.global.next_hop` advertises the new value; `mup list` shows the active next hop. Passing `mup list` output straight back to `mup update` pins that listed next hop. Older records that saved the next hop keep it until updated without `next_hop` via `mup update`.
- An ISD derives its SID Structure, and a DSD its End.DT* behavior, from the SID function covering its SID; see [Wire format of advertisements](srv6_bgp.md#wire-format-of-advertisements). With `pin_maps.enabled: false`, a SID function created with `sid create` disappears on restart, so the restored route advertises the locator-derived structure (or address-family End.DT4 / End.DT6) until the SID function is recreated, at which point it re-advertises with the function's attributes.

### Runtime BGP peers, policies and IRBs

API-registered BGP peer and policy state and IRBs are also saved in `state.json` with or without `pin_maps`:

- `runtime_bgp_peers`, `runtime_bgp_peer_groups`, `runtime_bgp_dynamic_neighbors`: peers, peer groups, and dynamic neighbor ranges added with `PeerAdd` / `PeerUpdate`, `PeerGroupPut`, and `DynamicNeighborAdd`, including admin state set by `PeerEnable` / `PeerDisable`. Removed by `PeerDelete`, `PeerGroupDelete`, and `DynamicNeighborDelete`. Authentication is saved only as a `file:` or `env:` reference, never as the raw secret.
- `runtime_tcp_ao_keychains`: TCP-AO keychains added with `TcpAoKeychainPut`, storing references to their master keys. Removed by `TcpAoKeychainDelete`.
- `runtime_bgp_defined_sets`, `runtime_bgp_policies`, `runtime_bgp_policy_assignments`: defined sets, route policies, and policy assignments configured through `BgpPolicyService`.
- `irbs`: bridge domain IRBs attached with `VrfIrbAttach`, covering the L3 VRF, anycast gateway MAC and addresses, mode, and ARP / ND suppression. Removed by `VrfIrbDetach`.

Restoration and validation rules:

- BGP records are restored only with `--bgp-enabled`, after the GoBGP speaker starts and before it listens, in order: defined sets, policies, policy assignments, keychains, peer groups, peers, and dynamic neighbor ranges. Without `--bgp-enabled`, these fields remain untouched. IRBs are restored on every start after the bridges and VRFs they use.
- Any BGP peer, peer group, dynamic neighbor range, keychain, defined set, policy, or policy assignment now declared in the config file under the same name, address, or prefix is taken from config, and its saved record is removed with a warning.
- Startup is refused for records with unknown keys, unparseable values, unresolvable authentication references on records installed during this startup, or IRBs that cannot be configured. The error names the offending record; fix or remove it in `state.json` and restart. The API refuses changes that would leave a peer referencing a missing `send_id`: `TcpAoKeychainPut` rejects updates dropping any `send_id` used by a peer or peer group (including a pending peer), and `TcpAoKeychainDelete` rejects deleting a keychain in use.

Records with missing dependencies enter a `pending` state:

- A saved peer, peer group, or dynamic neighbor range referencing something absent on this startup (a missing peer group, TCP-AO keychain or `send_id`, removed opaque family, policy referenced by a peer group, or peer group whose authentication or import protection no longer fits) is skipped with one warning per record rather than failing startup, along with any dependent peers or ranges.
  - Skipped records stay in `state.json` and appear as `pending` with the reason in `vinbero bgp peer`, `bgp peer-group`, and `bgp dynamic-neighbor` `list` output. They can be deleted, and they activate on the first startup where their dependencies exist.
  - GoBGP holds each pending peer's address with an administratively down neighbor so no dynamic neighbor range captures it; deleting the pending peer removes that neighbor.
  - Any config or API dynamic neighbor range covering a pending range, or covering the address of a pending peer or pending assignment whose hold neighbor could not be added, waits with the reason shown in `list` and a warning until none of those conditions apply. Adding a new range that covers a pending range, waiting range, or failed-hold address is refused. While a configured range waits, the API refuses both `PeerGroupPut` and `PeerGroupDelete` for its peer group so GoBGP does not accept an incompatible change that would block the next startup; restore the missing dependencies or delete the pending record and restart before editing the group.
  - A pending peer cannot be updated, enabled, disabled, or reset, and no peer or range can join a pending peer group. `PeerGroupPut` replaces and installs a pending group, while its pending peers and ranges wait for the next startup. A config peer or range referencing a pending saved peer group, or a config peer group referencing a pending saved policy, still refuses startup and names the missing dependency.
- A saved policy referencing a missing defined set or family, and a saved policy assignment referencing a missing or pending policy, are also skipped with one warning each. They remain in `state.json`, appear as `pending` in `vinbero bgp policy list` and `bgp policy assign list`, can be deleted, and can be replaced and installed via `BgpPolicyPut` or `BgpPolicyAssignmentSet`, though an assignment cannot reference a pending policy. A pending assignment blocks all routes even when its saved default is accept, logs the direction, target, and missing policies, and keeps the saved record intact:
  - A pending assignment on a peer address holds that address closed. An existing peer is added administratively down, and an address with no peer gets a local-ASN administratively down neighbor that no dynamic neighbor range can claim. `vinbero bgp peer list` shows the assignment as the pending reason, and the peer cannot be updated, enabled, disabled, reset, deleted, or added at that address; other peers are unaffected.
  - A pending assignment on a link-local address or at global scope instead rejects all routes in its direction for applicable peers. An unnumbered peer's address is known only after startup, and the global assignment applies whenever a peer or its group has no assignment in that direction.
  - To recover without deleting records, restore the missing policy or peer group in config or through the API (`vinbero bgp policy put` or `vinbero bgp peer-group put`) and restart `vinberod`. The address stays held until startup installs the records; restoring a missing policy alone leaves the assignment pending until restart.
  - To replace a pending peer by deleting it, stop the remote or remove every dynamic neighbor range covering the address first so a retrying remote is not admitted between deletion and replacement. Remove API ranges with `vinbero bgp dynamic-neighbor delete`, and remove configured ranges by editing the config file and restarting.
    1. Set or delete each pending assignment at the address with `vinbero bgp policy assign set` or `delete`. Each change is saved before releasing its hold, and `list` shows which direction still holds the address. Once neither direction is pending, the assignment hold ends. If `vinberod` saves the change but cannot delete the hold neighbor, the RPC reports that the address stays closed until restart; if it cannot confirm that an existing peer was enabled, inspect its state and enable it or restart `vinberod`.
    2. Delete the pending peer (which still holds its own address) and add it again if needed before resuming the remote or restoring the dynamic neighbor ranges.

RPC rollback, soft reset, and compatibility behavior:

- When a runtime peer RPC fails after GoBGP accepted the change (such as during policy overrides or the 2-second admin-state wait), GoBGP is rolled back to match the saved record: `PeerAdd` deletes the peer, `PeerUpdate` restores the prior config, and `PeerEnable` / `PeerDisable` restores the prior admin state. Any rollback failure is logged, and a peer removed from GoBGP during a failed `PeerUpdate` that cannot be re-added loses its record. `PeerEnable` / `PeerDisable` on a config-declared peer saves nothing and leaves GoBGP as-is on failure. `PeerAdd` completes even if the client cancels mid-call.
- If a soft reset fails after a policy assignment change (for example because a dynamic neighbor disconnected in between), the change remains in effect and is saved while the RPC returns the reset error. Retry with `vinbero bgp peer reset --neighbor <peer> --direction soft-in` (or `soft-out`), running it per peer for global assignments.
- `PeerUpdate` with `do_soft_reset_in` (`vinbero bgp peer update --do-soft-reset-in`) also runs an inbound soft reset when GoBGP reports one is needed (including after a policy assignment change or export-only change, where an extra reset is harmless) and returns `needs_soft_reset_in: false`. Without that flag, no reset runs and `needs_soft_reset_in` indicates whether one is needed. If only the reset fails, the update stays saved and returns the reset error so you can run the `soft-in` command manually. Outbound soft resets never run automatically; after changing an export policy (such as switching peer groups), run `vinbero bgp peer reset --neighbor <peer> --direction soft-out` regardless of `needs_soft_reset_in`.
- `vinberod` versions older than these fields (v0.1.1 and earlier) ignore them on startup and drop them on the next write to `state.json`. Back up `state.json` before downgrading.
- The previous `vinberod` version refuses to start if any record in `runtime_bgp_peers` contains `passive_set`, `ebgp_multihop_set`, or `add_paths_receive_set`. Before downgrading, stop `vinberod`, back up `state.json`, and remove those three keys from the records. Check each affected peer afterwards because the older version inherits group settings for `passive: false` and `ebgp_multihop: 0`, and inherits ADD-PATH receive only when the peer omits `families`.

### Several vinberod instances on one host

When running multiple `vinberod` instances on one host, give each its own `settings.state_path`, `settings.pin_maps.path`, and `settings.cplane_plugins.path`. Even with `pin_maps.enabled: false`, startup removes leftover links under `links/` in `pin_maps.path` (when `graceful_restart` is disabled) and removes pinned control maps there; see [`pin_maps.enabled: false`](#pin_mapsenabled-false-default). Sharing `state.json` causes one daemon to match another daemon's circuits against its own interfaces and delete them, and to restore the other daemon's locators, Ethernet Segments, and policy as its own. Because XDP / TC plugin records live in `xdp-plugins/` alongside the state file, put each `settings.state_path` in its own directory when registering plugins. Neither `xdp-plugins/` nor `settings.cplane_plugins.path` is locked.

The control-plane plugin store saves `observe` and `advertise_prefixes` in the registration scope. Host observations and `advertise_prefixes` use manifest version 7, while the `publish` capability or any `plugin:` observation requires version 9, including in a mixed registration. Older daemons unable to read the saved version leave the registration unrestored and preserve the grants on disk. On restart, `vinberod` checks grants against the current quota, locators, and other owners; any conflict leaves the plugin unrestored and visible in `vinbero plugin cplane stats`. With or without graceful restart, each new instance receives fresh observations from the host, and the store holds no link, kernel route, or BGP session snapshot.

At the very start, `vinberod` takes an exclusive lock (`flock`) on both the state file (via the adjacent `<state_path>.lock`) and the pin directory, holding them until process exit. The state file is locked via the directory reached by following parent directory symbolic links, and the pin directory via its cleaned path (resolving `..` and similar components), so different spellings of the same location share one lock. If the state file itself is a symbolic link, the first save replaces it with a regular file, so the lock applies to that path entry rather than the link target. If another `vinberod` holds either lock, startup stops before reading or writing anything, preventing a second instance from removing the running daemon's pinned links or BGP entries before failing at attach.

```text
another vinberod is running with the state file /var/lib/vinbero/state.json: give each vinberod on a host its own settings.state_path
```

The pin directory is created and locked with or without `pin_maps`, because even with `pin_maps.enabled: false`, every startup clears leftover links and control map pins from the previous run. Only when `pin_maps.enabled: false` and the directory cannot be created (for example without bpffs) is the state file locked alone.

Startup still continues if the state file's directory is not writable due to a read-only filesystem, lack of space, or missing permissions. If the lock file already exists, `vinberod` locks it and stops if it cannot acquire the lock. If no lock file exists, it logs a warning and locks only the pin directory; in that case the state file remains unlocked until `vinberod` restarts, even if the directory later becomes writable.

Do not run another `vinberod` with BGP enabled in the netns of a `vinberod` receiving BGP `ipv4_unicast` or `ipv6_unicast`. Kernel routes cannot be distinguished by `vinberod` instance, so starting or stopping one deletes the other's routes; see [IPv4 and IPv6 unicast routes](srv6_bgp.md#ipv4-and-ipv6-unicast-routes).

## BPF maps: in-memory vs pinned

The SRv6 control state (`sid_function_map`, `sid_aux_map`, `headend_*_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `dx2v_map`, `sr_policy_map`, `sr_policy_lists_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_group_owner_map`) lives in eBPF maps that the daemon owns. `settings.pin_maps.enabled` switches the behavior.

### `pin_maps.enabled: false` (default)

- When the daemon exits, the maps and their data disappear.
- The next startup begins with empty maps and carries over no existing entries.
- This mode assumes the client side (the API caller) holds the remaining control state.
- SID holds (`settings.sid_hold_time_sec`) end when the daemon exits, and the next startup finds none; `vinberod` logs a warning at startup when a hold time is configured. See [configuration.md](configuration.md#settingssid_hold_time_sec).
- Control maps left pinned under `pin_maps.path` by an earlier run with `pin_maps.enabled: true` (`pinnedControlMaps`, `pinnedRebuiltMaps`, and `sid_function_ident_map`) are removed and logged once startup completes and the RPC server begins listening. Because changes made during this run do not update those pins, leaving them would cause a later start with `pin_maps.enabled: true` to restore stale state, including deleted entries.
  - If startup fails before completing, the pins stay intact so switching back to `pin_maps.enabled: true` preserves the pinned state, though the earlier run's links are detached at the start.
  - Links under `links/` are detached at the very start under [Graceful restart](#graceful-restart) rules, and any program whose link could not be detached keeps using the maps it was loaded with.
  - A pin that cannot be removed does not stop the daemon; the warning prints its path so you can delete it manually before enabling `pin_maps.enabled: true` again.

For deployments with many SIDs, the external source-of-truth model fits best: store the master copy in an external database, etcd, or Kubernetes CRDs, and reapply it in bulk when the daemon starts.

### `pin_maps.enabled: true`

`cilium/ebpf`'s `PinByName` pins the target control maps (`pinnedControlMaps` in `pkg/bpf/bpf.go`) at `<path>/<map_name>`. `path` defaults to `/sys/fs/bpf/vinbero` and is used as written: an absolute path produces pins such as `/sys/fs/bpf/vinbero/sid_function_map`, while a relative path resolves against `vinberod`'s working directory. If that location is not on bpffs, pinning fails and loading returns an error.

`esi_map` and `esi_peer_map` (`pinnedRebuiltMaps`) are pinned the same way. Because their contents are rebuilt on every start other than graceful restart ([Ethernet Segment](#ethernet-segment)), an incompatible pin for either map is removed with a warning and recreated instead of refusing startup.

Behavior:

- On daemon startup: if a map is missing from the pin directory, it is created and pinned; if it exists, `vinberod` checks the [pin compatibility conditions](#pin-compatibility-conditions) and reuses it.
- On daemon exit: user-space FDs close, while the bpffs pin retains a reference so the kernel map survives.
- On restart with the same pin directory, vinberod reopens the maps and checks the owner records before accepting writes.

```yaml
settings:
  pin_maps:
    enabled: true
    path: /sys/fs/bpf/vinbero
```

Prerequisite: `/sys/fs/bpf` must be mounted as bpffs, for example with `mount -t bpf bpf /sys/fs/bpf/`. When running inside a netns, mount bpffs the same way in that netns's mount namespace.

### Recovery after an interrupted map update

For entries with an owner map, vinberod records the owner before publishing the entry and deletes the entry before removing the record.
If vinberod stops between those writes, the next start removes the unused reservation, even if the previous owner never returns.
If vinberod cannot check the maps or remove a stale entry owner, startup fails.

- For L3 headends, MUP uplinks and local SIDs, only an exact prefix match in the LPM trie counts. For example, an IPv6 /48 in one VRF keeps its owner even if startup removes a stale reservation for a /64 inside it.
- If a BD peer is missing, vinberod removes its reverse and ESI entries before releasing the index.
- If an ECMP group is missing, vinberod removes its paths before releasing the ID.
- The FDB RPC and route writers install static entries. A MAC learned before a create or just after a delete can share a key with a stale owner record. Startup keeps the learned entry and removes the record, even for an RPC owner.

On a start with `pin_maps.enabled: false`, v0.2.0 and v0.2.1 could stop after removing the BD peer owner pin but before removing the peers.
Vinberod now removes the peer pins first.
If you turn pinning back on after such a stop, vinberod keeps unowned flood peers because the operator may have installed them.
The startup warning identifies the BD and slot by `bd_id` and `index`.
EVPN cannot take the slot or its reverse entry.
A synthetic Ethernet Segment peer identified by its ECMP group still follows the EVPN sweep rules.
To clear obsolete operator peers, check the whole BD first.
`vinbero peer delete --bd-id 100` removes all operator and unowned flood peers in BD 100.

Only EVPN and plugins use the unicast range (64–127).
At startup vinberod removes unowned peers in this range along with their reverse and ESI entries so the slot and remote source address can be reused.

A headend owner key written during an earlier trigger repair may contain host bits outside the prefix.
If a replacement changed the host bits, vinberod discards the old unmasked record and keeps the replacement's masked record if present.
If the unmasked key still matches the stored entry byte for byte, vinberod copies the owner to the masked key before removing the old copy.
If the masked key is missing, the owner map needs one free slot for the copy.
Startup stops if there is no room for the copy or if the stored unmasked key and its masked form name different owners.

Vinberod records the owner of an aux index before writing the data and zeroes the data before releasing the index.
Startup reclaims built-in aux that no SID references.
A plugin can reserve an index without binding it to a SID, so startup keeps standalone plugin aux.

Vinberod v0.2.0 and v0.2.1 could stop after writing an IPv4 or IPv6 headend and before recording its owner.
The entry can still forward traffic, but a sweep by owner cannot find it.
Since the operator may have installed it, vinberod keeps it and warns with the VRF ID and prefix.
The startup purge still removes entries of VRFs that no longer exist.
If a trigger points to a plugin's private ECMP group, the plugin can recover the owner from the group.

While the entry has no recorded owner, only the operator can replace or delete it through the headend RPC.
To free the prefix for BGP or a plugin, check the entry in the indicated VRF and delete it if it is obsolete.
For example, to remove an IPv4 entry in `tenant-a`, run the following command.

```sh
vinbero headend-v4 delete --trigger-prefix 192.0.2.0/24 --vrf tenant-a
```

Use `headend-v6` for IPv6 and omit `--vrf` for the global VRF.
If a plugin tries to move a headend group to a protected prefix, vinberod rejects the change before withdrawing the previous group.
If a pinned plugin MUP uplink needs a gate at that prefix, vinberod keeps the reference and warns with the VRF ID and prefix.
The plugin can install the gate once the prefix is free.

Startup logs the headends and flood peers it keeps without an owner and the gates it cannot install.
It also logs each reservation, ECMP path, unowned unicast peer, BD peer reverse entry and ESI entry it removes.
For each kind of event it logs up to 32 keys, then reports how many it omitted.

### Maps that are not pinned

The following maps are not persisted:

- `stats_map`, `slot_stats_*` (5 maps): counters reset on restart by design.
- `scratch_map`, `tailcall_ctx_map`: per-CPU ephemeral scratch space.
- `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `service_return_progs` (PROG_ARRAY): program FDs change on every load, so these maps are not pinned for takeover by the next process. With `graceful_restart`, all five are pinned under per-load names solely for the still-attached previous programs; see [Attaching the XDP program](#attaching-the-xdp-program).
- `ecmp_live_map`: prober liveness decisions are deliberately not pinned so stale pre-restart state cannot blackhole a path; a miss treats every path as live until the prober registers again.
- `local_prefix_v4_map`, `local_prefix_v6_map`: VRF connected prefixes and local addresses are reread from kernel tables on every start before programs attach or take over devices; see [vrf.md](vrf.md#connected-prefixes-and-own-addresses).

### In-memory numbering and pinned references

Only the maps are pinned; control-plane numbering state is lost on restart. The applier numbers `sr_policy_map` `policy_id` values in memory, while `headend_*_map` entries referencing those IDs survive through pinning. Restarting numbering from 0 could hand a referenced ID to a new policy, steering that prefix onto an unrelated transport SID list until BGP re-advertises and overwrites the entry.

To prevent this, the applier calls `HighestSRPolicyIDInUse` at startup to find the highest `policy_id` referenced anywhere in pinned state and resumes numbering above it. References come from two sources: `sr_policy_map` keys for installed policies, and `policy_id` fields inside `headend_v4/v6_map` entries and `ecmp_path_map` paths for live references. The second source is what prevents misforwarding: even if a policy was withdrawn and removed from `sr_policy_map`, its ID cannot be reused while a headend or ECMP path still points to it. Each path in an ECMP group carries its own `policy_id`, whereas the group's headend entry copies only the first path's ID, so a later path can be the sole reference to its ID.

Without `graceful_restart`, surviving IDs are single-use and re-advertised policies receive new IDs. With `graceful_restart`, the `{color, endpoint}` to `policy_id` mapping is saved in `state.json` so a re-received policy reclaims its saved ID. Because IDs are `uint32`, exhaustion is not a practical concern.

On a startup with `--bgp-enabled` and without `graceful_restart`, the BGP applier deletes earlier `sr_policy_map` entries after startup deletes earlier triggers and ECMP groups and before routes arrive. Any entry still referenced by a `headend_v4/v6_map` trigger or an `ecmp_path_map` path is kept. Entries that fail to delete, or the whole pass if maps cannot be read at startup, retry through [Retrying failed writes](srv6_bgp.md#retrying-failed-writes). Any earlier ECMP group that startup could not delete also retries without reusing its ID, and once the last such group disappears, `sr_policy_map` entries referenced only by its paths are deleted too. This prevents repeated restarts from filling `sr_policy.capacity` with stale entries. Under `graceful_restart`, entries stay until the sweep described in [Graceful restart](#graceful-restart). With BGP disabled, they remain until the next `--bgp-enabled` start, with no references left because startup deletes BGP triggers.

### Pin compatibility conditions

When a map with the same name already exists in the pin directory at startup, Vinbero checks that it matches the current build's declaration on five properties before reusing it:

- map type
- key size
- value size
- `max_entries`
- flags

Any mismatch remaining after migration refuses startup; `vinberod` does not convert entries across layouts. Before loading, it can grow a smaller `sid_function_owner_map` when only capacity differs and all other control pins are compatible or migratable, while shrinking fails. When a flag difference is limited to adding `BPF_F_RDONLY_PROG`, see [Moving to `BPF_F_RDONLY_PROG`](#moving-to-bpf_f_rdonly_prog). Incompatible `esi_map` and `esi_peer_map` pins are replaced automatically because startup rebuilds those maps. The refusal error lists the mismatched map names, the pin directory, and the `cilium/ebpf` diff, such as `KeySize: 8 changed to 12`.

```
pinned maps in /sys/fs/bpf/vinbero do not match this build (headend_v4_map, headend_v4_owner_map): rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): ...
```

Key size is part of the compatibility check. For example, the key of `headend_v4_map`, `headend_v6_map`, and their owner maps is `{prefixlen, vrf_id, prefix}`: 12 bytes for IPv4 and 24 bytes for IPv6; see [plugin-sdk.md](plugin-sdk.md#headend-map-keys). Pins created by a build with a different key layout are rejected on both the main maps and the owner maps, so deleting only the main maps will not let startup succeed.

Typical causes of a mismatch:

- `settings.entries.*.capacity` changed, altering `max_entries`
- Vinbero was replaced by a build with a different key or value struct layout, such as a version where `VINBERO_SDK_VERSION` had a breaking bump
- A map name changed, leaving the old pin unused

Before downgrading to a version without support for headend `paths` while reusing pinned maps, unregister every plugin that declares `paths`. Run `vinbero plugin cplane unregister --name <name>` for each plugin and verify that it succeeds before stopping `vinberod`. The older data plane treats standby paths like primary paths and can send traffic to them while primary paths are healthy.

### Rebuilding pinned maps

If the capacity change was accidental, restore the old value first. Rebuilding pinned maps interrupts forwarding and discards all pinned control state, including SIDs, headends, owners, SR Policies, and ECMP groups. Schedule an outage, drain traffic, and prepare the entries and plugin declarations to reapply.

1. In the configuration used by this instance, record the original settings and set both `settings.graceful_restart.enabled` and `settings.graceful_restart.long_lived.enabled` to `false`. Leaving long-lived graceful restart enabled fails validation before link cleanup. Keep `settings.pin_maps.path` unchanged.
2. Disable automatic restarts and stop this instance if it is running, because a second instance cannot acquire the lock to clean up links. Record the old link IDs with `bpftool link show pinned <path>` for every XDP and TCX pin under `<settings.pin_maps.path>/links/`. Start `vinberod` once with the edited file so startup attempts to detach the previous XDP and TCX links before checking pin compatibility. Detaching those links stops forwarding through the old programs; the mismatch may still stop startup afterwards.
3. Verify that the old `xdp_*` and `tcx_*` pins are gone from `<settings.pin_maps.path>/links/` and that `bpftool link show` no longer lists the old links. Check the log for link detach or generation release errors. If either check fails or cleanup logged an error, leave the directory intact and fix the issue first; a failed start alone does not prove cleanup succeeded.
4. Stop the temporary `vinberod` instance while keeping automatic restarts disabled. Even with graceful restart off, this start can pin a BUM map. Check the shutdown log for release errors and verify that no `links/progs/<id>/bum_flood_map` pin remains. If cleanup failed or a pin remains, stop here and leave the directory intact so the next start can retry cleanup.
5. Verify that `settings.pin_maps.path` points to a directory dedicated to this instance, then remove only that directory.
6. Restore both restart settings and the original automatic restart policy, start `vinberod` with the intended configuration, and reapply RPC / `vinbero` entries and plugin declarations. BGP entries return as sessions establish and routes arrive.

### BD peer indexes

Each index range in `bd_peer_map` has a fixed role; see [bum_mode.md](bum_mode.md#flood-slots-and-the-number-of-nodes-in-a-bd):

- 0–31: flood slots
- 32–63: Ethernet Segment peers
- 64–127: unicast-only peers such as RT2

Because key and value shapes are unchanged, the [pin compatibility conditions](#pin-compatibility-conditions) cannot distinguish the old layout. Startup therefore runs the following steps before attaching XDP.

Pins from the older layout (where flood slots and RT2 peers shared 0–7 and Ethernet Segment peers occupied 8–39) follow the same steps. In that layout, Ethernet Segment peers carry an ECMP group with `HEADEND_FLAG_FLOOD_EXCLUDE` set, and nothing else places a peer with an ECMP group in a flood slot.

1. First, startup deletes EVPN FDB entries and peers written by the BGP applier based on owner. With BGP enabled, this includes entries owned by a previous `bgp.global.local_asn`; with BGP disabled, any remaining BGP applier entries are deleted regardless of ASN.
   - Ownerless peers in the Ethernet Segment peer range (32–63) and FDB entries pointing to them are deleted as well. In 8–31, only peers carrying an ECMP group (the old layout's Ethernet Segment peers) are deleted under this rule, while other peers stay as flood slot peers.
   - Dynamically learned MACs pointing to deleted peers (ownerless non-static remote FDB entries) are deleted on every start, even with BGP disabled, so known unicast traffic is not misforwarded to another peer that later reuses the index.
   - With `graceful_restart` and BGP both enabled, startup keeps same-ASN applier entries until the sweep (see [EVPN entries under graceful restart](#evpn-entries-under-graceful-restart)).
     Startup still removes unowned Ethernet Segment peers in either layout and same-ASN Ethernet Segment peers in flood slots (8–31).
     It removes their FDB entries first.
     Learned MACs behind kept peers stay, while those pointing to missing peers are removed.
2. Next, with or without BGP, if any peer with an ECMP group remains in a flood slot (0–31), startup is refused. Such entries have a non-applier owner, or are ownerless peers left during a BGP-disabled start with no other applier entries, and are never deleted by guessing. The error lists the BD, index, group, and owner.

```
the pinned bridge-domain maps hold Ethernet Segment peers in the flood [0, 32) range (1 in all): peer {bd 300, index 10} with ECMP group 81 (no owner). ...
```

For ownerless peers, starting with BGP enabled clears them under step 1. Otherwise, [rebuild the pinned maps](#rebuilding-pinned-maps). Operator peers (`vinbero peer create`) and plugin flood peers continue working as flood slots regardless of their slot number.

The flood-slot set maps (`bd_flood_slots_map` and `bum_slots_map`) are not pinned; startup rebuilds them from `bd_peer_map` and the devmap layout.

### Aux index allocator recovery

With `pin_maps.enabled: true`, `pkg/bpf/maps.go::RecoverAuxIndices` restores aux index ownership from `aux_owner_map`, a BPF ARRAY map sharing `sid_aux_map`'s keyspace and pinned in `pinnedControlMaps`. Each index stores an owner tag: `builtin:v1` or `plugin:v1:<mapType>:<slot>`.

The startup flow:

1. Iterate over `aux_owner_map` to rebuild owners. Standalone PluginAux indexes not bound to a SID are restored too and survive restarts.
2. Verify that every aux index referenced by a `sid_function_map` entry with a builtin action (below `EndpointPluginBase`) has the `builtin` owner tag. If even one lacks it, or if `aux_owner_map` cannot be read, startup is refused. `vinberod` never guesses owners from the action.

Entries with an action in the plugin range are not checked here, because control-plane plugin local SIDs use a plugin slot action while having their aux allocated by `vinberod`, so the action alone cannot distinguish ownership.

An entry in the plugin range can still refer to an untagged index or a `builtin` index shared with other entries, for example from state left by an older version that freed a referenced aux. Such an index is restored with owner `reserved` so it is not returned to the free pool (where deleting the original SID could wipe another SID's aux) and is not adopted by a control-plane plugin SID (which would share its decap grant):

- Re-declared plugin SIDs are recreated with a new index, and draining SIDs are removed without a grant once peers expire their routes.
- A `reserved` index is never freed by SID deletion, `vinbero plugin aux free`, or `purge`, and is not written to `aux_owner_map`. Startup recomputes it from live entries each time, returning it to the free pool on the first start after all referencing SIDs are gone, or back to `builtin` if a `builtin`-tagged index has only one reference left.
- `vinbero plugin aux list` displays its owner as `reserved`. Because each `reserved` index consumes one slot from the free pool, a node with tight `sid_function` capacity can fail startup before the RPC server starts. In that case, temporarily reduce configured SIDs (for example by removing a VRF binding), start up, delete the plugin-range SIDs referencing `reserved` indexes, then restore the configuration and restart; if no configured SIDs can be removed, [rebuild the pinned maps](#rebuilding-pinned-maps).

The error on owner-tag refusal looks like this:

```
initialize vinbero: pinned maps in /sys/fs/bpf/vinbero are not usable by this build: rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): aux_owner_map lacks the builtin owner tag of aux indices that SID entries refer to (3 entries)
```

You hit this refusal when the `aux_owner_map` pin alone was manually deleted or when owner tags are corrupted; recover by following [Rebuilding pinned maps](#rebuilding-pinned-maps). A pin directory from an older version without `aux_owner_map` has a different headend map key size and is rejected earlier by the [pin compatibility conditions](#pin-compatibility-conditions).

With `pin_maps.enabled: false`, maps start empty every time, so `vinberod` begins with no owners and no aux references. The owner tag format is versioned by `pkg/bpf/maps.go::AuxOwnerVersion`, and `ParseAuxOwnerTag` accepts both the legacy unversioned format (`plugin:endpoint:32` or `builtin`) and the v1 format, `plugin:v1:endpoint:32` or `builtin:v1`.

#### Standalone PluginAux is restored (Phase 2)

Because `aux_owner_map` is pinned, with `pin_maps.enabled: true` standalone aux indexes allocated by `vinbero plugin aux alloc` (indexes not bound to a SID) keep their owners and allocation state across restarts. For implementation details, see `pkg/bpf/maps.go::RecoverAuxIndices`.

#### PluginUnregister does not free aux (free it explicitly with PluginAuxPurge)

`PluginUnregister` deletes only the PROG_ARRAY slot and the server's registry entry; it does not automatically free aux indexes owned by that slot. Operators free them explicitly with `PluginAuxPurge`. Until purged, a plugin registered again in the same slot inherits the previous aux, and the server logs the warning `plugin slot unregistered with live aux entries`.

To inspect and free leftover indexes, use:

- `vinbero plugin aux list --map-type <mt> --slot <n> --match-slot`: lists leftover indexes.
- `vinbero plugin aux purge --map-type <mt> --slot <n>`: frees leftover indexes in bulk.

An index referenced by a SID cannot be freed either way. `vinbero plugin aux free` returns `FailedPrecondition` naming the referring SID's prefix. `vinbero plugin aux purge` preserves that index, frees the others, and reports the kept indexes in `in_use_indices`; delete the referring SID and run it again. A kept index stays owned by its original slot so a replacement plugin in that slot can access it and SIDs targeting that slot keep working.

`PluginAuxPurge` zeroes `sid_aux_map`, frees the allocator slot, and clears `aux_owner_map` online in a single RPC.

## Attaching the XDP program

XDP and TC (TCX) programs attach via `bpf_link`.

- Default (`graceful_restart` disabled): links are not pinned. On a normal exit `Close()` (`pkg/vinbero/vinbero.go::Close`) removes them, and on an abnormal exit (such as OOM kill or SIGKILL) the kernel closes the FDs and detaches them. Startup reattaches to `internal.devices` and state devices, so forwarding pauses from stop until attach.
- If another process already holds XDP on an interface, attach fails; clear it with `ip link set dev <iface> xdp off` before starting.
- Devices attached at runtime with `vinbero device attach` are saved in `devices` in `state.json` and reattached on the next startup. Entries whose interface disappeared are dropped without stopping startup; see [device_attach.md](device_attach.md).

With `settings.graceful_restart.enabled`, links are pinned under `<pin_maps.path>/links/` as `xdp_<ifindex>_<mode>` and `tcx_<ifindex>`. When the daemon stops or crashes, those links stay attached and continue forwarding with the maps loaded by the previous process.

- Tail-call tables (`PROG_ARRAY`) are pinned per load under `links/progs/<XDP entry program ID>/` so the kernel does not empty them when the process exits. If tail-call tables cannot be pinned, `vinberod` pins no links for that load and logs `graceful restart: the data plane detaches when vinberod stops`. With BUM in xdp mode, `bum_flood_map` is pinned in the same directory (even with `pin_maps.enabled: true` alone); see [bum_mode.md](bum_mode.md#requirements-and-limitations). With `pin_maps.enabled: true`, `esi_map` and `esi_peer_map` are also pinned there so the next startup can verify whether the attached programs use its pinned maps; see [Ethernet Segment](#ethernet-segment).
- On the next start, `vinberod` takes over pins whose ifindex and XDP mode match while leaving the previous programs running. Pins with a changed ifindex or mode are removed and reattached, briefly interrupting only that device. If a pin cannot be opened, attach fails for that device to avoid duplicate programs and leaves the taken-over XDP link running; deleting the pin allows reattachment.
- For every attached device, XDP and TCX links are either both pinned or both unpinned. Attach and pin run TCX first, then XDP, pinning XDP only if TCX pinning succeeded. If the daemon exits between the two pins, only TCX stays pinned and the kernel forwards until the next start takes over TCX and attaches and pins XDP. Whenever a new XDP link attaches beside a taken-over TCX link (in this case or after a mode change), TCX is updated to the new program first, or removed and reattached if update fails.
- At the end of startup (after BGP runtime, plugins, and exporter start and before the RPC server opens), taken-over links atomically switch to the new daemon's programs via `bpf_link_update`, updating TC before XDP so an older TC program never sees metadata from a newer XDP program. By then, unpinned maps such as `ingress_vrf_map` and the ingress policy are populated, while pinned `esi_map` and `esi_peer_map` retain the previous run's DF and members until the hold ends; see [Ethernet Segment](#ethernet-segment). `ecmp_live_map` starts empty, treating every path as live until prober decisions settle after the default interval times multiplier of 300 ms. Any link that fails `bpf_link_update` is removed and reattached.
- After state devices reattach, unclaimed pins (devices removed from config or state, or devices that failed to reattach including temporary errors) are removed so old programs do not keep forwarding with stale maps. `DeviceDetach` and interface deletion also remove pins.
- The TCX link of the BUM copy device (`vinbero-bum`, see [fdb_vrf.md](fdb_vrf.md#bum-forwarding)) is pinned as `tcx_<ifindex>`, kept across stops, and replaced before any other device link, including before `TakeOverPrograms` if a new or mode-changed device starts TC early. If its link cannot be pinned, the copy device is not used and copies return to the ingress port. If the new process does not use the copy device, the earlier link (located by name and alias) remains until `TakeOverPrograms` so older device programs can keep cloning into it.
- After replacement, previous-generation `links/progs/` pins are removed. `bum_flood_map` is emptied before unpinning to break the reference cycle between the flood devmap and egress program. Unused `links/progs/` pins and leftover pins on a non-GR start are cleaned up at startup.
- Until replacement finishes, stats and FDB learning events from the old programs go into the old maps and are discarded. Registered XDP plugins reload into the new `PROG_ARRAY` early in startup so plugin slots are never empty across replacement; see [Plugin registration](#plugin-registration).
- To detach pinned links without restarting the daemon permanently, follow steps 1–4 of [Rebuilding pinned maps](#rebuilding-pinned-maps), leaving control maps intact and restoring original settings afterwards. Manually deleting `links/` skips emptying `links/progs/<id>/bum_flood_map` in xdp BUM mode, leaving those maps and programs alive until reboot; see [bum_mode.md](bum_mode.md#requirements-and-limitations). Follow the same steps at the old path before changing `pin_maps.path`.

## Controller-owned XDP maps

Enable `pin_maps.enabled: true` to keep private XDP maps across daemon restarts. The pin name identifies the slot, map, controller, and layout. Map grants require manifest version 8 or later, and the store writes the highest version required by the registration. `xdp-plugins/<controller>.map-order` records map dependency order and quota so post-restart cleanup follows the declaration order. Installed entries live only in the kernel map; without pinning, the controller rebuilds tables from input.

During graceful restart:

- The host protects existing keys and values, installs new keys immediately, and stages changes to held keys.
- A map's hold ends when a complete replay begun after the restart decision declares that map, or five seconds after the decision, whichever comes first. Replacing the controller inherits the hold.
- Revoking the grant or losing input under strict cleanup removes held entries as well.
- While inherited keys remain during a handover or restart, the installed count can temporarily exceed the quota for new declarations. A second restart preserves the hold unless a reduced quota no longer covers the set.
- With graceful restart disabled, the first declaration for each map replaces pinned entries immediately, and silent controllers lose their entries at the takeover deadline.

A successful startup with `pin_maps.enabled: false` removes old controller map pins. Before downgrading to a daemon without `MAP` support, unregister controllers while the current daemon can still clear and unpin their maps; an older daemon cannot restore the grant and loads the program with a separate map, risking stale pin reuse on a later upgrade.

## Plugin SR Policy candidates

SR Policy grants require manifest version 5 or later, and probe destinations require version 6 or later; the store writes the highest version required by the registration. Whenever installed candidates change, the host saves segment lists, preferences, and owner distinguisher to `<name>.srpolicy`. Graceful restart restores them before peers connect, whereas a cold start waits for fresh declarations.

- If a write fails during graceful restart, the host keeps the valid candidate on disk until the hold ends or the grant is revoked.
- If a reduced quota no longer covers the stored set, or the set is invalid or outside the grant, the host skips restoration, starts the plugin, and accepts a fresh set.
- Under graceful restart, valid candidates return to the SR Policy table before old `policy_id` values are swept, and changes to restored keys wait until the first complete replay begun after the restart decision or five seconds after the decision, whichever comes first.
- New keys take effect immediately if space exists in both the table and the snapshot. The snapshot holds up to 1,024 keys per plugin (including restored keys awaiting writes), and new keys wait for capacity once full.
- While old and new keys coexist, installed counts can temporarily exceed the per-plugin quota. Restarting again during the hold restores both sets under the same quota, and replacing the registration preserves the hold within the new scope.
- Revoking the grant or unregistering the plugin removes its candidates immediately and reports any removal failure.

## Plugin registration

Custom BPF plugins registered with `vinbero plugin register` occupy slots in the PROG_ARRAYs: `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, and `headend_l2_progs`. Because PROG_ARRAYs are recreated on every load and are not pinned for the next process (per-load pins under `graceful_restart` serve only the previous attached programs), a new daemon starts with empty slots.

- On successful registration, the daemon saves the map type, slot, program name, ELF, and sha256 to `xdp-plugins/<map type>-<slot>.json` beside `state.json` (`pkg/server/plugin_record.go`). Re-registering in the same slot overwrites the record, and `plugin unregister` deletes it.
- On every start, with or without `graceful_restart`, `vinberod` reloads each recorded ELF into its original slot through the same validation, constant injection, and shared-map binding path as RPC registration, before device attach, cplane plugin restore, and program replacement.
- Program identity across restarts is checked by slot number and sha256; kernel program IDs change every load.
- If reading the record, verifying sha256, or loading fails (for example due to verifier rejection after a kernel upgrade), `vinberod` logs a warning, leaves the slot empty, and keeps the record to retry on the next start. Remove unneeded records with `plugin unregister`; it returns `NOT_FOUND` for an empty slot while still deleting the record.
- Startup loads either the exact program active when the registration RPC returned or nothing. To guarantee this, registration writes an incomplete record before updating the slot and rewrites it as complete afterwards. Startup loads only complete records; an incomplete record logs an error, leaves the slot empty, and can be removed with `plugin unregister`.
- Checks requiring no kernel interaction (request fields, slot range, ELF parsing, plugin contract checks, and constants) run before touching the record, so a broken ELF fails with invalid argument without altering existing state.
- If anything fails after writing the incomplete record (record fsync, program load, slot update, or a panic before slot update), the previous record is restored. A panic after slot update begins, or a failed rollback write, leaves the incomplete record so the next start leaves the slot empty. If rewriting as complete fails, the program stays in the slot and the RPC returns an error; a failed rename leaves the slot empty on next start, while a failed post-rename directory fsync loads the program only if the complete record survived on disk.
- Recorded XDP plugins reload even if cplane plugins fail to restore. SIDs not re-declared by a cplane plugin stay unconfirmed, so VRFs using those SIDs do not advertise routes and missing decap grants cause DecapVRF handoffs from the plugin to End.DT to drop packets.
- Unbound private maps such as counters start empty after reload. For standalone aux handling, see [plugin-sdk.md](plugin-sdk.md).

## Stats values

- `stats_map` and `slot_stats_*` are in-memory `PERCPU_ARRAY` maps.
- Counters reset on daemon restart, matching `vinbero stats reset` and `stats slot reset`.
- Long-term aggregation relies on exporting to an external metrics system such as Prometheus.

## Bulk deletion (`vinbero ... flush`)

When running with `pin_maps.enabled: true`, you sometimes need to clear entries in bulk. The following seven commands provide a `flush` subcommand requiring `--yes`. Passing `--yes=false` or extra non-flag arguments (such as `--yes false --bd-id 100`) deletes nothing and exits with an error. Other commands such as `vrf` do not offer `flush`. Flushes other than `hl2` and `vt` (which store no owner records) preserve entries written by BGP or plugins:

```bash
vinbero sid flush --yes              # SID function + aux
vinbero hv4 flush --yes --all-vrfs   # L3 Headend v4 (without --all-vrfs, only the global VRF)
vinbero hv6 flush --yes --all-vrfs   # L3 Headend v6 (same as above)
vinbero hl2 flush --yes              # L2 Headend
vinbero peer flush --yes --bd-id 100 # partial flush (per BD)
vinbero fdb flush --yes --keep-static # delete only dynamically learned entries
vinbero vt flush --yes --table-id 5  # partial flush (per table)
```

On the server side, Flush iterates over `sid_function_map` and similar maps, deleting entries and freeing aux one entry at a time. With `pin_maps.enabled: true`, deletions apply immediately to the kernel maps so deleted entries do not come back from pinned maps. Dynamically learned FDB entries can still be relearned from the Linux bridge on the next startup if the bridge retains the MAC. Use `flush` instead of `rm -rf` on the pin directory when you want to clear state while preserving the schema.

### Moving to `BPF_F_RDONLY_PROG`

Maps written only by the control plane are created with `BPF_F_RDONLY_PROG`; see [plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel). Pins created by an older build without this flag have different flags and would normally be rejected. Before loading, if even one control map in the pin directory differs solely by adding this flag, `vinberod` recreates every pinned control map with this build's flags, copies all entries from the old maps, and renames the new maps onto the old pin paths. If interrupted partway, each map keeps either its old or new pin and the next startup repeats the recreation. Recreated map names appear on one log line (`recreated maps an earlier build pinned with BPF_F_RDONLY_PROG`). If any control pin still has another mismatch after the [owner map capacity check](#pin-compatibility-conditions), flag migration is skipped and startup treats it as a normal mismatch.

Recreating all control maps together, including those whose flags already match, keeps upgrades safe under `graceful_restart`. Previous programs keep forwarding with the old map set until the daemon replaces them at the end of startup; see [Attaching the XDP program](#attaching-the-xdp-program). Because the data plane reads related maps as coordinated sets (such as `bd_peer_map` with `bd_peer_owner_map`, or FDB entries with their peers), recreating only a subset would expose inconsistent state to the previous programs. The only writes hitting the old map set are FDB learning updates from the previous programs; MACs learned before replacement are relearned afterwards, flooding as unknown unicast in the meantime. Changes written by the new process before replacement take effect in forwarding at replacement time.

On a downgrade to a build without the flag, the older build refuses pins carrying `BPF_F_RDONLY_PROG`. Follow [Rebuilding pinned maps](#rebuilding-pinned-maps) and use the older build for the final start, including when a newer build recreated the pins and then failed on its first start, for example at the verifier.

## Graceful restart

With `settings.graceful_restart.enabled` (which requires `pin_maps.enabled: true`), forwarding of BGP-learned routes continues across a restart. The model matches the restarting speaker of BGP Graceful Restart (RFC 4724). For the BGP protocol side, see [srv6_bgp.md](srv6_bgp.md#graceful-restart).

- Data plane: when `vinberod` pins the XDP and TC links, the previous programs stay attached and keep forwarding with the previous maps across a stop or crash. The next daemon takes over the links and replaces their programs with its own once startup finishes; see [Attaching the XDP program](#attaching-the-xdp-program).
- Shutdown: auto-advertised routes and EVPN RT2, RT3, and Ethernet Segment routes are not withdrawn, and End.DT4 / DT6 / DT2 / DT2M SIDs and BGP kernel routes (`ipv4_unicast` and `ipv6_unicast`) are not deleted. Sessions close without sending NOTIFICATION so peers retain routes as stale, just as on a crash such as SIGKILL. Peers that did not negotiate GR may still drop routes on disconnect.
  If the session comes back and drops again during ordinary graceful restart, a helper removes routes still stale from the first disconnect, even without a connection collision.
  Forwarding can stop before the Restart Time expires, even with pinned links.
  Before restarting again, check that each peer has received the expected routes again.
  On each Vinbero peer, run `vinbero --json bgp peer get --neighbor <address>` with the restarting node's address and [check each family after stale paths have cleared](srv6_bgp.md#graceful-restart).
- Startup: with `--bgp-enabled`, VPN triggers, ECMP groups, BGP kernel routes, and EVPN FDB entries, bridge domain peers, and segment ECMP groups written by the previous BGP applier are retained as the previous state rather than deleted. If `bgp.global.local_asn` changed from the previous run, entries of the previous ASN are deleted instead; see [vrf.md](vrf.md#removing-bgp-entries-at-startup). Auto-advertise takes over earlier End.DT4 / DT6 SIDs matching recorded VRF name, device, and behavior, and EVPN auto-advertise takes over earlier End.DT2 / DT2M SIDs matching bridge domain and bridge device; see [Auto-advertise service SIDs](#auto-advertise-service-sids). Functions of earlier SIDs are reserved right after locators register so they are never handed to plugins or new VRFs. A SID whose locator is gone is not reserved or taken over and is removed by the sweep. An early deletion caused by a device mismatch is not undone if startup later fails, and the next start handles remaining SIDs.
- Sweep of previous state: once End-of-RIB arrives for every configured GR family from every configured or restored static neighbor (excluding `admin_down: true` and dynamic neighbors), or once `restart_time_sec` elapses after startup finishes (counted after neighbors are added and auto-advertise takes over SIDs), startup removes previous state whose routes were not received again. An unresolved peer can delay the sweep until the timeout.
  - Deletion proceeds in order: triggers first, then ECMP groups, then unclaimed SIDs, including after disabling `auto_advertise`. If writing a re-received `ipv4_unicast` or `ipv6_unicast` route to the kernel fails, the previous route stays in place.
  - Because another process modifying the routing table can cause startup listing to miss a route, the sweep lists the main table again to find stale BGP routes. It skips prefixes with a live path, an installed route, a pending write or removal, or a deletion already attempted during the sweep, deletes the rest, and repeats until none remain. It runs up to 5 listing attempts, each with up to 5 dumps if the kernel reports interruptions, for at most 25 dumps.
  - Re-writing received routes and deleting kernel routes, VPN triggers, or ECMP groups that failed during the sweep retry through [Retrying failed writes](srv6_bgp.md#retrying-failed-writes). While any trigger cannot be deleted, all previous ECMP groups stay until the trigger is removed, because its target group is unknown. A new group for a re-received prefix that does not fit alongside the previous group is not a reason to keep the previous group, whereas a withdrawn prefix whose trigger is still pending deletion keeps it. Entries claimed by another owner such as an RPC are left untouched and dropped from retries.
  - Completion logs `graceful restart: removed the forwarding state of the earlier run that BGP did not deliver again`, with `after` recording elapsed time since BGP started. For the EVPN sweep, see [EVPN entries under graceful restart](#evpn-entries-under-graceful-restart).
- SIDs that fail to delete: any previous SID the sweep could not remove remains installed and keeps decapsulating into its previous device, even if another VRF now owns that device. `service_sids_pending` in the sweep log reports the count. Retries start after 1 second and double up to 1 minute, logging `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying` with `pending` and `retry_in`. Once all are removed, `vinberod` logs `removed the earlier-run SIDs left by the sweep` and stops. Any SID modified in the meantime is dropped from retries untouched, and stopping the daemon leaves remaining SIDs in pinned maps for the next startup.
- Forwarding-state signaling: `vinberod` advertises the Restart State and Forwarding State capability bits to peers only when previous maps remained in the pin directory, not when the pin directory was empty, such as after a host reboot.

What survives a restart under `graceful_restart`, by creator:

| Creator | What survives | After the restart |
|---|---|---|
| Data plane programs (XDP / TC) | If links were pinned, previous programs keep forwarding with previous maps | Taken over and replaced with the new daemon's programs at the end of startup |
| Routes received over BGP (VPNv4 / VPNv6 / IPv4 unicast / IPv6 unicast) | Headend triggers, ECMP groups, and kernel routes | Re-received routes are rewritten; missing routes are deleted by the sweep |
| Routes received over BGP (EVPN) | FDB entries, bridge domain peers, and segment ECMP groups | Re-received routes overwrite in place and keep peer indexes; missing routes are deleted by the sweep. See [EVPN entries under graceful restart](#evpn-entries-under-graceful-restart) |
| Routes received over BGP (MUP / SR Policy) | MUP downlinks and uplinks, SR Policy entries | The sweep verifies MUP sessions and SR Policy transport and references (below). It keeps a MUP entry if a session with the same key and owner still targets its VRF and resolves its SID, even after a failed write, gate update, move back, or missing source locator, retrying handover and keeping the uplink gate until the session holds its own reference. Entries are deleted on withdrawal, SID loss, VRF change, or LLGR replacement. If map listing fails, each retry lists again and applies the same rules |
| auto-advertise | Peers' stale routes, End.DT4 / DT6 SIDs | VRF table prefixes re-advertise with the same SIDs before neighbors are added, waiting up to 5 seconds so updates normally precede this node's End-of-RIB. Vanished prefixes are purged by peers on End-of-RIB |
| EVPN auto-advertise | Peers' stale routes, End.DT2 / DT2M SIDs | Enabled bridge domains take over their SIDs and re-advertise RT3, bridge FDB RT2s, and restored Ethernet Segments before neighbors are added. Vanished MACs are purged by peers on End-of-RIB |
| Operator RPC entries (`sid`, `hv4` / `hv6`, `peer`, `fdb`, etc.) | Entries in pinned maps (preserved by `pin_maps.enabled: true`, independent of `graceful_restart`) | Unchanged |
| Operator BGP advertisements (`bgp advertise-*`), MUP (`mup create`), local SR Policies (`sr-policy`) | `state.json`, plus peers' stale routes for GR families | Re-registered and re-advertised from `state.json` before neighbors are added. GR families update before this node's End-of-RIB; others re-advertise once sessions establish |
| cplane plugins | Registrations (cplane store, with `settings.cplane_plugins.enabled` and `--bgp-enabled`), pinned map entries | Restored before neighbors are added, waiting up to 5 seconds for the first declaration. Matching local SIDs are taken over under the [SID recovery rules](#persistence-layer-statejson) and undeclared SIDs expire after the hold. For a plugin without an input policy, pinned headends in scope keep forwarding until the first complete declaration from a replay begun after synchronization settles or 5 seconds after settlement, whichever comes first; see [plugin restart](cplane-plugin.md#daemon-restart-and-restored-groups). Delegated bridge-domain EVPN entries stay until the sweep; see [EVPN entries under graceful restart](#evpn-entries-under-graceful-restart) |
| XDP plugins | Registration records | Reloaded into the same slot early in startup, before device attach, cplane restore, and replacement. Pinned controller maps are reused; unbound private maps start empty |

The wait before adding BGP neighbors and the post-synchronization hold are separate. An unclaimed keyed headend can keep forwarding to an old destination until the first complete declaration from a replay started after the restart decision or until the hold expires, whichever comes first. The hold is 5 seconds from the decision, extended by a longer `stale_seconds` under `keep` or `remove`. With graceful restart disabled, the first declaration from a plugin without an input policy can remove its pinned headends immediately.

Not covered:

- A restored plugin can still remove MUP uplinks by declaring its set before routes arrive.
- If a binding changed while the daemon was stopped, earlier entries keep forwarding under the old binding until the sweep, for at most `restart_time_sec`.
- Until the sweep finishes, previous and current ECMP groups coexist in `ecmp_group_map`, so `settings.entries.ecmp_group.capacity` needs headroom for both. Without enough room, prefixes whose new group cannot be written keep forwarding with the previous trigger and group until the sweep removes the old group, after which [Retrying failed writes](srv6_bgp.md#retrying-failed-writes) installs the new group; until written, forwarding uses the single SID held in the previous trigger.
- Even when a policy reclaims its ID, the sweep deletes its `sr_policy_map` entry if no transport was installed. For IDs not taken over, any entry still referenced by a lingering VPN trigger or ECMP group (failed removal or pending new trigger write) stays pinned and its `policy_id` is not reused until a subsequent pass sees all references gone. A policy arriving after the sweep gets a fresh `policy_id`, preserving the previous run's transport for lingering triggers. Entries for policies not re-received are deleted at the sweep even if referenced by a current route. If references cannot be read, all entries stay and [Retrying failed writes](srv6_bgp.md#retrying-failed-writes) re-checks them.

### EVPN entries under graceful restart

The data plane forwards frames to remote MACs through an FDB entry (`fdb_map`) pointing to a bridge domain peer index (`bd_peer_map`) holding the SID list, and sends BUM frames to the bridge domain's flood peers. With `graceful_restart` and `--bgp-enabled`, startup leaves all of these intact so remote unicast and BUM forwarding continue while `vinberod` restarts and relearns routes.

Entries written by the BGP applier:

- Applier-owned FDB entries, bridge domain peers, and segment ECMP groups are not deleted at startup and are remembered as previous state. If FDB entries or peers cannot be read at startup, none of the three is remembered, an error is logged, and this run's sweep deletes none of them; the next start remembers them again.
- Re-received routes overwrite entries in place. An RT2 overwrites its FDB entry and reuses the previous peer with the same End.DT2U SID at the same index so other previous FDB entries targeting that index keep forwarding. An RT3 reuses the previous flood peer with the same End.DT2M SID, and a multi-member segment reuses its ESI's previous peer index, updating it to a new ECMP group while the sweep removes the old group. A MAC that moved to another PE while the daemon was down forwards to the old PE until the new RT2 arrives.
- The sweep deletes unrefreshed state in order: FDB entries, unclaimed bridge domain peers, then segment ECMP groups. A peer stays while any undeleted FDB entry points to it. Data-plane-learned MACs behind a peer are deleted together with that peer before its index is reassigned; if those MACs cannot be deleted, the applier installs no unicast peer at a free index until retries clear them. Flood and segment peers proceed normally because no MAC is learned behind them, including on non-GR withdrawals. Sweep counts appear as `evpn_fdb` (including learned MACs), `evpn_peers`, and `evpn_groups`.
- Before the sweep, a peer taken over by a current route is retained even if that route is withdrawn or replaced as long as unrefreshed previous FDB entries still reference it; another route may reclaim it, or the sweep removes it after those FDB entries. If a segment that took over its previous peer dissolves before the sweep, previous FDB entries pointing to that peer are deleted with it.
- On a bridge domain with IRB, `permanent` + `extern_learn` neighbor entries installed on the bridge device from RT2 MAC+IP routes survive the restart, and the sweep removes unrefreshed ones before FDB entries, logged as `svi_neighbors`. Bridges without IRB, non-GR starts, and BGP-disabled starts remove earlier entries on every VRF's bridge at startup (before BGP sessions start when BGP is enabled), logging `removed the SVI neighbours an earlier run installed for remote RT2 MAC+IP routes`. Cleanup can remove any `permanent` neighbor carrying `extern_learn` (even from another writer), while skipping manual `permanent` entries without that flag and `noarp` entries such as FRR's. ARP / ND suppression can still overwrite an SVI + IP entry with the winning RT2 MAC, where fresh routes beat LLGR-stale routes and newer placements win. Failed removals log a warning and retry on the next start.
- For eligible `legacy` Ethernet Segments, earlier DF candidates and members from `esi_map` and `esi_peer_map` count alongside incoming RT4s until the first EVPN End-of-RIB from any peer or the sweep; see [Ethernet Segment](#ethernet-segment). Without them, a non-DF PE could duplicate BUM forwarding beside the real DF until RT4s return.
- After deleting previous FDB entries (during the sweep, a sweep retry, pre-sweep segment dissolution, plugin previous-entry deletion, or learned-MAC cleanup), each bridge with EVPN auto-advertise replays local MACs from the Linux bridge FDB in TC mode or from `fdb_map` in XDP mode. A MAC that moved behind a local port while the daemon was down and whose old PE no longer advertises RT2 is installed and advertised if present there; XDP relearns missing MACs from traffic. If reading a bridge FDB fails, `vinberod` retries the failed bridges after 1, 2, 4, 8, and 16 seconds before logging warnings and stopping; `fdb_map` write failures log at debug level without retrying.
- After the sweep deletes any bridge domain peer, EVPN routes replay so routes or segments previously blocked by peer-index exhaustion install.
- An FDB entry whose RT2 arrived again but could not yet be written stays with its peer until [Retrying failed writes](srv6_bgp.md#retrying-failed-writes) succeeds, provided the entry already points to the route's peer. If the MAC moved to another peer that could not be written by the sweep, the sweep deletes the old entry and frees its peer index until the retry writes the new entry. Undeleted sweep entries retry through the same mechanism, while entries that moved to another owner are untouched.
- If startup removes unowned or old-layout Ethernet Segment peers and their FDB entries, it logs `removed obsolete Ethernet Segment peers and FDB entries before graceful restart` (see [BD peer indexes](#bd-peer-indexes)).

Entries written by a cplane plugin (`PluginEvpnForward`):

- On plugin restore, FDB entries and bridge domain peers in bridge domains delegated by the plugin's input policy are kept, while entries in other bridge domains and MUP uplinks are deleted.
- Each declaration overwrites named MACs in place, marking a previous FDB entry taken over once written. A declared peer with identical content reuses the previous index so unrefreshed previous FDB entries keep forwarding. A peer whose SID list changed gets a new index while unrefreshed previous FDB entries still point to the old one. Peers omitted from the declaration remain while referenced by previous FDB entries (removing MACs written in this run), and declarations delete no unnamed previous entries before the sweep.
- After the sweep, the plugin receives an input replay, and its first complete declaration removes unclaimed previous entries. Regardless of replay outcome, they are removed once the post-sweep hold ends (5 seconds, or `stale_seconds` if longer), including un-written declared FDB entries and unclaimed peers, matching [restored groups](cplane-plugin.md#daemon-restart-and-restored-groups).

EVPN and plugin local SID graceful restart have the following limitations:

- Until previous entries are deleted, a plugin holds both old and new entries and can temporarily exceed `quotas.max_headend_entries`.
- Only the owner that wrote an entry can take it over. A MAC whose route moved between the applier and a plugin while the daemon was down is written by its new owner only after the sweep deletes the previous entry.
- A re-received route still waiting at the sweep for something other than a failed write (such as a missing source locator) loses its previous entries at the sweep and rewrites them once ready.
- The sweep does not wait for neighbors accepted through `bgp.dynamic_neighbors`, so entries learned from them are swept and rewritten when their routes arrive later.
- A MAC that moved behind a local port while the daemon was down stays a remote entry while the previous PE continues advertising its RT2, matching normal runtime behavior.
- A peer that never sends EVPN End-of-RIB delays the sweep until `restart_time_sec`. A peer that does not negotiate EVPN graceful restart drops this node's EVPN routes on disconnect, interrupting traffic from that peer until routes re-arrive.
- A plugin local SID whose first post-restart declaration changes aux bytes or slot is deleted and recreated, causing a brief interruption. For locator, argument length, `csid_flavor`, or decap VRF changes, see the [SID recovery rules](#persistence-layer-statejson); an old entry no longer matching the record is deleted immediately, as described in [cplane-plugin.md](cplane-plugin.md#the-data-plane-boundary-and-aux).
- A plugin with an input policy retains local SIDs in scope and takes them over on re-declaration regardless of keyed groups. Its advertisements are cleared at registration and return with post-replay declarations; see [cplane-plugin.md](cplane-plugin.md#local-sids-and-daemon-restart).
- If a plugin's first declaration misses the 5-second wait, VRF routes using its SIDs enter BGP after this node's End-of-RIB, so peers drop those routes in the meantime.
- A recorded XDP plugin that fails to reload leaves its slot empty until registration succeeds. [`settings.empty_plugin_slots`](configuration.md#settingsempty_plugin_slots) controls packet handling. L2 headend and IRB packets always drop with `SLOT_EMPTY_DROP`. VRF routes using SIDs that depend on this slot remain unadvertised.
- Unbound XDP maps such as counters start empty after a restart.

To stop completely so peers also purge routes, set both `graceful_restart.enabled` and `graceful_restart.long_lived.enabled` to `false`, restart, and then stop.

## Upgrading and downgrading

Keep the original startup options on every start, including temporary starts. For example, a BGP router running `vinberod --bgp-enabled -c vinbero.yml` must keep `--bgp-enabled`; omitting it skips BGP peer and control-plane plugin restoration and can delete earlier BGP entries across ASNs even with GR.

### Upgrading

1. Check the target build against the [pin compatibility conditions](#pin-compatibility-conditions). Schedule an outage if you need to [rebuild pinned maps](#rebuilding-pinned-maps). For REPLACE-CSID, review the [service prefix migration](#auto-advertise-service-sids). If the target uses another BGP path codec, [build the control-plane plugins for it first](cplane-plugin.md#upgrading-to-a-version-with-another-codec).
2. Stop `vinberod` and copy the state file and whichever plugin directories exist into a new backup directory. Adjust the paths below if you do not use the defaults:

   ```bash
   cd /var/lib/vinbero || exit 1
   mkdir before-upgrade || exit 1
   for item in state.json cplane-plugins xdp-plugins; do
       if [ -e "$item" ]; then cp -a "$item" before-upgrade/ || exit 1; fi
   done
   cd - || exit 1
   ```

3. Install the new binary and start it with the original options. With GR and compatible pins, the previous programs can keep forwarding until the replacement takes over. The [graceful restart example](../../../examples/graceful-restart/README.md) uses `GRST_UPGRADE_FROM` for the earlier binary.
4. Check startup warnings and `vinbero sid list`. Check `vinbero plugin cplane stats` for unrestored registrations and `vinbero plugin aux list` for unexpected `reserved` indexes. If an XDP slot stayed empty because the ELF failed validation, rebuild against the new headers as needed and repeat the original `vinbero plugin register` command. Check that `vinbero stats show` counts traffic again.

### Checking the target version

The cplane store writes the highest manifest version required by each registration:

- version 2: base registration
- version 3: input policy
- version 4: native plugins
- version 5: SR Policy
- version 6: probe destinations
- version 7: host observations or prefix grants
- version 8: controller maps
- version 9: publication (`publish`) or `plugin:` observations
- version 10: reading a map with `--observe map:`

A daemon that does not recognize the saved version leaves the registration unrestored. Check `vinbero plugin cplane stats` and register a compatible plugin on the target version if needed.

Check each record in `state.json`. Strict readers reject unknown fields at startup: check `bd_id` in `service_sids`, `passive_set`, `ebgp_multihop_set`, and `add_paths_receive_set` in `runtime_bgp_peers`, `evpn_rt5` in `runtime_vrf_bindings`, and `route_targets_from` in MUP records. Unknown fields in `vrf_objects` can disappear silently on the next save.

### Going back to an older version

1. Before removing anything, repeat the backup step with a new directory and restart the current version with its original options. While the newer daemon runs, [withdraw affected REPLACE-CSID routes](#auto-advertise-service-sids), wait for peers to discard stale routes, and verify that the wider prefixes are gone. Before reverting to a build without uB6, delete each `END_B6_ENCAPS_NEXT` and `END_B6_ENCAPS_REPLACE` SID with `vinbero sid delete --trigger-prefix "$prefix"`, using the prefix from `vinbero sid list`.
2. If reusing pins on a build without headend `paths`, [unregister each plugin declaring them](#pin-compatibility-conditions). Also unregister controllers whose XDP map grants the target cannot read. For each plugin, run `vinbero plugin cplane unregister --name "$name"` and verify success before proceeding.
3. If the target reads only version 1, inspect `local-sids/state.json` in the cplane store. Any draining SID or nonzero `generation` or `high_generation` keeps the inventory at version 2, preventing the target from starting. Remove affected names (including successors) on the current daemon and unregister their owners if needed. If the inventory exists, verify `version` is 1 with `cat /var/lib/vinbero/cplane-plugins/local-sids/state.json` even after all drains finish.
4. If an operator-configured SR Policy contains `lists`, an older version without support for it cannot read `state.json` and will not start. Change it to a single segment list before reverting.
5. If the target uses another BGP path codec, [build the control-plane plugins for it](cplane-plugin.md#upgrading-to-a-version-with-another-codec) before you stop the daemon, and register them again right after the start in step 7.
6. Stop `vinberod`. If you need the pre-upgrade file, verify it against current devices and plugin state first because restoring it discards later changes. With default paths, run `cp -a /var/lib/vinbero/before-upgrade/state.json /var/lib/vinbero/state.json`.
7. If the target rejects the pins, including pins with [`BPF_F_RDONLY_PROG`](#moving-to-bpf_f_rdonly_prog), follow [Rebuilding pinned maps](#rebuilding-pinned-maps) and use the target build for the final start. Otherwise start that build with the original options and repeat the checks in step 4 of the upgrade.

## Restart checklist

If the schema changed and the pins are incompatible, [rebuild the pinned maps](#rebuilding-pinned-maps) instead of following this checklist. For a routine restart:

1. If possible, drain traffic through upstream routing, for example by reducing SIDs or detaching through BGP.
2. Stop `vinberod`.
3. If needed, run `ip link set dev <iface> xdp off`. Do not run this with `graceful_restart`, because the next daemon takes over the links left in place.
4. Restart with the original options, such as `vinberod --bgp-enabled -c vinbero.yml` for BGP. Restoration of Ethernet Segments and L2 headend circuits, Bridge/VRF reconciliation, recovery of `vrf_id`, runtime ACs, and ingress policy, XDP attach (or takeover under `graceful_restart`), and recovery of API-created bindings and locators all run automatically.
5. Reapply SIDs and headends as needed:
   - `pin_maps.enabled: false`: reapply everything from the external controller.
   - `pin_maps.enabled: true`: RPC-created entries recover from bpffs and do not need reapplication. Startup normally removes earlier BGP headends and EVPN entries across VRFs even with BGP disabled; see [startup cleanup](vrf.md#removing-bgp-entries-at-startup). With BGP and GR enabled, eligible same-ASN entries keep forwarding until the [sweep](#graceful-restart). Check [SR Policy references](#in-memory-numbering-and-pinned-references) separately.
   - L2 headend circuits, locators, Ethernet Segments, auto-advertised service SIDs, and (with `--bgp-enabled`) local SR Policies, local MUP routes, and operator BGP advertisements recover from `state.json` in either mode.
6. XDP plugins reload automatically from their registration records, so re-register with `vinbero plugin register` only when replacing an ELF. Any plugin failing the new version's checks is skipped with an empty slot; check startup warnings and [plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel). Control-plane plugins also restore from the store, though a native plugin restores only while the new daemon shares the same native identity, determined by Go version, `go.mod`, `go.sum`, and the control-plane SDK and native adapter sources listed in `identity.go`. Otherwise it stays unrestored (`native implementation identity changed` in logs and `vinbero plugin cplane stats`): its forwarding state remains pinned and its delegated routes stay isolated from the built-in applier, with no updates until re-registered with `vinbero plugin cplane register --name <plugin> ...` using the original flags; see [cplane-plugin.md](cplane-plugin.md#when-a-stored-registration-fails-current-checks).
7. Verify health by watching traffic with `vinbero stats show` and `stats slot show`.

## Possible future extensions

The following features are not implemented:

- Graceful restart for MUP uplinks written by cplane plugins
- A schema migration tool (such as `vinbero admin pin-migrate`) to apply capacity changes without downtime

Today `pin_maps.enabled: true` preserves control state across restarts, while capacity or schema changes require a reload. XDP reattaches on every startup unless `graceful_restart` is enabled.
