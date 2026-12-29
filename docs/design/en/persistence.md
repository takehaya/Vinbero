# Persistence and behavior on restart

This document sums up "what remains, what is lost, and what comes back automatically after the daemon (`vinberod`) is stopped or restarted". It is the basis for deciding, in operations scripts and configuration management such as Ansible, which resources have to be applied again.

## What survives a restart

The daemon reloads `vinbero.yml`, including `internal.devices`, at startup. Three stores preserve state on disk. These are the [state file](#persistence-layer-statejson) (`state.json`), the cplane store and the [XDP plugin records](#plugin-registration) (`xdp-plugins/`). The table assumes these files survive the reboot. Rebooting clears all pins in bpffs.

The first two columns after the resource describe a daemon restart. GR means [graceful restart](#graceful-restart) with `pin_maps` enabled. For BGP and control-plane plugins, start with `--bgp-enabled`. Control-plane plugin recovery assumes a readable, enabled store. Check the log for records that failed to restore.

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

An L3 tenant built only through the API (VRF device, ACs, device attach, binding, locator, auto-advertise) and an L2 segment built with EVPN auto-advertise (bridge facet, members, ACs, circuits, binding, locator) come back after a restart without putting anything back, even with `pin_maps.enabled: false`. Routes and policies registered with `bgp advertise-*`, `mup create` and `sr-policy create` are also saved in `state.json` and recover automatically on a restart with `--bgp-enabled` (entries registered directly in data plane maps, such as `sid create`, `hv4`/`hv6 create`, `peer`, `vt` and `fdb create`, need `pin_maps.enabled: true`).

By default (`pin_maps.enabled: false`), an external controller is the source of truth, and the API client holds the SRv6 control state. Switching to `pin_maps.enabled: true` keeps the BPF maps in the kernel, so the daemon can run statefully on its own.

## Persistence layer: `state.json`

`state.json` persists Network Resources (Bridge / VRF), devices attached at runtime, the vrf_ids of VRF objects and the ACs added at runtime, VRF BGP bindings created through the API, L2 headend circuits, locators, Ethernet Segments, the VRF ingress policy, auto-advertised service SIDs for L3 VRFs and EVPN bridge domains, and the operator's local SR Policies / MUP routes / BGP advertisements. It is stored at `settings.state_path` (default `/var/lib/vinbero/state.json`).

Control-plane plugin modules and their registrations are saved in a separate [cplane store](cplane-plugin.md).
With the store enabled, `local-sids/state.json` also holds local SID names and addresses,
locator definitions and dispatch declarations, and `local-sids.version` records that this has been set up.
The allocations are reserved at startup, with or without `pin_maps`. When a plugin declares the same SID
again and the pinned entry matches the declaration, the entry is kept and only the decap grant
is written (the grant map is not pinned).
The aux index is read from the pinned entry, and the VRF ifindex is computed again at that point. If the inventory
is missing or corrupt, startup is refused. With the store disabled, SID names live only in memory.
For details, see [Local SIDs and daemon restart](cplane-plugin.md#local-sids-and-daemon-restart).

A serving SID moves to a new address if its locator, argument length, `csid_flavor` or decap VRF changes. The old SID keeps forwarding while it drains. Without a serving entry, an argument length or flavor change alone can reuse the reservation. If a pinned entry or hold shows that the decap VRF was recreated under the same name, vinberod reserves a new address for the SID name and removes the old entry without draining it. Other mismatches cause reinstallation.

The store keeps the registration, input policy, root and configured intents for `srpce`. Even with GR, the plugin recomputes shortest paths from BGP-LS replay and updates. Plugins receive current observations again. [Published values](cplane-plugin.md) must be declared again.

If the store directory does not exist and cannot be created (a read-only file system, a container started without
the volume), vinberod logs a warning and runs without the store: nothing is restored, and the control-plane plugin
RPCs answer `failed_precondition` with an error that names the path, so no plugin is registered that a restart would
lose. A store directory that exists stops the start when it cannot be opened (read, or written on its first use),
because the plugins in it would be lost, and so does a path through a symbolic link whose target is missing (a volume
that is not mounted there).

The ResourceManager in `pkg/netresource/manager.go`:
1. reads `state.json` at startup and checks the recorded Bridge / VRF devices over netlink
   - if there is a record of a VRF with table 253–255, it stops startup first ([vrf.md](vrf.md#kernel-device-facet)). In that case it does not make the decision in the next item either, and leaves the recorded members unchanged
   - if two device records hold the same port (state written by a version that did not fix the original record when a port moved), it first settles on one and prints a warning. The port stays with the device that holds it now and is removed from the other records. If no device holds it, as after a host reboot, nothing tells which record is newer, so the port stays in the last record that declares it as a member (counting bridges first, then VRFs). If no record declares it and it appears only in `runtime_members`, it stays in the first record. The warning names the device that kept the port and the devices it was removed from, so if that is the wrong way round, create or attach again, naming the port on the correct device
2. recreates them if missing (the equivalent of `ip link add`)
3. adopts those that exist, with the same validation and convergence as Create (link type check, up, enslaving missing members, the VRF table's unreachable default, ifindex update)
   - at startup, members that the record declares are taken back even from another master, and startup is refused if they are not on the host. Create during operation does not take members that are not in the request from another master, and does not fail if they are not on the host ([vrf.md](vrf.md#kernel-device-facet))
   - a VRF record holds the unreachable default setting (`no_unreachable_default`) and the families of the routes that Vinbero added itself (`unreachable_default_added`). An old record without the setting is treated as undecided; at startup it is settled from the config value (the default if the config does not declare it) and written back
   - before a create, an adopt or the startup reconcile adds an unreachable default, the route is saved as pending (`unreachable_default_pending`: the VRF's name, its table and the families), when the table does not hold it yet. The startup saves the pending routes of all VRFs in one write before it adds any. If vinberod ends before the VRF's record is saved, the next startup gives the pending families to the VRF's record on that table. When the create never saved a record, the routes stay pending while a VRF device of that name is on the table, since its ports' lookups end on them (another tracked VRF on the table that does not opt out takes them over instead); a later create of the VRF takes them as its own, and the first startup after the device has gone removes them by the rule of a VRF delete. Routes that a failed create could not remove again stay pending the same way ([vrf.md](vrf.md#kernel-device-facet)). A startup that fails part way saves only the ownership of these routes before it stops: the routes it added and removed, each VRF's `no_unreachable_default` and what is pending. The rest of the file (members, runtime members, the record a port listed twice was left in, the ifindexes) stays as the startup found it, and the next startup works it out again
4. flushes to disk on every change made during operation with `vinbero vrf create` or `vinbero vrf bridge-attach` (both VRF devices and bridges are managed through VrfService as facets of a first-class VRF object with a vrf_id; the bridge state record also holds the owning VRF's name)

As a result, even after `sudo reboot`, the BRIDGE / BD_ID columns of `vinbero vrf show` show the same Bridge as before (the daemon restores it automatically).

Robustness rests on the following 4 points.

- Writes are atomic. The state is written to a temp file in the same directory, fsynced, then renamed, and the directory is fsynced as well, so a crash or ENOSPC partway through a write leaves the previous state.json intact.
- Changes that arrive at the same time are saved together in one write (group commit). Changes that arrive during a write ride along with the next write. The whole state is always written, so a write that includes a change includes every change before it. An RPC returns success only after the write that includes its change has finished its fsync. An RPC that changes nothing (such as adding the same AC again) also waits until the writes of earlier changes finish. AC addition and removal (`VrfAcAdd` / `VrfAcRemove`) and device attach and detach make their change and release the VRF or device lock before waiting for the write, so even while pods keep being created and deleted, these RPCs do not queue up behind one fsync each.
- A failed save is returned as an RPC error. Device, bridge and VRF RPCs do not roll back the kernel device or the in-memory record; the next successful save rewrites everything and converges. RPCs for VRF BGP bindings, L2 headend circuits, locators, Ethernet Segments and the VRF ingress policy fail without changing anything (see below).
- The boot reconcile is fail-closed. If a state entry cannot be materialized (a member NIC is gone, a link of another kind took the name, and so on), startup is refused with an error that gives the entry name and the repair steps (restore the device or delete the entry). Going on with a stale ifindex would make the FDB watcher / EVPN / SID reference guard work with the wrong index. A state.json that cannot be parsed also refuses startup (starting with an empty state would silently abandon the managed devices).

VRF objects are saved in `vrf_objects`. `next_vrf_id` is the next id to assign, and `entries` holds the `vrf_id` and `runtime_acs` of each VRF name. `remove_with_interface` in `runtime_acs` marks an AC to remove when its interface disappears ([vrf.md](vrf.md#ingress-facet)). VRFs without a kernel device are here too. `config` shows that the VRF was created by the startup load (the config file, or a device / bridge record). VRFs created through the API do not have it.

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

If a known top-level section repeats in `state.json`, vinberod logs one warning naming that section per load and follows Go's JSON decoding rules (later arrays set the length and update entries by position, while repeated `sr_policy_ids` objects keep the last value for each key).

The state.json format is an internal implementation detail, and editing it by hand is discouraged. Operate through the `vinbero` CLI (the exceptions are the repair steps above and reassigning the owning VRF of a bridge record).

### VRF BGP bindings

Bindings created or changed with `vinbero vrf-bgp bind`, `vrf-bgp update`, `vrf-bgp rt add` / `rt remove` and `vrf-bgp family add` / `family remove` (including bindings that a CNI ADD creates) are saved in `runtime_vrf_bindings`. The whole binding is saved, with no distinction between L3 (vpnv4 / vpnv6 / mup_ipv4 / mup_ipv6) and L2 (evpn). `vrf-bgp unbind` removes it from here. `bgp.vrf_bindings` in the config is not saved.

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

What is saved is the in-memory binding itself. The RTs in `families` are in registration order, and the direction is one of `import` / `export` / `both`. `import_rts` / `export_rts` are lists derived from `families`, but they are saved so that they come back exactly the same, order included. Families without RTs are kept too. At startup this is restored without being normalized again, so `vinbero vrf-bgp list` shows the same result before and after a restart. If an earlier version saved an RD or RT in another notation, such as an AS number with a dot, it is converted to the [decimal form](srv6_bgp.md#writing-rd-and-rt) on restore. RTs in a notation that is no longer accepted (such as `65000:01`) are restored as saved. Startup does not stop, but they match no route. `max_prefixes`, `mup_gtp4_source_prefix` and `endpoint_behavior` are also saved when set. A record whose `endpoint_behavior` is neither 0 nor in the range 0x8000 to 0xFFFE stops startup, like any other broken record.

At startup:

- If the config binds the same VRF in `bgp.vrf_bindings`, the config is used, and the saved binding is discarded and removed from state.json, with a one-line warning. Removing that binding from the config later does not bring the saved binding back
- Changes made through the API to a VRF that the config binds (binding again, adding and removing RTs or families, unbind) are applied to memory and the data plane but not saved. The next startup goes back to the config's binding
- The restore happens with or without BGP, and finishes before BGP sessions start, routes are received, auto-advertise runs and plugins are restored. From the first route received, the restored bindings decide where routes are imported
- A VRF that a binding names stays, with its vrf_id, even if the config no longer declares it
- The locator that a binding names in `default_locator` is restored after the binding but before auto-advertise starts, even if it was registered through the API ([Locator](#locator)), so a saved binding starts auto-advertise right away
- A binding that names a family this startup does not have (an opaque family no longer in `bgp.global.opaque_families`, or one that lost `has_rd`) is restored with that family, and startup prints one warning for it. The family has no effect and is in no import index; it stays in state.json, and `vinbero vrf-bgp list` marks it `pending` with the reason; it takes effect at the first startup that has the family again. If all the families are pending, startup warns once for the binding. It reserves and installs no service SIDs, redistributes no prefixes and imports no routes for that binding. Its RD still counts when checking for duplicate RDs. Adding a usable family or restoring one at startup activates the binding. Other families and bindings without families work as before. `vrf-bgp family remove` removes it. `vrf-bgp update` sends the binding's families again and is refused while one of them is pending, so remove that family first
- If a saved binding names a legacy opaque family called `ls`, `vinbero vrf-bgp list` shows that family as `pending`. BGP-LS cannot be bound to a VRF. To keep using the opaque family, configure it under a new name, remove `ls` from the binding and add the renamed family with its route targets.
- A binding with a plugin codepoint in `endpoint_behavior` does not advertise routes until the plugin declares the SID again ([srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal)). Plugins are restored after the bindings and before BGP neighbors are added
- If auto-advertise cannot be enabled for a saved binding (the locator it names is missing because it lost to the config and was discarded, vinberod started from a state.json of a version that does not save locators, and so on), a warning is printed and startup continues. The binding stays; only auto-advertise stops. Register the locator and then run `vinbero vrf-bgp bind` with the same contents to start advertising. For a config binding, startup stops if auto-advertise of VPN routes (`redistribute`) cannot be enabled. EVPN auto-advertise prints a warning and lets startup continue for either kind of binding ([vrf.md](vrf.md))

Binding RPCs return success only when the write to state.json succeeds. An RPC whose write fails does not change the binding: memory, the data plane and state.json stay as they were, and the error says that the state file could not be written (per-VRF `errors` for `vrf-bgp bind` / `unbind`, `internal` for the others). Repeating the same RPC retries it. On bind, the binding is written to state.json before it is used to import routes and for EVPN advertisements. Auto-advertise of VPN routes is enabled with the new binding before the write and goes back to the previous binding if the write fails. On unbind, the binding is removed from state.json before it is taken down. Either way, a change that returned a failure never shows up after a restart. If vinberod stops after the write but before the RPC returns its result, it restarts with what was written. A VRF newly created by a failed bind is deleted if nothing else uses it. As an exception, if the EVPN SID cannot be allocated after the write to state.json and the write that puts state.json back also fails, the new binding remains in the file and the error says so. This is fixed the next time a binding change is written successfully. Also, if only the directory fsync fails after the rename of state.json, the file may hold the new contents even though an error was returned. The next write of state.json brings it in line with memory.

- A state.json without `runtime_vrf_bindings` is read as having no saved bindings
- A state.json whose binding records have fields this version does not know refuses startup, because silently dropping import restrictions written by a newer version could import another tenant's routes. Remove the field, or start the version that wrote it
- A vinberod version that does not know `runtime_vrf_bindings` starts without reading this field and deletes it the next time it writes state.json. Keep a copy of state.json before going back to such a version, and declare the bindings in the config or bind them again after startup
- An earlier vinberod version that cannot read AS numbers above 65535 in decimal advertises the `70000:100` saved by this version as `65535:100`. A binding created in the dotted form `1.4464:100` also changes to decimal at the next save. When going back to such a version, use the copy of state.json you kept, or bind again in the dotted form

### L2 headend circuits

Circuits created with `vinbero hl2 create` (`HeadendL2Create`, including those created by CNI) are saved in `runtime_l2_circuits`. `hl2 delete`, `hl2 flush` and interface deletion (the link watcher deletes the whole circuit) also remove them from here.

Each entry in `headend_l2_map`, `dx2v_map` and `esi_map` belongs to the last writer through the API, and CNI manages only the VLAN 0 circuit on its own host veth.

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

A circuit is identified by ifindex and VLAN, as in `headend_l2_map`. `interface` and `mac` are the interface's name and hardware address at creation time (or after a rename that the daemon saw). At startup a circuit is restored only if the interface with the saved ifindex still has the same name and hardware address. Nothing is restored by guessing.

- The interface is gone, an interface with the same name was recreated with another ifindex, or another interface uses the ifindex (the name or hardware address differs): the circuit is not restored, the record is deleted, and a warning is printed. If an entry with that key remains in the pinned map, it is deleted too, so that a new interface does not inherit the old circuit. If you need the circuit, create it again on that interface
- They match: the entry and the ESI are written again. In pinned maps the entry remains but the ESI (`headend_l2_ext_map`) is gone, so this is where the ESI comes back

Renames and hardware address changes during operation are reflected in the record by the link watcher. After a rename while the daemon is stopped, the circuit is not restored.

The restore happens right after the state is read, before the VRF table reconcile and XDP attach. The decision whether to close a table looks at `headend_l2_map`, so a table with a saved circuit is left open, with or without pinning ([vrf.md](vrf.md#outer-route-of-an-encap)).

RPCs return success only when both `headend_l2_map` and `state.json` were written.

- Create: writes the map, then saves. If the save fails, the map is put back to its state before the create (the overwritten circuit, if there was one) and an error is returned
- Delete: marks the circuit's record as being deleted (`deleting`) and saves, deletes the circuit from the map, then deletes the record and saves. If the first save fails, nothing changes and an error is returned. If the map deletion or the last save fails, the record stays marked as being deleted and an error is returned. Repeating the same delete, or the next startup, completes the deletion. At startup, circuits being deleted are not restored, and their entries in pinned maps are deleted
- `hl2 flush`: marks all circuits as being deleted, then empties the map and deletes the records. Failures are handled as for delete
- If the interface name no longer resolves, deletion succeeds when a record for that name and VLAN remains (for example, before the link watcher removes it) and no interface uses its ifindex. A reused ifindex or the absence of both record and entry gives `not_found`.

As with bindings, if only the directory fsync fails after the rename of state.json, the file may hold the new contents even though an error was returned. The next write of state.json brings it in line with memory.

If the daemon is killed between a create's map write and its save, an entry without a record remains in the pinned map. The RPC did not return success. Entries without a record (such as those that a version unaware of this field left in pinned maps) are not taken in, and are left as they are. Creating the circuit again records it.

- A state.json without `runtime_l2_circuits` is read as having no saved circuits
- Records with fields this version does not know, a state.json with two records for the same ifindex and VLAN, and records whose mode or ESI cannot be interpreted refuse startup
- A vinberod version that does not know this field starts without reading it and deletes it the next time it writes state.json. Keep a copy of state.json before going back to such a version, and create the circuits again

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

`prefix` is stored with its host bits cleared, and `behavior` is `classic` or `usid`.

At startup:

- The restore happens in registration order, with or without BGP. It comes after the cplane plugins' SID reservations are restored and the config's locators are registered, and before the BGP applier, exporter, plugins, sessions and RPC server. Because it comes after the reservations, the functions that plugins hold are in use from the moment the locator is restored. Because it comes after saved bindings are restored but before configuration bindings are applied and advertisements go out, auto-advertise SIDs, the encap source of received routes (`bgp.global.source_locator`) and plugins' locator references use the restored locators from the start
- If the config declares a locator with the same name in `bgp.locators`, or a config locator has the same prefix, the config is used, and the saved locator is discarded and removed from state.json, with a one-line warning. Removing it from the config later does not bring the saved locator back
- A locator that could produce IPv4-mapped SIDs (inside `::ffff:0:0/96`) cannot be registered. One saved by an earlier version is discarded with a one-line warning and removed from state.json. A locator whose prefix holds the unspecified or loopback address (`::/127`), link-local addresses (`fe80::/10`) or multicast addresses (`ff00::/8`) is registered, at startup and through the API, with a one-line warning: some of its SIDs may be such addresses, which peers do not route to, and VPN, MUP and EVPN routes that carry such a SID are refused
- Changes that create through the API a locator with a name that the config declares (when started with BGP disabled, for example), or that delete one, are applied in memory but not saved. The name belongs to the config, with or without BGP
- Among allocations from restored locators, the End.DT4 / DT6 that binding auto-advertise creates and EVPN's End.DT2U / DT2M reuse first the previous SIDs recorded in `service_sids` in `state.json` ([Auto-advertise service SIDs](#auto-advertise-service-sids)). The existing functions are reserved before anything is allocated to new VRFs or bridge domains, so existing SID values never shift because of the startup order or added VRFs. An L3 VRF without `default_locator` whose SIDs only the symmetric IRB of bridge domains uses keeps the locator its SIDs were cut from while that locator is registered, and otherwise takes the locator that holds its recorded SIDs, so it does not depend on which of those bridge domains is enabled first; without a record it takes the `default_locator` of the first bridge domain in VRF name order
- A function is in use if a live entry, hold or reservation occupies the address the locator builds. The allocator checks the index of `sid_function_map` keys on create, after locator registration and after restart. Prefixes of different lengths at the same address keep the function in use until the last entry disappears, in either deletion order. This applies to plugin and exporter sweeps too. Deleting an absent key leaves reservations held by writers that have yet to install their SIDs intact. Taking back a hold requires the identity and range checks
- The SIDs that the previous run's auto-advertise or EVPN exporter created and that this startup did not take over are deleted by the graceful restart sweep with `graceful_restart: true`, or at startup with `graceful_restart: false`. This includes a SID that no registered locator has as its own any more because its locator was deleted, or given another prefix or layout, while the daemon was stopped (such a SID holds no function). A start with BGP disabled registers none of the config's locators, so it leaves such SIDs installed. With `graceful_restart: true`, an End.DT2U / DT2M whose bridge domain no longer has the bridge device its entry names is deleted at startup instead ([Auto-advertise service SIDs](#auto-advertise-service-sids)). The function of a SID whose entry could not be deleted stays in use, and the deletion is retried until it succeeds, under `graceful_restart: false` too, as described for [the graceful restart sweep](#graceful-restart) (the warning `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying`)
- Automatic allocation from a locator hands out free functions in cursor order, going round the auto range in laps. Freeing a function does not move the cursor. A function freed in the current lap is skipped until the cursor has wrapped past `function_auto_end` and come back to it. A function among the latest 4096 freed from the locator is skipped in the later laps too, so one freed just before a wrap is not handed out right after it. When nothing is left to hand out up to `function_auto_end`, the cursor wraps there. If every free function is among the latest 4096 freed, an automatic allocation takes the one freed longest ago instead of failing. An allocation that names the function explicitly can take a freed function right away. Neither the cursor nor the record of freed functions is saved: after a daemon restart the cursor starts at the beginning of the range, and a function freed before the restart is not skipped. What holds across the restart is the protection of the installed SIDs described above
- At startup and on `locator create`, the allocator marks functions of existing canonical SIDs in use. Eligible pinned holds restart for the full [`sid_hold_time_sec`](configuration.md#settingssid_hold_time_sec). Zero clears them. Lost holds cannot be replayed.
- When an auto-advertise SID could not be deleted, its function is not freed and stays in use (the same as for EVPN SIDs)
- Changing the action at a prefix keeps the function in use. When nested locators build the same address, forcing removal of one locator leaves the installed SID protected in the others

Create checks the SID inventory, reserves the name and prefix, and saves `state.json`. The manager releases its lock during the save so other locators can still issue SIDs. Publication and the route rewrite for a source locator follow the save. Delete checks for users and blocks allocations from that locator while saving. A failed inventory read or a write failure before rename cancels the change. If only the directory sync fails after rename, the change remains in memory and in the file. The daemon warns that the change might be lost in a crash and rewrites the file on the next save.

- A state.json without `runtime_locators` is read as having no saved locators
- Records with fields this version does not know; records with an empty name, a prefix or behavior that cannot be interpreted, or bit lengths that do not add up; and a state.json with two records of the same name or the same prefix refuse startup. Records whose layout does not match the cplane plugins' SID reservations also refuse startup (these are values that creation through the API would refuse)
- A vinberod version that does not know this field starts without reading it and deletes it the next time it writes state.json. Keep a copy of state.json before going back to such a version, and declare the locators in the config or register them again

### Ethernet Segment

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

The state file saves `df_election` for `rfc7432` segments and `df_id` for circuits with an override.
It omits both keys for legacy segments with automatic IDs so older daemons can read the records.
Before downgrade, switch back to legacy and clear the overrides.
An attached RFC segment requires BGP, EVPN auto-advertise and an RD at startup.
An invalid restored service ID triggers a warning and a non-DF verdict.
A reusable RFC entry holds the previous N and rank until the first EVPN End-of-RIB, sweep or operator replacement.
The origins shown during this hold reflect replay so far.
Without a reusable entry, the PE stays non-DF for three seconds after sending RT4.

In legacy mode, `df_pe_src_addr` is the DF that the operator set with `es create` / `df-set` / `df-clear`. A DF written by BGP DF election is not recorded. At startup the recorded DF goes into `esi_map` and stays the DF until BGP DF election receives an RT4 of another PE for the segment; a graceful restart that keeps the previous run's DF (the last item of the list below) puts the recorded DF in force only when its hold ends and no RT4 of another PE was received since the restored segments were elected at start, unless the previous run left that DF in force. A segment with an `rd` while EVPN auto-advertise is on is the exception: BGP DF election decides its DF at start, unless its ESI fails the check below ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon)). `rd` is the RD used for RT4 auto-advertise; it is not in `esi_map`, so it is kept only here.

Ethernet Segments come back from state.json with or without `pin_maps`. With `pin_maps`, `esi_map` and `esi_peer_map` are pinned too, as state that every start builds again (`pinnedRebuiltMaps` in `pkg/bpf/bpf.go`): a start that does not keep them removes both pins before the load, so both maps start empty and the programs still attached from the previous run keep theirs as they are. The restore writes `esi_map` from state.json and removes the entries that state.json does not have, and the BGP applier fills `esi_peer_map` from the RT4s it receives. A graceful restart keeps their DF and members (the last item below).

- The restore happens right after the state is read, before the L2 headend circuits are restored, and before the VRF table reconcile, the EVPN sweep, XDP attach and BGP. Split horizon and DF decisions apply from the first frame of a circuit with an ESI, and BGP DF election sees the local attachment from the first RT4 it receives
- Ethernet Segment records have no interface, so they are restored as they are, without matching. Whether a circuit with an ESI comes back is decided by the circuit rules (ifindex, name and hardware address must match): a circuit whose interface is gone does not come back, but its Ethernet Segment does. Likewise, when an interface is deleted during operation, only the circuit disappears and the Ethernet Segment stays
- In legacy mode with BGP enabled, before peers are added, the DF of locally attached Ethernet Segments is elected again (except for what a graceful restart keeps, the last item), and if EVPN auto-advertise is enabled, RT4 is advertised for those that have an `rd` (the same as after `es create`)
- Startup does not stop when the ESI of an Ethernet Segment or an L2 headend circuit in state.json does not meet the accepted form (the per-type layout of ESIs in [srv6_bgp.md](srv6_bgp.md)). Both are restored to the data plane, but a warning shows the ESI. Such an Ethernet Segment gets no DF election and no RT4 advertisement at startup (DF election on receiving another PE's RT4 runs as usual, because GoBGP's receiving side lets ESIs of type 6 and above through). Delete it with `vinbero es delete` (`hl2 delete` for circuits) and create it again with a correct ESI
- In legacy mode under `graceful_restart` with `pin_maps` and BGP, when the programs left attached by the previous run use these same two maps (each load pins them in its directory under `links/progs/` too, see [Attaching the XDP program](#attaching-the-xdp-program)), they are kept: a locally attached segment whose entry matches its record except for the DF keeps the DF in `esi_map`, and `esi_peer_map` keeps the members the previous run wrote. BGP DF election holds such a segment until the first End-of-RIB for EVPN from any peer, or until the restart sweep (`restart_time_sec`) when none comes, because the RT4s it would elect from are not all back before then. While it is held, the election counts the members that the previous run left, and the DF it left unless that is the DF the operator recorded, as candidates beside this PE and the RT4s received, and those members stay in `esi_peer_map`. So an RT4 still on its way does not make this PE the DF in place of a lower PE, and split horizon keeps the members it had; members of the RT4s received are added. A candidate whose RT4 this run receives and then sees withdrawn drops out of both. Where the DF the previous run left is the one the operator recorded, the operator's rule keeps it as at any start (until an RT4 of another PE arrives); any other recorded DF does not apply while the segment is held. When the hold ends, the members that no RT4 brought back are removed and the DF is elected from the RT4s received; the sweep log counts the segments still held at the sweep as `evpn_segments_held`. `es create`, `es delete`, `es df-set` or `es df-clear` of a segment ends its hold at once. When `esi_peer_map` cannot be listed at startup, nothing is held: the DF is elected as at any start, and the map is listed again when the hold would have ended. A candidate that left the segment while this PE was down sends no RT4 and still counts; when it is the lowest, the segment has no PE forwarding BUM to it until the hold ends. The End-of-RIB of a peer that does not carry every RT4 also ends the hold, such as a peer when each PE sends its RT4 itself (no route reflector), or a peer with no EVPN routes; if it comes before the RT4 of the PE that is the DF, this PE may forward BUM beside that PE until its RT4 arrives, as at any start. Waiting for the End-of-RIB of every peer instead would leave a segment whose DF went away with no DF for up to `restart_time_sec`. In any other start (without graceful restart, with BGP off, or when the previous loads did not pin these maps, as after a downgrade), the DF in state.json is restored and the members are learned again. Because the kept maps are the ones the previous run's programs forward with, a start that keeps them and then fails leaves those programs forwarding with `esi_map` as the restore wrote it (the segments of state.json, with the DFs kept or recorded) and with the members the BGP applier had written to `esi_peer_map` by then; the next start restores both again

RPCs return success only when both `esi_map` and state.json were written.

- Create (including overwrite): writes the map, then saves. If the save fails, the map is put back to its state before the create and a per-ESI error is returned. DF re-election and the RT4 advertisement happen after the save succeeds
- Delete: deletes from the map, then saves. If the save fails, the entry is written back and an error is returned. The RT4 withdrawal happens after the save succeeds
- After a create or delete that failed (the map write, or the save and the write-back), the BGP applier reads the segment from the map again, because an RT4 received in between may have seen the entry before it was put back. It elects no DF then, so that a failed RPC does not change the DF, unless DF election ran for the segment while the save was in flight: the write-back undid what it wrote, so the applier elects again
- `df-set` / `df-clear`: rewrite the DF in the map, then save. If the save fails, the previous DF is put back and `internal` is returned. When DF election ran for the segment in between, the applier elects again, as after a failed create, and also after a `df-set` or `df-clear` that succeeded
- BGP routes are applied while the state file is written: DF election waits for the map writes of these RPCs, not for their saves. The RPCs write `esi_map` and the state file one at a time, each from the records the one before saved

If the daemon is killed between the map write and the save, the next startup begins with the contents of state.json, whether or not the map is pinned: the restore writes every record and removes the entries that no record has. A create that did not return success does not come back, and a delete that did not return success is undone. Under graceful restart the DF is kept, so the DF of a `df-set` that did not return success can stay until the hold on it ends.

- A state.json without `runtime_ethernet_segments` is read as having no saved Ethernet Segments
- Records with fields this version does not know; records whose ESI (including all zeros), address or `redundancy_mode` cannot be interpreted; and a state.json with two records for the same ESI refuse startup
- A vinberod version that does not know this field starts without reading it and deletes it the next time it writes state.json. Keep a copy of state.json before going back to such a version, and create the Ethernet Segments again

### VRF ingress policy

The ingress policy set with `vinbero vrf policy` (`VrfSetPolicy`) (default-deny and the deny action) is saved in `runtime_vrf_policy`. There is one policy for the whole daemon.

```json
"runtime_vrf_policy": {"default_deny": true, "deny_action": "drop"}
```

- If the config file has the key `vrfs.default_deny` or `vrfs.deny_action`, the policy belongs to the config even if the value equals the default. Changes made with `vrf policy` are then applied to memory and the data plane but not saved, and revert to the config value at the next startup. A saved policy, if any, is discarded and removed from state.json with a one-line warning
- If the config does not set the policy, the saved policy is restored at startup after the config's VRFs are read and before `ingress_vrf_map` and the policy are written (before XDP attach). The restored policy applies from the first packet after attach

The RPC returns success only when both the data plane and state.json were written. If the save fails, memory and the data plane go back to the previous policy and `internal` is returned.

- A state.json without `runtime_vrf_policy` is read as having no saved policy (the config value is used)
- Records with fields this version does not know, and records with a `deny_action` other than `drop` / `pass`, refuse startup
- A vinberod version that does not know this field starts without reading it and deletes it the next time it writes state.json

For saves of Ethernet Segments and the policy too, as with bindings, if only the directory fsync fails after the rename of state.json, the file may hold the new contents even though an error was returned. The next write of state.json brings it in line with memory.

### Auto-advertise service SIDs

**Upgrading a REPLACE-CSID locator.** The record still stores the SID address. On both ordinary and graceful restart the exporter takes back a matching pinned /128, installs the prefix through the function, then removes the /128 without leaving a hold marker. A marker would mask the new prefix for argument zero. If both entries survive an interruption, the next start finishes the move. If the prefix cannot be installed for a saved SID, the exporter logs a warning and keeps the /128 and zero argument length for that SID. Resolve the conflict or free map space and restart to retry.

**Downgrading.** Withdraw the affected routes and let peers discard stale advertisements before stopping the new daemon. Check that the service prefixes have been removed. An older binary recognizes only /128 entries and will leave wider pinned entries behind. While a peer retains a route with the new argument length during graceful restart, it can send a nonzero index that the old /128 misses.
Before downgrading to a version without uB6 support, also delete all `END_B6_ENCAPS_NEXT` and `END_B6_ENCAPS_REPLACE` SIDs because the older program treats their pinned entries as classic End.B6.Encaps.

The L3 End.DT4 / End.DT6 / End.DT46 and EVPN End.DT2 / End.DT2M SIDs that the auto-advertise exporter creates are saved in `service_sids` in SID order, together with the name of the VRF they serve (for EVPN, the `bd_id` and the VRF name). A record is added when a SID is created, and removed on an explicit disable such as a VRF unbind or a bridge detach. A normal daemon shutdown (`SIGTERM` and so on) keeps the records, so the next startup assigns the same SID values to the same VRF / bridge domain again (with or without `pin_maps` or `graceful_restart`).

```json
"service_sids": [
  {"sid": "fd00:1:1:10::", "vrf": "vrf-a", "behavior": "End.DT4"},
  {"sid": "fd00:1:1:11::", "vrf": "vrf-a", "behavior": "End.DT6"},
  {"sid": "fd00:1:1:12::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2"},
  {"sid": "fd00:1:1:13::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2M"}
]
```

At startup:

- Normal restart (`graceful_restart: false`): the saved SIDs of the VRF bindings and bridge domains active at startup are reserved on the locator before any other allocation (new VRFs, plugin restore), and the exporter recreates the entries with those SIDs. If the binding's `default_locator` changed, or another fixed SID / plugin has taken the function, a new SID is allocated and the record is updated. Old records of VRFs / bridge domains that are no longer active after startup are cleaned up automatically
- `graceful_restart: true`: in a startup where pinned entries remain, End.DT4 / End.DT6 / End.DT46 are taken over as they are (when bpffs is empty, as after a host reboot, they are recreated with the saved SIDs as in a normal restart). They are taken over only when the VRF name and behavior in the record match and the ifindex of that VRF's device matches the entry's ifindex. EVPN End.DT2 / End.DT2M are taken over as they are when their bridge domain is enabled again. An entry is taken over only when its behavior and locator match, the record saved in `service_sids` names the same behavior and `bd_id` for it, and its `bd_id` and bridge ifindex are those of the bridge domain. A bridge domain that finds no such entry gets its SID as in a start without pinned entries, the saved SID first. For End.DT4 / End.DT6 and End.DT2 / End.DT2M alike, when a locator is deleted with force before the sweep and created again under the same name with another prefix or layout, an earlier SID that the new locator does not have as its own is not taken over: a new SID is allocated from the new locator, and the sweep removes the earlier SID. A locator created again with the same prefix and layout takes in the functions of the remaining entries, so its SIDs are taken over Device checks require a reservable SID and a matching record. Unchecked entries can keep forwarding until the sweep.
- An End.DT2 / End.DT2M entry of the previous run is targeted for immediate deletion at startup (a start with `graceful_restart: true` and pinned entries) when no bridge domain has its `bd_id` together with its bridge ifindex any more, for example because the bridge was created again. This happens before the bridge domains of this start are enabled. The device with that ifindex is gone or belongs to another bridge domain, so after deletion packets that the peers' stale routes send to that SID are dropped instead of being decapsulated there. A warning is logged for each such SID: `graceful restart: the bridge domain an L2 service SID of the earlier run was minted for no longer has the bridge device it decaps into; removing the SID now`. An entry whose locator is no longer registered, or that has no saved record with the same behavior and `bd_id`, is not checked this way and remains until the sweep. So do the other End.DT2 / End.DT2M entries that nothing took over, such as those of a bridge domain that no longer exports EVPN
- At startup, if the record's VRF does not exist or that VRF's device now has an ifindex different from the entry's (a start with `graceful_restart: true` and pinned entries), the SID is deleted right away, because the device with that ifindex belongs to another VRF or to none. After deletion, packets that the peers' stale routes send to that SID are dropped instead of being decapsulated into another VRF. The log gets one line per SID: `graceful restart: the VRF a service SID of the earlier run was minted for no longer has the device it decaps into; removing the SID now`. A SID that could not be deleted remains until the sweep, but no VRF takes it over
- When vinberod starts from a state.json without `service_sids`, or the daemon stopped before it could write the record, the SID has no record. With `graceful_restart: true`, no VRF takes over a SID without a record; a new SID is created and advertised, and the previous SID is removed by the sweep. The log gets one line per SID: `graceful restart: no record names the VRF of a service SID of the earlier run`
- Even if writing the record fails, SID creation and deletion go ahead. A warning is printed, and the record change stays in memory and is written the next time state.json is written
- Records with fields this version does not know refuse startup. Records whose SID, VRF / `bd_id` or behavior cannot be interpreted are skipped with a warning
- An old vinberod version that does not know `service_sids` at all starts without reading this field and deletes it the next time it writes state.json. When downgrading to a version that reads `service_sids` but does not know `bd_id`, a state.json that contains EVPN records (those with `bd_id`) is refused at startup because of the unknown field, so before the downgrade, remove the EVPN records from `service_sids` or keep a copy of state.json

With `graceful_restart: true`, while pinned entries and links remain and the daemon is stopped, the previous program keeps forwarding with the previous entries. If another VRF is created with the same ifindex in the meantime, packets to that SID are decapsulated into that VRF until vinberod starts and deletes the SID.

### Operator BGP advertisements, MUP, and local SR Policies

The following BGP control state registered through the API is saved in `state.json`, with or without `pin_maps`.

- `runtime_sr_policies`: local SR Policies registered with `SrPolicyCreate` / `SrPolicyUpdate` (including whether `advertise: true` is set, and its route targets). Removed by `SrPolicyDelete`
- `runtime_mup_routes`: local MUP routes registered with `MupCreate` / `MupUpdate` (ISD / DSD / T1ST / T2ST). Removed by `MupDelete`
- `runtime_bgp_routes`: routes advertised manually through `BgpRouteService` (`bgp advertise-vpn` / `advertise-unicast` / `advertise-sr-policy` / `advertise-evpn-*` / `advertise-mup`). Removed by the matching `bgp withdraw*`

Behavior:

- The restore at startup happens only when vinberod starts with `--bgp-enabled`. It runs after the GoBGP speaker has started and locators / VRF bindings / cplane plugins have been restored, and before connecting to BGP neighbors (`addBGPPeersThenListen`). This puts every route into the RIB before the first Update / End-of-RIB right after the peers connect, and `sr-policy list`, `mup list` and the `withdraw` / `delete` RPCs keep working after a restart
- When vinberod starts without `--bgp-enabled`, these fields are not touched, and the records in `state.json` are kept as they are
- An RPC saves `state.json` once, after all its entries. A create or update RPC applies each entry to the applier, GoBGP and memory, then saves. If that save fails, the changes of every entry of the RPC are rolled back in memory, the applier and GoBGP, newest first, and each entry that changed something returns the error. A delete or withdraw RPC removes the records from memory, saves, and only then withdraws the routes. If that save fails, it withdraws nothing, and each entry that was to withdraw a route or remove a record returns the error. An entry whose withdraw fails after the save puts its record back, and the RPC saves again. An entry of a delete or withdraw RPC that names the key of an earlier entry of the same RPC does nothing and returns that entry's result; `SrPolicyDelete` returns the error that there is no such policy when the earlier entry deleted it
- If the client cancels the request or its deadline passes, the entries not applied yet are not applied and return an error that says so; the entries applied before are saved. If vinberod stops in the middle of an RPC, that RPC's changes may be lost, but nothing saved before it. While an RPC runs, the other RPCs of `MupService`, `SrPolicyService` and `BgpRouteService` that change routes wait for it to end. The list RPCs do not wait: they show the entries applied so far, also those that a failed save then takes back
- If these fields contain keys this version does not know, startup is refused, as with the other runtime records
- An earlier version saved a T1ST per TEID, so `runtime_mup_routes` or `runtime_bgp_routes` can hold several records of one {RD, prefix}. The restore at startup brings back only the last of them in the file that it can restore (the records are sorted by RD, prefix, gNB endpoint and TEID), logs the records before it with the TEID it kept as a warning and removes them from `state.json`. Records it cannot restore are not removed. A restart of the earlier version also left this record advertised; it is not necessarily the TEID advertised last. When both `mup create` and `bgp advertise-mup` hold a route of one key, the one a restart of the earlier version left advertised is kept: the `bgp advertise-mup` route when it could be restored, else the `mup create` route. The other is logged as a warning and removed (kept in both, each delete RPC would refuse it as the other's route)
- An earlier version also kept two T2STs whose TEIDs differ only past `teid_len` as two records. They are one route now (the bits past `teid_len` are cleared), and the restore at startup treats them as it treats the T1ST records above: it brings back the last of them in the file that it can restore and logs and removes the one before it
- A MUP route record says whether its route targets were given with the request (`route_targets_from: request`, saved in `route_targets`) or come from the VRF binding (`route_targets_from: binding`, with `route_targets` empty). A route that takes them from the binding gets them from the binding as it is at startup. Records of an earlier version do not say, and saved the binding's route targets in `route_targets` too. The restore at startup takes `route_targets` that equal the binding's export RTs at that moment as the binding's and others as given, and writes `state.json` again in this form. A route whose given route targets happened to equal the binding's follows the binding from then on; to pin them, send the route again with its route targets through `mup update` (or `bgp advertise-mup`). Every MUP route record this version writes has `route_targets_from`, a key the earlier version does not know, so the earlier version does not start with a `state.json` this version wrote
- A `mup create` route given without `next_hop` is advertised with `bgp.global.next_hop`, and its record saves no next hop, so a restart with another `bgp.global.next_hop` advertises it with the new one (`mup list` shows the next hop it is advertised with). Sending the `mup list` output back through `mup update` as it is pins the listed next hop. A record of an earlier version saved that next hop and keeps it; send the route again without `next_hop` through `mup update` to have it follow `bgp.global.next_hop`
- An ISD takes its SID Structure, and a DSD its End.DT* behavior, from the SID function that covers its SID ([Wire format of advertisements](srv6_bgp.md#wire-format-of-advertisements)). With `pin_maps.enabled: false` a SID function made with `sid create` is gone after a restart, so the restored route goes out with the locator-derived structure (or its address family's End.DT4 / End.DT6) until the SID function is created again, which advertises the route again with what the function gives

### Runtime BGP peers, policies and IRBs

The BGP peer and policy state and the IRBs registered through the API are saved in `state.json` as well, with or without `pin_maps`.

- `runtime_bgp_peers`, `runtime_bgp_peer_groups`, `runtime_bgp_dynamic_neighbors`: the peers, peer groups and dynamic neighbor ranges added with `PeerAdd` / `PeerUpdate`, `PeerGroupPut` and `DynamicNeighborAdd`, with the admin state that `PeerEnable` / `PeerDisable` set. Removed by `PeerDelete`, `PeerGroupDelete` and `DynamicNeighborDelete`. Authentication is saved as a reference (`file:` / `env:`), never as the secret
- `runtime_tcp_ao_keychains`: the TCP-AO keychains put with `TcpAoKeychainPut`, with references to their master keys. Removed by `TcpAoKeychainDelete`
- `runtime_bgp_defined_sets`, `runtime_bgp_policies`, `runtime_bgp_policy_assignments`: the defined sets, route policies and policy assignments put through `BgpPolicyService`
- `irbs`: the IRB of a bridge domain attached with `VrfIrbAttach` (the L3 VRF, the anycast gateway MAC and addresses, the mode and ARP / ND suppression). Removed by `VrfIrbDetach`

Behavior:

- The BGP records are restored only when vinberod starts with `--bgp-enabled`, after the GoBGP speaker has started and before it listens: defined sets, policies and policy assignments first, then keychains, peer groups, peers and dynamic neighbor ranges. Without `--bgp-enabled`, these fields are kept as they are. The IRBs are restored at every start, after the bridges and VRFs they use
- A BGP peer, peer group, dynamic neighbor range, keychain, defined set, policy or policy assignment that the config file now declares under the same name, address or prefix is taken from the config, and its saved record is removed with a warning
- Startup is refused when a record cannot be used: a key this version does not know, a value that cannot be parsed, an authentication reference that does not resolve in a record this startup installs, or an IRB that cannot be configured. The error names the record; fix or remove it in `state.json` and start again. The API refuses the changes that would save a peer whose keychain lacks its `send_id`: `TcpAoKeychainPut` refuses keys that drop a `send_id` a peer or peer group uses, including a pending peer, and `TcpAoKeychainDelete` refuses a keychain in use
- A saved peer, peer group or dynamic neighbor range that names something this startup does not have is left out instead, with one warning for each: a peer group, a TCP-AO keychain or the `send_id` it uses, a family (an opaque family no longer in `bgp.global.opaque_families`), a policy that a peer group names, or a peer group whose authentication or import protection no longer fits the peer or range. A peer or range whose peer group is left out is left out too. Such a record was valid when it was saved. It stays in `state.json` and is added at the first startup that has what it names; until then the `list` commands of `vinbero bgp peer`, `bgp peer-group` and `bgp dynamic-neighbor` show it with `pending` and the reason, and it can be deleted. GoBGP holds a pending peer's address with an administratively down neighbor, which no dynamic neighbor range takes over; deleting the pending peer deletes the neighbor. A dynamic neighbor range of the config file or the API that covers a pending range waits too, with the reason in its `list` row and in a warning, so that it does not take the pending range's addresses into its own peer group. So does a range that covers the address of a pending peer or of a pending assignment (below) when the neighbor that holds the address could not be added. The range joins GoBGP at the first startup when none of those conditions apply.
  You cannot add a range that covers a pending or waiting range or an address whose hold failed.
  While a configured range waits, the API refuses both `PeerGroupPut` and `PeerGroupDelete` for its group.
  GoBGP cannot check a change against a range it has yet to install, and an incompatible group would prevent the next startup.
  Restore the missing dependencies or delete the pending record, then restart vinberod before changing the group.
  A pending peer cannot be updated, enabled, disabled or reset, and no peer or range can join a pending peer group. `PeerGroupPut` of a pending group replaces and installs it; its pending peers and ranges wait for the next startup. A peer or range of the config file whose peer group is a pending saved group still refuses startup, and so does a peer group of the config file that names a pending saved policy; the error names the missing peer group or policy
- A saved policy that names a defined set or a family this startup does not have, and a saved policy assignment that names a policy that is missing or pending, are not installed either, with one warning for each. They stay in `state.json` and are installed at the first startup that has what they name; until then `vinbero bgp policy list` and `bgp policy assign list` show them with `pending` and the reason, and they can be deleted. `BgpPolicyPut` and `BgpPolicyAssignmentSet` replace a pending record and install it, and an assignment cannot name a pending policy. A pending assignment lets nothing through, even if the saved default is accept. Its warning names the direction, the target and the missing policies, and the saved assignment stays as it is:
  - A pending assignment of a peer address holds the address closed as a pending peer's address is held. The peer at the address is added administratively down; an address without a peer gets an administratively down neighbor of its own, of the local ASN, which no dynamic neighbor range takes over. `vinbero bgp peer list` shows the assignment as the pending reason of the address, on the row of a pending peer too, which shows the peer administratively down. The peer there cannot be updated, enabled, disabled, reset or deleted, and no peer can be added at the address. No other peer is affected
  - A pending assignment of a link-local address, or a global one, rejects every route in its direction for the peers it applies to instead. The address of an unnumbered peer is known only after startup, and the global assignment applies where the peer or its group has no assignment in that direction
  - To recover without deleting anything, restore the missing policy or peer group in the config file or through the API (`vinbero bgp policy put` or `vinbero bgp peer-group put`), then restart vinberod.
    The address stays held until startup installs the records, so no session can connect in the meantime.
  - To replace a pending peer by deleting it, **first stop the remote or remove every dynamic neighbor range that covers the address**.
    A covering range can admit a retrying remote between deletion and replacement.
    Use `vinbero bgp dynamic-neighbor delete` for API ranges. For configured ranges, edit the config file and restart.
    1. Set or delete each pending assignment at the address (`vinbero bgp policy assign set` or `delete`).
       Each change is saved before its hold ends. The list shows which direction still holds the address. Once neither direction is pending, the assignment no longer holds the address.
       If vinberod saves the change but cannot delete the neighbor holding the address, the RPC reports that the address stays closed until restart.
       If the RPC cannot confirm that an existing peer was enabled, check its state. If it is still administratively down, enable it or restart vinberod.
    2. A pending peer still holds its own address. Delete the peer and add it again if needed before resuming the remote or restoring the ranges.
  - Restoring a missing policy alone leaves the assignment pending until the next startup.
- A failed RPC on a runtime peer also puts GoBGP back to what the record says, when GoBGP took the change and a later step failed (the policy overrides or the 2 s wait for the admin state). A failed `PeerAdd` removes the peer from GoBGP again, a failed `PeerUpdate` puts the previous config back, and a failed `PeerEnable` / `PeerDisable` puts the previous admin state back. If putting it back fails too, an error is logged; a peer that left GoBGP during a failed `PeerUpdate` and cannot be added back loses its record. `PeerEnable` / `PeerDisable` on a peer declared in the config save nothing, and a failure leaves its admin state as GoBGP has it. `PeerAdd` finishes even when the client gives up while it runs
- A policy assignment change whose soft reset fails afterwards (for example because a dynamic neighbor's session ended in between) is in effect, so it is saved and the RPC returns the reset error. Run the reset again with `vinbero bgp peer reset --neighbor <peer> --direction soft-in` (or `soft-out`), for each peer when the assignment is global
- `PeerUpdate` with `do_soft_reset_in` (`vinbero bgp peer update --do-soft-reset-in`) also does the inbound soft reset when the update needs one (GoBGP says so when the peer's policy differs from the one GoBGP stored at the peer's last add or update, which also happens after a policy assignment change since then or a change of the export policy alone; the extra reset does no harm), and then answers `needs_soft_reset_in: false`. Without it, no reset is done and `needs_soft_reset_in` says whether one is needed. When only that reset fails, the update is in effect, so it is saved, not undone, and the RPC returns the reset error. Run the reset again with `vinbero bgp peer reset --neighbor <peer> --direction soft-in`. No update resets the outbound side: when the update changes the export policy of the peer (a different peer group, for example), the routes already advertised to it are evaluated again only after `vinbero bgp peer reset --neighbor <peer> --direction soft-out`, whatever `needs_soft_reset_in` says
- A vinberod version older than these fields (v0.1.1 and earlier) does not read them and drops them the next time it writes `state.json`. Keep a copy of `state.json` before such a downgrade
- The previous version of vinberod refuses to start if a record in `runtime_bgp_peers` contains `passive_set`, `ebgp_multihop_set` or `add_paths_receive_set`.
  Before downgrading, stop vinberod, back up `state.json` and remove those keys from the records.
  Check each affected peer because the previous version inherits the group's settings for `passive: false` and `ebgp_multihop: 0` and inherits ADD-PATH receive only if the peer omits `families`.

### Several vinberod instances on one host

When running several vinberod instances on one host, give each its own `settings.state_path`. Give each its own `settings.pin_maps.path` too: even with `pin_maps` disabled, startup removes the links left under `links/` in this path (when `graceful_restart` is disabled) and the control maps pinned there ([`pin_maps.enabled: false`](#pin_mapsenabled-false-default)). If they share the same file, one daemon matches another daemon's circuits against its own interfaces and deletes them, and restores the other daemon's locators, Ethernet Segments and policy as its own (the examples use a separate file per daemon). Keep the plugin records separate as well. XDP / TC plugin records are kept in `xdp-plugins/` in the same directory as the state file, so for daemons that register plugins, put each `settings.state_path` in its own directory. Control-plane plugin records are separated with `settings.cplane_plugins.path`. No lock is taken on these two directories.

The control-plane plugin store saves `observe` and `advertise_prefixes` in the registration scope.
Host observations and `advertise_prefixes` use manifest version 7. The `publish` capability or any `plugin:` observation requires version 9, including in a mixed registration.
Older daemons that cannot read the saved version leave the registration unrestored and preserve the grants on disk.
On restart, vinberod checks the grants against the current quota, locators and other owners.
A conflict leaves the plugin unrestored and visible in `vinbero plugin cplane stats`.
With or without graceful restart, each new instance receives fresh observations from the host.
The store holds no link, kernel route or BGP session snapshot.

At the very start, vinberod takes an exclusive lock (`flock`) on the state file (through the adjacent `<state_path>.lock`) and on the pin directory, and holds them until the process exits. The state file is locked as the entry in the directory reached by following directory symbolic links, and the pin directory by its path with `..` and the like cleaned up, so the same file or directory specified in different ways gets the same lock. If the state file itself is a symbolic link, the first save replaces the link with a regular file, so the lock is on that entry rather than on the link's target. If another vinberod is using either one, startup stops without reading or writing anything. The reason is that a second instance started while sharing them would remove the running daemon's pinned links and delete the BGP entries from the pinned maps before failing at attach, and the running daemon would not rewrite the deleted entries.

```text
another vinberod is running with the state file /var/lib/vinbero/state.json: give each vinberod on a host its own settings.state_path
```

The pin directory is created and then locked, with or without `pin_maps`, because even with `pin_maps` disabled, every startup removes from it the links and the control map pins that the previous run left. When `pin_maps` is disabled and the directory cannot be created (no bpffs), only the state file is locked.

Startup also continues when the state file's directory is not writable (read-only, no space, no permission). If the lock file already exists, it is locked, and if it cannot be locked, startup stops. If there is no lock file, a warning is printed and only the pin directory is locked. In that case the state file stays unlocked until vinberod is restarted, even if the directory becomes writable later.

Do not run another vinberod with BGP enabled in the netns of a vinberod that receives BGP `ipv6_unicast`. Routes written to the kernel cannot be told apart by vinberod instance, so starting or stopping one would delete the other's routes ([IPv6 unicast routes](srv6_bgp.md#ipv6-unicast-routes)).

## BPF maps: in-memory vs pinned

The SRv6 control state (`sid_function_map`, `sid_aux_map`, `headend_*_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `dx2v_map`, `sr_policy_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_group_owner_map`) lives in eBPF maps that the daemon owns. `settings.pin_maps.enabled` switches the behavior.

### `pin_maps.enabled: false` (default)

- When the daemon exits, the maps and their data are gone
- The next startup begins with empty maps
- No existing entries are carried over at all
- Assumes the client side (the API caller) holds the remaining state
- SID holds (`settings.sid_hold_time_sec`) end when the daemon exits, and the next startup finds none. vinberod logs a warning at startup when a hold time is set ([configuration.md](configuration.md#settingssid_hold_time_sec))
- Control maps that an earlier run with `pin_maps.enabled: true` left pinned under `pin_maps.path` (`pinnedControlMaps`, `pinnedRebuiltMaps` and `sid_function_ident_map`) are removed and logged once the start is complete, when the RPC server listens. Nothing this run changes reaches those pins, so a later start with `pin_maps.enabled: true` would otherwise take back the state from before this run, including entries deleted during it. A later start with `pin_maps.enabled: true` begins with empty maps. A start that fails before it is complete leaves the pins, so going back to `pin_maps.enabled: true` after it keeps the pinned state (the earlier run's links are detached all the same, as below). The `links/` directory is left to its own handling: its links are detached at the very start ([Graceful restart](#graceful-restart)), and a program whose link could not be detached keeps the maps it was loaded with. A pin that cannot be removed does not stop the daemon; the warning names the path, and the pin must be removed by hand before `pin_maps` is turned on again

For deployments with many SIDs, the "external SoT" model fits: keep the master copy in an external DB / etcd / Kubernetes CRDs or the like, and reapply it all at once when the daemon starts.

### `pin_maps.enabled: true`

cilium/ebpf's `PinByName` pins the target control maps (`pinnedControlMaps` in `pkg/bpf/bpf.go`) at `<path>/<map_name>` (`path` defaults to `/sys/fs/bpf/vinbero` and is used as written). An absolute path gives pins such as `/sys/fs/bpf/vinbero/sid_function_map`; a relative path is taken from vinberod's working directory. If that place is not on bpffs, the pin fails and the load returns an error.

`esi_map` and `esi_peer_map` (`pinnedRebuiltMaps`) are pinned the same way. What they hold is built again at every start but a graceful restart ([Ethernet Segment](#ethernet-segment)), so a pin of either that does not meet the [compatibility conditions](#pin-compatibility-conditions) is removed at startup with a warning and the map is created anew, instead of refusing the start.

Behavior:
- On daemon startup, if a map is not in the pin dir, it is created and pinned; if it is there, the [compatibility conditions](#pin-compatibility-conditions) are checked and the existing map is reused
- On daemon exit, the user-side FDs are closed, but the pin in bpffs holds a reference, so the kernel map survives
- On daemon restart with the same pin dir, every entry written last time is visible

```yaml
settings:
  pin_maps:
    enabled: true
    path: /sys/fs/bpf/vinbero
```

Prerequisite: `/sys/fs/bpf` is mounted as bpffs (`mount -t bpf bpf /sys/fs/bpf/`). When running inside a netns, it must be mounted the same way in that netns's mount namespace.

### Maps that are not pinned

The following are not persisted:
- `stats_map`, `slot_stats_*` (5 maps): counters are naturally reset on restart
- `scratch_map`, `tailcall_ctx_map`: per-CPU ephemeral scratch space
- `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `service_return_progs` (PROG_ARRAY): the program FDs differ every time, so they are not pinned in a form that the next process takes over. With `graceful_restart`, all 5 are pinned under per-load names for the programs that stay attached ([Attaching the XDP program](#attaching-the-xdp-program))
- `ecmp_live_map`: the prober's liveness decisions are deliberately not pinned. So that stale decisions from before the restart cannot blackhole a path, a miss means every path is live until the prober registers again
- `local_prefix_v4_map`, `local_prefix_v6_map`: the connected prefixes and own addresses of the VRFs are read from the kernel's tables again at every start, before the programs are attached or take over the devices ([vrf.md](vrf.md#connected-prefixes-and-own-addresses))

### In-memory numbering and pinned references

Only the maps are pinned; the control plane's numbering state is lost on restart. The applier numbers the policy_ids of `sr_policy_map` in memory, but the `headend_*_map` entries that refer to those ids survive through pinning. Naively numbering from 0 again would give an id that a surviving entry points to to a new policy, and that prefix would be steered into an unrelated policy's transport SID list. The misforwarding would last until BGP re-advertises and overwrites the entry.

So at startup the applier calls `HighestSRPolicyIDInUse` to find the largest policy_id that the pinned state still refers to, and resumes numbering above it. There are two sources of references. The keys of `sr_policy_map` show installed policies, and the policy_ids held by `headend_v4/v6_map` entries and `ecmp_path_map` paths show actual references. Preventing misforwarding depends on the latter: even if a policy was withdrawn and has no entry in `sr_policy_map`, reusing its id is dangerous while the headend side still points to it. A path of an ECMP group carries its own policy_id, and the group's headend entry copies only the first path's, so a later path can be the only reference to its id.

Without `graceful_restart`, surviving ids are single-use: when the corresponding policy is advertised again, it gets a new id. Under `graceful_restart`, the {color, endpoint} to policy_id mapping is saved in `state.json`, and a policy received again takes its saved id back. Ids are uint32, so running out is not a practical concern.

In a start with `--bgp-enabled` and without `graceful_restart`, the earlier run's `sr_policy_map` entries are deleted when the BGP applier is built: after startup has deleted the earlier run's triggers and ECMP groups, and before any route arrives. An entry that a trigger in `headend_v4/v6_map` or a path in `ecmp_path_map` still refers to is in use and is kept. An entry whose deletion fails is retried by the mechanism in [Retrying failed writes](srv6_bgp.md#retrying-failed-writes), and so is the whole deletion when the maps cannot be read at startup. An earlier run's ECMP group that startup could not delete is deleted by the same retry, its id is given to no new group, and once the last such group is gone the entries that only its paths referred to are deleted too. Without this, every restart would leave one entry per policy behind, and `sr_policy_map` (`sr_policy.capacity`) would fill up after a few restarts. Under `graceful_restart`, the entries are kept until the sweep ([Graceful restart](#graceful-restart)). With BGP disabled they stay until the next start with `--bgp-enabled`; startup deletes the BGP triggers, so nothing refers to them meanwhile.

### Pin compatibility conditions

When a map with the same name exists in the pin dir at startup, before using it Vinbero checks that it matches the map that this build declares on these 5 points:

- the map type
- the key size
- the value size
- `max_entries`
- flags

A mismatch left after migration prevents startup. Vinberod does not convert entries to another layout. Before loading, it can grow a smaller `sid_function_owner_map` if only its capacity differs and the other control pins are compatible or can be migrated. Shrinking it fails. For a flag difference limited to adding `BPF_F_RDONLY_PROG`, see [Moving to `BPF_F_RDONLY_PROG`](#moving-to-bpf_f_rdonly_prog). Incompatible `esi_map` and `esi_peer_map` pins can be replaced because startup rebuilds these maps. The error shows the names of the mismatched maps, the pin dir, and the difference that cilium/ebpf reports (for example `KeySize: 8 changed to 12`).

```
pinned maps in /sys/fs/bpf/vinbero do not match this build (headend_v4_map, headend_v4_owner_map): rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): ...
```

The key size is one of the compatibility conditions. For example, the key of `headend_v4_map` / `headend_v6_map` and of their owner maps is `{prefixlen, vrf_id, prefix}`: 12 bytes for IPv4 and 24 bytes for IPv6 (for the layout, see [plugin-sdk.md](plugin-sdk.md#headend-map-keys)). Pins created by a build with a different key layout are refused for a key size mismatch, both the main maps and the owner maps. Deleting only the main maps does not fix startup.

Typical causes of a mismatch:

- `settings.entries.*.capacity` was changed (`max_entries` changes)
- Vinbero was replaced by a version with a different struct layout for a map's key or value. Versions in which the plugin SDK's `VINBERO_SDK_VERSION` is bumped as BREAKING are such versions
- A map name changed (the old pin is left unused)

Before downgrading to a version without support for headend `paths`, **unregister every plugin that declares them** if you plan to reuse pinned maps. Run `vinbero plugin cplane unregister --name <name>` for each plugin and check that it succeeds before stopping vinberod. The older data plane treats standby paths like any other path and can send traffic to them while primary paths are healthy.

### Rebuilding pinned maps

If the capacity change was accidental, restore the old value first. A rebuild **interrupts forwarding** and discards all pinned control state, including SIDs, headends, owners, SR Policies and ECMP groups. Schedule an outage, drain traffic and prepare the entries and plugin declarations to reapply.

1. In the configuration used by this instance, record the original settings and edit both `settings.graceful_restart.enabled` and `settings.graceful_restart.long_lived.enabled` to `false`. Leaving long-lived graceful restart on fails validation before link cleanup. Keep `settings.pin_maps.path` at the path the previous run used.
2. Prevent automatic restarts and stop this instance if it is still running. A second instance cannot acquire the lock to clean up the links. Record the old link IDs with `bpftool link show pinned <path>` for each XDP and TCX pin under `<settings.pin_maps.path>/links/`. Start `vinberod` once with the edited file. Startup attempts to detach the previous XDP and TCX links before checking the pins. This ends forwarding through the old programs. The mismatch may still prevent startup.
3. Verify that the old `xdp_*` and `tcx_*` pins are gone from `<settings.pin_maps.path>/links/` and that `bpftool link show` no longer lists the old links. Check the log for errors detaching links or releasing previous generations. If either check fails or cleanup logged an error, **leave the directory intact** and correct the problem. A failed start alone proves nothing about cleanup.
4. Stop the temporary `vinberod` instance and keep automatic restarts disabled. Even with graceful restart off, this start can pin a BUM map. Check the shutdown log for release errors and verify that no `links/progs/<id>/bum_flood_map` pin remains. If cleanup failed or a pin remains, stop here and leave the directory intact so the next start can retry cleanup.
5. Verify that `settings.pin_maps.path` names a directory dedicated to this instance. Remove only that directory.
6. Restore both restart settings and the original automatic restart policy, start `vinberod` with the intended configuration and reapply the entries added through RPC or `vinbero` and the plugin declarations. BGP entries return as the sessions come up and routes arrive.

### BD peer indexes

Each range of `bd_peer_map` indexes has a fixed role (0–31 are flood slots, 32–63 are Ethernet Segment peers, and 64–127 are unicast-only peers such as RT2; see [bum_mode.md](bum_mode.md#flood-slots-and-the-number-of-nodes-in-a-bd)). The key and value shapes are the same, so the [compatibility conditions](#pin-compatibility-conditions) cannot detect a difference. So at startup, before XDP is attached, the following is done.

Pins written with the layout in which flood slots and RT2 peers share 0–7 and Ethernet Segment peers sit at 8–39 are handled by the same steps. In that layout, Ethernet Segment peers have an ECMP group (and `HEADEND_FLAG_FLOOD_EXCLUDE` set). Nothing else writes a peer with an ECMP group into a flood slot.

1. In a start with BGP enabled, the EVPN FDB entries and peers that the BGP applier wrote are deleted (judged by owner, whatever the index; if `bgp.global.local_asn` differs from the previous run, the entries of the previous ASN's applier are deleted too). In a start with BGP disabled, any remaining entries with a BGP applier owner are deleted the same way, whatever their ASN. Along with these, ownerless peers in the Ethernet Segment peer range (32–63) and the FDB entries pointing to them are deleted. In 8–31, only peers with an ECMP group (the Ethernet Segment peers of that layout) are deleted by the same rule, and the other peers are kept as flood slot peers. Learned MACs that pointed to the deleted peers (remote FDB entries with no owner that are not static) are deleted too. These MACs are deleted every time, even in a start with BGP disabled, because otherwise known unicast would reach another peer that later takes the same index (another PE's flood peer, for example). With `graceful_restart`, a start with BGP enabled keeps the applier's entries of the same ASN until the sweep ([EVPN entries under graceful restart](#evpn-entries-under-graceful-restart)). The Ethernet Segment peers in 8–31 that have the applier's owner of the same ASN or no owner are still deleted, with the FDB entries pointing to them. The learned MACs behind the kept peers stay with them, and those that point to a peer that is not there are deleted.
2. With or without BGP, if a peer with an ECMP group remains in a flood slot (0–31), startup is refused. Such peers have an owner other than the BGP applier, or are ownerless peers left in a start with BGP disabled when no other BGP applier entries exist, and they are not deleted by guessing. The error lists the BD, index, group and owner.

```
the pinned bridge-domain maps hold Ethernet Segment peers in the flood [0, 32) range (1 in all): peer {bd 300, index 10} with ECMP group 81 (no owner). ...
```

For ownerless peers, start with BGP enabled (rule 1). Otherwise, [rebuild the pinned maps](#rebuilding-pinned-maps). Operator peers (`vinbero peer create`) and plugin flood peers keep being used as flood slots, whichever slot they are in.

The maps that hold the sets of flood slots (`bd_flood_slots_map`, `bum_slots_map`) are not pinned. They are rebuilt at startup from `bd_peer_map` and the devmap construction.

### Aux index allocator recovery

A mechanism that matters especially when pinning is enabled (`pkg/bpf/maps.go::RecoverAuxIndices`):

Phase 2 introduced `aux_owner_map` (a BPF ARRAY map) with the same keyspace as `sid_aux_map`. It holds an owner tag for each index (`builtin:v1` or `plugin:v1:<mapType>:<slot>`) and is pinned as one of the `pinnedControlMaps`.

The startup flow:

1. Iterate over `aux_owner_map` to rebuild the owners. Standalone PluginAux is restored too, so indexes that are not bound to a SID also survive daemon restarts.
2. Check that every aux index referred to by a `sid_function_map` entry with a builtin action (below `EndpointPluginBase`) has the `builtin` owner tag. If even one index lacks it, startup is refused.

The aux of an entry with a builtin action is always allocated by vinberod, which writes the owner tag to `aux_owner_map` before allocating it. A missing tag means the tag was lost from `aux_owner_map`. In earlier versions, which could free a plugin aux that a SID still referred to, the tag of a builtin SID that later got that index could also be erased when the original SID was deleted. In either case startup stops.

Entries with an action in the plugin range are not checked, because the action does not tell who owns the aux. Control-plane plugin local SIDs have a plugin slot as their action, but their aux is allocated by vinberod.

An entry in the plugin range may refer to an untagged index, or to a `builtin` index that other entries also refer to. This is state left behind by earlier versions, which could free a plugin aux that a SID still referred to. Such an index is restored as owned by `reserved`. If it went back to the free pool, it would be handed to another SID, and deleting the original SID would erase that SID's aux. A control-plane plugin SID is also not taken over with such an index, because the other SID could then use its decap grant as well. SIDs that the plugin declares again are recreated with a new index, and a SID that was draining is removed, without a grant, after the period for which peers keep its routes. A `reserved` index is freed neither by SID deletion nor by `vinbero plugin aux free` or `purge`, and is not written to `aux_owner_map` either. It is decided again from the entries at every startup, so it returns to the free pool at the first startup after every SID that refers to it is gone, and an index with the `builtin` tag that only one SID refers to goes back to `builtin`. `vinbero plugin aux list` shows its owner as `reserved`. Each `reserved` index takes one slot away from the free pool, so on a node where the `sid_function` capacity has no headroom, startup can fail partway because a SID cannot be created. This failure happens before the RPC server starts, so the SIDs cannot be deleted through RPC. Start with fewer SIDs in the configuration (for example by removing a VRF binding for the time being), delete the plugin-range SIDs that refer to `reserved` indexes, then restore the configuration and start vinberod again. If no SID can be removed from the configuration, [rebuild the pinned maps](#rebuilding-pinned-maps) and recreate the plugin-range SIDs.

Previously, when `aux_owner_map` was empty, vinberod rebuilt the owners by assuming a plugin owner for every entry whose action was in the plugin range. That gave the aux of control-plane plugin local SIDs a plugin owner tag, and `vinbero plugin aux free` or `vinbero plugin aux purge` would overwrite that SID's aux with 0 and free the index. Also, vinberod started with an empty allocator even if `RecoverAuxIndices` failed, so it could hand an index that an entry referred to to another SID. Now the owner is never guessed, and startup also stops when `aux_owner_map` cannot be read.

The error on refusal looks like this:

```
initialize vinbero: pinned maps in /sys/fs/bpf/vinbero are not usable by this build: rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): aux_owner_map lacks the builtin owner tag of aux indices that SID entries refer to (3 entries)
```

To recover, [rebuild the pinned maps](#rebuilding-pinned-maps).

You hit this refusal only when you deleted the `aux_owner_map` pin alone by hand, or when the owner tags became unreadable. A pin dir from a version without `aux_owner_map` has a different headend map key size, so it is refused by the [pin compatibility conditions](#pin-compatibility-conditions) before this check.

With pinning disabled, the maps start empty every time, so vinberod starts with no owners and no entries that refer to an aux.

The owner tag format is versioned by `pkg/bpf/maps.go::AuxOwnerVersion`, and `ParseAuxOwnerTag` accepts both the legacy unversioned format (`plugin:endpoint:32` / `builtin`) and the v1 versioned format (`plugin:v1:endpoint:32` / `builtin:v1`).

#### Standalone PluginAux is restored (Phase 2)

Up to Phase 1d, "standalone aux" handed out by `vinbero plugin aux alloc` (indexes not bound to a SID) was lost on daemon restart. Phase 2 introduced pinning of `aux_owner_map`, so with `pin_maps.enabled: true`, the owners and index usage, standalone aux included, are kept across restarts.

For implementation details, see `pkg/bpf/maps.go::RecoverAuxIndices`.

#### PluginUnregister does not free aux (free it explicitly with PluginAuxPurge)

`PluginUnregister` only deletes the PROG_ARRAY slot and the server's registry entry. It does not automatically free the aux indexes that the slot owned. The operator frees them explicitly with `PluginAuxPurge`. Until they are purged, a plugin registered again in the same slot inherits the previous aux. When the server detects this state, it prints the warn log `plugin slot unregistered with live aux entries`.

To free leftover indexes, use the RPCs introduced in Phase 2:

- `vinbero plugin aux list --map-type <mt> --slot <n> --match-slot`: lists leftover indexes
- `vinbero plugin aux purge --map-type <mt> --slot <n>`: frees leftover indexes in bulk

An index that a SID refers to cannot be freed either way. `vinbero plugin aux free` returns `FailedPrecondition` with the prefix of the referring SID. `vinbero plugin aux purge` keeps that index, frees the others, and reports the kept indexes in `in_use_indices` in the response. Delete that SID and run it again. A kept index stays owned by its original slot, so if a plugin is registered again in that slot, the new plugin can read and write that aux, and SIDs whose action is that slot keep that aux and run with the new plugin.

`PluginAuxPurge` zero-writes `sid_aux_map`, frees the allocator slot and clears `aux_owner_map` in one RPC. Up to Phase 1d, these indexes could not be reclaimed until a daemon restart; since Phase 2 they can be reclaimed online.

## Attaching the XDP program

XDP and TC (TCX) programs are attached with bpf_link.

- Default (`graceful_restart` disabled): links are not pinned. On a normal daemon exit they are removed by `Close()` (`pkg/vinbero/vinbero.go::Close`), and on an abnormal exit (OOM kill / SIGKILL, etc.) the kernel closes the fds and removes them. Startup attaches again to `internal.devices` and the devices in state, so forwarding through this node stops from the stop until the attach
- `settings.graceful_restart.enabled`: links are pinned under `<pin_maps.path>/links/` (`xdp_<ifindex>_<mode>`, `tcx_<ifindex>`). When the daemon stops (even on a crash), the links stay attached, and the programs keep forwarding with the maps that the previous process loaded (the pinned maps and the previous process's unpinned maps)
  - If the tail-call tables cannot be pinned, vinberod pins no links for that load. It logs `graceful restart: the data plane detaches when vinberod stops` and the programs detach at shutdown.
  - The tail call tables (`PROG_ARRAY`) are also pinned per load under `links/progs/<id of the XDP entry program>/`. The kernel empties a `PROG_ARRAY` when its last user reference closes, so without the pin, every tail call of the still-attached programs would fail once the process ended. With BUM in xdp mode, `bum_flood_map` is pinned in the same place too (it is pinned with `pin_maps` alone as well; see [bum_mode.md](bum_mode.md#requirements-and-limitations)). With `pin_maps`, `esi_map` and `esi_peer_map` are pinned there as well, beside their pins by name, so that the next start can tell whether its pinned ones are those the attached programs use ([Ethernet Segment](#ethernet-segment))
  - At the attach stage, the next daemon takes over the pins whose interface ifindex and XDP mode are the same. The programs are still the previous ones. Pins with a different ifindex (the interface was recreated) and pins with a different mode are removed and attached again, so only that device stops briefly
  - If a device's pin cannot be read (cannot be loaded), the attach for that device fails, because a new TCX link would run side by side with the previous program, and XDP cannot be attached under the previous link. The XDP link that was taken over stays pinned as it was, so the previous program keeps forwarding. Deleting the pin lets the attach be done again
  - For a device whose attach is complete, the XDP and TCX links are either both pinned or both unpinned. On a device where one pin fails, the other pin is removed too, and both links come off when the daemon stops
  - Attach and pin go in the order TCX, then XDP, and a new XDP link is pinned only if the TCX link could be pinned. If the daemon stops between the two pins, only the TCX link remains pinned. On that interface XDP does not run until the next startup, and the kernel forwards the packets. The next daemon takes over that TCX link and immediately attaches and pins the XDP link
  - When a new XDP link is attached next to a TCX link that was taken over (in the case above, and when the XDP mode changed), the TCX link's program is first replaced with the new daemon's own program. A TCX link whose replacement fails is removed and attached again
  - At the end of startup (after the BGP runtime, plugins and exporter start, before the RPC server starts), the programs of the links that were taken over are replaced with the daemon's own programs (`bpf_link_update`). The replacement is atomic, with no moment without a program. By then, the unpinned maps that the new programs read (`ingress_vrf_map`, the policy and so on) are fully written. The pinned `esi_map` and `esi_peer_map` keep the DF and the members of the previous run, which the new programs forward with until the hold on them ends at the first End-of-RIB for EVPN or the restart sweep ([Ethernet Segment](#ethernet-segment)). Only the prober's `ecmp_live_map` is empty because the prober has just started, so every path is considered alive until the prober's decisions settle (interval × multiplier by default, 300 ms). The replacement goes TC first, then XDP, because the previous TC program may not be able to read packets that the new XDP program passes with metadata. A link whose replacement fails is removed and attached again
  - After the devices in state are attached again, pins that no device took over are removed: those of devices removed from the config, devices dropped from state, and devices that could not be attached again (temporary failures included, so that the previous program does not keep forwarding with stale maps). `DeviceDetach` and an interface disappearing also remove the pins
  - The TCX link of the copy device that BUM copies pass through (`vinbero-bum`, [fdb_vrf.md](fdb_vrf.md#bum-forwarding)) is pinned as `tcx_<ifindex>` too and taken over the same way. The copy device is not deleted at the stop. Its program is replaced before any device's link, since the devices' TC programs hand the copies to it, and the copies of the new process's TC programs go to it only once it is replaced. A device whose TC program starts before `TakeOverPrograms` (a device attached anew, or one whose XDP mode changed) has the copy device's program replaced first. When its link cannot be pinned, the copy device is not used, and the copies go back to the ingress port: the devices' pinned programs would otherwise outlive it after a crash. When the new process does not use the copy device, the earlier link on it (found by its name and alias) stays until `TakeOverPrograms`, since the earlier programs on the devices clone into it until then
  - Pinned tail call tables of loads that no pinned XDP link uses (loads whose startup failed after pinning) are removed by the next startup
  - After the replacement, the previous generation's pins are removed. `bum_flood_map` is emptied before removal to break the reference cycle between the flood devmap and the egress program. A start with `graceful_restart` disabled removes them together with the links
  - Until the replacement, the previous programs' stats and FDB learning events go into the previous maps and are discarded. Registered XDP plugins are loaded again into the new programs' `PROG_ARRAY` at the start of startup, so plugin slots are never empty before or after the replacement ([Plugin registration](#plugin-registration))
  - If the daemon does not come back, the programs keep running with the previous state. To detach them, follow steps 1–4 of [Rebuilding pinned maps](#rebuilding-pinned-maps), including stopping the temporary daemon. Keep the control maps and restore the original settings before the next start. Deleting the `links/` pins by hand also removes them, but with BUM in xdp mode this deletes `links/progs/<id>/bum_flood_map` without emptying it, and that load's maps and programs then remain until the host reboots ([bum_mode.md](bum_mode.md#requirements-and-limitations))
  - A changed `pin_maps.path` leaves the old links attached and prevents a new attach. Before changing the path, follow the same steps at the old path.
- If another process has XDP attached, the attach fails. Remove it with `ip link set dev <iface> xdp off` before starting

Devices attached at runtime with `vinbero device attach` are recorded in `devices` in `state.json` and attached again at the next startup. Entries whose interface is gone are dropped without stopping startup. For details, see [device_attach.md](device_attach.md).

## Controller-owned XDP maps

Enable `pin_maps` to reuse private XDP maps after a daemon restart.
The pin identifies the slot, map, controller and layout.
Map grants require manifest version 8 or later. The store uses the highest version required by the registration.
The file `xdp-plugins/<controller>.map-order` records the dependency order and quota so that cleanup after restart still follows the declaration.
Only the kernel map holds the installed entries.
Without pins, the controller rebuilds the tables from input.

During graceful restart, the host protects existing keys and their values, accepts new keys and stages changes to held keys.
It releases a map's hold when a complete replay begun after the restart decision declares that map, or five seconds after the decision, whichever comes first.
A replacement inherits the hold.
Revoked grants and strict input cleanup remove held entries.
During a handover or restart, inherited keys may temporarily raise the installed count above the quota for new declarations.
A second restart preserves this hold unless a reduced quota no longer covers the set.
Without graceful restart, the first declaration for a map replaces the pinned entries immediately.
If the controller stays silent, the entries expire at the takeover deadline.

A successful startup with pinning disabled removes old controller map pins.
Before downgrading to a daemon without `MAP`, unregister the controllers while the current daemon can still clear and unpin their maps.
An older daemon cannot restore the grant and loads the program with a separate map.
A later upgrade could reuse stale pins.

## Plugin SR Policy candidates

SR Policy grants require manifest version 5 or later. Probe destinations require version 6 or later.
The store uses the highest version required by the registration.
The host saves installed candidates when they change. The store saves the segment lists, preferences and owner distinguisher in `<name>.srpolicy` for restoration before peers connect. A cold start uses new declarations.
If a write fails during graceful restart, the host keeps the valid candidate on disk until the hold ends or the grant is revoked.
If a reduced quota no longer covers the stored set, or the set is invalid or outside the grant, the host skips it and starts the plugin.
The plugin can submit a new set.

With graceful restart, the host puts valid candidates back into the SR Policy table before the sweep of old policy IDs.
For each restored key it defers changes until the first complete replay begun after the restart decision or five seconds after the decision, whichever comes first.
New keys can take effect immediately if there is room in both the table and the snapshot.
The snapshot holds up to 1,024 keys per plugin, including restored keys still awaiting a write. At that limit, new keys wait for capacity.
While old and new keys coexist, the installed count can temporarily exceed the per-plugin quota.
If the daemon restarts again during this hold, it can restore both sets under the same quota.
Replacing the registration preserves this hold within the new scope.
Revoking the grant or unregistering the plugin removes its candidates immediately and reports a failed removal.


## Plugin registration

Custom BPF plugins registered with `vinbero plugin register` go into slots of the PROG_ARRAYs (`sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`). The PROG_ARRAYs are recreated on every load and are not pinned in a form that the next process takes over (the per-load pins under `graceful_restart` are for the earlier programs that stay attached), so a new daemon's slots start empty.

- When a registration succeeds, the daemon records it (the map type, slot, program name, the ELF and its sha256) in `xdp-plugins/<map type>-<slot>.json` in the same directory as the state file (`pkg/server/plugin_record.go`). Registering again in the same slot replaces the record, and `plugin unregister` deletes it
- At every startup, the recorded ELF is loaded again into the same slot through the same path as an RPC registration (validation, constants, binding to shared maps). This happens before device attach, the cplane plugin restore and the program replacement under `graceful_restart`. It is the same in a start without `graceful_restart`
- Whether it is the same program as before the restart is decided by the slot number and the recorded sha256. The program id that the kernel assigns changes
- If the record cannot be read, the sha256 does not match, or the load fails (for example, the verifier refuses it after a kernel update), a warning is logged and the slot stays empty. The record is kept, so the next startup tries again. Records you no longer need can be deleted with `plugin unregister`; it returns `NOT_FOUND` because the slot is empty, but the record is deleted
- The next startup loads into a slot either the program that was in that slot when the registration RPC returned, or nothing; it never loads a program that was not in the slot. For this, the record is written in two stages: before the program is put into the slot, a record marked incomplete is written, and after it is in, the record is rewritten as complete. At startup only complete records are loaded again; for an incomplete record, an error is logged and the slot stays empty (the record is kept, so `plugin unregister` can delete it)
- Before the record is written, the checks that need no kernel (the request contents, the slot range, reading the ELF, the plugin checks, constants) are done. A registration with a broken ELF is refused with invalid argument without touching the record
- If something fails after the incomplete record is written (the record's fsync, the program load, the slot update), the slot's previous record is written back. If the loader panics, the record is also written back as long as the slot update has not started yet. On a panic after the update has started, it is unknown which program the slot holds, so the incomplete record is left. If writing back also fails, the incomplete record remains, and the next startup leaves that slot empty. If rewriting the record as complete fails, the program stays in the slot and the RPC returns an error. If the rewrite (rename) itself failed, the next startup leaves that slot empty. If only the directory fsync after the rename failed, the next startup loads this program if the complete record survived on disk, and leaves the slot empty if it did not. Either way, the result is the program that was in the slot when the registration RPC returned
- Recorded XDP plugins are loaded again even if the cplane plugins do not come back. SIDs that a cplane plugin does not declare again stay unconfirmed, so routes of VRFs that use those SIDs are not advertised. The decap grant is not written either, so for DecapVRF SIDs the handoff from the plugin to End.DT drops packets
- Unbound private maps such as counters start empty after it is loaded again. For how standalone aux is handled, see [plugin-sdk.md](plugin-sdk.md)

## Stats values

- `stats_map` / `slot_stats_*` are in-memory PERCPU_ARRAYs
- Reset on daemon restart, the equivalent of `vinbero stats reset` / `stats slot reset`
- The design assumes that long-term aggregation is kept by exporting to an external metrics system (Prometheus, etc.)

## Bulk deletion (`vinbero ... flush`)

When running with pinning enabled, there are times when you want to "clear everything for now". The following 7 commands have a `flush` subcommand that deletes entries in bulk. The `--yes` flag is required, and `--yes=false` deletes nothing and exits with an error. Other commands, such as `vrf`, do not have it. Flushes other than `hl2` and `vt` keep the entries that BGP or plugins wrote (`hl2` and `vt` entries have no owner records). Extra words that are not flags, as in `--yes false --bd-id 100`, also make it delete nothing and exit with an error:

```bash
vinbero sid flush --yes              # SID function + aux
vinbero hv4 flush --yes --all-vrfs   # L3 Headend v4 (without --all-vrfs, only the global VRF)
vinbero hv6 flush --yes --all-vrfs   # L3 Headend v6 (same as above)
vinbero hl2 flush --yes              # L2 Headend
vinbero peer flush --yes --bd-id 100 # partial flush (per BD)
vinbero fdb flush --yes --keep-static # delete only dynamically learned entries
vinbero vt flush --yes --table-id 5  # partial flush (per table)
```

On the server side, Flush iterates over `sid_function_map` → `Delete` + aux free, one entry at a time. With `pin_maps.enabled: true`, deletions take effect in the kernel maps immediately, so deleted entries do not come back from the pinned maps. Dynamically learned FDB entries, however, may be learned again from the bridge at the next startup if the Linux bridge still has the MAC. Use flush when you want to clear only the state while keeping the schema, rather than blowing away the pin dir with rm -rf.

### Moving to `BPF_F_RDONLY_PROG`

Maps that only the control plane writes are created with `BPF_F_RDONLY_PROG` ([plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel)). Maps pinned by a build without this flag have different flags, so in principle they cannot be taken over. Before loading, if even one control map in the pin dir differs only in this flag, vinberod recreates all the pinned control maps: it creates new maps with this build's flags, copies the entries of the old maps, and replaces the old pins with the new maps by renaming them to the old pin names (if this stops partway, each map is left with either its old pin or its new pin, and the next startup recreates everything again). The names of the recreated maps appear in one log line (`recreated maps an earlier build pinned with BPF_F_RDONLY_PROG`). If a control pin still differs in another way after the [owner map capacity check](#pin-compatibility-conditions), flag migration is skipped, and it is treated as the mismatch described above.

All maps are recreated, including those whose flag already matches, for the sake of upgrades under `graceful_restart`. The previous programs keep forwarding with the maps they hold, and the new maps are used from the moment the daemon's own programs replace them at the end of startup ([Attaching the XDP program](#attaching-the-xdp-program)). The previous programs read some maps as sets, such as peers and owners (`bd_peer_map` and `bd_peer_owner_map`), or learned FDB entries and the peers they point to. If only some maps were recreated, maps that this startup rewrites would be paired with maps left from the previous run, and the previous programs would forward with inconsistent state. When everything is recreated, the previous programs use the previous complete set and this startup uses the new complete set. The only thing that writes to the previous maps is the previous programs' FDB learning; MACs learned before the replacement are learned again after it (until then they are flooded as unknown unicast). Changes that this startup wrote before the replacement take effect in forwarding at the moment of the replacement.

On a downgrade to a build without the flag, the old build refuses pins with this flag. [Rebuild the pinned maps](#rebuilding-pinned-maps) using the old build for the final start. This also applies when the newer build recreated the pins but failed on its first start, for example at the verifier.

## Graceful restart

With `settings.graceful_restart.enabled`, which needs `pin_maps`, forwarding of routes learned over BGP continues through a restart. The idea is the same as the restarting speaker of BGP Graceful Restart (RFC 4724). The BGP side is described in [srv6_bgp.md](srv6_bgp.md#graceful-restart).

- If vinberod pins the XDP / TC links, the programs stay attached and keep forwarding with the previous maps after a stop or crash. The next daemon takes over the links and, once startup is done, replaces their programs with its own ([Attaching the XDP program](#attaching-the-xdp-program)).
- When the daemon stops, auto-advertised routes are not withdrawn, and End.DT4 / DT6 SIDs are not deleted. The same goes for EVPN auto-advertise: its RT2 / RT3 and Ethernet Segment routes are not withdrawn, and its End.DT2 / DT2M SIDs are not deleted. BGP's kernel routes (`ipv6_unicast`) are not deleted either. Sessions are closed without sending a NOTIFICATION, so peers keep the routes as stale. A crash (SIGKILL) only closes TCP, so peers keep them in the same way. Peers that did not negotiate GR can drop the routes on disconnect.
  If the session comes back and drops again during ordinary graceful restart, a helper removes routes still stale from the first disconnect, even without a connection collision.
  Forwarding can stop before the Restart Time expires, even with pinned links.
  Before restarting again, check that each peer has received the expected routes again.
  On each Vinbero peer, run `vinbero --json bgp peer get --neighbor <address>` with the restarting node's address and [check each family after stale paths have cleared](srv6_bgp.md#graceful-restart).
- In a start with `--bgp-enabled`, the VPN triggers and ECMP groups that the previous BGP applier wrote, and BGP's kernel routes, are kept rather than deleted and remembered as the "previous state". So are the EVPN FDB entries, bridge domain peers and segment ECMP groups that it wrote. In a start where `bgp.global.local_asn` changed from the previous run, the previous ASN's entries are deleted instead of kept ([vrf.md](vrf.md#removing-bgp-entries-at-startup)). Auto-advertise takes over the previous End.DT4 / DT6 SIDs whose recorded VRF name, device and behavior are the same, and EVPN auto-advertise takes over the previous End.DT2 / DT2M SIDs of the same bridge domain and bridge device ([Auto-advertise service SIDs](#auto-advertise-service-sids)). If new SIDs were allocated, the SIDs that the peers' stale routes point to could end up decapsulating into another VRF. The functions of the previous SIDs are reserved right after the locators are registered, so they are never allocated to plugins or anything else. A SID whose locator is gone cannot be reserved and is not taken over, but the sweep deletes it. A later startup failure does not undo a successful early deletion on device mismatch. The next start handles the remaining SIDs.
- The sweep of the previous state runs when End-of-RIB has arrived from every configured or restored static neighbor except those with `admin_down: true` (dynamic neighbors are excluded), for each graceful restart family configured on that neighbor, or when `restart_time_sec` has passed since startup finished, counted from after the neighbors are added and auto-advertise has taken over the SIDs. It deletes the parts of the previous state whose routes were not received again in this run. Triggers are deleted first and ECMP groups after them, and SIDs that no VRF took over are deleted too (the same happens after a restart with `auto_advertise` disabled). For IPv6 unicast routes that were received again but could not be written to the kernel, the previous routes are kept rather than deleted. An unresolved peer can delay the sweep until the timeout.
  The startup listing can miss a route if another program changes the table.
  The sweep lists the main table again to find stale BGP routes.
  It skips prefixes with a live path, an installed route, a pending write or removal, or a deletion already attempted during the sweep.
  It deletes the remaining routes and repeats the listing until it finds none left to delete.
  There are at most five listing attempts, each with up to five dumps if the kernel reports interruptions, for a maximum of 25 dumps.
  Writing the routes received again, and removing the BGP kernel routes, VPN triggers and ECMP groups that the sweep could not delete, are retried by the mechanism in [Retrying failed writes](srv6_bgp.md#retrying-failed-writes). While a trigger cannot be deleted, it is unknown which group it points to, so all previous groups are kept and are deleted once the trigger has been deleted. Entries that meanwhile came to belong to another owner (an RPC, for example) are left untouched and dropped from the retry. The trigger of a prefix whose routes were received again is the previous one until this run rewrites it. However, the new group for that prefix may not fit alongside the previous group, so that is not a reason to keep the previous group. While every route of that prefix has been withdrawn and the trigger cannot be deleted yet, the previous group is kept. One line, `graceful restart: removed the forwarding state of the earlier run`, is logged, with `after` giving the time since startup (since BGP started). The EVPN part of the sweep is described in [EVPN entries under graceful restart](#evpn-entries-under-graceful-restart).
- Previous SIDs that the sweep could not delete remain until they can be deleted, and keep decapsulating into the previous device, even if that device now belongs to another VRF. `service_sids_pending` in the sweep log is their number. Each retry prints the warning `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying`, with the remaining count in `pending` and the time until the next retry in `retry_in`. Retries start after 1 second and keep going, doubling the interval up to once a minute. When all are deleted, it prints `removed the earlier-run SIDs left by the sweep` and stops. A SID whose entry has changed from the previous one is dropped from the retry without touching that entry. Stopping the daemon also stops the retries; the remaining SIDs stay in the pinned maps, and the next startup handles them.
- Only when the previous maps remained in the pin dir does vinberod tell peers that "forwarding state was preserved" (the Restart State bit and the Forwarding State bit of the Capability). When the pin dir is empty, as after a host reboot, it does not.

What survives a restart under `graceful_restart`, by creator:

| Creator | What survives | After the restart |
|---|---|---|
| Data plane programs (XDP / TC) | If the links were pinned, the previous programs keep forwarding with the previous maps | Taken over, and replaced with the daemon's own programs at the end of startup |
| Routes received over BGP (VPNv4 / VPNv6 / IPv6 unicast) | Headend triggers and ECMP groups, kernel routes | Routes received again are rewritten; those not received again are deleted by the sweep |
| Routes received over BGP (EVPN) | FDB entries, bridge domain peers, segment ECMP groups | Routes received again are rewritten in place, and their peers keep their index; those not received again are deleted by the sweep ([EVPN entries under graceful restart](#evpn-entries-under-graceful-restart)) |
| Routes received over BGP (MUP / SR Policy) | MUP downlinks and uplinks, SR Policy entries | The sweep checks MUP sessions and SR Policy transport and references (see below). The sweep keeps a MUP entry if a session with the same key and owner still targets its VRF and resolves its SID, even if a write, a gate update or a move back to that VRF failed, or the source locator is missing. The applier retries the handover and keeps the uplink's gate until the session has its own reference. The entry goes when the session withdraws, loses its SID, leaves the VRF or yields to a fresh session under LLGR. If a map listing fails, each retry lists it again and applies the same rules to entries found after the sweep. |
| auto-advertise | Peers' routes (stale), End.DT4 / DT6 SIDs | The prefixes in the VRF tables are advertised again with the same SIDs. vinberod waits for this to finish before adding neighbors, so they arrive before this node's End-of-RIB (the wait is at most 5 seconds; beyond that, End-of-RIB may arrive first). Prefixes gone from the table are removed by the peers on this node's End-of-RIB |
| EVPN auto-advertise | Peers' routes (stale), End.DT2 / DT2M SIDs | The bridge domains enabled at startup take over their SIDs and advertise RT3 and the RT2s of the MACs in the bridge's FDB again, and the Ethernet Segments restored from `state.json` advertise their routes again. This is done before neighbors are added, so the routes arrive before this node's End-of-RIB. MACs gone from the bridge are removed by the peers on this node's End-of-RIB |
| Operator RPC entries (`sid`, `hv4` / `hv6`, `peer`, `fdb`, etc.) | Entries in pinned maps (they survive through `pin_maps`, independent of `graceful_restart`) | Unchanged |
| Operator BGP advertisements (`bgp advertise-*`), MUP (`mup create`), local SR Policies (`sr-policy`) | `state.json`, plus the peers' routes (stale) for the graceful restart families | Re-registered and re-advertised from `state.json` before neighbors are added. The routes of the graceful restart families are updated before this node's End-of-RIB, and the others are re-advertised after the session is established |
| cplane plugins | Registrations (cplane store, with `settings.cplane_plugins.enabled` and `--bgp-enabled`), entries in pinned maps | Restored before neighbors are added, waiting up to 5 seconds for the first declaration. Matching local SIDs are taken over under the [SID recovery rules](#persistence-layer-statejson). Undeclared SIDs are removed after the hold. For a plugin without an input policy, pinned headends in scope keep forwarding until the first complete declaration from a replay begun after synchronization settles, or 5 seconds after settlement, whichever comes first ([plugin restart](cplane-plugin.md#daemon-restart-and-restored-groups)). The EVPN FDB entries and bridge domain peers of a plugin that the input policy delegates a bridge domain to are kept until the sweep ([EVPN entries under graceful restart](#evpn-entries-under-graceful-restart)) |
| XDP plugins | Registration records | At the start of startup (before device attach, the cplane plugin restore and the replacement), the recorded ELF is loaded again into the same slot. The loader reuses pinned controller maps. Unbound private maps start empty |

The wait before adding BGP neighbors and the hold after synchronization are separate.
An unclaimed keyed headend can keep forwarding to an old destination until the first complete declaration from a replay started after the restart decision or until the hold expires, whichever comes first. The limit is 5 seconds from the decision. Under `keep` or `remove`, a longer `stale_seconds` extends it.
With graceful restart disabled, the first declaration from a plugin without an input policy can remove its pinned headends immediately.

Not covered:

- A restored plugin can still remove MUP uplinks by declaring its set before routes arrive.
- If a binding changed while the daemon was stopped, the previous entries keep forwarding under the old binding until the sweep (at most `restart_time_sec`).
- Until the sweep, the previous and the current ECMP groups are in `ecmp_group_map` at the same time, so `settings.entries.ecmp_group.capacity` needs room for both. Without that room, prefixes whose new group could not be written keep forwarding with the previous trigger and group until the sweep. As soon as the sweep deletes the previous group, the new group is written ([Retrying failed writes](srv6_bgp.md#retrying-failed-writes)). Until it is written, forwarding uses the single SID that the previous trigger holds.
- Even if a policy took over its ID, the sweep deletes its `sr_policy_map` entry if no transport was installed. The following exception applies only to IDs that were not taken over. When previous VPN triggers or ECMP groups are still in place after the sweep (one whose removal failed, or the trigger of a prefix received again whose new trigger is not written yet), the entries that a headend entry or an ECMP path still refers to stay, and their policy_ids are not given to other policies, until a later sweep finds the references gone. The tracked pass checks the references again as the remaining triggers and groups go away. A policy received after the sweep gets a new policy_id, as after any sweep, so such an entry keeps the transport the previous run wrote. The other entries are deleted at the sweep, and so is the entry of a policy that a route of this run refers to but that was not received again. If the references cannot be read, all of the entries stay, and the retry ([Retrying failed writes](srv6_bgp.md#retrying-failed-writes)) reads them again.

### EVPN entries under graceful restart

The data plane forwards a frame to a remote MAC through an FDB entry (`fdb_map`), which holds the index of a bridge domain peer (`bd_peer_map`), which holds the SID list. BUM frames go to the flood peers of the bridge domain. With `graceful_restart`, a start with `--bgp-enabled` leaves all of these in place, so frames to remote MACs and BUM frames keep being forwarded while vinberod is down and while it receives the routes again.

Entries that the BGP applier wrote:

- The FDB entries, bridge domain peers and segment ECMP groups with the applier's owner are not deleted at startup. They are remembered as the previous state. If the FDB entries or the peers cannot be read at startup, none of the three is remembered, an error is logged, and the sweep of this run deletes none of them. The next start remembers them again.
- A route received again rewrites its entries in place. An RT2 writes its FDB entry over the previous one. Its peer is the previous peer with the same End.DT2U SID, rewritten at the same index, so the other previous FDB entries that point at that index keep forwarding. An RT3 takes over the previous flood peer with the same End.DT2M SID in the same way, and a segment with several members takes over the previous peer of its ESI at the same index. That peer is rewritten to point at a new ECMP group, and the sweep deletes the previous group.
- A MAC that moved to another PE while the daemon was down is rewritten to point at the new PE's peer when its RT2 arrives. Until then it forwards to the previous PE.
- The sweep deletes what was not received again, in this order: FDB entries, then the bridge domain peers that no route took over, then the segment ECMP groups. A peer stays while an FDB entry that could not be deleted points at it. The MACs that the data plane learned behind a peer are deleted together with the peer, before its index is given to another peer. While such MACs could not be deleted, the applier writes no unicast peer at a free index, and the retry deletes them first. Flood peers and segment peers are written as usual, because no MAC is learned behind them. This also holds without graceful restart, when a withdrawn route removes a peer. The counts are in the sweep log as `evpn_fdb` (which includes those learned MACs), `evpn_peers` and `evpn_groups`.
- Before the sweep, a peer that a route of this run took over is kept when that route is withdrawn or replaced while previous FDB entries that were not received again point at it. A route can take it over again, and otherwise the sweep deletes it after those entries. When a segment that took over its previous peer dissolves before the sweep, the previous FDB entries that point at that peer are deleted with it.
- On a bridge domain with IRB, the permanent neighbour entries that vinberod wrote on the bridge device for RT2 routes with a MAC and an IP address also stay through the restart. The sweep deletes those whose route was not received again, before the FDB entries, and their number is in the sweep log as `svi_neighbors`. The entries on a bridge without IRB are removed at this start too, before the BGP session starts. A start with `graceful_restart` disabled, and a start with BGP disabled, remove the earlier run's entries on the bridge of every VRF (the bridges of the state file and of the config) at the start; with BGP enabled, before the BGP session starts. Cleanup can remove any `permanent` neighbour with `extern_learn`, including another writer's. It skips manual permanent entries without that flag and noarp entries such as FRR's. ARP / ND suppression can still overwrite the same SVI and IP with the winning RT2 MAC. Fresh routes beat LLGR-stale routes, then newer placements win. The number removed is in the log `removed the SVI neighbours an earlier run installed for remote RT2 MAC+IP routes`. Entries that could not be removed are logged as a warning, and the next start removes them again. If the next start is a graceful restart and the bridge has an IRB, the sweep above removes them.
- For eligible legacy Ethernet Segments, earlier DF candidates and members from `esi_map` and `esi_peer_map` count alongside incoming RT4s until the first End-of-RIB for EVPN from a peer, or the sweep when none comes. After that, only the received RT4s count as remote candidates ([Ethernet Segment](#ethernet-segment)). Without them, a PE that is not the DF would forward BUM to the multi-homed CE beside the real DF from the replacement of the programs until the RT4s are back.
- After FDB entries of the previous run have been deleted, each bridge with EVPN auto-advertise replays local MACs from the bridge FDB in TC mode or from `fdb_map` in XDP mode. This applies to the sweep, to a retry of it, to the previous entries deleted with a segment's peer before the sweep, and to the deletion of a plugin's previous entries described below. The FDB is also read again after MACs learned behind a peer were deleted with it. A MAC that moved behind a local port while the daemon was down, and whose RT2 the previous PE no longer sends, is installed and advertised if found there. XDP relearns missing MACs from traffic. If a bridge's FDB cannot be read, the read is repeated after 1, 2, 4, 8 and 16 seconds, and then given up with the warnings in the log. Only a read that failed starts a repeat, and a repeat reads every such bridge again. A MAC that could not be written to `fdb_map` is logged at debug level and starts no repeat.
- After the sweep has deleted a bridge domain peer, the EVPN routes are replayed, so that a route or a segment that found no free peer index is installed.
- An FDB entry whose RT2 was received again but could not be written yet is kept, with its peer, until the write succeeds ([Retrying failed writes](srv6_bgp.md#retrying-failed-writes)). This holds when the entry already points at the peer that the route names. When the route names another peer (the MAC moved) and that peer could not be written by the sweep, the previous entry is deleted at the sweep, which frees its peer index, and the MAC has no entry until the retry writes it. Entries that the sweep could not delete are retried by the same mechanism. Entries that meanwhile came to belong to another owner are left untouched.
- The Ethernet Segment peers that an earlier version wrote in 8–31 are deleted at startup with the FDB entries that point to them ([BD peer indexes](#bd-peer-indexes)), and the log says `removed earlier-layout Ethernet Segment peers in the flood range before graceful restart`.

Entries that a cplane plugin wrote (`PluginEvpnForward`):

- At the plugin's restore, its FDB entries and bridge domain peers in the bridge domains that its input policy delegates are kept. Those in other bridge domains are deleted, and so are its MUP uplinks.
- A declaration writes the MACs it names in place, and a previous FDB entry counts as taken over once that write has succeeded. A peer it declares is written at the index of the previous peer with the same content, so previous FDB entries that point there keep forwarding. A declared peer whose SID list changed gets an index of its own while previous FDB entries that no declaration named point at the peer it replaces. A peer that the declaration no longer names stays while such entries point at it, but the MACs that the plugin wrote in this run are deleted from it. Until the sweep, a declaration deletes no previous entry that it does not name.
- After the sweep, the plugin is given a replay of its input, and the first complete declaration of that replay deletes the previous entries that no declaration took over. Whatever happens to the replay, they are deleted once the hold after the sweep is over: 5 seconds, or T_stale when the plugin's `stale_seconds` sets it longer. A previous FDB entry that a declaration names but could not write yet (its new peer found no free index, for example) is deleted with them, and the retry of the declaration writes that MAC. A previous peer that no declaration took over is deleted together with the plugin's FDB entries that still point at it. This is the same rule as for [restored groups](cplane-plugin.md#daemon-restart-and-restored-groups).

Limits:

- Until its previous entries are deleted, a plugin holds them beside the entries it declares, so for that time it can hold more forwarding entries than `quotas.max_headend_entries` allows.
- An entry is kept only by the owner that wrote it. A MAC whose route moved from the applier to a plugin, or back, while the daemon was down is written by its new owner only after the sweep has deleted the previous entry.
- A route that was received again but is still waiting at the sweep for something other than a failed write, such as the source locator, loses its previous entries at the sweep and gets them back when it can be written.
- The sweep does not wait for the neighbors accepted through `bgp.dynamic_neighbors`. When their routes arrive after the sweep, the previous entries written from them are deleted at the sweep and written again when the routes arrive.
- A MAC that moved behind a local port while the daemon was down stays a remote entry for as long as the previous PE sends its RT2 again, as it does when the daemon keeps running.
- A peer that does not send End-of-RIB for EVPN holds the sweep back until `restart_time_sec`. A peer that does not exchange graceful restart for EVPN deletes this node's EVPN routes when the session closes, and frames from that peer stop until it receives the routes again.

Plugin local SIDs and the routes of the VRFs that use them have these limits:

- A SID whose first declaration after the restart changes its aux bytes or slot is recreated after its entry is deleted, so the SID stops in between. For changes to the locator, argument length, `csid_flavor` or decap VRF, see the [SID recovery rules](#persistence-layer-statejson). An old entry that no longer matches the record is removed immediately ([cplane-plugin.md](cplane-plugin.md#the-data-plane-boundary-and-aux)).
- A plugin with an input policy keeps its local SIDs within its scope and takes them over when it declares them again, whether or not it declared keyed groups. Its advertisements are deleted at registration, so the routes using its SIDs come back with its declarations after the replay ([cplane-plugin.md](cplane-plugin.md#local-sids-and-daemon-restart)).
- If a plugin's first declaration misses the 5-second wait, the routes of the VRFs that use its SIDs enter BGP after this node's End-of-RIB. Peers delete those routes in the meantime.
- A slot whose recorded XDP plugin could not be loaded again stays empty. Until the plugin is registered again, packets to SIDs and headend entries that dispatch to that slot are dropped and counted as `SLOT_EMPTY_DROP` when the kernel would forward them, and go on when it would not (an address of this node, a destination without a route); the packets of a headend entry in a tenant VRF go to the kernel, which routes them in that VRF. The routes of VRFs that use those SIDs are not advertised. Registering again is possible only after the RPC server starts, that is, after the replacement.
- Unbound XDP maps such as counters start empty after a restart.

To stop completely, so that peers also delete the routes, set both `graceful_restart.enabled` and `graceful_restart.long_lived.enabled` to false, restart, and then stop.

## Upgrading and downgrading

Keep the original startup options on every start, including temporary starts. For example, a BGP router might run `vinberod --bgp-enabled -c vinbero.yml`. Omitting `--bgp-enabled` skips BGP peer and control-plane plugin restoration and can remove earlier BGP entries across ASNs even with GR.

### Upgrading

1. Check the target build against the [pin compatibility conditions](#pin-compatibility-conditions). Allow for an outage if you need to [rebuild pinned maps](#rebuilding-pinned-maps). For REPLACE-CSID, check the [service prefix migration](#auto-advertise-service-sids).
2. Stop vinberod. Copy the state file and both plugin directories that exist. Use your configured paths and a new backup directory. The example uses the defaults.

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

The cplane store writes the highest manifest version required by each registration. Version 2 is the base, 3 adds input policy, 4 native plugins, 5 SR Policy, 6 probe destinations, 7 host observations or prefix grants, 8 controller maps, 9 publication or `plugin:` observations and 10 reading a map with `--observe map:`. A daemon that does not recognize the version leaves the registration unrestored. Check `vinbero plugin cplane stats` and register a compatible plugin on the target version if needed.

Check each record in `state.json`. Strict readers reject unknown fields at startup. Check `bd_id` in `service_sids`, `passive_set`, `ebgp_multihop_set` and `add_paths_receive_set` in `runtime_bgp_peers`, and `route_targets_from` in MUP records. Unknown fields in `vrf_objects` can disappear silently on the next save.

### Going back to an older version

1. Before removing anything, repeat the backup step with a new directory and restart the current version with its original options. While the newer daemon is running, [withdraw affected REPLACE-CSID routes](#auto-advertise-service-sids), wait for peers to discard stale routes and verify that the wider prefixes are gone. Before reverting to a build without uB6, delete each `END_B6_ENCAPS_NEXT` and `END_B6_ENCAPS_REPLACE` SID with `vinbero sid delete --trigger-prefix "$prefix"`, using the prefix from `vinbero sid list`.
2. If reusing pins on a build without headend `paths`, [unregister each plugin declaring them](#pin-compatibility-conditions). Also unregister controllers whose XDP map grants the target cannot read. For each plugin, set `name` to its registered name, run `vinbero plugin cplane unregister --name "$name"` and check for success before proceeding.
3. If the target reads only version 1, check `local-sids/state.json` in the cplane store. Any draining SID or nonzero `generation` or `high_generation` keeps the inventory at version 2. If the inventory is at version 2, the target cannot start. In that case, remove the affected names, including successors, on the current daemon. Unregister their owners if needed. If the inventory exists, verify `version` is 1 with `cat /var/lib/vinbero/cplane-plugins/local-sids/state.json` even if no drains remain.
4. If an operator-configured SR Policy contains `lists`, an older version without support for it cannot read `state.json` and will not start. Change it to a single segment list before reverting.
5. Stop vinberod. If you need the pre-upgrade file, check it against the current devices and plugin state first. Restoring it discards later changes. With the default paths, run `cp -a /var/lib/vinbero/before-upgrade/state.json /var/lib/vinbero/state.json`.
6. If the target rejects the pins, including pins with [`BPF_F_RDONLY_PROG`](#moving-to-bpf_f_rdonly_prog), follow [Rebuilding pinned maps](#rebuilding-pinned-maps) and use the target build for the final start. Otherwise start that build with the original options. Repeat the checks in step 4 of the upgrade.

## Restart checklist

If the schema changed and the pins are incompatible, [rebuild the pinned maps](#rebuilding-pinned-maps) instead of following this checklist. For a routine restart, proceed as follows.

1. If possible, drain traffic through upstream routing, for example by reducing SIDs or detaching through BGP
2. Stop `vinberod`
3. (If needed) run `ip link set dev <iface> xdp off`. Do not run it with `graceful_restart` (the next daemon takes over the links left in place)
4. Restart with the original options (for example, `vinberod --bgp-enabled -c vinbero.yml` for BGP) → restoring Ethernet Segments and L2 headend circuits, Bridge/VRF reconcile, restoring vrf_ids, runtime ACs and the ingress policy, XDP attach (takeover with `graceful_restart`), and restoring the bindings and locators created through the API all run automatically
5. Reapply SIDs / Headends:
   - `pin_maps.enabled: false`: reapply everything from the external controller
   - `pin_maps.enabled: true`: entries put in through RPC are restored from bpffs, so there is no need to reapply them. Startup normally removes earlier BGP headends and EVPN entries across VRFs even with BGP off ([startup cleanup](vrf.md#removing-bgp-entries-at-startup)). With BGP and GR, eligible same-ASN entries can forward until the [sweep](#graceful-restart). Check [SR Policy references](#in-memory-numbering-and-pinned-references) separately.
   - L2 headend circuits, locators, Ethernet Segments, auto-advertised service SIDs, and, with `--bgp-enabled`, local SR Policies, local MUP routes and operator BGP advertisements come back from `state.json` in either case, so there is no need to reapply them
6. XDP plugins are loaded again from their registration records, so there is no need to register them again. Register again with `vinbero plugin register` only when changing the ELF. A plugin that fails the new version's checks is not loaded and its slot stays empty, so check the log for warnings ([plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel)). Control-plane plugins are restored from the plugin store too, but a native one only while the new daemon has the same native identity, which a build changes when it changes the Go version, `go.mod`, `go.sum`, or the Go sources of the control-plane SDK or the native adapters (`identity.go` lists them). Otherwise it is left unrestored (`native implementation identity changed` in the log and in `vinbero plugin cplane stats`): its forwarding state stays pinned and the routes delegated to it stay away from the built-in applier, but nothing is updated until it is registered again under the same name with the flags it was registered with (`vinbero plugin cplane register --name <plugin> ...`, [cplane-plugin.md](cplane-plugin.md#when-a-stored-registration-fails-current-checks))
7. Confirm health by watching traffic (`vinbero stats show`, `stats slot show`)

## Possible future extensions

- Graceful restart for the MUP uplinks that cplane plugins write
- A schema migration tool (applying capacity changes without downtime, with something like `vinbero admin pin-migrate`)

These are not implemented. Today `pin_maps.enabled: true` keeps the data, but changing capacity/schema needs a reload. XDP is attached again at every startup unless `graceful_restart` is enabled.
