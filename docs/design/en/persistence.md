# Persistence and behavior on restart

This page sums up what remains after a restart of the daemon (`vinberod`) and after a restart of the host, by what created it. It is the basis for deciding, in operations scripts and configuration management such as Ansible, which resources have to be applied again.

## What survives a restart

State is kept in three places: `state.json`, the cplane store (enabled by default), and the XDP plugin records (`xdp-plugins/`). All three are on disk, so they come back after a host reboot too. Entries in BPF maps remain in the kernel only with `settings.pin_maps.enabled: true`, and a host reboot loses them. Routes received over BGP come back when the session comes up and the routes are received again.

The table shows what remains after a stop and start of the daemon (with and without pins) and after a host reboot. With `graceful_restart`, more survives, because forwarding continues during the stop ([Graceful restart](#graceful-restart)).

| What was created | Restart with `pin_maps` | Restart without `pin_maps` | Host reboot |
|---|---|---|---|
| Bridges and members (`vrf bridge-attach`, `vrf bridge-member-add`) | Kept (the kernel device); taken over after a check against `state.json` | The same | Rebuilt from `state.json` |
| VRF devices (`vrf create`), vrf_ids, runtime ACs (`vrf ac-add`), the ingress policy (`vrf policy`) | The device is kept; the vrf_id, ACs and policy come back from `state.json` | The same | Rebuilt from `state.json` |
| Devices attached at runtime (`device attach`; those whose interface exists) | Attached again from `state.json` | The same | Attached again |
| L2 headend circuits (`hl2 create`) | The `headend_l2_map` entry is kept and used as is when it matches the `state.json` record; a mismatch deletes it | Rebuilt from `state.json` | Rebuilt from `state.json` |
| Locators (`locator create`) | Registered again from `state.json` | The same | The same |
| Ethernet Segments (`es create`) | Restored from `state.json`; `graceful_restart` keeps the earlier DF and members | Restored from `state.json` | Restored from `state.json` |
| VRF BGP bindings (`vrf-bgp bind`) | Restored from `state.json` | The same | The same |
| Auto-advertised service SIDs ([conditions](#auto-advertise-service-sids)) | Pinned entries are taken over (`graceful_restart`); otherwise rebuilt with the SIDs in `state.json` | Rebuilt with the SIDs in `state.json` | Rebuilt with the SIDs in `state.json` |
| Operator BGP advertisements, MUP routes, local SR Policies (`bgp advertise-*`, `mup create`, `sr-policy`) | Re-registered from `state.json` before the neighbors connect, in a start with `--bgp-enabled` | The same | The same |
| Entries written directly into maps and SID holds (`sid`, `hv4` / `hv6`, `peer`, `vt`, `fdb` create) | Kept | Lost; apply them again with the same command | Lost; apply them again with the same command |
| Routes received over BGP (VPN, EVPN, MUP, SR Policy) | Deleted at startup and restored when the routes are received again; `graceful_restart` keeps them until the sweep | The same | The same |
| XDP plugin programs (`plugin register`) | The recorded ELF is loaded into the same slot again | The same | The same |
| Control-plane plugin registrations (with `--bgp-enabled`) | Restored from the cplane store | The same | The same |
| Control-plane plugin local SIDs | Pinned entries remain; with `--bgp-enabled` they are taken over when the declaration matches | Lost; with `--bgp-enabled` rebuilt at the address recorded in the cplane store | Lost |
| Routes written by control-plane plugins (headend, EVPN, SR Policy candidates) | Kept; with `--bgp-enabled` a declaration or replay takes them over | Lost; with `--bgp-enabled` rebuilt from declarations and replay | Lost |
| Entries in XDP maps granted to a controller (`MAP`) | Kept; the pins under `plugin_maps/` are opened before the load, and `graceful_restart` holds them until the declaration arrives | Lost; the controller builds the table again from its input | Lost |
| Plugin publications (`publish`) | Lost; readers receive `pending` until the publisher declares again | The same | The same |
| Observed state (`observe`) | vinberod passes the current values at every start | The same | The same |
| Learned MACs | The `fdb_map` entries are kept; MACs that point at a deleted peer are deleted | Lost; the FDB watcher reads them again from the kernel bridge where it still has them | Lost; learned again from traffic |
| Statistics (`stats_map`, `slot_stats_*`) | Lost (reset) | The same | The same |
| The XDP / TC attachment | Detached; `graceful_restart` takes over the pinned links | Detached | Detached |

An L3 tenant built only through the API (VRF devices, ACs, device attach, bindings, locators, auto-advertise) and an L2 segment built with EVPN auto-advertise (bridges, members, ACs, circuits, bindings, locators) come back without applying anything again, even with `pin_maps.enabled: false`. Routes and policies registered with `bgp advertise-*`, `mup create` and `sr-policy create` are also kept in `state.json` and come back on a restart with `--bgp-enabled`.

A plugin that computes paths from BGP-LS (`srpce` and the like) computes them again from the replay and the registration the store keeps (its input policy, origin and intents). A start that cannot create the store restores no plugin, and a start that cannot read `state.json` stops ([Persistence layer](#persistence-layer-statejson)).

By default (`pin_maps.enabled: false`), an external controller is the source of truth. With `pin_maps.enabled: true`, data plane entries also remain in the kernel, so the daemon can run statefully on its own. A host reboot loses the pins in bpffs, so the rows that rely on pins behave as in the "without pinned maps" column. With `graceful_restart`, the earlier programs keep forwarding with the earlier maps during the stop, and the new daemon replaces them with its own at the end of startup. What happens when routes change during a stop is described in [Graceful restart](#graceful-restart).

## Persistence layer: `state.json`

`state.json` persists Network Resources (bridges / VRFs), devices attached at runtime, the vrf_ids of VRF objects and the ACs added at runtime, VRF BGP bindings created through the API, L2 headend circuits, locators, Ethernet Segments, the VRF ingress policy, auto-advertised service SIDs, the operator's local SR Policies / MUP routes / BGP advertisements, and the runtime BGP peers / policies / IRBs. It is stored at `settings.state_path` (default `/var/lib/vinbero/state.json`).

Control-plane plugin modules and their registrations are saved in a separate [cplane store](cplane-plugin.md). Its default directory is `settings.cplane_plugins.path` (`/var/lib/vinbero/cplane-plugins`). With the store enabled, `local-sids/state.json` also holds local SID names and addresses, locator definitions and dispatch declarations, and `local-sids.version` records that this has been set up. 
The allocations are reserved at startup with or without `pin_maps`. When a plugin declares the same SID again and the pinned entry matches the declaration, the entry is kept and only the decap grant is written (the grant map is not pinned). A declaration that changes the locator, the argument length or the decap VRF moves the SID to a new address while the old SID, pinned as recorded, drains. A declaration that changes only the slot or the aux rewrites the entry in place while the daemon runs, but the first declaration after a restart removes and reinstalls it, so the SID stops meanwhile. A SID whose decap VRF is no longer the same VRF object (the VRF was deleted and created again under its name) is neither taken over nor installed again at its address; its name moves to a new generation's address, and the old entry is deleted (held when `sid_hold_time_sec` is set). 
The aux index is read from the pinned entry, and the VRF ifindex is resolved again at that point. If the inventory is missing or corrupt, startup is refused. With the store disabled, SID names live only in memory. For details, see [Local SIDs and daemon restart](cplane-plugin.md#local-sids-and-daemon-restart).

If the store directory does not exist and cannot be created (a read-only file system, a container started without the volume), vinberod logs a warning and runs without the store. Nothing is restored, and the control-plane plugin RPCs answer `failed_precondition` with an error that names the path, so no plugin is registered that a restart would lose. A store directory that exists stops the start when it cannot be opened (read, or written on its first use), because the plugins in it would be lost. A path through a symbolic link whose target is missing (a volume that is not mounted there) stops the start too.

At startup the ResourceManager in `pkg/netresource/manager.go`:

1. reads `state.json` and checks the recorded bridge / VRF devices over netlink. A VRF recorded on a table in 253–255 stops the start first ([vrf.md](vrf.md#kernel-device-facet)). When two device records list the same port (a state written by a version that moved a port without fixing the old record), the port stays with the device that holds it now, the other record loses it, and a warning is logged. When no device holds it, it stays with the last record that declares it as a member (bridges first, then VRFs)
2. recreates a missing device (the equivalent of `ip link add`)
3. adopts an existing one with the same validation and convergence as Create (type check, up, missing members enslaved, the VRF table's unreachable default, the ifindex update). At startup, the members a record declares are taken back from other masters, and a member missing from the host stops the start. A Create at runtime takes no member the request does not name and does not fail when the host lacks one ([vrf.md](vrf.md#kernel-device-facet))
4. flushes a change over `vrf create` or `vrf bridge-attach` to disk as it is made

A create, an adopt and the startup reconcile save the unreachable defaults as pending when the table does not have the route yet (`unreachable_default_pending`). If vinberod ends before a VRF record is saved, the next start passes the pending families to that table's VRF record. A start that fails partway saves only the ownership of these routes before it stops, and the next start decides the rest again ([vrf.md](vrf.md#kernel-device-facet)). This is why `vinbero vrf show` lists the same BRIDGE / BD_ID after `sudo reboot`.

Robustness rests on four properties.

- Writes are atomic: a temp file in the same directory is written, fsynced and renamed, and the directory is fsynced, so a crash or ENOSPC during a write leaves the previous `state.json` intact
- Changes that arrive together are saved in one write (group commit). An RPC returns success only after the write that includes its change has been fsynced. Adding and removing ACs and attaching and detaching devices release their locks before waiting for the write, so pod churn does not make those RPCs queue one fsync at a time
- A failed save is returned as an RPC error. The device, bridge and VRF RPCs do not roll back the kernel device or the in-memory record; the next successful save rewrites everything. The other records' RPCs change nothing and fail (see each section)
- The boot reconcile is fail-closed. An entry that cannot be materialized (a member NIC gone, its name taken by another kind of link) stops the start with an error that names the entry and the repair (restore the device or remove the entry). Continuing with a stale ifindex would make the FDB watcher, EVPN and the SID reference guards work on the wrong index. A `state.json` that does not parse also stops the start

VRF objects are saved in `vrf_objects`: `next_vrf_id` is the next id to assign, and `entries` holds each VRF name's `vrf_id` and `runtime_acs`. In `runtime_acs`, `remove_with_interface` marks an AC to remove when its interface disappears ([vrf.md](vrf.md#ingress-facet)). VRFs without a kernel device are here too. `config` says the VRF was created by the startup load (from the config file or a device / bridge record).

```json
"vrf_objects": {
  "next_vrf_id": 3,
  "entries": [
    {"name": "tenant-a", "vrf_id": 1, "runtime_acs": [{"interface": "vb1a2b3c", "vlan": 0, "remove_with_interface": true}]},
    {"name": "tenant-b", "vrf_id": 2, "config": true}
  ]
}
```

A state without `vrf_objects` is still readable; ids are assigned at startup and recorded from the next save. The next states are refused, because each could give a deleted VRF's id, or the reserved id 0, to another VRF.

- `vrf_objects` is present but `next_vrf_id` (1 or more) or `entries` is missing
- `next_vrf_id` exceeds the maximum 4294967294
- an entry has a `vrf_id` equal to or above `next_vrf_id`

When a pinned map holds state for a vrf_id that `state.json` does not record (the state file was lost or could not be saved), startup assigns ids above that one and deletes that id's headend entries. For the startup order and how an AC whose interface is gone is handled, see [vrf.md](vrf.md#persistence-and-boot).

The `state.json` format is an internal implementation detail; hand-editing is not supported. Use the `vinbero` CLI (the exceptions are the repair steps the start names, removing records before a downgrade, and moving a bridge record to another owning VRF).

### VRF BGP bindings

A binding created or changed with `vinbero vrf-bgp bind`, `vrf-bgp update`, `vrf-bgp rt add` / `rt remove` or `vrf-bgp family add` / `family remove` (including the bindings a CNI ADD makes) is saved in `runtime_vrf_bindings`. The whole binding is saved, L3 and L2 alike, and `vrf-bgp unbind` removes it. The config's `bgp.vrf_bindings` are not saved. `max_prefixes`, `mup_gtp4_source_prefix`, `endpoint_behavior` and `evpn_rt5` are also saved when they are set.

At startup:

- when the config binds the same VRF in `bgp.vrf_bindings`, the config wins; the saved binding is dropped from `state.json` with one warning. Removing that binding from the config later does not bring the saved one back
- a change made over the API to a VRF the config binds is applied to memory and the data plane but not saved; the next start returns to the config's binding
- the restore happens with or without BGP, before the BGP sessions start, before routes are received, before auto-advertise and before plugins are restored
- a VRF a binding names stays with its vrf_id even when the config no longer declares it
- a binding that names a family this start does not have (an opaque family removed from `bgp.global.opaque_families`, say) comes back with that family and one warning. The family does not take effect, and `vinbero vrf-bgp list` shows it as `pending` with the reason. It takes effect on the first start that has the family, or after the family is added. `vrf-bgp update` sends the binding's families again, so it is refused while a family is pending
- a saved binding with the former opaque family `ls` is shown as `pending`. BGP-LS cannot be bound to a VRF; set it up under another name with its families and route targets
- a binding whose `endpoint_behavior` names a plugin codepoint advertises no routes until the plugin declares its SID again ([srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal))
- when auto-advertise cannot be enabled (the locator it names is missing: the config won and it was dropped, the state came from a version that did not save locators, and so on), a warning is logged and the start continues. The binding stays and only auto-advertise stops. Register the locator and run `vrf-bgp bind` with the same content to start advertising. For a config binding, failing to enable the VPN routes' auto-advertise stops the start; EVPN auto-advertise only logs a warning and continues for either kind ([vrf.md](vrf.md))

A binding RPC returns success only after the write to `state.json` succeeds. A failed RPC changes no binding, so repeating it retries. `bind` writes to `state.json` before using the binding for imports and EVPN advertisements, and `unbind` removes it from `state.json` before detaching it. If vinberod stops after the write but before the RPC returns, the start uses what was written.

- a `state.json` without `runtime_vrf_bindings` reads as having no saved binding
- a `state.json` with a field in a binding record that this version does not know is refused at startup: silently dropping an import restriction a newer version wrote could import another tenant's routes
- a version that does not know `runtime_vrf_bindings` reads none of it and removes it on its next write of `state.json`. Copy `state.json` before a downgrade
- a version that cannot read an AS number above 65535 as a decimal advertises the `70000:100` this version saved as `65535:100`. A binding made with the dotted `1.4464:100` also becomes decimal at its next save. On a downgrade, use the copied `state.json` or bind again in the dotted form

### L2 headend circuits

A circuit created with `vinbero hl2 create` (`HeadendL2Create`, CNI included) is saved in `runtime_l2_circuits`. `hl2 delete`, `hl2 flush` and removing the interface (the link watcher removes its circuits) remove it there too. A circuit is keyed by ifindex and VLAN like `headend_l2_map`, and `interface` and `mac` are the name and hardware address at creation (or after a rename the daemon saw).

At startup a circuit comes back only when the interface of the saved ifindex still has the same name and hardware address. Startup does not guess.

- when the interface is gone, an interface with the same name was created again at another ifindex, or another interface uses the ifindex (a different name or hardware address): the circuit is not restored, its record is deleted and a warning is logged. If the pinned map still has an entry for that key, it is deleted too, because the new interface must not inherit the old circuit. Create the circuit again on that interface if it is needed
- when they match, the entry and the ESI are written again. With pinned maps the entry remains and the ESI (`headend_l2_ext_map`) is gone, so this restores it

The link watcher writes a rename or a hardware address change into the record while the daemon runs. A rename that happens while the daemon is down does not restore the circuit.

The restore happens right after the state is read, before the VRF table reconcile and before XDP attach. Whether a table may be closed depends on `headend_l2_map`, so a table with a saved circuit stays open with or without pins ([vrf.md](vrf.md#outer-route-of-an-encap)).

An RPC returns success only when it writes both `headend_l2_map` and `state.json`.

- create: writes the map and then saves; a failed save restores the map and returns an error
- delete: saves the record with a deleting mark (`deleting`), removes it from the map, deletes the record and saves again. A failed map delete or final save returns an error with the record still marked; repeating the delete or the next start completes it. Startup does not restore a circuit marked for deletion, and deletes its pinned map entry
- `hl2 flush` does the same: it marks every circuit, empties the map and deletes the records
- deleting a circuit whose interface is gone removes it and succeeds when the record with that name and VLAN is still there and no other interface holds its ifindex (before the link watcher removes it, say), even though the name no longer resolves. When another interface holds the ifindex, or with neither a record nor an entry, it returns `not_found`

If the daemon is killed between the map write and the save of a create, the pinned map keeps an entry with no record. The RPC did not return success. An entry with no record is not imported and is left as it is (creating it again records it).

- a `state.json` without `runtime_l2_circuits` reads as having no saved circuit
- a record with a field this version does not know, two records for the same ifindex and VLAN, or a record whose mode or ESI cannot be interpreted stops the start
- a version that does not know this field reads none of it and removes it on its next write of `state.json`. Copy `state.json` before a downgrade and create the circuits again

### Locator

A locator registered with `vinbero locator create` (`LocatorCreate`) is saved in `runtime_locators` in registration order, and `locator delete` (including `--force`) removes it. The config's `bgp.locators` are not saved. `prefix` is stored with its host bits cleared, and `behavior` is `classic`, `usid` or `replace_csid`.

At startup, with or without BGP, the locators are restored in registration order after the cplane plugin SID reservations and (in a start with BGP) the config locators, and before the BGP applier, the exporters, the plugins, the sessions and the RPC server. Because the reservations come first, a function a plugin holds is in use by the time the locator is back. Because this is before bindings are applied and advertised, auto-advertised SIDs, the encap source of received routes (`bgp.global.source_locator`) and plugins' locator references use the restored locators from the start.

- when the config declares a locator with the same name in `bgp.locators`, or a config locator has the same prefix, the config wins; the saved locator is dropped from `state.json` with one warning
- a change over the API that creates a locator with a name the config declares, or deletes one, is applied to memory but not saved. The name belongs to the config with or without BGP
- a locator that could produce an IPv4-mapped SID (inside `::ffff:0:0/96`) cannot be registered. One a version saved earlier is dropped from `state.json` with a warning
- a locator whose prefix includes the unspecified address or the loopback address (`::/127`), a link-local address (`fe80::/10`) or a multicast address (`ff00::/8`) is registered with one warning, both at startup and over the API. Part of its SIDs could be such an address, so VPN, MUP and EVPN routes carrying such a SID are refused
- allocations from a restored locator prefer the SIDs recorded in `service_sids` ([Auto-advertise service SIDs](#auto-advertise-service-sids))
- an address a locator can build from a function cannot be used for another allocation while an entry, a hold or a reservation has it. Deleting a SID that had no entry leaves a reservation another operation took before the write
- SIDs an earlier run's auto-advertise or EVPN exporter made and this start did not take over are deleted by the graceful restart sweep with `graceful_restart: true`, and at startup with `false`. A start with BGP disabled does not register the config locators, so it leaves such SIDs in place
- automatic allocation hands out free functions in position order, going round the auto range one lap at a time. Neither the position nor the freed functions are saved, so after a restart the position starts at the beginning of the range and functions freed before the restart are not skipped
- changing the action of the same prefix keeps its function in use. When nested locators can build the same address, force-deleting one still leaves the address unallocatable from the remaining locator

On create, the SID list is checked, the locator's name and prefix are reserved, and then `state.json` is saved. The manager's lock is released during the save, so another locator can allocate then. On delete, the locator is checked for use, its allocations are stopped, and it is saved. When a read of the list or a write before the rename fails, the change is reverted. When only the directory sync after the rename fails, the change stays in the file and in memory, a warning is logged, and the next save rewrites it.

- a `state.json` without `runtime_locators` reads as having no saved locator
- a record with a field this version does not know, an empty name, a prefix or behavior that cannot be interpreted, bit lengths that do not add up, or two records with the same name or prefix stops the start. A record that does not match the cplane plugins' SID reservations and layout also stops the start
- a version that does not know this field reads none of it and removes it on its next write of `state.json`. Copy `state.json` before a downgrade and either declare the locator in the config or register it again

### Ethernet Segment

An Ethernet Segment created with `vinbero es create` (`EsCreate`) is saved in `runtime_ethernet_segments` in ESI order. `es df-set` / `es df-clear` rewrite the record's DF, and `es delete` removes it. `df_pe_src_addr` is the DF the operator chose; the DF the BGP election writes is not recorded. `rd` is the RD used for the RT4 auto-advertise, and it is kept only here because `esi_map` has no room for it.

An Ethernet Segment comes back from `state.json` with or without `pin_maps`. `esi_map` and `esi_peer_map` are pinned too, but are treated as state rebuilt at every start (`pinnedRebuiltMaps` in `pkg/bpf/bpf.go`). The restore writes `esi_map` from `state.json` and deletes entries `state.json` does not have. `esi_peer_map` is written by the BGP applier from the RT4s it receives.

- the restore happens right after the state is read and before the L2 headend circuits, before the VRF table reconcile, the EVPN sweep, XDP attach and BGP
- a record has no interface, so it is restored without a check. Whether a circuit with an ESI comes back follows the circuit rules (ifindex, name and hardware address match); a circuit whose interface is gone does not come back, but its Ethernet Segment does
- at startup the recorded DF is written to `esi_map` and stays the DF until the BGP election receives another PE's RT4 for that segment. The exception is a segment with an `rd` while EVPN auto-advertise is enabled: when its ESI is acceptable, the BGP election decides the DF at startup ([srv6_bgp.md](srv6_bgp.md#multi-homing-rt4--df-election--split-horizon))
- an ESI in the state file or in a circuit that is not in an acceptable form does not stop the start. Both are restored to the data plane with a warning that names the ESI, but the Ethernet Segment takes no part in the startup DF election and advertises no RT4. Delete it with `vinbero es delete` (the circuit with `hl2 delete`) and create it again with a valid ESI
- in a start with BGP enabled, the DF of local-attach segments is elected again after the sessions start, and the RT4 of a segment with an `rd` is advertised when EVPN auto-advertise is enabled
- in a `graceful_restart` start with `pin_maps` and BGP enabled, the DF and members the earlier run left in `esi_map` and `esi_peer_map` stay until the first EVPN End-of-RIB from a peer (or the sweep when none arrives) ([EVPN entries under graceful restart](#evpn-entries-under-graceful-restart))

An RPC returns success only when it writes both `esi_map` and `state.json`. Create writes the map and then saves; a failed save restores the map. Delete removes the map entry and then saves; a failed save writes the entry back. After a failed create or delete the BGP applier reads the segments from the map again, because an RT4 received meanwhile may have seen the entry before it was written back. `df-set` / `df-clear` work the same way and restore the previous DF on failure. If the daemon is killed between the map write and the save, the next start begins with the content of `state.json`.

- a `state.json` without `runtime_ethernet_segments` reads as having no saved Ethernet Segment
- a record with a field this version does not know, an ESI (all zeros included), address or `redundancy_mode` that cannot be interpreted, or two records with the same ESI stops the start
- a version that does not know this field reads none of it and removes it on its next write of `state.json`. Copy `state.json` before a downgrade and create the Ethernet Segments again

### VRF ingress policy

The ingress policy set with `vinbero vrf policy` (`VrfSetPolicy`) — default-deny and the deny action — is saved in `runtime_vrf_policy`. There is one policy for the whole daemon.

- when the config file has a `vrfs.default_deny` or `vrfs.deny_action` key, the policy belongs to the config even when the value equals the default. Changes made with `vrf policy` are then applied to memory and the data plane but not saved, and the next start returns to the config's value. A saved policy is dropped from `state.json` with one warning
- when the config writes no policy, the saved policy is restored at startup after the config's VRFs are read and before `ingress_vrf_map` and the policy are written (before XDP attach). The restored policy applies from the first packet after the attach

An RPC returns success only when it writes both the data plane and `state.json`. A failed save restores the previous policy in memory and the data plane and returns `internal`.

- a `state.json` without `runtime_vrf_policy` reads as having no saved policy (the config's value is used)
- a record with a field this version does not know, or with a `deny_action` other than `drop` / `pass`, stops the start
- a version that does not know this field reads none of it and removes it on its next write of `state.json`

### Auto-advertise service SIDs

The SIDs the auto-advertise exporter creates — L3 End.DT4 / End.DT6 / End.DT46 and EVPN End.DT2 / End.DT2M — are saved in `service_sids` in SID order with the VRF name they belong to (for EVPN, the `bd_id` and the VRF name). Creating a SID adds a record, and an explicit disable such as a VRF unbind or a bridge detach removes it. A normal shutdown (`SIGTERM` and the like) keeps the records, so the next start assigns the same SID values to the same VRFs and bridge domains again, with or without `pin_maps` and `graceful_restart`.

```json
"service_sids": [
  {"sid": "fd00:1:1:10::", "vrf": "vrf-a", "behavior": "End.DT4"},
  {"sid": "fd00:1:1:11::", "vrf": "vrf-a", "behavior": "End.DT6"},
  {"sid": "fd00:1:1:12::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2"},
  {"sid": "fd00:1:1:13::", "vrf": "evi100", "bd_id": 100, "behavior": "End.DT2M"}
]
```

- a normal restart (`graceful_restart: false`): the saved SIDs of the enabled VRF bindings and bridge domains are reserved on their locators at startup before other allocations (new VRFs, plugin restore), and the exporter installs entries with them again. When the `default_locator` changed, or another fixed SID or a plugin took the function, a new SID is assigned and the record is updated. Records of VRFs and bridge domains that were disabled are cleaned up automatically
- `graceful_restart: true`: in a start with pinned entries, an End.DT4 / End.DT6 / End.DT46 entry is taken over when the recorded VRF name and behavior match and the VRF device's ifindex equals the entry's ifindex. An EVPN End.DT2 / End.DT2M entry is taken over when the behavior and locator match, the `service_sids` record has the same behavior and `bd_id`, and the entry's `bd_id` and the bridge's ifindex belong to that bridge domain. A bridge domain with no matching entry gets the saved SID first, as in a start without pinned entries. When a locator was force-deleted and created again under the same name with another prefix or layout, SIDs the new locator does not hold are not taken over; they are allocated from the new locator and the old ones are deleted by the sweep
- a previous End.DT2 / End.DT2M entry whose `bd_id` and bridge ifindex pair no longer belongs to any bridge domain is deleted before this start enables its bridge domains. For each SID deleted, vinberod logs `graceful restart: the bridge domain an L2 service SID of the earlier run was minted for no longer has the bridge device it decaps into; removing the SID now`
- at startup, when the recorded VRF is gone or its device now has another ifindex than the entry, the SID is deleted at once. One line per SID is logged: `graceful restart: the VRF a service SID of the earlier run was minted for no longer has the device it decaps into; removing the SID now`. A SID that cannot be deleted stays until the sweep, but no VRF takes it over
- when the start reads a `state.json` without `service_sids`, or the daemon stopped before it could write the records, a SID has no record. With `graceful_restart: true`, no VRF takes over an unrecorded SID; a new SID is created and advertised, and the earlier one is deleted by the sweep. One line per SID is logged: `graceful restart: no record names the VRF of a service SID of the earlier run`
- a failed record write does not stop the SID creation or deletion. A warning is logged, the record change stays in memory, and it is written with the next `state.json` write
- a record with a field this version does not know stops the start. A record whose SID, VRF / `bd_id` or behavior cannot be interpreted is skipped with a warning
- a version that does not know `service_sids` reads none of it and removes it on its next write of `state.json`. When downgrading to a version that reads `service_sids` but not `bd_id`, an EVPN record (with `bd_id`) makes the start refuse it as an unknown field, so remove the EVPN records from `service_sids` or copy `state.json` before the downgrade

While a `graceful_restart: true` start has pinned entries and links and the daemon is down, the earlier programs keep forwarding with the earlier entries. If another VRF is created on the same ifindex meanwhile, packets for that SID decapsulate into that VRF until the start deletes the SID.

### Operator BGP advertisements, MUP, and local SR Policies

The following BGP control state registered over the API is saved in `state.json` with or without `pin_maps`.

- `runtime_sr_policies`: local SR Policies registered with `SrPolicyCreate` / `SrPolicyUpdate` (including `advertise: true` and route targets). `SrPolicyDelete` removes them
- `runtime_mup_routes`: local MUP routes registered with `MupCreate` / `MupUpdate` (ISD / DSD / T1ST / T2ST). `MupDelete` removes them
- `runtime_bgp_routes`: routes advertised by hand with `BgpRouteService` (`bgp advertise-vpn` / `advertise-unicast` / `advertise-sr-policy` / `advertise-evpn-*` / `advertise-mup`). The matching `bgp withdraw*` removes them

- the restore runs only in a start with `--bgp-enabled`, after the GoBGP speaker starts and the locators / VRF bindings / cplane plugins are restored, and before the BGP neighbors connect (`addBGPPeersThenListen`). Every route is in the RIB before the first Update / End-of-RIB after the connection, so `sr-policy list`, `mup list` and the `withdraw` / `delete` RPCs work as before after a restart
- a start without `--bgp-enabled` does not touch these fields and keeps the records as they are
- an RPC saves `state.json` once, after processing all entries. Create and update RPCs apply each entry to the applier, GoBGP and memory before saving; when the save fails, the RPC rolls back every entry it changed, newest first. Delete and withdraw RPCs remove the records from memory, save, and then withdraw the routes; when the save fails, nothing is withdrawn and an error is returned for each entry whose route would have been withdrawn and each entry whose record would have been deleted
- when the client cancels or the deadline passes, entries not yet processed are skipped with an error that says so; entries already processed are saved. While an RPC is processing, other RPCs that change routes through `MupService`, `SrPolicyService` or `BgpRouteService` wait for it. List RPCs do not wait and show the entries processed so far
- a key these fields do not know stops the start, as with the other runtime records
- records written by earlier versions are cleaned up at startup. Records from a version that saved T1ST per TEID are reduced to the last one in the file that could be restored; the earlier ones are logged in a warning and removed. Two T2STs that differ only in bits past `teid_len` are treated the same way, keeping the later one. A MUP route without `route_targets_from` is recorded as taking its route targets from the binding when the saved `route_targets` equal the binding's current export RTs, and `state.json` is rewritten in that form. To fix them, send the route targets again with `mup update`. Every MUP route record this version writes has `route_targets_from`, so an earlier version does not start on a `state.json` this version wrote
- a route made by `mup create` without `next_hop` is advertised with `bgp.global.next_hop`, and its record saves no next hop. Restarting with another `bgp.global.next_hop` advertises the new one. Sending the output of `mup list` to `mup update` fixes the next hop shown there
- ISD takes its SID Structure, and DSD its End.DT* behavior, from the SID function that covers the SID ([Advertisement wire format](srv6_bgp.md#wire-format-of-advertisements)). With `pin_maps.enabled: false`, a SID function made with `sid create` is lost on a restart, so a restored route is advertised with the structure that comes from the locator until the function is created again. Creating the function again re-advertises the route with the value derived from it

### Runtime BGP peers, policies, and IRBs

The BGP peer and policy state registered over the API, and IRBs, are also saved in `state.json` with or without `pin_maps`.

- `runtime_bgp_peers`, `runtime_bgp_peer_groups`, `runtime_bgp_dynamic_neighbors`: peers, peer groups and dynamic neighbor ranges added with `PeerAdd` / `PeerUpdate`, `PeerGroupPut` and `DynamicNeighborAdd`, including the admin state. `PeerDelete`, `PeerGroupDelete` and `DynamicNeighborDelete` remove them. Authentication is saved as a reference (`file:` / `env:`); the secret itself is never saved
- `runtime_tcp_ao_keychains`: TCP-AO keychains registered with `TcpAoKeychainPut` and the reference to their master key
- `runtime_bgp_defined_sets`, `runtime_bgp_policies`, `runtime_bgp_policy_assignments`: defined sets, route policies and policy assignments registered with `BgpPolicyService`
- `irbs`: IRBs attached to a bridge domain with `VrfIrbAttach` (the L3 VRF, the anycast gateway MAC and addresses, the mode, ARP / ND suppression)

- the BGP records are restored only in a start with `--bgp-enabled`, after the GoBGP speaker starts and before it listens. The order is defined sets, policies, policy assignments, then keychains, peer groups, peers and dynamic neighbor ranges. A start without `--bgp-enabled` keeps these fields as they are. IRBs are restored at every start, after the bridges and VRFs they use
- a record the config file now declares with the same name, address or prefix is taken from the config, and the saved record is removed with a warning
- an unusable record stops the start: a key this version does not know, a value that does not parse, an authentication reference a record being restored cannot resolve, or an IRB that cannot be configured. A change that would save a peer whose keychain has no `send_id` is refused by the API
- when a saved peer, peer group or dynamic neighbor range names something this start does not have (a peer group, a keychain or `send_id`, a family, a policy, an authentication or import protection the peer group no longer matches), the start does not fail: it leaves that record out and logs one warning per record. The record stays in `state.json` and joins on the first start that has what it names. Until then `list` shows it as `pending` with the reason, and it can be deleted. The address of a pending peer is registered in GoBGP as an administratively down neighbor and is not taken by a dynamic neighbor range
- a saved policy that names a defined set or family this start does not have, and a saved policy assignment that names a missing or pending policy, are also left out with one warning per record. The record stays and `list` shows `pending` with the reason. A pending assignment passes nothing even when its saved default action is accept. A pending assignment that targets a peer's address keeps that address closed, and `vinbero bgp peer list` shows the assignment as the reason
- to delete a pending peer and register it again, **stop the peer first or delete every dynamic neighbor range that contains its address**. A remaining range takes in the peer that retries the connection between the delete and the new registration. Delete ranges added over the API with `vinbero bgp dynamic-neighbor delete`; for ranges declared in the config file, remove them from the file and restart vinberod. The steps are:
  1. set or delete each pending assignment on that address (`vinbero bgp policy assign set` or `delete`). When neither direction is pending, the assignment's hold is released
  2. the pending peer itself still holds the address. Delete the peer, register it again if needed, and then resume the peer or restore the ranges
- when an RPC on a runtime peer fails, GoBGP is returned to the recorded content: a failed `PeerAdd` removes the peer from GoBGP again, a failed `PeerUpdate` restores the previous settings, and a failed `PeerEnable` / `PeerDisable` restores the previous admin state. A failure to restore is logged
- when the soft reset after a policy assignment change fails, the change itself is in effect, so it is saved and the RPC returns the reset error. Retry it with `vinbero bgp peer reset --neighbor <peer> --direction soft-in` (or `soft-out`)
- a `PeerUpdate` with `do_soft_reset_in` also performs the inbound soft reset when the update needs one, and returns `needs_soft_reset_in: false`. Without it, no reset is done and `needs_soft_reset_in` reports whether one is needed. The outbound side is never reset by an update. When an update changes a peer's export policy, routes already advertised are evaluated again only after `vinbero bgp peer reset --neighbor <peer> --direction soft-out`
- vinberod versions older than these fields (v0.1.1 and earlier) do not read them and remove them on their next write of `state.json`. Copy `state.json` before such a downgrade
- a `runtime_bgp_peers` record with `passive_set`, `ebgp_multihop_set` or `add_paths_receive_set` stops an earlier version of vinberod. Before the downgrade, stop vinberod, copy `state.json`, and remove these keys from the records. In the earlier version, `passive: false` and `ebgp_multihop: 0` inherit the peer group's settings, and ADD-PATH receive is inherited only when `families` is omitted, so check the affected peers

### Several vinberod daemons on one host

When several vinberod daemons run on one host, give each its own `settings.state_path`, and separate `settings.pin_maps.path` and `settings.cplane_plugins.path`. Even with `pin_maps` disabled, a start removes the links left in `links/` under that path (when `graceful_restart` is disabled) and deletes the control maps pinned there ([`pin_maps.enabled: false`](#pin_mapsenabled-false-default)). Sharing a state file makes a daemon check another daemon's circuits against its own interfaces and delete them, and restore another daemon's locators, Ethernet Segments and policy as its own (the examples use a separate file per daemon). XDP / TC plugin records live in `xdp-plugins/` next to the state file, so a daemon that registers plugins also needs its own directory for `settings.state_path`. `xdp-plugins/` and the cplane store directory are not locked.

At the start vinberod takes an exclusive lock (`flock`) on the state file (using `<state_path>.lock` beside it) and on the pin directory, and holds it until the process ends. The state file is locked at the entry in the directory its symbolic links resolve to, and the pin directory at a path with `..` and the like cleaned up, so the same file or directory named in two ways is the same lock. When the state file itself is a symbolic link, the lock is taken on that entry rather than the target, because the first save replaces the link with a regular file. When another vinberod uses either, this one stops without reading or writing anything. Starting a second one while sharing them removes the running daemon's pinned links, deletes BGP entries from the pinned maps, then fails the attach and exits; the running daemon does not write the deleted entries again.

```text
another vinberod is running with the state file /var/lib/vinbero/state.json: give each vinberod on a host its own settings.state_path
```

The pin directory is created and locked with or without `pin_maps`, because even disabled, each start removes the links and control map pins the previous start left there. When `pin_maps` is disabled and the directory cannot be created (no bpffs), only the state file is locked.

The start continues when the state file's directory cannot be written (read-only, full, no permission). A lock file that already exists is locked, and a failure to lock it stops the start. Without a lock file, a warning is logged and only the pin directory is locked; in that case the state file stays unlocked until the daemon restarts, even if the directory becomes writable.

In the network namespace of a vinberod that receives BGP `ipv6_unicast`, do not run another vinberod with BGP enabled. The kernel does not say which vinberod wrote a route, and starting or stopping one removes the other's routes ([IPv6 unicast routes](srv6_bgp.md#ipv6-unicast-routes)).

## BPF maps: in-memory vs pinned

SRv6 control state (`sid_function_map`, `sid_aux_map`, `headend_*_map`, `fdb_map`, `bd_peer_map`, `bd_peer_reverse_map`, `dx2v_map`, `sr_policy_map`, `ecmp_group_map`, `ecmp_path_map`, `ecmp_group_owner_map`) lives in eBPF maps the daemon owns. `settings.pin_maps.enabled` switches the behavior.

### `pin_maps.enabled: false` (default)

- **daemon exit = maps gone = data gone**. The next start begins with empty maps and takes over nothing. The client (the API caller) is expected to hold the rest of the state
- SID holds (`settings.sid_hold_time_sec`) also end with the process, and the next start finds none. With a hold time set, vinberod logs a warning at startup ([configuration.md](configuration.md#settingssid_hold_time_sec))
- the control maps an earlier start with `pin_maps.enabled: true` left pinned under `pin_maps.path` (`pinnedControlMaps`, `pinnedRebuiltMaps`, `sid_function_ident_map`) are deleted and logged once startup is complete (when the RPC server listens). Changes this run made never reach those pins, so keeping them would let a later start with `pin_maps.enabled: true` bring back the state from before this run, including entries deleted meanwhile. A start that fails before it completes leaves the pins, so enabling `pin_maps.enabled: true` afterwards takes over the pinned state (the earlier run's links are still removed, as described next). The links in `links/` are removed at the start of startup ([Graceful restart](#graceful-restart)); a program whose link cannot be removed keeps using the maps it was loaded with. A pin that cannot be deleted does not stop the daemon; the warning names its path, so delete it by hand before enabling `pin_maps` again

For deployments with many SIDs, an "external SoT" model fits better: keep the source of truth in an external DB / etcd / Kubernetes CRD and push everything again when the daemon starts.

### `pin_maps.enabled: true`

cilium/ebpf's `PinByName` pins the control maps (`pinnedControlMaps` in `pkg/bpf/bpf.go`) at `<path>/<map_name>` (`path` defaults to `/sys/fs/bpf/vinbero` and is used as configured). An absolute path gives `/sys/fs/bpf/vinbero/sid_function_map`; a relative one is resolved from vinberod's working directory. If the place is not bpffs, the pin fails and the load returns an error.

`esi_map` and `esi_peer_map` (`pinnedRebuiltMaps`) are pinned the same way. Their content is rebuilt at every start except a graceful restart ([Ethernet Segment](#ethernet-segment)), so a pin that does not meet the [compatibility rules](#pin-compatibility-conditions) is deleted with a warning instead of stopping the start, and a new map is created.

- **at daemon start**: a map missing from the pin dir is created and pinned; an existing one is reused after the [compatibility rules](#pin-compatibility-conditions) are checked
- **at daemon exit**: the user FD is closed, but the pin in bpffs holds an FD, so **the kernel map survives**
- **on daemon restart**: with the same pin dir, every entry written before is visible

```yaml
settings:
  pin_maps:
    enabled: true
    path: /sys/fs/bpf/vinbero
```

Requires `/sys/fs/bpf` mounted as bpffs (`mount -t bpf bpf /sys/fs/bpf/`). In a network namespace, the same mount is needed in that namespace's mount namespace.

### Maps that are not pinned

The following are not persisted.

- `stats_map`, `slot_stats_*` (5 maps): counters should reset on a restart
- `scratch_map`, `tailcall_ctx_map`: per-CPU ephemeral scratch
- `sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`, `service_return_progs` (PROG_ARRAY): program FDs differ every time, so they are not pinned in a form the next process takes over. Under `graceful_restart`, all five are pinned under a per-load name for the programs that stay attached ([Attaching the XDP program](#attaching-the-xdp-program))
- `ecmp_live_map`: the prober's liveness verdict is deliberately not pinned, so a verdict from before the restart cannot blackhole a path; until the prober registers again, a miss means every path is live
- `local_prefix_v4_map`, `local_prefix_v6_map`: the VRF connected prefixes and the node's own addresses are read from the kernel tables at every start before the programs are attached (under graceful restart, before the devices are taken over) ([vrf.md](vrf.md#connected-prefixes-and-own-addresses))

### In-memory numbering and pinned references

Only the maps are pinned; the control plane's numbering state is lost on a restart. The applier numbers `sr_policy_map`'s policy_id in memory, but the `headend_*_map` entries that reference the id survive in the pin. Numbering from 0 again would give a surviving entry's id to a new policy and steer that prefix into an unrelated policy's transport SID list. So at startup the applier asks `HighestSRPolicyIDInUse` for the largest policy_id the pinned state still references and resumes above it. The references are the keys of `sr_policy_map`, the `headend_v4/v6_map` entries, and the policy_ids of `ecmp_path_map` paths. Even when a policy was withdrawn and `sr_policy_map` has no entry, reusing an id a headend still points at is unsafe.

Without `graceful_restart`, a surviving id is used once: when the policy is advertised again it takes a new id. With `graceful_restart`, the {color, endpoint} to policy_id mapping is saved in `state.json`, and a policy received again gets its saved id back.

In a `--bgp-enabled` start without `graceful_restart`, the earlier `sr_policy_map` entries are deleted while the BGP applier is built. An entry a `headend_v4/v6_map` trigger or an `ecmp_path_map` path still points at is in use and stays; entries that cannot be deleted are retried by the mechanism in [Retrying failed writes](srv6_bgp.md#retrying-failed-writes). With `graceful_restart` the entries stay until the sweep ([Graceful restart](#graceful-restart)).

### Pin compatibility conditions

When a map with the same name is in the pin dir at startup, Vinbero checks five things against the map this build declares before using it.

- the map type
- the key size
- the value size
- `max_entries`
- the flags

None of these can change after a BPF map is created, so any difference fails the load and the daemon does not start. Pinned maps are never deleted automatically, and entries are never converted to another layout. The one exception is a difference only in `BPF_F_RDONLY_PROG`, which is rebuilt at startup as described in [Moving to `BPF_F_RDONLY_PROG`](#moving-to-bpf_f_rdonly_prog). The other exception is `esi_map` and `esi_peer_map`, whose pins are deleted and the maps created anew. The error names the maps that do not match, the pin dir, and the difference cilium/ebpf reports (for example `KeySize: 8 changed to 12`).

```text
pinned maps in /sys/fs/bpf/vinbero do not match this build (headend_v4_map, headend_v4_owner_map): rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): ...
```

The key size is part of the compatibility check. For example, the keys of `headend_v4_map` / `headend_v6_map` and their owner maps are `{prefixlen, vrf_id, prefix}`, 12 bytes for IPv4 and 24 for IPv6 (the layout is in [plugin-sdk.md](plugin-sdk.md#headend-map-keys)). A pin made by a build with another key layout is refused for the map and its owner map alike on the key size. Deleting only the map does not fix the start.

Typical causes of a mismatch:

- a changed `settings.entries.*.capacity` (which changes `max_entries`)
- a Vinbero whose map key or value struct layout differs. A release that raises `VINBERO_SDK_VERSION` as BREAKING is one
- a renamed map (the old pin stays and is not used)

To keep the pinned maps and downgrade to a version without support for headend `paths`, **unregister every plugin that declares them first**. Run `vinbero plugin cplane unregister --name <name>` for each plugin and check that it succeeds before stopping vinberod. The older data plane does not distinguish a primary path from a standby one, so it can send traffic to a standby path while a primary is healthy.

### Rebuilding pinned maps

When the capacity was changed by mistake, restore the original value first. Rebuilding the maps **interrupts forwarding** and loses everything that was pinned: SIDs, headends, owners, SR Policies, ECMP groups. Reserve working time, move traffic to another path, and prepare the entries and plugin declarations to apply again.

1. In the config file this instance uses, note the original values and set both `settings.graceful_restart.enabled` and `settings.graceful_restart.long_lived.enabled` to `false` by hand. With only long-lived graceful restart left on, the config check stops the start before the links are removed. Leave `settings.pin_maps.path` at the value used before
2. Disable automatic restarts and stop this instance if it is still running. While it runs, another process cannot take the lock and the links cannot be removed. For every XDP and TCX pin under `<settings.pin_maps.path>/links/`, note the earlier link ID with `bpftool link show pinned <path>`. Start `vinberod` once with the changed config. Before it checks pin compatibility, the start removes the earlier XDP and TCX links, which stops forwarding by the earlier programs; after that the pin mismatch may fail the start
3. Check that no earlier `xdp_*` or `tcx_*` pin remains under `<settings.pin_maps.path>/links/` and that `bpftool link show` lists no earlier link. Also check the log for a failed link removal or a failed release of the previous generation. When either cannot be checked or an error is logged, remove the cause **without deleting the directory**: a failed start alone does not prove the links were removed
4. With automatic restarts still disabled, stop the temporarily started `vinberod`. Even with graceful restart disabled, this start may pin the BUM map. Check the stop log for a failed release and that no `links/progs/<id>/bum_flood_map` pin remains. If the release failed or a pin remains, stop here and keep the directory so that the next start can retry the cleanup
5. Check that the directory `settings.pin_maps.path` points to belongs to this instance alone, and delete only that directory
6. Restore the two settings and the automatic restart setting, and start `vinberod` with the production config. Apply the entries and plugin declarations made with RPCs or `vinbero` again. Entries that come from BGP return when the sessions come up and the routes are received again

### BD peer indexes

The `bd_peer_map` indexes have roles by range (0–31 are flood slots, 32–63 Ethernet Segment peers, 64–127 unicast-only peers such as RT2's; see [bum_mode.md](bum_mode.md#flood-slots-and-the-number-of-nodes-in-a-bd)). The key and value shapes are the same, so the [compatibility rules](#pin-compatibility-conditions) cannot detect a difference. Startup therefore does the following before XDP attach.

A pin written in the layout where flood slots and RT2 peers share 0–7 and Ethernet Segment peers sit in 8–39 is handled the same way. Its Ethernet Segment peers have an ECMP group (and `HEADEND_FLAG_FLOOD_EXCLUDE` set).

1. In a start with BGP enabled, the EVPN FDB entries and peers the BGP applier wrote are deleted (by owner, not by index; when `bgp.global.local_asn` differs from the earlier start, the earlier ASN's applier entries go too). A start with BGP disabled deletes entries owned by the BGP applier of any ASN as well. In the Ethernet Segment peer range (32–63), ownerless peers and the FDB entries that point at them are deleted too. In 8–31, only peers with an ECMP group (the Ethernet Segment peers of that layout) are deleted by the same rule; the other peers stay as flood slot peers. Learned MACs that pointed at a deleted peer (ownerless, non-static remote FDB entries) are deleted as well. In a start with `graceful_restart` and BGP enabled, the same ASN's applier entries stay until the sweep ([EVPN entries under graceful restart](#evpn-entries-under-graceful-restart))
2. With or without BGP, a peer with an ECMP group left in a flood slot (0–31) stops the start. That is a peer owned by something other than the BGP applier, or one this start does not delete by guessing. The error lists the BD, index, group and owner

```text
the pinned bridge-domain maps hold Ethernet Segment peers in the flood [0, 32) range (1 in all): peer {bd 300, index 10} with ECMP group 81 (no owner). ...
```

An ownerless peer is deleted by rule 1 when the start has BGP enabled. Otherwise follow [Rebuilding pinned maps](#rebuilding-pinned-maps). Operator peers (`vinbero peer create`) and plugin flood peers keep being used as flood slot peers in whatever slot they are.

The maps that hold the flood slot sets (`bd_flood_slots_map`, `bum_slots_map`) are not pinned. They are rebuilt at startup from `bd_peer_map` and the devmap.

### Aux index allocator recovery

This mechanism matters especially with pinning enabled (`pkg/bpf/maps.go::RecoverAuxIndices`).

`aux_owner_map` (a BPF ARRAY map) shares the keyspace of `sid_aux_map` and holds an owner tag for each index (`builtin:v1` or `plugin:v1:<mapType>:<slot>`). It is pinned as one of `pinnedControlMaps`. At startup the owners are rebuilt by iterating `aux_owner_map`. Standalone aux not bound to a SID is restored too, so it survives a daemon restart.

Every aux index referenced by a `sid_function_map` entry with a builtin action (below `EndpointPluginBase`) must carry the `builtin` owner tag; a single index without it stops the start. An entry with a builtin action always has its aux allocated by vinberod, which writes the owner tag to `aux_owner_map` before allocating. A missing tag means the tag was lost from `aux_owner_map`, or comes from an earlier version that could release a plugin aux a SID referenced. Entries with a plugin-range action are not checked, because the action does not say who owns the aux.

A plugin-range entry may reference an index with no tag, or a `builtin` index another entry also references. Such an index is restored as owned by `reserved`. Returning it to the free pool would hand it to another SID, and deleting the original SID would delete that SID's aux. A `reserved` index is never released, not by deleting a SID and not by `vinbero plugin aux free` or `purge`, and it is not written to `aux_owner_map`. It is decided again from the entries at every start, so it becomes free on the first start after every SID that referenced it is gone. `vinbero plugin aux list` shows its owner as `reserved`. Each reserved index reduces the free pool, so on a node with little `sid_function` capacity the start can fail while creating a SID. That failure happens before the RPC server starts, so no RPC can delete a SID: reduce the SIDs in the config to get the daemon up, delete the plugin-range SIDs that reference the `reserved` indexes, then restore the config and start vinberod again. When the config has no SID to remove, follow [Rebuilding pinned maps](#rebuilding-pinned-maps).

The refusal error is:

```text
initialize vinbero: pinned maps in /sys/fs/bpf/vinbero are not usable by this build: rebuilding pins requires a planned forwarding interruption (see docs/design/en/persistence.md#rebuilding-pinned-maps): aux_owner_map lacks the builtin owner tag of aux indices that SID entries refer to (3 entries)
```

Follow [Rebuilding pinned maps](#rebuilding-pinned-maps). This refusal happens when only the `aux_owner_map` pin was deleted by hand, or when its owner tags cannot be read. A pin dir from a version without `aux_owner_map` has a different headend map key size, so the [compatibility rules](#pin-compatibility-conditions) refuse it before this check. With pinning disabled, the maps start empty every time, so there is no owner and no entry referencing an aux.

The owner tag format is versioned by `pkg/bpf/maps.go::AuxOwnerVersion`; `ParseAuxOwnerTag` accepts both the legacy unversioned format (`plugin:endpoint:32` / `builtin`) and the v1 versioned format (`plugin:v1:endpoint:32` / `builtin:v1`).

`PluginUnregister` removes the PROG_ARRAY slot and the server's registry entry but **does not release the aux indexes the slot owned**. The operator releases them explicitly with `PluginAuxPurge`. Until a purge, a plugin registered again in the same slot inherits the previous aux. The server logs `plugin slot unregistered with live aux entries` when it sees this. List the leftover indexes with `vinbero plugin aux list --map-type <mt> --slot <n> --match-slot` and release them together with `vinbero plugin aux purge --map-type <mt> --slot <n>`. An index a SID references cannot be released by either path: `vinbero plugin aux free` names the prefix of the SID that references it and returns `FailedPrecondition`, and `vinbero plugin aux purge` leaves it and reports it in `in_use_indices`. Delete that SID and run the command again. An index left that way still belongs to its slot, so registering a plugin in that slot again lets the new plugin read and write that aux, and a SID whose action names that slot runs with the new plugin on the same aux.

## Attaching the XDP program

XDP and TC (TCX) programs are attached with a bpf_link.

- by default (`graceful_restart` off), links are not pinned. A normal exit removes them with `Close()`, and an abnormal exit (OOM kill, SIGKILL) removes them when the kernel closes the fds. A start attaches them again to `internal.devices` and the devices in the state, so forwarding through this node stops between the stop and the attach
- with `settings.graceful_restart.enabled`, links are pinned under `<pin_maps.path>/links/` (`xdp_<ifindex>_<mode>`, `tcx_<ifindex>`). Even when the daemon stops (or crashes), the links stay attached and the programs keep forwarding with the maps the earlier process loaded (the pinned maps and the earlier process's unpinned maps). When the tail-call tables cannot be pinned, no link is pinned either, vinberod logs `graceful restart: the data plane detaches when vinberod stops`, and a stop of that run detaches the data plane
  - the tail-call tables (PROG_ARRAY) are pinned per load under `links/progs/<id of the XDP entry program>/`. The kernel empties a PROG_ARRAY when its last user reference closes, so without the pin every tail call of the still-attached programs fails when the process ends. In xdp-mode BUM, `bum_flood_map` is pinned in the same place (also with `pin_maps` alone; [bum_mode.md](bum_mode.md#requirements-and-limitations)). With `pin_maps`, `esi_map` and `esi_peer_map` are pinned there too
  - the next daemon takes over a pin with the same interface ifindex and XDP mode at the attach step; the program is still the earlier one. A pin with another ifindex (the interface was created again) or another mode is removed and attached again, so only that device stops briefly
  - when a device's pin cannot be read (cannot be loaded), that device's attach fails: adding a new TCX link would run beside the earlier program, and XDP cannot attach below the earlier link. The inherited XDP link stays pinned as before, so the earlier program keeps forwarding. Deleting the pin allows the attach again
  - the XDP and TCX links of a device whose attach finished are both pinned or neither is. A device whose one pin failed loses the other pin too, and both detach when the daemon stops
  - attach and pin run in TCX, XDP order, and a new XDP link is pinned only when the TCX link was pinned. If the daemon stops between the two pins, only the TCX link stays pinned; XDP does not run on that interface until the next start, and the kernel forwards the packets. The next daemon takes over that TCX link and attaches and pins an XDP link at once
  - when a new XDP link is attached beside an inherited TCX link (the case above, or an XDP mode change), the TCX link's program is replaced with the new one first. A TCX link whose replacement fails is removed and attached again
  - at the end of startup (after the BGP runtime, plugins and exporters start, before the RPC server starts), the inherited links' programs are replaced with the daemon's own (`bpf_link_update`). The replacement is atomic, so there is no moment without a program. By then, the unpinned maps the daemon's programs read are written. The pinned `esi_map` and `esi_peer_map` keep the earlier run's DF and members, and the daemon's programs forward with them until the first EVPN End-of-RIB or the restart sweep ends the hold ([Ethernet Segment](#ethernet-segment)). Only the prober's `ecmp_live_map` is empty, so every path counts as live until the prober's verdicts are complete (300 ms by default). Replacement runs in TC, XDP order
  - after the state's devices are attached again, pins no device inherited are removed: devices removed from the config, devices gone from the state, and devices that could not be attached again. `DeviceDetach` and a disappearing interface remove pins too
  - the TCX link of the copy device that carries BUM copies (`vinbero-bum`, [fdb_vrf.md](fdb_vrf.md#bum-forwarding)) is pinned as `tcx_<ifindex>` and inherited the same way. The copy device is not deleted on a stop. Its replacement runs before any device link, because device TC programs hand copies to the copy device's program. When the copy device's link cannot be pinned, the copy device is not used and copies go back to the input port
  - of the pinned tail-call tables, the loads that no pinned XDP link uses (loads that failed after pinning) are removed by the next start
  - after the replacement, the previous generation's pins are removed. `bum_flood_map` is emptied before removal, to break the reference cycle between the flood devmap and the egress programs
  - until the replacement, the earlier programs' statistics and FDB learning events go into the earlier maps and are discarded. Registered XDP plugins are loaded into this run's PROG_ARRAY at the start of startup, so a plugin slot is never empty across the replacement ([Plugin registration](#plugin-registration))
  - if the daemon does not come back, the programs keep running as they were. To remove them, follow steps 1–4 of [Rebuilding pinned maps](#rebuilding-pinned-maps) and stop the temporarily started daemon too. Deleting the `links/` pins by hand also works, but in xdp-mode BUM it leaves `links/progs/<id>/bum_flood_map` non-empty, and that load's map and programs stay until the host reboots ([bum_mode.md](bum_mode.md#requirements-and-limitations))
  - starting with another `pin_maps.path` leaves the earlier path's links and fails the attach. Run the same steps on the earlier path before the change
- if another process has attached XDP, the attach fails. Remove it with `ip link set dev <iface> xdp off` and start again

A device attached at runtime with `vinbero device attach` is recorded in `devices` in `state.json` and attached again at the next start. An entry whose interface is gone is dropped without stopping the start. See [device_attach.md](device_attach.md).

## Controller-owned XDP maps

To keep an XDP program's maps across a daemon restart, enable `pin_maps`. The pin name identifies the slot, the map, the controller and the map shape. A registration granted a map needs manifest version 8 or later. The store uses the newest version the registration needs. To delete entries in the reverse order of the declarations after a restart, the order and quota of the maps are recorded in `xdp-plugins/<controller>.map-order`. Entries written remain only in the kernel map. Without pinning, the controller builds its table again from its input.

During a graceful restart, the host holds the existing keys and values. New keys are added at once, and changes to held keys are recorded. The hold is released when the replay begun after the restart decision finishes and that map's declaration arrives, or 5 seconds after the decision, whichever comes first. Replacing the controller keeps the hold. Revoking the grant or losing input under STRICT deletes the held entries too. While a takeover or restart is in progress the earlier entries remain, so the number of entries can exceed the new declaration's quota for a while. Another restart during this keeps the hold. Lowering the quota so that the entries no longer fit releases the hold. With graceful restart disabled, the first declaration for each map replaces the entries at once. Entries of a map whose declaration never arrives are deleted at the takeover deadline.

A successful start with pinning disabled deletes the controller's old map pins. To downgrade to a version without `MAP`, unregister the controller while the current daemon can still delete its entries and pins ([Before a downgrade](#before-a-downgrade)).

## Plugin SR Policy candidates

A registration granted SR Policy needs manifest version 5 or later, and one allowed probe destinations needs version 6 or later. The store uses the newest version the registration needs. The host saves the configured candidates whenever they change. When a graceful restart write fails, the candidates in effect stay saved until the hold is released or the grant is revoked. When a quota reduction makes the saved set too large, or the set is malformed or outside the scope, the host skips restoring it and starts the plugin; the plugin can declare a new set.

Under graceful restart, the candidates in effect are put back into the SR Policy table before the old policy IDs are swept. Changes to restored keys are held until a replay begun after the restart decision receives the complete declaration, or 5 seconds pass after the decision. A new key is added at once when both the table and the saved set have room. A plugin can hold at most 1,024 saved candidates, counting keys waiting to be written during a restore. While old and new keys coexist, the configured count can exceed the plugin's quota for a while. Another restart during this restores both sets when the quota is the same. Re-registering keeps the hold for keys inside the new scope. Revoking a grant or unregistering removes the candidates at once and returns an error if that fails.

## Plugin registration

A custom BPF plugin registered with `vinbero plugin register` goes into a PROG_ARRAY slot (`sid_endpoint_progs`, `headend_v4_progs`, `headend_v6_progs`, `headend_l2_progs`). PROG_ARRAYs are rebuilt per load (they are not pinned in a form the next process takes over; under `graceful_restart` they are pinned per load for the programs that stay attached), so a new daemon starts with empty slots.

- on a successful registration the daemon records the content (map type, slot, program name, ELF and its sha256) in `xdp-plugins/<map type>-<slot>.json` next to the state file (`pkg/server/plugin_record.go`). Registering again in the same slot replaces the record, and `plugin unregister` deletes it
- at every start the recorded ELF is loaded into the same slot through the same path as an RPC registration (validation, constants, binding to shared maps). This is before the devices are attached, before cplane plugins are restored, and before the programs are replaced under `graceful_restart`; the same holds with `graceful_restart` disabled. Whether it is the same program as before is decided by the slot number and the recorded sha256 (the program id the kernel assigns changes)
- when the record cannot be read, the sha256 does not match, or the load fails (the verifier refuses it after a kernel update or a BREAKING SDK change, say), a warning is logged and the slot stays empty. The record stays so the next start tries again. A record that is no longer wanted can be removed with `plugin unregister` (the slot is empty, so it returns `NOT_FOUND`, but the record is deleted)
- the next start loads either the program that was in the slot when the registration RPC returned, or nothing; it never loads a program that was not in the slot. Records are therefore written in two steps: an incomplete record before the program goes into the slot, and a complete one after. Startup loads only complete records and logs an error for an incomplete one, leaving the slot empty
- before writing the record, the checks that need no kernel are done (the request content, the slot range, reading the ELF, the plugin checks, the constants). A registration with a corrupt ELF is refused with invalid argument without touching the record. A failure partway writes the previous record back; when that write also fails, the incomplete record stays and the next start leaves the slot empty
- recorded XDP plugins are loaded again even when cplane plugins do not come back. SIDs a cplane plugin does not declare again stay unconfirmed, so routes of VRFs that use those SIDs are not advertised. The decap grant is not written either, so for DecapVRF SIDs the handoff from the plugin to End.DT drops packets
- of a plugin's maps, the ones not granted to a controller (counters and the like) start empty after the reload. For standalone aux, see [plugin-sdk.md](plugin-sdk.md)

## Stats values

- `stats_map` / `slot_stats_*` are in-memory PERCPU_ARRAYs
- they reset on a daemon restart, like `vinbero stats reset` / `stats slot reset`
- long-term aggregation is expected to be kept by exporting to an external metrics system (Prometheus and the like)

## Bulk deletion (`vinbero ... flush`)

With pinning enabled, the moment comes when you want to clear everything. Seven commands have a `flush` subcommand that deletes entries in bulk and **require `--yes`** (`--yes=false` deletes nothing and exits with an error). Other commands, such as `vrf`, have none. Flushes other than `hl2` and `vt` keep the entries BGP or plugins wrote (`hl2` and `vt` entries have no owner record). Extra words that are not flags, as in `--yes false --bd-id 100`, also delete nothing and exit with an error.

```bash
vinbero sid flush --yes              # SID function + aux
vinbero hv4 flush --yes --all-vrfs   # L3 Headend v4 (without --all-vrfs, only the global VRF)
vinbero hv6 flush --yes --all-vrfs   # L3 Headend v6 (same as above)
vinbero hl2 flush --yes              # L2 Headend
vinbero peer flush --yes --bd-id 100 # partial flush (per BD)
vinbero fdb flush --yes --keep-static # delete only dynamically learned entries
vinbero vt flush --yes --table-id 5  # partial flush (per table)
```

`sid flush` iterates `sid_function_map` on the server and deletes each entry with its aux; the other flushes delete from their own maps. With `pin_maps.enabled: true` the deletions take effect in the kernel maps at once, so **deleted entries do not come back from the pinned maps**. A learned FDB entry, however, may be learned again from the Linux bridge at the next start when the bridge still has the MAC. Use flush when you want to clear only the state while keeping the schema, rather than blowing away the pin dir with rm -rf.

### Moving to `BPF_F_RDONLY_PROG`

Maps only the control plane writes are created with `BPF_F_RDONLY_PROG` ([plugin-sdk.md](plugin-sdk.md#ro-maps-enforced-by-the-kernel)). A map pinned by a build without this flag cannot be taken over as is, because the flags differ. Before loading, when even one control map in the pin dir differs only in this flag, vinberod recreates every pinned control map: it creates new maps with this build's flags, copies the old entries, and replaces the old pins by renaming the new maps to the old pin names (a stop partway leaves each map with either its old or its new pin, and the next start recreates everything again). The names of the recreated maps appear in one log line (`recreated maps an earlier build pinned with BPF_F_RDONLY_PROG`). When even one pin differs in something other than the flag, such as capacity, nothing is recreated and it is treated as the mismatch above.

All maps are recreated, not only those with the other flag, for upgrades under `graceful_restart`. The earlier programs keep forwarding with the maps they hold and use the new maps from the moment this run's programs replace them at the end of startup ([Attaching the XDP program](#attaching-the-xdp-program)). The earlier programs read some maps as sets, such as peers and owners (`bd_peer_map` and `bd_peer_owner_map`), or learned FDB entries and the peers they point at. Recreating only some maps would pair maps this run rewrites with maps left from the earlier run, and the earlier programs would forward with inconsistent state. Recreating everything gives the earlier programs the earlier complete set and this run the new one. Only the earlier programs' FDB learning writes the earlier maps, and MACs learned before the replacement are learned again after it (until then they are flooded as unknown unicast). Changes this run wrote before the replacement take effect in forwarding at the moment of the replacement.

A downgrade to a build without the flag fails: the old build refuses pins with this flag as a mismatch. Follow [Rebuilding pinned maps](#rebuilding-pinned-maps) and use the old build for the final start. The same applies when the newer build recreated the pins but its first start failed, at the verifier say.

## Graceful restart

With `settings.graceful_restart.enabled` (which needs `pin_maps`), forwarding of routes learned over BGP continues through a restart. The idea is the same as the restarting speaker of BGP Graceful Restart (RFC 4724). The BGP side is described in [srv6_bgp.md](srv6_bgp.md#graceful-restart).

- **data plane**: the XDP / TC links are pinned, so after a stop (a crash included) the programs stay attached and keep forwarding with the earlier maps. The next daemon takes over the links and replaces their programs with its own once startup is done ([Attaching the XDP program](#attaching-the-xdp-program))
- **when the daemon stops**: auto-advertised routes are not withdrawn, and End.DT4 / DT6 SIDs are not deleted. EVPN auto-advertise does the same: RT2 / RT3 and Ethernet Segment routes are not withdrawn, and End.DT2 / DT2M SIDs are not deleted. BGP's kernel routes (`ipv6_unicast`) are not deleted either. Sessions close without a NOTIFICATION, so peers keep the routes as stale. A crash (SIGKILL) only closes TCP, so peers keep them the same way
- **at startup**: in a `--bgp-enabled` start, the VPN triggers and ECMP groups the earlier BGP applier wrote, and BGP's kernel routes, are kept and remembered as the "previous state". The EVPN FDB entries, bridge domain peers and segment ECMP groups it wrote are kept the same way. A start where `bgp.global.local_asn` differs from the earlier run deletes the earlier ASN's entries instead ([vrf.md](vrf.md#removing-bgp-entries-at-startup)). Auto-advertise takes over the earlier End.DT4 / DT6 SIDs whose recorded VRF name, device and behavior match, and EVPN auto-advertise takes over the earlier End.DT2 / DT2M SIDs of the same bridge domain and bridge device ([Auto-advertise service SIDs](#auto-advertise-service-sids)). Allocating new ones could make a peer's stale route point at a SID that decapsulates into another VRF. The functions of the earlier SIDs are reserved right after the locators are registered, so they are never allocated to plugins or anything else. A SID whose locator is gone cannot be reserved and is not taken over, but the sweep deletes it. A start that fails partway withdraws nothing and deletes no SID
- **the sweep of the previous state**: it runs when End-of-RIB has arrived from every neighbor in the config (except those with `admin_down: true`) for the graceful restart families configured on that neighbor, or when `restart_time_sec` has passed since the start finished. It deletes the parts of the previous state whose routes were not received again in this run. Triggers go first, ECMP groups after them, and SIDs no VRF took over are deleted too (the same happens after a restart with `auto_advertise` disabled). IPv6 unicast routes received again but not written to the kernel keep their earlier routes. The startup listing of kernel routes can miss routes while another program changes the table, so the sweep lists the main table again to find stale BGP routes. It skips prefixes received again or written by this run, those waiting for a rewrite or a removal, and those whose deletion this sweep already tried, deletes the rest, and lists the table again until it finds none left to delete (at most five listings, each retried up to five times for interrupted dumps, so at most 25 dumps). Writing the routes received again, and removing the BGP kernel routes, VPN triggers and ECMP groups the sweep could not delete, are retried by [Retrying failed writes](srv6_bgp.md#retrying-failed-writes). While a trigger cannot be deleted, the groups it points at are unknown, so every earlier group is kept and deleted once the trigger is gone. Entries that meanwhile came to belong to another owner are left untouched and dropped from the retry. The log line `graceful restart: removed the forwarding state of the earlier run` gives the time since startup (since BGP started) in `after`. The EVPN part of the sweep is in [EVPN entries under graceful restart](#evpn-entries-under-graceful-restart)
- **SIDs that could not be deleted**: an earlier SID the sweep could not delete stays until it can be deleted and keeps decapsulating into the earlier device, even when that device now belongs to another VRF. `service_sids_pending` in the sweep log is their number. Each retry logs `earlier-run SIDs could not be removed; they keep decapsulating until removed, retrying`, with the remaining count in `pending` and the time to the next retry in `retry_in`. Retries start after 1 second, doubling the interval up to once a minute. When all are gone it logs `removed the earlier-run SIDs left by the sweep` and stops. A SID whose entry changed from the earlier one is dropped from the retry without touching the entry. Stopping the daemon stops the retries; the remaining SIDs stay in the pinned maps and the next start handles them
- **whether there was a previous state**: only when the earlier maps remained in the pin dir does vinberod tell peers that forwarding state was preserved (the Restart State and Forwarding State bits of the Capability). When the pin dir is empty, as after a host reboot, it does not

What survives a restart under `graceful_restart`, by creator:

| Creator | What survives | After the restart |
|---|---|---|
| Data plane programs (XDP / TC) | The pinned links; the earlier programs keep forwarding with the earlier maps | Taken over and replaced with this run's programs at the end of startup |
| Routes received over BGP (VPNv4 / VPNv6 / IPv6 unicast) | Headend triggers and ECMP groups, kernel routes | Those received again are rewritten; those not received again are deleted by the sweep |
| Routes received over BGP (EVPN) | FDB entries, bridge domain peers, segment ECMP groups | Those received again are rewritten in place without changing a peer's index; those not received again are deleted by the sweep ([EVPN entries under graceful restart](#evpn-entries-under-graceful-restart)) |
| Routes received over BGP (MUP / SR Policy) | MUP downlinks and uplinks, SR Policy entries | Kept until the sweep, which deletes those not received again. The sweep keeps a MUP entry when a session with the same key and owner is received again and its route targets the same VRF and resolves its SID. The applier retries the handover and keeps the uplink's gate until the session has its own reference |
| auto-advertise | The peers' routes (stale), End.DT4 / DT6 SIDs | The prefixes in the VRF tables are advertised again with the same SIDs. The daemon waits for this to finish before adding neighbors, so they arrive before this node's End-of-RIB (at most 5 seconds). Prefixes gone from the table are removed by the peers on this node's End-of-RIB |
| EVPN auto-advertise | The peers' routes (stale), End.DT2 / DT2M SIDs | The bridge domains enabled at startup take over their SIDs and advertise RT3 and the RT2s of the MACs in the bridge's FDB again. Ethernet Segments restored from `state.json` advertise their routes again. This is done before neighbors are added, so the routes arrive before this node's End-of-RIB |
| Operator RPC entries (`sid`, `hv4` / `hv6`, `peer`, `fdb`, and so on) | Entries in pinned maps (kept by `pin_maps`, independent of `graceful_restart`) | Unchanged |
| Operator BGP advertisements (`bgp advertise-*`), MUP (`mup create`), local SR Policies (`sr-policy`) | `state.json`, and for the graceful restart families the peers' routes (stale) | Re-registered and advertised again from `state.json` before the neighbors are added |
| cplane plugin | The registration (cplane store), entries in pinned maps | Restored before the neighbors are added, waiting up to 5 seconds for the first declaration. A local SID whose declaration matches the pinned entry keeps the entry; a declaration that changes the locator, argument length or decap VRF moves it to a new address while the old SID drains; any other difference rebuilds it. A local SID that is not declared is deleted ([Daemon restart and restored groups](cplane-plugin.md#daemon-restart-and-restored-groups)) |
| XDP plugin | The registration record | The recorded ELF is loaded into the same slot at the start of startup. Maps granted to the controller are taken over; maps not granted start empty |

The time a start waits for declarations before adding BGP neighbors is not the time it keeps headends after the restart decision. Even when a route disappeared during the stop, traffic can keep going to the earlier destination for up to 5 seconds after the decision. With graceful restart disabled, the first declaration of a plugin without an input policy can delete the pinned headends at once.

Not covered:

- a MUP uplink can disappear when a restored plugin declares it again before it receives the routes
- when a binding changed during the stop, the earlier entries keep forwarding with the earlier binding until the sweep (at most `restart_time_sec`)
- until the sweep, the earlier and the new ECMP groups are both in `ecmp_group_map`. `settings.entries.ecmp_group.capacity` needs room for both. Without it, a prefix whose new group could not be written keeps forwarding with the earlier trigger and group until the sweep
- the sweep deletes earlier `sr_policy_map` entries that a policy received again did not take over. When earlier VPN triggers or ECMP groups remain after the sweep, an entry a headend entry or an ECMP path still points at is kept until nothing points at it, and its policy_id is not given to another policy

### EVPN entries under graceful restart

The data plane looks up a frame for a remote MAC in its FDB entry (`fdb_map`). The FDB entry holds the index of a bridge domain peer (`bd_peer_map`), and the peer holds the SID list. A BUM frame goes to the bridge domain's flood peer. A start with `graceful_restart` and `--bgp-enabled` keeps all of this, so frames for remote MACs and BUM frames keep flowing while vinberod is down and while the routes are received again.

Entries the BGP applier wrote are handled as follows.

- FDB entries, bridge domain peers and segment ECMP groups owned by the applier are not deleted at startup; they are remembered as the previous state. When an FDB entry or a peer cannot be read at startup, none of the three is remembered and an error is logged
- a route received again rewrites its entries in place. An RT2 overwrites the earlier FDB entry. A peer with the same End.DT2U SID is rewritten at the same index. An RT3 takes over the earlier flood peer with the same End.DT2M SID. A segment with several members takes over the earlier peer of the same ESI at the same index and rewrites it to point at the new ECMP group
- a MAC that moved to another PE during the stop is rewritten to the new PE's peer when its RT2 arrives; until then it goes to the earlier PE
- the sweep deletes what was not received again in FDB entries, bridge domain peers and segment ECMP groups, in that order. A peer no route took over is deleted. A peer an FDB entry that could not be deleted points at is kept. MACs the data plane learned behind a peer are deleted with the peer, before its index is given to another peer. While such a MAC cannot be deleted, the applier writes no unicast peer into a free index and deletes the MAC first in a retry. The counts appear in `evpn_fdb`, `evpn_peers` and `evpn_groups` in the sweep log
- a peer this run's routes took over stays until the sweep while an earlier FDB entry not yet received again points at it, even if the route was withdrawn or replaced. When a segment that took over an earlier peer is resolved before the sweep, the earlier FDB entries pointing at that peer are deleted with it
- in a bridge domain with an IRB, the permanent neighbour entries vinberod wrote to the bridge device from RT2s with a MAC and an IP address also survive the restart. The sweep deletes those whose routes were not received again, before the FDB entries (`svi_neighbors`). A start with `graceful_restart` disabled and a start with BGP disabled delete the earlier entries at startup on every VRF's bridges. Only the `permanent` entries with `extern_learn` that vinberod writes are deleted; permanent entries an operator wrote without `extern_learn`, and the noarp entries an EVPN daemon such as FRR writes for remote hosts, stay
- the DF and members of a local-attach Ethernet Segment stay as the earlier run left them in `esi_map` and `esi_peer_map` until the first EVPN End-of-RIB from a peer (or the sweep when none arrives), and are then elected and written again from the RT4s received ([Ethernet Segment](#ethernet-segment))
- after the earlier FDB entries are deleted, the FDB of every bridge with EVPN auto-advertise enabled is read again. A MAC that moved to a local port during the stop and whose earlier PE stopped sending its RT2 is written as a local entry then and advertised. A bridge FDB that cannot be read is read again after 1, 2, 4, 8 and 16 seconds
- after the sweep deletes bridge domain peers, the EVPN routes are replayed, which writes the routes and segments that could not be written for lack of a free peer index
- an FDB entry whose RT2 was received again but not yet written stays with its peer until it can be written ([Retrying failed writes](srv6_bgp.md#retrying-failed-writes))
- Ethernet Segment peers an earlier version wrote in 8–31 are deleted at startup together with the FDB entries pointing at them ([BD peer indexes](#bd-peer-indexes)); the log line is `removed earlier-layout Ethernet Segment peers in the flood range before graceful restart`

Entries a cplane plugin wrote (`PluginEvpnForward`) are handled as follows.

- a plugin restore keeps the FDB entries and peers of the bridge domains its input policy delegates to it. Entries of other bridge domains are deleted, and so are MUP uplinks
- a declaration rewrites the MACs it names in place. A declared peer is written at the index of an earlier peer with the same content, so earlier FDB entries pointing there keep forwarding. A peer with a changed SID list is written at another index while earlier FDB entries pointing at the original peer and named by no declaration remain
- after the sweep, the plugin's input is replayed. The first complete declaration of that replay deletes the earlier entries no declaration took over. Whatever the replay does, they are deleted after the sweep once 5 seconds or T_stale (the plugin's `stale_seconds`), whichever is longer, have passed ([Restored groups](cplane-plugin.md#daemon-restart-and-restored-groups))

There are these limits.

- a plugin holds the earlier entries in addition to the declared ones until they are deleted, so the plugin's forwarding entries can exceed `quotas.max_headend_entries` meanwhile
- only the owner that wrote an entry can keep it. A MAC that moved between the applier and a plugin during the stop is written by the new owner after the sweep deletes the earlier entry
- a route received again that is still waiting at the sweep for a reason other than a failed write (an unregistered source locator, say) loses its earlier entry at the sweep and comes back when it can be written
- the sweep does not wait for neighbors accepted by `bgp.dynamic_neighbors`. A route from such a neighbor that arrives after the sweep has its earlier entry deleted and is written when it arrives
- a MAC that moved to a local port during the stop stays a remote entry while the earlier PE keeps sending its RT2
- with a peer that sends no EVPN End-of-RIB, the sweep waits until `restart_time_sec`

Plugin local SIDs and the VRF routes that use them have these limits.

- a SID whose slot or aux changed in the first declaration after the restart may be removed and created again, and stops meanwhile. A declaration that changes the locator, argument length or decap VRF moves the name to a new address. The old SID keeps forwarding while it drains when its entry is pinned as recorded (`pin_maps`), and is deleted at once otherwise ([cplane-plugin.md](cplane-plugin.md#the-data-plane-boundary-and-aux))
- a plugin with an input policy keeps the local SIDs in its scope whether or not it declared a keyed group, and takes them over when it declares again ([cplane-plugin.md](cplane-plugin.md#local-sids-and-daemon-restart))
- when a plugin's first declaration misses the 5-second wait, the routes of VRFs that use its SIDs enter BGP after this node's End-of-RIB, and peers drop those routes meanwhile
- a slot whose recorded XDP plugin could not be loaded stays empty. Until a registration, packets of SIDs and headend entries that dispatch to that slot are dropped and counted in `SLOT_EMPTY_DROP` when the kernel would forward them, and passed on otherwise. Packets of a tenant VRF's headend entry go to the kernel, which looks up the route in that VRF. Routes of VRFs that use the SID are not advertised either
- maps of an XDP plugin that are not granted to a controller (counters and the like) start empty after a restart

To stop completely (and make the peers delete the routes too), set both `graceful_restart.enabled` and `graceful_restart.long_lived.enabled` to false, restart, and then stop.

## Upgrading and downgrading

### Upgrade steps

`state.json`, the cplane store and the XDP plugin records are on disk, so they stay usable when the daemon is replaced.

1. Check the release notes for a changed layout of the pinned maps (a map key or value size, `settings.entries.*.capacity`, a BREAKING `VINBERO_SDK_VERSION` change). With such a change the new version cannot take over the pins; reserve the time for [Rebuilding pinned maps](#rebuilding-pinned-maps)
2. Stop vinberod and take these copies (the default paths; copying only what exists is enough). A downgrade uses them too.

   ```bash
   cp -a /var/lib/vinbero/state.json /var/lib/vinbero/state.json.bak
   cp -a /var/lib/vinbero/cplane-plugins /var/lib/vinbero/cplane-plugins.bak
   cp -a /var/lib/vinbero/xdp-plugins /var/lib/vinbero/xdp-plugins.bak
   ```

3. Start the new binary with `vinberod -c vinbero.yml`. With `graceful_restart` enabled, the earlier programs keep forwarding with the earlier maps during the stop, so the replacement goes on without interrupting forwarding; the new version replaces the programs with its own at the end of startup. Pins that differ only in `BPF_F_RDONLY_PROG` are recreated then ([Moving to `BPF_F_RDONLY_PROG`](#moving-to-bpf_f_rdonly_prog))
4. XDP plugins are loaded again from their records. An ELF that fails the new version's checks (including a BREAKING SDK change) is not loaded and its slot stays empty. Check the log for the warning, rebuild against the new headers if needed, and register it again with `vinbero plugin register`
5. Check that `vinbero plugin cplane stats` lists no unrestored plugin, that `vinbero plugin aux list` shows the expected `reserved` indexes, and that the counters in `vinbero stats show` are increasing (they start at 0 after the restart)

With `GRST_UPGRADE_FROM` naming an older `vinberod`, `examples/graceful-restart` runs this in-place upgrade ([README](../../../examples/graceful-restart/README.md)).

### What an older daemon does with a newer store

The cplane store's manifests are version 2 to 9, and the daemon writes the newest version the registration needs: 2 is the base, 3 an input policy, 4 a native backend, 5 SR Policy, 6 a probe destination, 7 a host observation or prefix grant, 8 an XDP map granted to a controller, and 9 `publish` or a `plugin:` observation ([cplane store](cplane-plugin.md)).

An older daemon does not restore a manifest whose version it does not write; it leaves the registration unrestored (`vinbero plugin cplane stats` shows it). Its pinned state stays in place and the grants stay on disk, so registering again with the newer version works. A plugin that should run on the older daemon must be registered again in a version that daemon reads.

The local SID inventory has version 1 and 2, and is version 2 while a SID drains, or while a name holds an address of its second generation or later (or its record of that generation was deleted). A daemon that reads only version 1 refuses a version-2 inventory, so wait for the drain to end or delete that SID before the downgrade.

`state.json` is refused at startup when a record has a field this version does not know. An older version that does not know the record at all reads none of it and removes it on its next write of `state.json`; a version that reads the record but not a field in it refuses that record at startup. In either direction, copy `state.json` before the replacement.

### Before a downgrade

A downgrade first removes state only the newer version knows. The steps are:

1. While the current daemon still runs, unregister what the downgrade target cannot use. When plugins declare headend `paths` and the pinned maps are reused, run `vinbero plugin cplane unregister --name <name>` for each plugin and check that it succeeds. The older data plane treats a standby path as an ordinary path and can send traffic to it while the primary is healthy
2. Unregister a controller granted XDP maps (manifest version 8 or later) the same way, while the current daemon can still delete its entries and pins. The older version cannot restore the grant and loads the program on another map; a remaining pin can make a later upgrade read the old values
3. If a local SID is draining, wait for it to finish or delete that SID. A `version` of 2 in `local-sids/state.json` means a draining SID, or a name holding an address of its second generation or later; `vinbero plugin cplane stats` lists the drains of unrestored plugins. A daemon that reads only inventory version 1 refuses a version-2 inventory
4. Stop vinberod. If `state.json` and the cplane store have not been copied, copy them now
5. An EVPN record in `service_sids` (with `bd_id`), and `passive_set` / `ebgp_multihop_set` / `add_paths_receive_set` in `runtime_bgp_peers`, cannot be started on a version that does not know them. Put back the `state.json` copied before the upgrade, or remove these records. To put the copy back, run this while the daemon is stopped (default path):

   ```bash
   cp -a /var/lib/vinbero/state.json.bak /var/lib/vinbero/state.json
   ```

6. When the target build refuses pins with `BPF_F_RDONLY_PROG`, run [Rebuilding pinned maps](#rebuilding-pinned-maps) with that build; the final start of that procedure is the first start after the downgrade. Otherwise install the target build and start it with `vinberod -c vinbero.yml`
7. Check that `vinbero plugin cplane stats` lists no unrestored plugin and that the counters in `vinbero stats show` are increasing. To run a plugin on the older daemon, register it again with `vinbero plugin cplane register` in a manifest version that daemon reads ([cplane-plugin.md](cplane-plugin.md#when-a-stored-registration-fails-current-checks))

For the other records, a field the older version does not know either stops the start or is removed on its next save. Each record's rule is in its section; with a copy of `state.json`, the original records can be used after going back.

## Restart checklist

When the schema changed and the pins are not compatible, follow [Rebuilding pinned maps](#rebuilding-pinned-maps). A normal restart goes like this.

1. **Drain at the upstream routing** if possible: reduce the SIDs, detach from BGP, and so on
2. Stop `vinberod`
3. If needed, run `ip link set dev <iface> xdp off`. Do not with `graceful_restart` (the next daemon takes over the remaining links)
4. Start `vinberod -c vinbero.yml` → the Ethernet Segments and L2 headend circuits are restored, the bridges and VRFs reconciled, the vrf_ids, runtime ACs and ingress policy restored, the XDP programs attached (taken over under `graceful_restart`), and the API-made bindings and locators restored
5. Apply the SIDs and headends again:
   - `pin_maps.enabled: false`: **apply every entry written directly into a map (SIDs, headends and so on) again from the external controller**
   - `pin_maps.enabled: true`: entries made over RPC come back from bpffs, so they need no re-apply. Entries the BGP applier wrote are deleted at startup (also in a start with BGP disabled) and return when the routes are received again. In a start with `graceful_restart` and BGP enabled, entries of the same ASN in the graceful restart families stay and keep forwarding until they are received again ([Graceful restart](#graceful-restart))
   - the L2 headend circuits, locators, Ethernet Segments, auto-advertised service SIDs, and with `--bgp-enabled` the local SR Policies, local MUP routes and operator BGP advertisements come back from `state.json` either way, so they need no re-apply
6. XDP plugins are loaded from their records, so they need no re-registration; register again with `vinbero plugin register` only when the ELF changes. Control-plane plugins are restored from the store too, but a native one only while the new daemon's native identity is the same. A build that changes the Go version, `go.mod`, `go.sum`, or the Go source of the control-plane SDK or the native adapter changes the identity (`identity.go` lists what counts), and the plugin stays unrestored (the log and `vinbero plugin cplane stats` show `native implementation identity changed`). Its forwarding state stays pinned and the routes it delegated do not go to the built-in applier, but nothing is updated until it is registered again with the same flags and the same name (`vinbero plugin cplane register --name <plugin> ...`, [cplane-plugin.md](cplane-plugin.md#when-a-stored-registration-fails-current-checks))
7. Check with traffic monitoring (`vinbero stats show`, `stats slot show`) that the counters are increasing

## Future extensions

- graceful restart for the MUP uplinks a cplane plugin writes
- a schema migration tool (`vinbero admin pin-migrate` and the like, to apply a capacity change without stopping)

These are not implemented. Today `pin_maps.enabled: true` keeps the data, but a capacity or schema change needs the reload above. The XDP attachment is redone at every start when `graceful_restart` is disabled.
