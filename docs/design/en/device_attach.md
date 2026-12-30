# Attaching devices at run time

Interfaces listed in `internal.devices` are put on the data plane at startup, but interfaces created after startup (such as the veth a CNI plugin creates for each pod) could not be. `DeviceService` attaches and detaches interfaces without stopping the daemon, and keeps that state across restarts.

## The unit of attach

Attaches are managed per interface. One attach is a pair: the XDP entry program (`vinbero_main`) and the TCX ingress program (`vinbero_tc_ingress`). `vinbero_tc_ingress` handles BUM forwarding and neighbour resolution for decapsulated packets.

- TCX is attached first; if attaching XDP fails, TCX is removed and the failure is returned. No interface is left with only one of the two. TCX comes first because `vinbero_main` hands packets to `vinbero_tc_ingress` through XDP metadata; see [forwarding_model.md](forwarding_model.md). If XDP ran on an interface without TCX, the kernel would forward the packets XDP handed over. With TCX but no XDP, there is no program to write the metadata, so the only metadata the TC program receives comes on frames that another XDP program redirected with metadata still attached. Normally `vinbero_main` clears that metadata when it is running. Detach removes XDP first, so it passes through the same safe state while removing.
- The mode is the XDP attach mode: `driver`, `generic`, or `offload`. If omitted, `internal.bpf.device_mode` is used. If `internal.bpf.device_mode` is invalid, the daemon refuses to start even when `internal.devices` is empty. For interfaces whose native XDP behaviour depends on the kernel, such as veth, `generic` can be specified per attach.
- Attaching an interface that is already attached in the same mode succeeds. Its XDP link is checked to confirm that it is still on the interface; if the interface was deleted and another took its name and ifindex, the new interface is attached instead and the stale record's links are closed. Attaching it again in a different mode is refused with `FAILED_PRECONDITION`, so detach it first.
- When any bridge domain runs in xdp mode (`settings.l2.bum_mode: xdp` or a `settings.l2.bridge_domains[]` override) and the host supports xdp mode, an attach in a mode other than `internal.bpf.device_mode` is refused with `FAILED_PRECONDITION`. The BPF programs for xdp-mode BUM are built for a single XDP mode; see [BUM in xdp mode](#bum-in-xdp-mode).
- Interfaces in `internal.devices` are attached through the same path. The config owns them, so they are not recorded in the state file, detach is refused, and the mode is fixed to `internal.bpf.device_mode`.
- At startup the daemon creates the copy device that BUM copies pass through, `vinbero-bum` ([fdb_vrf.md](fdb_vrf.md#bum-forwarding)), and puts only `vinbero_tc_ingress` on its TCX ingress. DeviceService refuses to attach it with `FAILED_PRECONDITION`. Putting an XDP program on the copy device would make copies pass through XDP a second time.

By default the bpf_link is not pinned. The attach is tied to the daemon's lifetime and is removed from the kernel when the daemon exits. After a restart, recovery re-attaches from the state file, following the same approach as the other resources in [persistence.md](persistence.md). With `settings.graceful_restart.enabled`, the link is pinned and stays attached even when the daemon stops. The next daemon takes over the link as described in [attaching the XDP program](persistence.md#attaching-the-xdp-program).

## Checking the port before attachment

Before attaching XDP, vinberod checks the [ACs](vrf.md) for the interface name and its altnames against the VLANs and VRFs programmed for the current ifindex.
If a recreated port needs a new mapping, vinberod reconciles that port once and checks again before attaching it.
If a link lookup by ifindex fails, vinberod retries it once.
If the port changes again, the lookup keeps failing, or a map or policy write fails, the port is not attached, because its packets could enter the global VRF or another tenant.
Check the interface and the reported error before retrying.

### Renames and reused ifindexes

`DeviceAttach` returns `FAILED_PRECONDITION` if the ifindex still has a tenant entry under another name and the current port has no AC for that VLAN.
Check the names, ifindex, VLAN and VRF in the error before changing any AC.

- **Rename.** A port renamed while detached keeps its AC under the old name.
  The same error can occur after renaming an attached port with a config AC, detaching it and trying to attach it again.
  A runtime AC follows a rename that vinberod observes while attached, but a config AC keeps its configured name.
  To keep the port in its tenant, add the AC under the current name before attaching and update the config if it still names the old port.
- **Reuse.** A different port may have taken the ifindex, or another port may now have the old name.
  Keep any AC the other port still needs.
  If the port being attached belongs in the global VRF, run `vinbero vrf ac-remove --vrf <VRF> --interface <current name> --vlan <VLAN>` with the VRF and VLAN from the error, then retry.
  The port has no such AC, so the command removes none, but its full reconcile clears the old entry.

The refusal only lasts while the old entry remains.
Any successful AC or ingress policy RPC runs a full reconcile, even an AC change on another port.
Once that clears the detached port's entry, the same attach succeeds in the global VRF (`vrf_id` 0) without a replacement AC, as in v0.2.1.
Always check the AC for the current name before attaching a tenant port.

When vinberod confirms the deletion of an attached port, the replacement cannot inherit an explicit `global` AC by ifindex alone.
Under default-deny, add the AC under the replacement's current name to let its traffic through.
If the old port was already detached when it disappeared, its `global` entry can remain.
Before attaching a replacement that reuses the ifindex, check the ACs and clear the entry with the same command, using `--vrf global`.

### Bridge and VRF membership

An attach never changes the master of an interface.
A port that was deleted and created again has no master, and vinberod attaches it as it is.
It logs one warning with the port, the bridge or VRF device recorded for it, and the command that joins it again: `vinbero vrf bridge-member-add` for a bridge, `ip link set dev <port> master <VRF device>` for a VRF device.
Until the port joins, XDP still classifies it by its ACs, but the packets XDP passes to the kernel, such as ARP, ND and ICMP, stay outside the bridge or VRF device.

The record does not show whose port it is now, so check that before you join it.
The next start of vinberod joins a recorded member that has no master, unless its AC is in another VRF or the config makes it a member of another device; see [persistence.md](persistence.md#members-at-a-start).
If the port no longer belongs to the bridge, remove it from the record with `vinbero vrf bridge-member-remove`.
If the port has an L2 headend circuit, read [the outer route of an encap](vrf.md#outer-route-of-an-encap) before joining a VRF device.

## API

| Operation | RPC | CLI |
|---|---|---|
| attach | `DeviceService/DeviceAttach` | `vinbero device attach --name I [--mode generic]` |
| detach | `DeviceService/DeviceDetach` | `vinbero device detach --name I` |
| list | `DeviceService/DeviceList` | `vinbero device list` |

The `SOURCE` column of `device list` is `config` for devices from `internal.devices` and `api` for devices attached over RPC. The `RX_VLAN_OFFLOAD` column is described in [RX VLAN offload](#rx-vlan-offload).

| Situation | Result |
|---|---|
| Invalid interface name (empty, over 15 bytes, contains `/`, and so on) / unknown mode | `INVALID_ARGUMENT` |
| The interface to attach does not exist / the interface to detach exists but is not attached | `NOT_FOUND` |
| Already attached in a different mode / tried to detach a device in `internal.devices` / tried to attach a copy device (`vinbero-bum` with vinberod's alias) | `FAILED_PRECONDITION` |
| A tenant entry remains on the ifindex [under another name](#renames-and-reused-ifindexes) and the port has no AC for that VLAN, or the port or its ACs changed again during the attach | `FAILED_PRECONDITION` |
| The interface could not be read, or the port's ACs could not be written to the map or the policy | `INTERNAL` |
| The interface to detach is already gone (including when a link deletion event removed the record first) | Success (also removed from the state) |
| Not attached, but a record remains in the state (writing the state failed on the previous detach, or the attach at restart failed) | Success (the state is rewritten) |
| An attached interface is attached or detached under another of its names (an altname, or the name it was renamed to that the daemon has not followed yet) | Taken as that device's attachment. Attach makes no second one and returns the attachment there is under its name (`FAILED_PRECONDITION` for another mode); detach detaches the device |
| Detached under the name its interface had before a rename the daemon followed, while no interface has that name | Detaches the device (also removed from the state) |

CNI DEL has to be idempotent, so callers can treat `NOT_FOUND` from detach as success.

An interface has one attachment at most. A second one would, under `graceful_restart`, take over the links the first pinned, and a detach under one name would unpin them while the other's links keep XDP on the interface. When the state at a start records one interface under two names (an earlier build attached it twice), it is attached once and the other record is dropped.

## Persistence and restart

Devices attached over RPC are recorded, by name and mode, under `devices` in the state file (`settings.state_path`).

```json
{
  "vrfs": [],
  "bridges": [],
  "devices": [{"name": "veth1a2b3c", "mode": "generic"}]
}
```

The startup order is as follows.

1. `netresource.Reconcile` restores the VRFs and bridges.
2. VRF objects are restored and `ingress_vrf_map` and the policy are written as described in [vrf.md](vrf.md#persistence-and-boot). Entries written by the previous BGP applier are also cleaned up as described in [vrf.md](vrf.md#removing-bgp-entries-at-startup).
3. Attach `internal.devices`. If this fails, startup is aborted.
4. Re-attach the `devices` in the state using their recorded modes.

Step 4 is not fail-closed, so that one veth does not stop the data plane of the whole node.

- Entries whose interface is gone (the pod disappeared while the daemon was stopped, or the host rebooted) and entries with an invalid mode are dropped from the state with a warning.
- Entries that failed to attach for any other reason stay in the state with a warning, so that a transient failure does not make the daemon forget the device. They are attached again at the next startup, and if they are no longer needed, `DeviceDetach` removes the record.
- Entries whose name has moved to `internal.devices` are dropped, because the config now owns them.
- With `graceful_restart`, steps 3 and 4 take over the pinned links, and only devices whose link could not be taken over are attached anew. After step 4, pins that no device took over (devices removed from the config, dropped from the state, or not re-attached) are removed. `DeviceDetach` and interface disappearance also remove the pin.

If writing the state fails, the result of the attach / detach is kept and an error is returned. A retried attach also rewrites the state. A retried detach rewrites the state and succeeds even if the device is already detached.

## Cleaning up after interfaces that disappear

When an interface is deleted, the kernel removes its XDP and TCX programs. The daemon cleans up its records as follows.

- The daemon subscribes to netlink link events (`RTM_DELLINK`). When an attached interface is deleted, it closes the record and removes it from the state. An `RTM_DELLINK` with family `AF_BRIDGE` also arrives when a port leaves a bridge, so the daemon looks up the ifindex again and removes the record only after confirming that the interface is really gone.
- An attachment tracks its interface by ifindex. When an attached interface is renamed (`ip link set eth1 name cust1`), neither the kernel nor the daemon removes its XDP and TCX programs. Once the link event (`RTM_NEWLINK`) or the periodic sweep observes the new name, the daemon updates the in-memory record and the state record so the next startup attaches the interface under the new name. Runtime VRF ACs pointing to that interface also switch to the new name as described in [vrf.md](vrf.md). When two interfaces swap names, each record follows its own interface. A device in `internal.devices` stays attached under its new name with a warning because the config still names the old one; update the config before the next startup. A rename while the daemon is down cannot be followed: the state record holds only the name, so a record under the old name is dropped as a vanished interface.
- On the same trigger, the `headend_l2` entries of that interface are removed too. The entry key is the ifindex, and once the interface is gone it can no longer be named. Entries of unattached interfaces are included, and the devmap for xdp-mode BUM is also rebuilt here. A `HeadendL2Delete` whose interface name cannot be resolved deletes any saved circuit of that name and VLAN whose interface has vanished and succeeds; if no saved circuit matches that name and VLAN (including a misspelled name, a renamed interface, or one the link watcher already cleaned up), it returns `not found` for that target. A caller in the middle of a teardown can treat `not found` as already gone.
- On the same trigger, and in the sweep that runs once a minute, static FDB entries that `FdbCreate` wrote with that ifindex as `oif` are removed and logged so learning can pick up their MACs on an existing port; see [bridge_domain.md](bridge_domain.md).
- When the subscription ends, for example because the receive buffer overflowed, the daemon waits 1 second and subscribes again, doubling the wait after each failure up to 30 seconds. Each time it subscribes, it first dumps all interfaces once and removes records for vanished ones, so deletions that happened while unsubscribed are not missed. As with the keeper of encap next hops in [vrf.md](vrf.md#neighbours-of-encap-next-hops), it logs only when the state changes.
- The netlink socket used for the link subscription and dump uses the route family (`NETLINK_ROUTE`) only. No socket of another family is opened for them, so starting vinberod does not load kernel modules such as `xfrm_user`. NIC RX VLAN offload is read over a generic netlink socket (`NETLINK_GENERIC`, `ethtool` family), opened when the first NIC is attached.
- `DeviceList` changes nothing. It looks up interfaces in one dump and omits records of vanished interfaces from the list. An attachment is listed under its recorded name; the name of a renamed interface updates once the link event or sweep updates the record.
- When `DeviceAttach` finds an interface with the same name but a different ifindex, such as a recreated veth, it looks up the old interface by its ifindex. If the old interface still exists under another name, it is treated as a rename and its record moves to that name; if it is gone, its links are closed. The new interface is then attached.
- `DeviceDetach` succeeds even if the interface is gone.

## RX VLAN offload

A NIC with RX VLAN offload enabled strips the VLAN tag from each received frame and hands it to the driver separately from the frame. This applies to `rx-vlan-hw-parse`, which ethtool calls `rxvlan`, and to `rx-vlan-stag-hw-parse` for the 802.1ad outer tag. XDP then sees the frame without its tag, both in native mode using the driver's buffer and in generic mode where the kernel runs the program without putting the tag back into the frame.

As a result, the data plane classifies that frame as an untagged frame on its port. As described in [vrf.md](vrf.md#ingress-facet), the front door looks up `{port, 0}`, so the frame enters the VRF of AC `{port, 0}`, or vrf 0 when no such AC exists and default-deny is off. It does not match any VLAN-tagged AC, L2 headend circuit, or service proxy return on that port. With 802.1ad offload, a QinQ frame is classified by its inner tag. In generic mode the tag also remains outside the frame, so when the program transmits the frame via `XDP_TX` or redirect, the kernel can re-attach the tag regardless of what the program built.

vinberod handles offload per attached device as follows:

- Disabling before attach: Before putting XDP and TCX links on the device, vinberod reads the two features over ethtool netlink. It disables each feature that is enabled and changeable, logs the change, and reads the state again regardless of the request outcome, because a request can fail after the kernel already applied the change. Drivers that cannot enable both features simultaneously, such as ice, turn on a wanted 802.1ad feature when the 802.1Q feature goes off, so vinberod disables that one too. When a graceful restart cannot replace the program in place and re-attaches a device, it runs the same step before creating the new XDP link.
- Restoring on failure and detach: If an attach fails after disabling offload, vinberod re-enables the features even if another XDP program is present on the device, because the failed attach leaves no XDP link of its own. It also re-enables whatever it disabled when the device leaves the data plane: on `DeviceDetach`, on a non-graceful daemon stop, for a device that graceful restart could not re-attach, and for a device not attached at the next startup. Restoring sets the device's wanted features just as `ethtool -K` does, keeping any feature disabled if the operator had already disabled it.
- Devices that cannot be changed: A device whose feature is fixed on, or where changing it fails due to missing permissions or driver refusal, is still attached and continues forwarding. In this case vinberod logs a warning describing the classification impact above.
- Driver impact: Disabling offload changes the driver's configuration. Most drivers, including ixgbe, i40e, ice, mlx5, igb, igc, and nfp, apply it with a register write or firmware command. Some drivers, such as bnxt_en, mlx4, and e1000e, rebuild their rings or reset the device, which briefly interrupts forwarding on both attach and detach. No driver disables RX VLAN offload automatically when XDP is attached.
- Watching and re-disabling: The device watch re-reads the features on each link update of an attached NIC (including feature changes such as `ethtool -K eth1 rxvlan on`) and on its periodic sweep, disabling any feature that was turned back on and logging a warning. Warnings for a device whose offload remains fixed on are not repeated.
- Recording in the persistence file: vinberod records the features it disabled, keyed by ifindex and kernel boot ID, in `<state_path>.rx-vlan-offload`, one file per state file like the lock file. The record is written before the change and removed only after the feature is re-enabled, the device disappears, or the feature remains enabled after the request, so neither a crash nor a failed request loses it. Because the kernel retains the wanted setting even when a driver fails to apply a change, vinberod sets the wanted bit back on for any feature that remained enabled so later feature updates do not disable it without a record, and retries the request on the next watch cycle.
- Handling read/write failures and protection: If the record cannot be written, vinberod makes no offload change and attaches the device with offload `on` and a warning. An unreadable record file is retried on the next check without overwriting it or changing any offload until it can be read. Offload is also left unchanged if the kernel boot ID cannot be read. A file whose content is not a valid record is dropped with a warning.
- Handling restart, crash, and rename: Under graceful restart, devices remain attached and their offload remains disabled when the daemon stops; the next process reads the record and restores offload on a later detach. After a crash, the next startup restores offload for devices it does not re-attach, and its stop handler restores offload if startup fails before attaching them. Offload stays disabled on a device that still has an XDP program after a failed detach, and any entry whose lookup or restore request fails stays recorded for retry on the device watch sweep, logging only when the reason changes. Because records key by ifindex, a NIC renamed while attached still has its offload restored on detach. Records also store the daemon's network namespace and the NIC's permanent MAC address when provided by the driver; records whose ifindex now belongs to a software device or another NIC, or that came from another network namespace, are forgotten. Records from a previous boot are dropped because drivers start with their defaults after a reboot.
- Software devices: Devices with a link kind, such as veth, bond, team, vlan, and macvlan, are not changed and nothing is logged. Their own features do not strip tags; the tag is outside the frame because the sending device put it there, such as a veth peer with `tx-vlan-hw-insert` enabled by default or bond member ports with their own offload. vinberod changes neither. On a veth whose peer sends tagged frames, disable `tx-vlan-hw-insert` and `tx-vlan-stag-hw-insert` on the peer.
- Devices without the features: Devices that lack these features, such as virtio_net, ena, and gve, need no changes and nothing is logged.

`vinbero device list` shows the state in the `RX_VLAN_OFFLOAD` column (`rx_vlan_offload` of `Device`), as of the attach or the device watch's last look.

| Value | Meaning |
|---|---|
| `off` | The device leaves the tag in the frame |
| `turned-off` | vinberod turned the offload off and turns it back on at detach |
| `on` | The offload is on and vinberod could not turn it off: tagged frames reach XDP without their tag |
| `software` | A software device: the device that hands it the frames decides |
| `unknown` | The features could not be read, also right after a change (a warning says why); a feature turned off then is still recorded |

## Adding bridge members at run time

A veth used for L2 has to be enslaved to a bridge. `VrfBridgeMemberAdd` / `VrfBridgeMemberRemove` in `VrfService` (CLI: `vinbero vrf bridge-member-add|bridge-member-remove --vrf X --interface I`) add or remove one port at a time on an attached bridge facet. If a caller ran `ip link set master` directly, the state would disagree with the kernel and Reconcile would lose the member on restart, so these RPCs are used instead.

- Add enslaves the port and records it in `runtime_members` of the bridge record in the state. If the port is already a member, it does nothing and succeeds. A port enslaved to another device is refused rather than moved. If the record of another managed device still holds the added port (a port that was released outside Vinbero), the port is removed from that record
- Remove releases the port and removes it from both `members` and `runtime_members`. This works even if the record holds the port under another name (altname). It also succeeds if the port is gone or is not a member
- Removing a port listed in `vrfs.entries[].bridge.members` in the config file is refused with `FAILED_PRECONDITION`. The config enslaves this port again at every startup, so to remove it, delete it from the config, restart, and then remove it with `vinbero vrf bridge-member-remove`: the start enslaves the ports of the bridge's record again, so the restart alone keeps the port on the bridge. The refusal applies only to the pair of VRF and bridge written in the config. If that bridge is detached and another bridge is attached, the same port can be removed
- If a port in `members` (the ports given at attach) is missing, Reconcile refuses to let the daemon start. If a port in `runtime_members` is gone, or a port of that name is enslaved to another device, it is removed with a warning and startup continues. A port whose lookup or enslave failed for any other reason stays in the record with a warning and is enslaved again at the next startup
- A port given at attach is moved if it is enslaved to another device. A port added at run time is refused rather than moved
- `members` of a bridge in `VrfShow` is the union of both

Members are added and removed under the same mutex as `VrfBridgeAttach`. FDBWatcher and EVPN work per bridge, so they do nothing when members come and go.

## BUM in xdp mode

The devmap and `bum_tx_map` of xdp-mode BUM ([bum_mode.md](bum_mode.md)) are built from the `headend_l2` ACs, the `bd_peer` flood slots and the routes. They do not depend on which devices have XDP attached, so the devmap does not need rebuilding on run-time attach and detach.

- An AC enters the devmap and `bum_tx_map` at `HeadendL2Create`, and an uplink when the route of its flood slot resolves. The order of attaches does not matter
- The entries of a detached device remain. Copies sent to that device are handled the same whether or not it is attached
- When an interface is deleted, the kernel removes its entry from the devmap

## Mutual exclusion

`pkg/vinbero` guards the attach table with a single mutex. Runtime attach, detach, and list, as well as startup re-attach and shutdown bulk detach, all run under this mutex, and in-memory state updates complete inside it.

A runtime attach or detach releases the mutex before waiting for the state file write, so operations arriving in between are coalesced into one write. A retried detach for a device that is no longer attached writes under the mutex. This guarantees that concurrent attach and detach calls for the same interface cannot reorder kernel state and persisted state. The `DeviceService` handlers themselves hold no lock.

## Related documents

- [persistence.md](persistence.md): the state file and behaviour on restart
- [vrf.md](vrf.md): the VRF object and the bridge facet
- [configuration.md](configuration.md): `internal.devices` and `internal.bpf.device_mode`
- [cni.md](cni.md): the CNI plugin that puts pod veths on the data plane through `DeviceService`
