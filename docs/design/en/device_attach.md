# Attaching devices at run time

Interfaces listed in `internal.devices` are put on the data plane at startup, but interfaces created after startup (such as the veth a CNI plugin creates for each pod) could not be. `DeviceService` attaches and detaches interfaces without stopping the daemon, and keeps that state across restarts.

## The unit of attach

Attaches are managed per interface. One attach is a pair: the XDP entry program (`vinbero_main`) and the TCX ingress program (`vinbero_tc_ingress`, used for BUM and for neighbour resolution of decapsulated packets).

- TCX is attached first; if attaching XDP fails, TCX is removed and the failure is returned. No interface is left with only one of the two. TCX comes first because `vinbero_main` hands packets to `vinbero_tc_ingress` through XDP metadata ([forwarding_model.md](forwarding_model.md)). If XDP ran on an interface without TCX, the kernel would forward the packets XDP handed over. With TCX but no XDP, there is no program to write the metadata, so the only metadata the TC program receives comes on frames that another XDP program redirected with metadata still attached (metadata that `vinbero_main` would clear if it were running). Detach removes XDP first, so it passes through the same state while removing
- The mode is the XDP attach mode: one of `driver` / `generic` / `offload`. If it is not given, `internal.bpf.device_mode` is used. If `internal.bpf.device_mode` is invalid, the daemon refuses to start even when `internal.devices` is empty. For interfaces whose native XDP behaviour depends on the kernel, such as veth, `generic` can be given per attach
- Attaching an interface that is already attached in the same mode succeeds. Its XDP link is read to confirm that it is still on the interface; if the interface was deleted and another took its name and ifindex, the new interface is attached instead and the stale record's links are closed. Attaching it again in a different mode is refused with `FAILED_PRECONDITION`; detach it first
- When any bridge domain runs in xdp mode (`settings.l2.bum_mode: xdp` or a `settings.l2.bridge_domains[]` override) and the host supports xdp mode, an attach in a mode other than `internal.bpf.device_mode` is refused with `FAILED_PRECONDITION`, because the BPF programs for xdp-mode BUM are built for a single XDP mode (see "BUM in xdp mode" below)
- Interfaces in `internal.devices` are attached through the same path. The config owns them, so they are not recorded in the state file, detach is refused, and the mode is fixed to `internal.bpf.device_mode`
- At start the daemon makes the copy device that BUM copies pass through (`vinbero-bum`, [fdb_vrf.md](fdb_vrf.md#bum-forwarding)) and puts only `vinbero_tc_ingress` on its TCX ingress. DeviceService refuses to attach it (`FAILED_PRECONDITION`). An XDP program on the copy device would make the copies pass XDP again

By default the bpf_link is not pinned. The attach is tied to the daemon's lifetime and is removed from the kernel when the daemon exits. After a restart, recovery is done by attaching again from the state file (the same approach as for the other resources in [persistence.md](persistence.md)). With `settings.graceful_restart.enabled`, the link is pinned and stays attached even when the daemon stops. The next daemon takes the link over ([attaching the XDP program in persistence.md](persistence.md#attaching-the-xdp-program)).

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

1. `netresource.Reconcile` restores the VRFs and bridges
2. The VRF objects are restored, `ingress_vrf_map` and the policy are written ([vrf.md](vrf.md#persistence-and-boot)), and the entries the previous BGP applier wrote are cleaned up ([vrf.md](vrf.md#removing-bgp-entries-at-startup))
3. Attach `internal.devices`. If this fails, startup is aborted
4. Attach the `devices` in the state again, in their recorded modes

Step 4 is not fail-closed, so that one veth does not stop the data plane of the whole node.

- Entries whose interface is gone (the pod went away while the daemon was stopped, or the host rebooted) and entries with an invalid mode are dropped from the state with a warning
- Entries that failed to attach for any other reason stay in the state with a warning, so that a transient failure does not make the daemon forget the device. They are attached again at the next startup, and if they are no longer needed, `DeviceDetach` removes the record
- Entries whose name has moved to `internal.devices` are dropped, because the config now owns them
- With `graceful_restart`, steps 3 and 4 take over the pinned links, and only the devices whose link could not be taken over are attached anew. After step 4, pins that no device took over (devices removed from the config, devices dropped from the state, devices that could not be attached again) are removed. `DeviceDetach` and the disappearance of an interface also remove the pin

If writing the state fails, the result of the attach / detach is kept and an error is returned. A retried attach also rewrites the state. A retried detach rewrites the state and succeeds even if the device is already detached.

## Cleaning up after interfaces that disappear

When an interface is deleted, the kernel removes its XDP and TCX programs. The daemon cleans up its records as follows.

- The daemon subscribes to netlink link events (`RTM_DELLINK`). When an attached interface is deleted, it closes the record and also removes it from the state. An `RTM_DELLINK` (family `AF_BRIDGE`) also arrives when a port leaves a bridge, so the daemon looks the ifindex up again and removes the record only after confirming that the interface is really gone
- An attachment names its interface by ifindex. When an attached interface is renamed (`ip link set eth1 name cust1`), the kernel keeps its XDP and TCX programs and so does the daemon. Once the link event (`RTM_NEWLINK`) or the sweep below shows the new name, the daemon moves the record and the state record to it, so the next start attaches the interface under the new name. The runtime VRF ACs that name the interface take the new name too ([vrf.md](vrf.md)). When two interfaces swap names, each record follows its own interface. A device of `internal.devices` stays attached under its new name with a warning, because the config still names the old one; fix the config before the next start. A rename while the daemon is down cannot be followed: the state record holds only the name, and a record under the old name is dropped as a vanished interface
- On the same trigger, the `headend_l2` entries of that interface are removed too. The entry key is the ifindex, and once the interface is gone it can no longer be named. Entries of interfaces that are not attached are included. The devmap for xdp-mode BUM is also rebuilt at this point. A `HeadendL2Delete` whose interface name cannot be resolved deletes a saved circuit of that name and VLAN whose interface has vanished and succeeds; if no saved circuit matches that name and VLAN (including a misspelled name, a renamed interface, or one the link watcher already cleaned up), it returns `not found` for that target. A caller in the middle of a teardown can treat `not found` as "already gone"
- On the same trigger, and in the sweep that runs once a minute, the static FDB entries that `FdbCreate` wrote with that ifindex as `oif` are removed and logged, so learning can take their MACs on a port that exists ([bridge_domain.md](bridge_domain.md))
- When the subscription ends (for example because the receive buffer overflowed), the daemon waits 1 second and subscribes again, doubling the wait after each failure (up to 30 seconds). Each time it subscribes, it first dumps all interfaces once and removes the records of those that are gone, so deletions that happened while it was not subscribed are not missed. As with the keeper of the encap next hops, it logs only when the state changes ([vrf.md](vrf.md#neighbours-of-encap-next-hops))
- The netlink socket used for the link subscription and the dump is of the route family (`NETLINK_ROUTE`) only. No socket of another family is opened for them, so starting vinberod does not load kernel modules such as `xfrm_user`. The RX VLAN offload of a NIC (below) is read with a generic netlink socket (`NETLINK_GENERIC`, the `ethtool` family), opened once the first NIC is attached
- `DeviceList` changes nothing. It looks up the interfaces with one dump and only leaves the records of vanished interfaces out of the list. An attachment is listed under the name of its record; the name of a renamed interface changes once the link event or the sweep above has moved the record
- When `DeviceAttach` finds an interface with the same name but a different ifindex (a recreated veth), it looks the old interface up by its ifindex: if it is still there under another name (a rename), its record moves to that name, and if it is gone, its links are closed. Then the new interface is attached
- `DeviceDetach` succeeds even if the interface is gone

## RX VLAN offload

A NIC with RX VLAN offload on (`rx-vlan-hw-parse`, which ethtool also calls `rxvlan`, and `rx-vlan-stag-hw-parse` for the 802.1ad outer tag) takes the VLAN tag out of each frame it receives and hands it to the driver beside the frame. XDP then sees the frame without its tag, in native mode (the driver's buffer) and in generic mode (the kernel runs the program before it looks at the tag, and does not put the tag back into the frame). The data plane classifies such a frame as an untagged frame of its port: the front door looks up {port, 0} ([vrf.md](vrf.md#ingress-facet)), so the frame enters the VRF of the AC {port, 0}, or vrf 0 when there is none and default-deny is off, and no AC with a VLAN, L2 headend circuit or service proxy return on the port matches it. With the 802.1ad offload, a QinQ frame is classified by its inner tag. In generic mode the tag also stays beside the frame, and the kernel can put it back on when the program sends the frame on (XDP_TX, a redirect), whatever the program built.

vinberod handles the offload of each device it attaches:

- Before it puts the XDP and TCX links on the device, it reads the two features over ethtool netlink. It turns off each one that is on and that the device lets change, and logs it, and reads them again, whatever the request returned (a request can fail after the kernel made the change). A driver that does not have both on at once (ice) brings a wanted 802.1ad feature on when the 802.1Q one goes off, so vinberod turns that one off too. A graceful restart that attaches a device again because the program could not be replaced does the same before the new XDP link. An attach that then fails turns them back on, also when another XDP program is on the device (the attach leaves no XDP link of its own). It turns back on what it turned off when the device leaves the data plane: `DeviceDetach`, the stop of a daemon without graceful restart, a device that a graceful restart could not attach again, and a device that the next start does not attach any more. Turning back on sets what the device wants, as `ethtool -K` does. A feature the operator had already turned off stays off
- A device that does not let a feature change (fixed on), or where the change fails (no permission, or the driver refuses it), is attached as before, so a port that forwards today keeps forwarding. vinberod logs a warning that names the consequence above
- Turning the offload off changes the driver's configuration. Most drivers apply it with a register write or a firmware command (ixgbe, i40e, ice, mlx5, igb, igc, nfp). Some rebuild their rings or reset the device (bnxt_en, mlx4, e1000e), and the port stops forwarding for that moment, at attach and again at detach. No driver turns the offload off by itself when XDP is attached
- The device watch reads the features again on each link update of an attached NIC (a feature change such as `ethtool -K eth1 rxvlan on` sends one) and on its periodic sweep, and turns off what was turned on again, with a warning. The warnings of a device that keeps the offload on are not repeated
- vinberod records what it turned off, by ifindex and with the boot ID of the kernel, in `<state_path>.rx-vlan-offload`, a file per state file like the lock file. A record is written before the change and removed only once the feature is back on, the device is gone or the device still has the feature on after the request, so neither a crash nor a failed request loses it. The request sets what the device wants, and the kernel keeps that also when the driver fails to apply it; for a feature still on, vinberod sets the wanted bit back on, so a later feature update of the device does not turn it off without a record, and the next look asks the driver again. A change whose record cannot be written is not made: the device is attached with the offload on (`on`) and the warning above. A record file that cannot be read is read again on the next look and not written over until then, and vinberod changes no offload until it can; nor does it when the boot ID of the kernel cannot be read. A file whose content is not a record is dropped with a warning. Under graceful restart the devices stay attached when the daemon stops, and so does their offload; the next process reads the record and turns the offload back on at a later detach. After a crash, the next start turns it back on for the devices it does not attach again, and so does its stop when the start fails before it attaches them. The offload of a device that still has an XDP program (a link whose detach failed) stays off, and a restore whose lookup or request fails is kept; the device watch's sweep tries them again, and logs the reason only when it changes. The record names the device by ifindex, so a NIC renamed while attached also gets its offload back at a later detach. It also holds the daemon's network namespace and the NIC's permanent MAC address, when the driver gives one: a record whose ifindex is now held by a software device or another NIC, or that was made in another network namespace, is only forgotten. A record of another boot is dropped, because after a reboot the drivers start with their own defaults
- A software device (veth, bond, team, vlan, macvlan and the other devices with a link kind) is not changed, and nothing is logged. Its own feature takes no tag out. The tag is beside the frame when the device that hands it over put it there: a veth's peer with `tx-vlan-hw-insert` on (the default), or a bond's ports with their own offload. vinberod changes neither. On a veth whose peer sends tagged frames, turn `tx-vlan-hw-insert` (and `tx-vlan-stag-hw-insert`) off on the peer
- A device without the features (virtio_net, ena, gve and others) needs nothing, and nothing is logged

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

`pkg/vinbero` guards the attach table with a single mutex. Attach, detach, list, the re-attach at startup and the bulk detach at shutdown all run under this mutex, and so does the change to the state in memory. A runtime attach or detach waits for the state file to be written after it lets go of the mutex, so the attaches and detaches made meanwhile share one write (a retried detach of a device that is no longer attached writes under the mutex). So even if an attach and a detach of the same interface run concurrently, their order in the kernel and in the state cannot be swapped. The `DeviceService` handlers hold no lock.

## Related documents

- [persistence.md](persistence.md): the state file and behaviour on restart
- [vrf.md](vrf.md): the VRF object and the bridge facet
- [configuration.md](configuration.md): `internal.devices` and `internal.bpf.device_mode`
- [cni.md](cni.md): the CNI plugin that puts pod veths on the data plane through `DeviceService`
