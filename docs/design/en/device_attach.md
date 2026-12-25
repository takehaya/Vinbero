# Attaching devices at run time

Interfaces listed in `internal.devices` are put on the data plane at startup, but interfaces created after startup (such as the veth a CNI plugin creates for each pod) could not be. `DeviceService` attaches and detaches interfaces without stopping the daemon, and keeps that state across restarts.

## The unit of attach

Attaches are managed per interface. One attach is a pair: the XDP entry program (`vinbero_main`) and the TCX ingress program (`vinbero_tc_ingress`, used for BUM and for neighbour resolution of decapsulated packets).

- TCX is attached first; if attaching XDP fails, TCX is removed and the failure is returned. No interface is left with only one of the two. TCX comes first because `vinbero_main` hands packets to `vinbero_tc_ingress` through XDP metadata ([forwarding_model.md](forwarding_model.md)). If XDP ran on an interface without TCX, the kernel would forward the packets XDP handed over. With TCX but no XDP, there is no program to write the metadata, so the only metadata the TC program receives comes on frames that another XDP program redirected with metadata still attached (metadata that `vinbero_main` would clear if it were running). Detach removes XDP first, so it passes through the same state while removing
- The mode is the XDP attach mode: one of `driver` / `generic` / `offload`. If it is not given, `internal.bpf.device_mode` is used. If `internal.bpf.device_mode` is invalid, the daemon refuses to start even when `internal.devices` is empty. For interfaces whose native XDP behaviour depends on the kernel, such as veth, `generic` can be given per attach
- Attaching the same interface again in the same mode succeeds without touching the kernel. Attaching it again in a different mode is refused with `FAILED_PRECONDITION`; detach it first
- On a daemon running with `settings.l2.bum_mode: xdp`, an attach in a mode other than `internal.bpf.device_mode` is refused with `FAILED_PRECONDITION`, because the BPF programs for xdp-mode BUM are built for a single XDP mode (see "BUM in xdp mode" below)
- Interfaces in `internal.devices` are attached through the same path. The config owns them, so they are not recorded in the state file, detach is refused, and the mode is fixed to `internal.bpf.device_mode`
- At start the daemon makes the copy device that BUM copies pass through (`vinbero-bum`, [fdb_vrf.md](fdb_vrf.md#bum-forwarding)) and puts only `vinbero_tc_ingress` on its TCX ingress. DeviceService refuses to attach it (`FAILED_PRECONDITION`). An XDP program on the copy device would make the copies pass XDP again

By default the bpf_link is not pinned. The attach is tied to the daemon's lifetime and is removed from the kernel when the daemon exits. After a restart, recovery is done by attaching again from the state file (the same approach as for the other resources in [persistence.md](persistence.md)). With `settings.graceful_restart.enabled`, the link is pinned and stays attached even when the daemon stops. The next daemon takes the link over ([attaching the XDP program in persistence.md](persistence.md#attaching-the-xdp-program)).

## API

| Operation | RPC | CLI |
|---|---|---|
| attach | `DeviceService/DeviceAttach` | `vinbero device attach --name I [--mode generic]` |
| detach | `DeviceService/DeviceDetach` | `vinbero device detach --name I` |
| list | `DeviceService/DeviceList` | `vinbero device list` |

The `SOURCE` column of `device list` is `config` for devices from `internal.devices` and `api` for devices attached over RPC.

| Situation | Result |
|---|---|
| Invalid interface name (empty, over 15 bytes, contains `/`, and so on) / unknown mode | `INVALID_ARGUMENT` |
| The interface to attach does not exist / the interface to detach exists but is not attached | `NOT_FOUND` |
| Already attached in a different mode / tried to detach a device in `internal.devices` / tried to attach a copy device (`vinbero-bum` with vinberod's alias) | `FAILED_PRECONDITION` |
| The interface to detach is already gone (including when a link deletion event removed the record first) | Success (also removed from the state) |
| Not attached, but a record remains in the state (writing the state failed on the previous detach, or the attach at restart failed) | Success (the state is rewritten) |

CNI DEL has to be idempotent, so callers can treat `NOT_FOUND` from detach as success.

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

1. Attach `internal.devices`. If this fails, startup is aborted
2. `netresource.Reconcile` restores the VRFs and bridges
3. Attach the `devices` in the state again, in their recorded modes

Step 3 is not fail-closed, so that one veth does not stop the data plane of the whole node.

- Entries whose interface is gone (the pod went away while the daemon was stopped, or the host rebooted) and entries with an invalid mode are dropped from the state with a warning
- Entries that failed to attach for any other reason stay in the state with a warning, so that a transient failure does not make the daemon forget the device. They are attached again at the next startup, and if they are no longer needed, `DeviceDetach` removes the record
- Entries whose name has moved to `internal.devices` are dropped, because the config now owns them
- With `graceful_restart`, steps 1 and 3 take over the pinned links, and only the devices whose link could not be taken over are attached anew. After step 3, pins that no device took over (devices removed from the config, devices dropped from the state, devices that could not be attached again) are removed. `DeviceDetach` and the disappearance of an interface also remove the pin

If writing the state fails, the result of the attach / detach is kept and an error is returned. A retried attach also rewrites the state. A retried detach rewrites the state and succeeds even if the device is already detached.

## Cleaning up after interfaces that disappear

When an interface is deleted, the kernel removes its XDP and TCX programs. The daemon cleans up its records as follows.

- The daemon subscribes to netlink link events (`RTM_DELLINK`). When an attached interface is deleted, it closes the record and also removes it from the state. An `RTM_DELLINK` (family `AF_BRIDGE`) also arrives when a port leaves a bridge, so the daemon looks the name up again and removes the record only after confirming that the interface is really gone (or that its ifindex changed)
- On the same trigger, the `headend_l2` entries of that interface are removed too. The entry key is the ifindex, and once the interface is gone it can no longer be named. Entries of interfaces that are not attached are included. The devmap for xdp-mode BUM is also rebuilt at this point. A `HeadendL2Delete` whose interface name cannot be resolved returns `not found` for each target. The same applies to a misspelled name or a renamed interface. A caller in the middle of a teardown can treat `not found` as "already gone"
- When the subscription ends (for example because the receive buffer overflowed), the daemon waits 1 second and subscribes again, doubling the wait after each failure (up to 30 seconds). Each time it subscribes, it first dumps all interfaces once and removes the records of those that are gone, so deletions that happened while it was not subscribed are not missed. As with the keeper of the encap next hops, it logs only when the state changes ([vrf.md](vrf.md#neighbours-of-encap-next-hops))
- The netlink socket used for the link subscription and the dump is of the route family (`NETLINK_ROUTE`) only. No socket of another family is opened, so starting vinberod does not load kernel modules such as `xfrm_user`
- `DeviceList` changes nothing. It looks up the interfaces with one dump and only leaves the records of vanished interfaces out of the list
- When `DeviceAttach` finds an interface with the same name but a different ifindex (a recreated veth), it closes the old link and attaches again
- `DeviceDetach` succeeds even if the interface is gone

## Adding bridge members at run time

A veth used for L2 has to be enslaved to a bridge. `VrfBridgeMemberAdd` / `VrfBridgeMemberRemove` in `VrfService` (CLI: `vinbero vrf bridge-member-add|bridge-member-remove --vrf X --interface I`) add or remove one port at a time on an attached bridge facet. If a caller ran `ip link set master` directly, the state would disagree with the kernel and Reconcile would lose the member on restart, so these RPCs are used instead.

- Add enslaves the port and records it in `runtime_members` of the bridge record in the state. If the port is already a member, it does nothing and succeeds. A port enslaved to another device is refused rather than moved. If the record of another managed device still holds the added port (a port that was released outside Vinbero), the port is removed from that record
- Remove releases the port and removes it from both `members` and `runtime_members`. This works even if the record holds the port under another name (altname). It also succeeds if the port is gone or is not a member
- Removing a port listed in `vrfs.entries[].bridge.members` in the config file is refused with `FAILED_PRECONDITION`. The config enslaves this port again at every startup, so to remove it, delete it from the config and restart. The refusal applies only to the pair of VRF and bridge written in the config. If that bridge is detached and another bridge is attached, the same port can be removed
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

`pkg/vinbero` guards the attach table with a single mutex. Attach, detach, list, the re-attach at startup and the bulk detach at shutdown all run under this mutex, and the state file is written inside it too. So even if an attach and a detach of the same interface run concurrently, their order in the kernel and in the state cannot be swapped. The `DeviceService` handlers hold no lock.

## Related documents

- [persistence.md](persistence.md): the state file and behaviour on restart
- [vrf.md](vrf.md): the VRF object and the bridge facet
- [configuration.md](configuration.md): `internal.devices` and `internal.bpf.device_mode`
- [cni.md](cni.md): the CNI plugin that puts pod veths on the data plane through `DeviceService`
