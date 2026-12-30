# CNI plugin

The `vinbero` CNI plugin connects pods to Vinbero tenants. It is meant to be used as a Multus secondary network. The cluster's primary CNI keeps handling ClusterIP, DNS and NetworkPolicy, and Vinbero takes only the extra per-tenant interface, such as `net1`.

There are two modes.

- L3 mode, the default (`mode: l3`), connects pods to a Vinbero VRF and advertises each pod address as a /32 VPNv4 route. Pods on other nodes are reached over SRv6 L3VPN (End.DT4).
- L2 mode (`mode: l2`) connects pods to an EVPN bridge domain. The pods of one network share the same Ethernet segment even on different nodes: the same subnet, ARP/ND across nodes, and MAC routes distributed over BGP. Pods on other nodes are reached over SRv6 L2VPN (End.DT2U/DT2M). See [L2 mode](#l2-mode).

The following sections take L3 mode as the default, and [L2 mode](#l2-mode) collects the differences for L2 mode.

## Components

- The binary is `cmd/vinbero-cni` and the implementation is `pkg/cni`. It implements ADD / DEL / CHECK of CNI 1.0 and also accepts 0.3.1 / 0.4.0
- The binary does the work on the node itself over netlink, and asks the vinberod on the same node over Connect RPC for data plane and BGP operations. The calls take the same path as `vinbero`. There is no resident daemon for CNI
- IPAM is delegated to the IPAM plugin named in the `ipam` section of the network configuration, such as host-local or whereabouts
- One NetworkAttachmentDefinition (NAD below) corresponds to one VRF

## Connection layout

Each pod gets one veth pair. The host-side name is `vb` followed by a hash of the container ID and the interface name, so DEL can compute the same name even without a record.

```
pod netns                              node (host netns)
  net1  10.100.1.2/32   <--- veth --->   vbXXXXXXXXXXX  master tenant-a, XDP generic
  10.100.0.0/16 via 169.254.1.1 onlink   10.100.1.2/32 dev vbX... table 100 proto static
  neigh 169.254.1.1 = host veth MAC      neigh 10.100.1.2 = pod MAC
  (neighbours on both sides are nud permanent)
```

- The pod side gets the IPAM address as a /32. The prefix IPAM returned, for example /16, and IPAM's `routes` become routes via the gateway `169.254.1.1`, which is not assigned anywhere (`onlink`). The gateway neighbour is set as permanent with the host veth's MAC, so the pod sends no ARP. At creation the host veth gets an explicit random locally-administered unicast MAC (`IFLA_ADDRESS`, `NET_ADDR_SET`), so that the systemd-udev default `MACAddressPolicy=persistent` does not rewrite the MAC afterwards. The primary network's default route is not touched. If IPAM returns `0.0.0.0/0`, ADD fails, and a route with the same destination as a primary route also makes ADD fail instead of replacing that route
- The host-side veth is enslaved to the VRF device. Traffic between pods on the same node turns around in the kernel's VRF table. vinberod creates the VRF, through the plugin's `VrfCreate` or the config's `vrfs.entries[]`, so the table ends with IPv4 / IPv6 unreachable defaults ([vrf.md](vrf.md#kernel-device-facet)), unless the config's `vrfs.entries[]` sets `no_unreachable_default`, `internal.bpf.fib_lookup_tbid` is `off`, or the kernel lacks `BPF_FIB_LOOKUP_TBID` ([Tenant isolation](#tenant-isolation)). While the unreachable defaults are present, if a destination the pod sent to on net1 is in neither the VRF table nor the headend table, the node's kernel stops the packet and returns ICMP unreachable; the packet does not go on to the main table
- On the host side, the pod's /32 goes into the VRF table with `proto static`. vinberod's route watcher picks up only RTPROT_STATIC for redistribute `static`, so this route is where the VPNv4 advertisement starts. The pod's permanent neighbour is added as well, so that `bpf_fib_lookup` after End.DT4 decap does not end in NO_NEIGH. If the binding's `endpoint_behavior` names a control-plane plugin codepoint, the same /32 is advertised with the plugin's SID instead of the End.DT4 SID ([srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal)). The CNI plugin behaves the same either way
- The host veth is put on XDP / TC with `DeviceAttach` and becomes an ingress AC of the VRF with `VrfAcAdd`
- The MTU defaults to 1436: a 1500 underlay minus the outer IPv6 header (40) and an SRH with one SID (8 + 16)

In the host veth's XDP, a packet from a pod to a pod on another node hits the headend entry of the pod's VRF (`headend_v4_map`, the /32 learned over BGP), is encapsulated in SRv6 and is redirected to the underlay. The host veth is an AC of the VRF, so the route for the outer IPv6 header is looked up in the main table, not in the VRF table. On the remote node End.DT4 decapsulates the packet and redirects it to the host veth using the /32 in the VRF table and the permanent neighbour.

## Network configuration

```json
{
  "cniVersion": "1.0.0",
  "name": "tenant-a",
  "type": "vinbero",
  "server": "127.0.0.1:8080",
  "vrf": "tenant-a",
  "tableId": 100,
  "rd": "65000:100",
  "rts": [{"family": "vpnv4", "rt": "65000:100", "direction": "both"}],
  "locator": "LOC1",
  "ipam": {"type": "whereabouts", "range": "10.100.0.0/16"}
}
```

| field | default | meaning |
|---|---|---|
| `server` | `127.0.0.1:8080` | RPC address of vinberod (`internal.server.bind`). `host:port` or a URL |
| `mode` | `l3` | `l3` or `l2` ([L2 mode](#l2-mode)) |
| `vrf` / `tableId` | required | VRF name and kernel table. The VRF is created if it does not exist; if it exists, ADD checks that it has the same table. If you give a table that a device of another vinberod VRF already uses, ADD fails, because the routes of two tenants would mix in one table. Overlap with VRFs created outside vinberod is not checked. `global` and tables 0 / 253-255 cannot be used. L2 mode does not use `tableId` |
| `rd` / `rts` / `locator` | optional | BGP binding. Give all three together. `rts[].family` is `vpnv4` / `vpnv6`, and `direction` is `import` / `export` / `both` (`both` when omitted) |
| `maxPrefixes` | 0 (unlimited) | Advertisement limit set when the binding is created |
| `deviceMode` | `generic` | XDP attach mode of the host veth. `generic` / `driver` |
| `mtu` | 1436 | MTU of both veth ends (1280..65535; 0 means the default). The kernel creates no IPv6 state on an interface below 1280, so the outer IPv6 route lookup with the host veth as the ingress would fail; ADD rejects such values |
| `txChecksumOffload` | `false` | `true` keeps TX checksum offload on the pod-side interface. By default ADD turns it off ([Pod TX checksum offload](#pod-tx-checksum-offload)) |
| `dataDir` | `/var/lib/vinbero/cni` | Directory for attachment records. There is one record file per container ID and interface name, and DEL and CHECK read it. The record also holds the ADD network configuration and `CNI_ARGS`, which are used to clean up pods whose DEL never arrives ([When a pod disappears without a DEL](#when-a-pod-disappears-without-a-del)) |
| `opLog` | none | Absolute path of a file that gets one JSON line appended per ADD / DEL / CHECK ([Operation log](#operation-log)) |
| `ipam` | required | Configuration of the IPAM plugin to delegate to |

Bindings are handled as follows.

- If `rd` / `rts` / `locator` are given and the VRF has no binding, ADD creates one with `redistribute: [static]`
- An existing binding is not rewritten. ADD checks that the RD, the locator, the route targets of the families given in the NAD and, if given, `maxPrefixes` match, and that `static` is redistributed. If anything differs, ADD fails, because the binding may belong to the vinberod config or to another NAD
- RD and RT are written as described in [srv6_bgp.md](srv6_bgp.md#writing-rd-and-rt). When you use AS numbers above 65535, run the same version of the plugin and vinberod. An older plugin treats the dotted `1.4464:100` and the `70000:100` that vinberod returns as different values and fails ADD
- If they are not given, the binding is left alone. This is the setup in which the vinberod config declares the VRF and the binding
- When you use a binding that vinberod defines with a plugin's `endpoint_behavior`, where `default_locator` can be omitted, leave `rd` / `rts` / `locator` out of the NAD and let vinberod own the binding. If you write them in the NAD, the match check above needs the same `default_locator` name as vinberod's binding
- While no binding has a vpnv4 / vpnv6 RT, all VPN routes of that family are accepted. When creating or deleting a binding changes the import decision for that family, vinberod re-evaluates the received routes of that family. The accept-all ends with the first binding, so routes that no VRF imports disappear from the data plane. The re-evaluation runs asynchronously, separate from the ADD RPC; a failure is logged and retried ([srv6_bgp.md](srv6_bgp.md#re-evaluation-when-bindings-or-locators-change))

## ADD / DEL / CHECK

ADD proceeds in this order.

1. Records the attachment in `dataDir`, without an address. The record includes the network configuration and `CNI_ARGS`, so if the plugin or the node stops partway through the next steps, DEL and the sweep can release the lease from this record. The sweep also cleans up under runtimes such as containerd that do not send DEL to a sandbox whose CNI result was not saved. When IPAM ADD fails, it may have failed after writing the lease, so the plugin runs IPAM DEL, deletes the record and returns the error. If the IPAM plugin is missing and could not be started, it skips IPAM DEL. When the IPAM plugin stops before replying, on the 2-minute deadline or a signal, when the result cannot be read and IPAM DEL also fails, or when IPAM DEL returns "try again later" (CNI error code 11), a lease may remain, so the record is kept and DEL or the sweep releases the lease. When ADD and IPAM DEL both return any other error, the record is not kept: with a configuration the IPAM plugin rejects, later IPAM DELs keep failing too, and a new record would pile up with every pod retry
2. Gets an IPv4 address with IPAM ADD and adds it to the record. A failure after this point is rolled back with the same steps as DEL
3. Creates the veth, turns off TX checksum offload on the pod side unless `txChecksumOffload: true` is set, then configures the pod side. If the check right after creation fails, the plugin deletes the veth it created and rolls back only the IPAM lease and the record. If the veth is already gone when it tries to delete it, it treats the veth as deleted
4. Calls `VrfCreate` if the VRF does not exist, and `VrfBgpBind` if needed. If this ADD created the VRF and vinberod then rejects the bind, the plugin deletes the VRF it created, because a VRF left with a wrong `tableId` would make ADDs with the corrected configuration keep failing. The same holds when an earlier ADD created the VRF and got no answer to the bind (it timed out, or the plugin was stopped after `VrfCreate` and before the bind): the plugin marks a VRF it created as not yet bound in `.unbound-vrf-<vrf>` in `dataDir` before the bind, so the later ADD whose bind vinberod rejects deletes the marked VRF. The mark goes once the VRF has a binding, the configured one or another, when the VRF's device or table is no longer the one the plugin created (the VRF was made again), and when the node has restarted since: the mark holds the device's ifindex and the kernel's boot ID. Those VRFs are not deleted. An ADD whose `tableId` differs from the VRF's stops at the table check before the bind and deletes nothing, so if the configuration was corrected before an ADD of the old one had its bind rejected, delete the VRF with `vinbero vrf delete`. It does not delete a VRF that was in the kernel before the ADD (`VrfCreate` adopts a device of the same name) or a VRF that has other interfaces in it. vinberod answers whether a VRF exists from its own records, so ADD checks the device before the bind. If the device was deleted outside Vinbero, recreated with another table, or recreated with the same table (its ifindex differs from the record), ADD returns an error that says so. To fix it, restart vinberod. The restart recreates the missing device and also reallocates the SIDs used for advertisement. If you added SIDs by hand that point at that VRF, recreate them ([vrf.md](vrf.md)). If a device of the same name is not a VRF or is in another table, delete that device first; while it remains, vinberod does not start
5. Checks that the VRF device exists on the host as a VRF with the `tableId` table, enslaves the host veth, and calls `VrfAcAdd` and `DeviceAttach`. The AC gets a mark (`remove_with_interface`) that tells vinberod to remove it when the veth disappears
6. Finally adds the /32 and the neighbour to the VRF table. The advertisement goes out only after the veth is on the data plane

DEL reads the record and, in reverse order, deletes the /32 and the neighbour (withdraw), calls `DeviceDetach` and `VrfAcRemove`, deletes the veth, and runs IPAM DEL. Every step treats "already gone" as success. When the pod's netns is deleted, the kernel deletes the veth pair a little later, so a host veth that DEL found may disappear right afterwards. In that case too, the /32 and the neighbour that go away with the veth, and the veth itself, are treated as deleted. Without a record (ADD stopped partway, or DEL is rerun), the data plane side is still cleaned up, because the veth name can be derived. If a step in the middle fails, DEL keeps the record and returns an error. If `VrfAcRemove` fails, DEL neither deletes the veth nor runs IPAM DEL. If the veth cannot be deleted, DEL does not run IPAM DEL, because the pod can still use the address; the same holds in L2 mode and when vinberod is unreachable. When vinberod is unreachable, DEL works as described in [When vinberod is unreachable](#when-vinberod-is-unreachable).

When there is neither a record nor a host veth with the derived name (ADD cleaned up after itself, or DEL is rerun), or when the record comes from an ADD that stopped before creating the veth (a record without the veth MAC) and there is no host veth, the only thing left on the node is the lease. In this case DEL runs IPAM DEL, asks vinberod once to remove the veth's attach and AC (for one RPC timeout, or until the outage deadline), and returns success whether no reply or an error comes back, because vinberod removes the AC, attach and L2 circuit of a vanished veth by itself. The same applies in L2 mode. If IPAM DEL fails, DEL returns an error and waits for the runtime to retry. When a DEL without a record fails (this includes a record that cannot be decoded), it records the derived contents, the command's network configuration and `CNI_ARGS`, marked as written by DEL. Even if the runtime does not rerun DEL, the sweep cleans up that record after the veth disappears. The next DEL or ADD uses its own network configuration, not this record, so even if the first DEL had a wrong configuration, a retry with the corrected configuration releases the lease.

IPAM DEL runs with the ADD network configuration and `CNI_ARGS` kept in the record. The lease lives in the pool and store that the ADD's `ipam` section pointed to, so even if DEL arrives with a configuration whose `ipam` section was changed later, it releases the original lease. The same applies when ADD cleans up a previous attachment. When there is no record, or the record has no network configuration (a record written by an older plugin), the command's network configuration and `CNI_ARGS` are used.

DEL does not apply ADD's validation to the network configuration. This lets it clean up after configurations that ADD rejected in validation, or that became invalid after ADD because they were edited or the plugin was updated to a version with stricter validation. A field of the wrong type, such as `tableId` written as a string, produces a warning and is not used. A wrong type for `dataDir` still fails, because the record location is then unknown. If `ipam.type`, which cleanup needs, is in neither the record nor the command's configuration, DEL fails without cleaning anything up. An `opLog` that is not an absolute path produces a warning and is not used. The sweep reads recorded network configurations the same way.

If a record file cannot be decoded, for example an empty file left when the node stopped while an older plugin was writing it, the plugin writes a warning to stderr, cleans up with the same steps as when there is no record, and deletes the file. When ADD cannot decode the record of a previous attachment, it also cleans up with those steps before connecting the pod. A record is written by flushing the file to disk and then renaming it, and the rename is flushed to disk before the next step.

Whether a DEL that vinberod answered with an error gets cleaned up depends on the runtime. A runtime that reruns DEL cleans up the rest on the next DEL. The Multus thick plugin does not pass a delegate's DEL failure back to the runtime, so no rerun comes. In that case too, the sweep that runs after the pod's netns is gone and the veth has disappeared ([When a pod disappears without a DEL](#when-a-pod-disappears-without-a-del)) cleans up the record, the IPAM lease and the AC.

The VRF and the binding stay even after the last pod is gone.

CHECK verifies the record, IPAM CHECK (it ignores "not implemented" from an IPAM plugin that does not implement CHECK, such as whereabouts), the pod-side address, the host side's VRF membership and /32, and the attach in `DeviceList`. If `txChecksumOffload` is `false`, it also checks that TX checksum offload is off on the pod side. It does not check that the pod-side gateway neighbour (`169.254.1.1`) matches the host veth's MAC. Pods created on a host with `MACAddressPolicy=persistent` before this change may keep a neighbour with the old MAC until they are recreated. You can check such a pod by comparing the MAC from `ip -n <pod-netns> neigh show 169.254.1.1 dev <ifname>` inside the pod with the one from `ip link show dev <host-veth>` on the host.

### When vinberod is unreachable

An L3 mode DEL that cannot connect to vinberod, or gets no reply in time (vinberod is stopped or restarting), cleans up in the following order and returns success. L2 mode is covered in [ADD / DEL / CHECK in L2 mode](#add--del--check-1). The Multus thick plugin does not pass DEL failures back to the runtime, and the runtime does not rerun DEL either, so a failed DEL would leave no other chance to clean up what remains.

1. Deletes the /32 and the neighbour (this needs no vinberod)
2. If `DeviceDetach` and `VrfAcRemove` do not get through, deletes the veth right away (the pod's interface disappears here too) and runs IPAM DEL
3. Waits for vinberod to reply and retries `DeviceDetach` and `VrfAcRemove`. The wait lasts until 10 seconds after the time the plugin first failed to reach vinberod in that outage. If vinberod comes back, DEL finishes like a normal DEL
4. If the deadline passes with no reply, DEL still deletes the record and returns success. It writes a warning to stderr and sets `daemonUnreachable` in the op log

Outages are counted per `dataDir`. When cleanup of an L3 mode record (DEL, ADD rollback or cleanup of a previous attachment, and the sweep, including the sweep run by an L2 mode command) goes through the steps above without reaching vinberod, it writes the start of the outage and the last time vinberod could not be reached to `.daemon-unreachable` in `dataDir`. A successful ADD, and an L3 mode cleanup or L3 mode CHECK that got a reply from vinberod, delete this file. However, if another command wrote that it could not reach vinberod after the call that got the reply started, that entry is newer and the file is kept. CHECK never writes the file, and L2 mode cleanup and CHECK neither write nor delete it. A command that took the attachment lock ([Locks](#locks)) within 2 seconds of the last unreachable time is in the same outage. If a command that took the lock more than 2 seconds later cannot reach vinberod, a new outage is counted. Within one outage, the deadline cuts off ADD wiring (including the netlink steps, in L2 mode as well; only deleting the VRF after a rejected bind waits up to the RPC timeout) and the first attempt of L3 mode cleanup. If less than 1 second remains before the deadline, they are cut off after 1 second. L2 mode cleanup and CHECK in either mode do not cut their RPCs short.

So with a stopped vinberod (one that refuses connections), concurrent L3 mode DELs and DELs that arrive one after another all wait until the same deadline, so no DEL waits 10 seconds of its own. While they wait, commands for other pods proceed. A DEL that takes the lock after the deadline within the same outage does not wait. If DELs are more than 2 seconds apart, the next DEL counts as a new outage and waits up to 10 seconds again. If vinberod comes back and then stops again, that is a separate outage even if no command arrived in between (if it comes back and stops again while one command is running, it is the same outage). The time between taking the lock and finding vinberod unreachable, such as a slow IPAM ADD, does not split an outage. With a vinberod that accepts connections but does not reply, each RPC waits for the timeout (10 seconds). The first L3 mode DEL of an outage takes 20 seconds for `DeviceDetach` and `VrfAcRemove`, and the L3 mode DELs queued behind it are cut off at the deadline or after 1 second. An L2 mode DEL takes 30 seconds for three RPCs (if `VrfAcRemove` does not get through, it does not ask for the bridge member to be removed). L2 mode cleanup and CHECK do not record outages, so a command that comes after they waited more than 2 seconds counts as a new outage. In a `dataDir` used only by L2 mode networks no outage is counted, so every command waits for the per-RPC timeout.

vinberod removes the leftover AC and attach by itself. The AC carries `remove_with_interface`, so vinberod removes an AC whose veth is gone, either in the reconcile at startup or in the reconcile of the next AC RPC, such as the next ADD or DEL on the same node ([vrf.md](vrf.md#ingress-facet)). The veth is deleted before the wait so that the startup reconcile can remove the AC even if vinberod starts during the wait. vinberod forgets the attach when it sees the link deleted, and on restart it also drops records whose interface is missing ([device_attach.md](device_attach.md#cleaning-up-after-interfaces-that-disappear)). A /32 deleted during the outage is not advertised, because vinberod re-reads the VRF table at startup.

If vinberod did not return the mark in the `VrfAcAdd` reply (a vinberod that does not know the mark), or the record has no network configuration (a record from an older plugin, other than the record of an ADD that stopped before creating the veth), vinberod does not delete the AC. In that case DEL does not follow the order above. It keeps the veth, the IPAM lease and the record, and returns an error until `VrfAcRemove` gets through.

If vinberod becomes unreachable in the middle of an L3 mode ADD, ADD also cleans up the veth, the IPAM lease and the record without waiting, then returns the ADD error. The AC is either not added yet (before `VrfAcAdd`) or, if added, carries the mark. An L2 mode ADD rolls back in the same order as an L2 mode DEL, so if vinberod is unreachable, it keeps the record and returns an error.

### When a pod disappears without a DEL

A runtime crash or a node restart can delete a pod's netns without any DEL ever arriving. The veth pair goes away with the netns, so the pod behind a record whose host veth is missing no longer has an interface. If 10 seconds or more have passed since the previous sweep, ADD and DEL check the records in `dataDir` after their own work and clean up those whose host veth is missing, with the same steps as DEL. IPAM DEL runs with the ADD network configuration and `CNI_ARGS` kept in the record, for that pod's container ID and interface name. vinberod is asked once, without waiting, at the command's `server`, not at the one in the record: a node has one vinberod, and if the operator moved its address after the record was written, the old address would never answer. An L3 mode record has its lease and record cleaned up even if vinberod cannot be reached (vinberod removes the AC, as above). An L2 mode record, and an L3 mode record for which vinberod did not return the mark, keep the lease and the record until vinberod can be reached, as with DEL, and the next sweep retries them. A record without the veth MAC (the record of an ADD that stopped before creating the veth) has its lease released and is deleted, whatever the mode ([ADD / DEL / CHECK](#add--del--check)). The number of records cleaned up appears in `swept` in the op log. The time of the previous sweep is the mtime of `.swept` in `dataDir`.

Each sweep stops after 5 seconds and leaves the rest to the next sweep. The sweep runs before the command returns its result, and the limit is there so that a pod's ADD does not run past the runtime's deadline even when many records are left after a node restart. The limit also applies to IPAM DEL and to vinberod RPCs; when it is reached, the plugin also stops the IPAM plugin process and keeps the record. vinberod is asked for up to 2 seconds per record. If there is no reply, the rest of that sweep does not ask vinberod: records that need a reply (L2 mode records, and L3 mode records for which vinberod did not return the mark) are left to the next sweep, and only records that need no reply are cleaned up. The cleanup order changes every time, so even if some record never finishes before the deadline, the cleanup of the other records still makes progress.

When the kernel deletes a /32 together with the pod's netns, vinberod sees the link deletion, re-reads the VRF table and withdraws the advertisement ([srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal)). The same applies when DEL arrives after the netns is gone.

The sweep cleans up an attachment only when it can take that attachment's lock without waiting, and only after it rechecks that the record still exists and the host veth is still missing. While a command for that attachment is running (including an ADD between writing the record and creating the veth), the sweep skips it and retries on the next sweep. Records without a network configuration (records from an older plugin) are not swept. Neither are files that cannot be read, files that cannot be decoded, or files whose name does not match their contents; the sweep prints their paths in a warning on stderr.

The sweep runs inside ADDs and DELs that use the same `dataDir`. If no CNI command at all arrives on that node after a pod without a DEL disappears, the record and the lease stay until the next command (the AC is removed at vinberod's next startup or with the next AC RPC).

CNI 1.1 GC (`cni.dev/valid-attachments`) is not supported. containerd's CRI does not call GC, and Multus passes GC only to the cluster network, so GC never reaches the plugin of a secondary network.

### Locks

ADD / DEL / CHECK hold the lock of their attachment (container ID and interface name) from start to finish. The lock is a flock on a per-attachment file in `dataDir/locks/`. Commands for the same attachment run one at a time, so the record, the veth, the address and the vinberod state do not get mixed up. The IPAM plugin process inherits this lock too. If the runtime kills only the plugin when its deadline expires, the kernel also stops the IPAM process (`PR_SET_PDEATHSIG`), and the lock is released after that process ends. So a leftover IPAM process cannot write a lease after the next DEL has finished. Commands for different attachments run in parallel, including their IPAM calls and vinberod RPCs. IPAM plugins already tolerate concurrent commands, since runtimes call CNI for different pods at the same time, and vinberod processes RPCs one at a time on its own.

Two locks in `dataDir` protect what several attachments share.

- `.node.lock` serializes the creation of VRFs and bindings (`VrfCreate` and `VrfBgpBind`), and guards the marks of VRFs created and not yet bound (`.unbound-vrf-<vrf>`). An ADD that finds such a VRF bound removes the mark if it can take the lock without waiting, and otherwise leaves the mark to a later ADD. ADD first checks with `VrfShow` and `VrfBgpList` without the lock, and only when something is missing does it take the lock, check again and create it. Even if the first pods of the same VRF arrive at the same time, only one of them binds, and the rest check the existing binding, because `VrfBgpBind` replaces an existing binding. The check runs outside the lock, so concurrent ADDs against an unresponsive vinberod each wait only for their own timeout, not one after another. `VrfShow` is called with `skip_member_check`, so vinberod does not have to read every host interface ([vrf.md](vrf.md))
- `.marker.lock` guards reading and writing the outage marker (`.daemon-unreachable`) and the sweep marker (`.swept`). It is held only while the file is read or written, never across an RPC, so a command that cleans up an attachment never waits for another command's RPC

The bridge domain check and the bridge hardening in L2 mode take no lock. Hardening only writes fixed values, so running it concurrently gives the same result.

A command may take a `dataDir` lock while it holds an attachment lock, but never the other way round. It never holds both `dataDir` locks at once either. The sweep takes other attachments' locks without waiting, so locks never wait on each other. Waiting for a lock has a limit. For the attachment lock and `.node.lock` it is 1 minute (for `.node.lock` before ADD's `VrfCreate`, during an outage, it is the wiring deadline); if the lock cannot be taken, the command fails with an error that includes the path of the lock it waited for. For `.marker.lock` it is 1 second; if the lock cannot be taken, the command writes a warning and goes on without reading or writing the marker. A command whose attachment record is gone deletes the lock file before it releases the lock. A command that was waiting on the same file reopens it if the file is gone once it has the lock, so two commands never hold the lock of one attachment at the same time.

An older plugin holds `dataDir/.lock` exclusively for the whole command. A command of this version holds `.lock` shared for its whole run, so commands of this version run in parallel with each other, and during an upgrade they never run at the same time as a command of the older version.

### Operation log

When `opLog` is set, the plugin appends one JSON line to that file for every ADD / DEL / CHECK it runs (JSON Lines). The attachment record is deleted when DEL succeeds, but this file keeps the DEL too. In environments that do not pass DEL failures back to the runtime, such as the Multus thick plugin, this file tells you which pod's DEL failed and why.

```json
{"command":"ADD","containerId":"7f3c...","ifName":"net1","network":"tenant-a","podNamespace":"default","podName":"web-1","address":"10.100.1.2","start":{"wall":"2026-01-01T00:00:00.100000000Z","monoNs":81234567890},"locked":{"wall":"2026-01-01T00:00:00.101000000Z","monoNs":81235567890},"end":{"wall":"2026-01-01T00:00:00.180000000Z","monoNs":81314567890}}
```

| field | meaning |
|---|---|
| `command` | `ADD`, `DEL`, `CHECK` |
| `containerId` / `ifName` | Container ID and interface name passed by the runtime |
| `network` | `name` of the network configuration |
| `podNamespace` / `podName` | `K8S_POD_NAMESPACE` / `K8S_POD_NAME` from `CNI_ARGS`. Omitted when absent |
| `address` | Pod address returned by a successful ADD |
| `start` | Time the plugin received the command |
| `locked` | Time the lock of that attachment ([Locks](#locks)) was taken. The difference from `start` is the time spent waiting for another command on the same attachment. Omitted when the command failed before taking the lock |
| `end` | Time the plugin finished its work. ADD writes its result to stdout after this |
| `error` | The error, when the command failed |
| `daemonUnreachable` | `true` when the attachment was cleaned up without reaching vinberod ([When vinberod is unreachable](#when-vinberod-is-unreachable)) |
| `swept` | Number of attachments of pods that disappeared without a DEL that this command cleaned up ([When a pod disappears without a DEL](#when-a-pod-disappears-without-a-del)) |

Each time is given twice, as wall clock (UTC) and as `CLOCK_MONOTONIC` ns (`monoNs`). `monoNs` neither goes back nor jumps when the wall clock is adjusted, and values can be subtracted between processes on the same kernel, including containers that do not use a separate time namespace.

A command whose network configuration cannot be read (malformed JSON, and for ADD and CHECK also missing required fields) is not logged, because the file path is unknown. If the file cannot be written, the command's result does not change; the plugin only writes a warning to stderr. The path must be a regular file. Symlinks are not followed, and the plugin does not write to FIFOs or similar files. The plugin only appends and never rotates the file, so truncate it on the operations side when it grows. Each line is written with `O_APPEND` in a single write call, so lines from concurrent commands do not interleave, and after a truncation new lines continue from the start of the file.

## Configuration needed on vinberod

```yaml
internal:
  devices: [eth0]            # underlay
  server:
    bind: "127.0.0.1:8080"   # server in the network configuration
bgp:
  global:
    local_asn: 65000
    router_id: "10.0.0.1"
    listen_port: 179         # the default -1 does not listen
    source_locator: LOC1
    auto_advertise: true     # advertise static routes in the VRF table as VPNv4
    next_hop: "2001:db8::1"  # loopback of this node
  locators:
    - name: LOC1
      prefix: fd00:1::/48
      block_len: 32
      node_len: 16
      function_len: 16
      argument_len: 64
  peers:
    - neighbor: "2001:db8::2"
      peer_asn: 65000
      families: [vpnv4]
```

Start vinberod with `--bgp-enabled`. Without it, BGP does not run even if a `bgp` section is present. With the default `listen_port` of `-1`, vinberod does not listen on TCP, so for iBGP between nodes set `179` as in the example. Set a different `router_id`, `next_hop` and locator `prefix` on each node.

Bindings created from a network configuration are saved in the state file and come back with the same contents after a daemon restart ([persistence.md](persistence.md#vrf-bgp-bindings)). Bindings declared in the config also survive a restart, and in both cases the /32s still in the VRF table are advertised again. The host veth attaches and the ACs the plugin added also come back from the state file; those whose veth disappeared while vinberod was stopped are removed instead of restored. Declare the network configuration's `locator` in the config's `bgp.locators`, or register it with `vinbero locator create`. Locators registered over the API are also saved in the state file and come back before the bindings on restart, so bindings that use them keep being advertised after the restart ([persistence.md](persistence.md#locator)). If you declare the VRF, the binding and the locator in the config, the config alone tells you how the node is set up.

```yaml
vrfs:
  entries:
    - name: tenant-a
      table_id: 100
bgp:
  vrf_bindings:
    - vrf_name: tenant-a
      rd: "65000:100"
      default_locator: LOC1
      redistribute: [static]
      families:
        vpnv4:
          route_targets:
            - rt: "65000:100"
              direction: both
```

With `vrfs.default_deny: true`, every packet from an interface that is not an AC of some VRF is dropped. This includes the underlay interface, so make it an AC of the `global` VRF; otherwise both SRv6 and BGP stop ([vrf.md](vrf.md)).

```yaml
vrfs:
  default_deny: true
  entries:
    - name: global
      acs:
        - interface: eth0    # underlay
```

## Preparing nodes

Set the following on each node before vinberod starts. A node restart clears them, so they are needed at every boot.

- A loopback IPv6 address (/128) used for the BGP peering and for `next_hop`
- Routes to the other nodes' loopbacks. Specify `src` so that BGP's TCP source address is the loopback
- Routes to the other nodes' locators
- The IPv4 and IPv6 forwarding sysctls

An example for node 1, where the underlay is eth0 and node 2's eth0 address is `2001:db8:12::2`:

```bash
ip -6 addr add 2001:db8::1/128 dev lo
ip -6 route add 2001:db8::2/128 via 2001:db8:12::2 dev eth0 src 2001:db8::1
ip -6 route add fd00:2::/48 via 2001:db8:12::2 dev eth0
sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
```

`bpf_fib_lookup` fails on an interface where forwarding is disabled, so both sysctls are required. XDP handles SRv6, so `seg6_enabled` is not needed, except on a node that another node's prober probes through an SR Policy of two or more SIDs ([ecmp.md](ecmp.md#prober)).

If the primary CNI masquerades traffic to destinations outside the cluster CIDR, as kindnet's kind-masq-agent does, insert the following exemptions before its `MASQUERADE` rules at every boot.
On a dual-stack cluster, apply both the `iptables` and `ip6tables` rules.

Exclude traffic that the kernel forwards to pods on the same node through the host veths.
The host veth has no IPv4 address, so masquerading drops the packet and `dmesg` shows `vbXXXXXXXXXXX ate my IP address`.

```bash
iptables -t nat -I POSTROUTING 1 -o vb+ -j RETURN
ip6tables -t nat -I POSTROUTING 1 -o vb+ -j RETURN
```

In L2 mode, when `br_netfilter` passes bridged traffic through netfilter, `POSTROUTING` sees the bridge as the output device.
The `-o vb+` rules miss these packets, so two pods on the same node can lose connectivity.
Add rules for each L2 bridge, using the network's `bridge` name (`br-l2` in the example below).

```bash
iptables -t nat -I POSTROUTING 1 -o br-l2 -j RETURN
ip6tables -t nat -I POSTROUTING 1 -o br-l2 -j RETURN
```

If the CNI also masquerades IPv6 traffic from the node, exempt the source prefix reserved for the nodes' BGP loopbacks (`2001:db8::/64` here).
Otherwise, even with `src` on the route, the peer sees the node's `eth0` address and cannot match it to the configured BGP neighbor.

```bash
ip6tables -t nat -I POSTROUTING 1 -s 2001:db8::/64 -j RETURN
```

## Installation

1. Prepare each node as described [above](#preparing-nodes)
2. Copy `out/bin/vinbero-cni` (from `make build`; releases from v0.2.0 on also publish it as `vinbero-cni_<version>_linux_amd64`) onto each node as `/opt/cni/bin/vinbero` (the `type` value is the binary name; `scripts/install_vinbero.sh` installs only `vinberod` and `vinbero`). The expected setup distributes it from a DaemonSet initContainer
3. Run vinberod in the host network with `--bgp-enabled` and the configuration above
4. Create the NAD

```yaml
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata:
  name: tenant-a
spec:
  config: |
    {
      "cniVersion": "1.0.0",
      "name": "tenant-a",
      "type": "vinbero",
      "vrf": "tenant-a",
      "tableId": 100,
      "ipam": {"type": "whereabouts", "range": "10.100.0.0/16"}
    }
```

A pod connects through the `k8s.v1.cni.cncf.io/networks: tenant-a` annotation. whereabouts allocates addresses cluster-wide, so the same range can be used across nodes. With host-local, give each node a range that does not overlap the others (if you add the cluster-wide range to `routes`, pods also reach pods on other nodes over net1).

## Tenant isolation

Each NAD gets its own VRF, and pod traffic stays inside that VRF as follows.

- The pod's /32 goes into the VRF table of the NAD's `tableId`, and the permanent neighbour sits on the per-pod host veth
- The host veth is an AC of that VRF, so a packet the pod sends on net1 is looked up only in that VRF's headend entries. If nothing matches, the packet is passed to the kernel without a lookup in the global VRF or any other VRF, and the kernel looks it up in that VRF table. A destination not in the table stops at the unreachable default. If the config's `vrfs.entries[]` sets `no_unreachable_default` for the VRF, the kernel does not accept `BPF_FIB_LOOKUP_TBID`, or `internal.bpf.fib_lookup_tbid: "off"` is set, the unreachable default is not installed, and a destination not in the table goes on to the main table ([vrf.md](vrf.md#outer-route-of-an-encap))
- The /32 of a pod on another node becomes a headend entry of that VRF only when the RT of the received route matches the VRF's import RT

So over net1 a pod reaches the pods of the same VRF (through the VRF table on the same node, over SRv6 on other nodes) and the destinations of routes that VRF imported. In the case above where the VRF table does not end with an unreachable default, it also reaches destinations in the main table. Even if a pod with NET_ADMIN adds a route via net1, its packets to pods in another VRF are not encapsulated. Packets from a tenant AC cannot use the node's local SIDs either, so a packet addressed to the End.DT4 SID of another VRF is not decapsulated ([vrf.md](vrf.md#local-sids-and-acs)).

### Using the same subnet in different NADs

As long as the VRFs differ, NADs may have overlapping subnets, and the same address may exist in two tenants. On the same node or on different nodes, each pod reaches only the pods of its own VRF. In the second NAD, change the following from the first one.

- `vrf` and `tableId`
- The RD. A pod's /32 is advertised per VRF with that VRF's RD. If two VRFs advertise the same /32 with the same RD, BGP sees a single route, and one of the two becomes unreachable
- The route target. If the import RT overlaps the other VRF's export RT, the VRF imports the other VRF's routes as well
- The IPAM pool. whereabouts allocates from one pool per range, so give each NAD its own `network_name` in `ipam` to separate the pools. host-local keeps leases per network `name`, so networks with different `name`s are allocated separately

```json
"ipam": {"type": "whereabouts", "range": "10.100.0.0/16", "network_name": "tenant-b"}
```

Keeping addresses from overlapping within one VRF is the job of IPAM; the plugin does not check it. If you create several NADs that point at the same VRF, make sure their ranges do not overlap.

## L2 mode

L2 mode (`mode: l2`) connects pods to an EVPN bridge domain. The host-side veth becomes a port of the bridge, and the pod gets the IPAM address on-link. Pods of the same network share one Ethernet segment even on different nodes. Pods on other nodes are reached over SRv6 L2VPN (End.DT2U/DT2M); MAC routes are distributed with EVPN RT2, and BUM destinations with RT3 ([fdb_vrf.md](fdb_vrf.md), [bridge_domain.md](bridge_domain.md)).

### Bridge domain ownership

The bridge domain (the bridge device and `bd_id`) is declared in advance in the node's vinberod config (`vrfs.entries[].bridge`). The plugin neither creates nor destroys the bridge domain, and leaves it in place even after the last pod is gone. So the number of nodes in one network is "the number of nodes that declared that bridge domain", whether or not they have pods. Each node that declares the bridge domain uses one flood slot on each of the other nodes (32 remote PEs per bridge domain, 33 nodes in total; [bum_mode.md](bum_mode.md)). Do not declare it on nodes that do not take part.

### Network configuration

```json
{
  "cniVersion": "1.0.0",
  "name": "tenant-l2",
  "type": "vinbero",
  "mode": "l2",
  "vrf": "tenant-l2",
  "bridge": "br-l2",
  "bdId": 100,
  "rd": "65100:1001",
  "rts": [{"family": "evpn", "rt": "65000:100", "direction": "both"}],
  "locator": "LOC1",
  "mtu": 1422,
  "ipam": {"type": "whereabouts", "range": "10.200.0.0/16"}
}
```

| field | default | meaning |
|---|---|---|
| `mode` | — | `l2` |
| `vrf` | required | Name of the VRF that holds the bridge domain. It must match the VRF whose bridge facet is declared in the config. `tableId` cannot be used |
| `bridge` / `bdId` | required | Bridge device name and `bd_id` (1..65535) declared in the config. The plugin checks that the VRF has this bridge facet and fails ADD if it does not |
| `rd` / `rts` / `locator` | optional | EVPN binding. Give all three together. `rts[].family` can only be `evpn`. If they are given and the VRF has no binding, ADD creates one without `redistribute`. If they are not given, the config's binding is used |
| `mtu` | 1422 | The range is 1280..65535, as in L3 (the bridge MTU drops to that of its smallest port, and below 1280 the bridge's IPv6 settings used for hardening also disappear). The default is a 1500 underlay minus the outer IPv6 (40), an SRH with one SID (24) and the inner Ethernet (14) |
| `deviceMode` / `dataDir` / `opLog` / `server` / `maxPrefixes` / `txChecksumOffload` | same as L3 | |
| `ipam` | required | IPv4 only. The IPAM to delegate to. One bridge domain needs allocations that do not overlap between nodes (whereabouts, or host-local with a separate range per node) |

Use node-specific RDs, and the same RTs for a tenant on every node. The recommended setup declares the node-specific binding and locator in the config, and puts the common bridge/`bdId`/VRF and the IPAM in the NAD.

### Connection layout

```
pod netns                               node (host netns)
  net1  10.200.1.5/16 (on-link)  <-veth->  vbXXXXXXXXXXX  master br-l2, XDP generic
  (no gateway; same subnet via ARP)        br-l2  bd_id 100  (no L3 role)
```

- The pod side gets the IPAM prefix as it is, on-link. No pseudo gateway and no permanent neighbour are used. If IPAM returns external routes or a default route, ADD fails (L2 carries only the directly connected subnet). IPv6 IPAM is out of scope (ADD fails if IPAM returns IPv6), but IPv6/ND can be carried as Ethernet traffic
- The host-side veth becomes a bridge member (`VrfBridgeMemberAdd`), a tenant AC (`{veth, VLAN 0}`) (`VrfAcAdd`) and a `headend_l2` circuit with the `bd_id` (`HeadendL2Create`), and is put on XDP with `DeviceAttach`
- In tc BUM mode, ADD registers the pod's MAC in the bridge's static FDB. RT2 can then be advertised before the pod has sent a single frame, so even a silent pod is reachable from other nodes
- This static FDB entry is sticky. Even if another port sends frames with this MAC as the source, the kernel does not move the entry to that port. If the entry moved, DEL would not find it on the pod's port, and the entry and the RT2 advertisement would remain

Frames the pod sends on net1 are processed by the host veth's XDP. If the destination MAC is known in the bridge domain (learned through RT2), the frame is SRv6-encapsulated with End.DT2U and sent to the remote node; unknown unicast and broadcast/multicast are flooded as BUM to the RT3 peers. On the remote node End.DT2U/DT2M decapsulates the frame and delivers it to the local pod through the bridge domain's FDB.

### Keeping L3 off the bridge (host stack isolation)

The bridge of a bridge domain is L2 only. It has no IP address and no gateway. A bridge device still has the host's IP input path, though, and a frame a pod sends to the bridge's MAC reaches the host stack. Forwarding is enabled for the underlay, so unless that path is blocked, a frame a pod sends to another PE's SID goes out to the underlay and is decapsulated into another tenant, or IPv4/GTP-U reaches node services or another PE's headend. Before it adds the pod's port to the bridge (with the pod side kept down), the plugin blocks this path on the bridge device for both families, applies the port settings before bringing the port up, and verifies both in CHECK.

| setting | value | what it blocks |
|---|---|---|
| bridge tc ingress filter `vinbero_cni_drop` | drop everything | Every frame the bridge passes to the host stack (including IPv4, IPv6, ARP and VLAN-tagged frames). Broadcasts from source 0.0.0.0 and link-local multicast, which the sysctls below do not stop, are stopped here too |
| `group_fwd_mask` of the pod port | 0xfffd | Frames to reserved group addresses (`01:80:c2:00:00:0X`). By default the bridge does not forward them and passes them to the host stack on the port, where the bridge settings do not apply. With this setting the bridge forwards them like other multicast, and the copy passed to the host stack is stopped by the filter above |
| `net.ipv6.conf.<bridge>.disable_ipv6` | 1 | The whole IPv6 stack of the bridge (link-local, ND replies, IPv6 forwarding). SRv6 to the SIDs of another BD is also stopped here |
| `net.ipv4.conf.<bridge>.forwarding` | 0 | Forwarding of IPv4 received on the bridge |
| `net.ipv4.conf.<bridge>.rp_filter` | 1 | Strict RPF. The bridge has no return route to pod sources, so packets with a pod address as the source fail source validation. The kernel does not validate packets from source 0.0.0.0 to 255.255.255.255 or to link-local multicast (224.0.0.0/24). The effective value is also the larger of this and `conf/all`, so on a node with `net.ipv4.conf.all.rp_filter=2` it becomes loose, and packets from pod addresses may pass. The filter above stops both |
| `net.ipv4.conf.<bridge>.arp_ignore` | 8 | ARP replies for local addresses |
| `net.ipv4.conf.<bridge>.{accept_local,route_localnet,proxy_arp}` | 0 | Receiving local sources, routing 127/8, proxy ARP |
| `net.mpls.conf.<bridge>.input` | 0 | MPLS (when the kernel supports it) |

None of these break L2 forwarding: the host veth's XDP runs before the host stack, the decap redirect to the bridge is an L2 transmit (it does not pass the bridge's ingress), and FDB learning is L2 as well. The bridge's filter and sysctls are attributes of the bridge device and survive a daemon restart (they disappear when the bridge is recreated or the node restarts, and the next ADD puts them back). `group_fwd_mask` stays only while the port is in the bridge. Pod ports created by a plugin version that does not apply this setting, and pod ports left over when the bridge disappeared and vinberod recreated it, do not get it until the pod is recreated. CHECK reports such a pod as failed. The filter uses cls_bpf and the clsact qdisc and sits at priority 1, handle 1. ADD fails when the kernel lacks these, or when another filter already occupies that spot. Other tc filters on the bridge ingress never run if their priority is 2 or higher, because this filter drops everything first. Keep priority 1 for this filter only. A filter added later at the same priority runs before this filter, and if it returns a verdict, this filter does not run. Do not attach a TCX ingress program to the bridge device: TCX runs before tc filters, and if it returns a verdict, this filter does not run. On a node with `br_netfilter` enabled, IP packets crossing the bridge go through the netfilter rules before this filter.

The filter is on the bridge and not on the port because vinberod puts a TCX program on the host veth ingress, and its verdict skips the tc filters behind it. Frames to reserved group addresses (LLDP, LACP, 802.1X and so on) now also reach the other pods in the same bridge domain; they already reached other nodes as BUM. Even with STP enabled on the bridge, the bridge forwards BPDUs from pod ports without processing them. A VLAN interface created on top of the bridge does not receive frames from pods. Operators must not put an IP address or a gateway on the bridge, because that breaks the isolation.

For the same reason, a bridge domain with an EVPN IRB gateway (`vinbero vrf irb-attach`) cannot carry an L2 network. IRB puts the anycast MAC and the anycast addresses on the bridge, and the node's stack takes the ARP, ND and routed packets that come through the bridge. The hardening turns IPv6 off on the bridge, which removes the anycast IPv6 address, stops ARP replies and drops with its filter what the bridge hands to the stack, so the hosts of that node lose their gateway. ADD and CHECK therefore refuse a bridge domain whose VRF `VrfShow` reports with an IRB, with an error that says to detach the IRB or use another bridge domain. On vinberod's side, an IRB attach to a bridge with the `vinbero_cni_drop` filter is refused. The two checks are not one transaction: an IRB attach and the first pod's ADD that run at the same time can both succeed, and then the pod's CHECK and vinberod's next start name the bridge. The hardening stays on the bridge after the last pod is gone; to use the bridge for IRB, detach the bridge facet and attach it again, which makes the bridge anew ([vrf.md](vrf.md#bridge-facet)).

When an operator builds a bridge domain without vinberod, with `headend-l2` and similar commands, the same exposure exists unless the bridge is enslaved to a VRF device. This is one case of "an AC that is not enslaved to a VRF device" ([vrf.md](vrf.md#local-sids-and-acs)). Set the same sysctls and a tc filter that drops all ingress on the bridge, and the same `group_fwd_mask` on each port.

### ADD / DEL / CHECK

ADD runs in the following order. The pod side stays down until the end, to avoid exposure to VRF 0.

1. Records the attachment without an address, then gets an IPv4 address with IPAM ADD and adds it to the record (as in L3 mode)
2. Checks the bridge facet in the config
3. Hardens the bridge. vinberod answers whether the bridge exists from its own records, so if the device of that name is not a bridge, or is a bridge recreated outside Vinbero whose ifindex differs from vinberod's record, ADD fails without changing anything (and without creating the binding). vinberod's FDB watch and its End.DT2U/DT2M SIDs still point at the old bridge, so with tc BUM the pod's MAC may not be advertised, and frames from other nodes may not reach the pod. To fix it, restart vinberod; the restarted vinberod adopts the new bridge. CHECK verifies the same thing
4. If a binding is given, checks it and creates it if it does not exist
5. Creates the veth and turns off TX checksum offload on the pod side (the pod side is down; offload is left on when `txChecksumOffload: true`)
6. Makes the host veth a bridge member, configures the port so that the bridge forwards frames to reserved group addresses (`group_fwd_mask`), and then brings it up
7. Sets up the front door with `VrfAcAdd`, `HeadendL2Create` (`bd_id`) and `DeviceAttach`
8. With tc BUM, registers the pod MAC in the bridge's static FDB
9. Finally gives the pod side its on-link address and brings it up

Each entry in `headend_l2_map`, `dx2v_map` and `esi_map` belongs to the last writer through the API, and CNI manages only the VLAN 0 circuit on its own host veth.

DEL uses the recorded mode and checks the host veth by name and ifindex. If the record lacks an ifindex, DEL checks the MAC instead. With neither value, DEL checks only the device type, so a repeated DEL without a record can remove another veth of the same name.

DEL performs the full teardown on a match, skips circuit and veth deletion if the link is gone, and only releases the lease and removes the record if another interface has the name.

A full teardown first sets the host veth down, then in reverse order removes the static FDB entry, calls `HeadendL2Delete`, `DeviceDetach` and `VrfAcRemove`, removes the bridge member, deletes the veth and runs IPAM DEL. The veth is set down so that, when only net1 is removed while the pod keeps running, the pod cannot reach the node's IP stack through a host veth that has already left XDP and the bridge. Forwarding is stopped first, then the AC and the member are removed, and the veth and the lease are not released until the AC and the member are gone. If the host veth cannot be set down, DEL removes nothing and returns an error. If `VrfAcRemove` fails, DEL does not remove the veth from the bridge either. `not_found` counts as success for that target. For a host veth on which ADD failed before it became a bridge port, the kernel returns `EOPNOTSUPP` to the static FDB deletion, but there is no entry to delete, so it counts as success. DEL handles a vanished netns, a vanished veth (including one that disappears during DEL) and a rerun of DEL. The bridge domain and the binding stay even after the last pod is gone. A DEL with no host veth and either no record or a record without the veth MAC releases the lease and returns success, as in L3 mode ([ADD / DEL / CHECK](#add--del--check)). Otherwise, unlike L3 mode, DEL keeps this order even while vinberod is unreachable (it does not use the order in [When vinberod is unreachable](#when-vinberod-is-unreachable)), keeps the record and returns an error. After the pod's netns is gone and the veth has disappeared, the sweep ([When a pod disappears without a DEL](#when-a-pod-disappears-without-a-del)) cleans up the rest once it reaches vinberod.

CHECK verifies the record, IPAM CHECK, the pod's on-link address (and, when `txChecksumOffload` is `false`, that TX checksum offload is off on the pod side), the bridge hardening, the host veth's bridge membership and up state, the `bd_id` circuit and the device attach. Old records without `mode` are read as L3, so DEL and CHECK of attachments created by an old plugin keep working.

### Restart and limits

After a daemon restart, the bridge facet and its members, the bindings, the VRF's vrf_id, the runtime ACs and the L2 circuits come back from the state file, and RT2/RT3/FDB/peers are received again over BGP. The restarted daemon forwards existing L2 pods without CNI being called again ([persistence.md](persistence.md)).

A successful ADD does not mean that every remote PE has installed this node yet. If a remote node's bridge domain has no free index left in its peer range (for example, all 32 flood slots are in use), that route is not installed right away and its daemon log shows `EVPN route not installed: the bridge domain has no free peer index`; the route is installed once an index in that range is freed. Operators check the participating nodes and installed peers with `vinbero bd-peer list --bd-id N` and the daemon log.

## Pod TX checksum offload

A veth has TX checksum offload. So unless the setting is changed, the pod's stack leaves UDP / TCP / SCTP checksums to the device when it sends (`CHECKSUM_PARTIAL`). The headend on the host veth encapsulates such a packet in XDP and redirects it, but nothing after that point finishes the inner checksum.

- A generic XDP redirect hands the skb directly to the driver and does not go through the kernel's software fallback (`validate_xmit_skb`)
- With native XDP, the packet becomes a frame that carries no checksum state
- The underlay NIC tries to finish it as the L4 checksum of the outer packet, but does not find the inner transport header behind the SRv6 header. mlx5, for example, parses the headers itself and does not use `csum_start`

The receiving pod drops the packet because of the bad checksum. This explanation was confirmed by reading the source of kernel 6.6.163 and 7.0.14; the behavior on NICs has not been tested. With a veth underlay the receiver trusts the skb's checksum state, so the error does not show. The `pkg/cni` kernel test reads the bytes on the underlay. It checks that the inner checksum is not finished when offload is on, and that it is finished with the default setting.

So ADD turns off TX checksum offload on the pod-side interface (`net1`), and the pod's stack finishes the checksum before it sends. The inner checksum is then correct whatever the underlay NIC, in both generic and driver attach mode. This setting has the following costs and limits.

- The pod's CPU computes the checksums of the packets it sends in software
- TSO depends on checksum offload, so TSO on `net1` is turned off as well. GSO stays, so segmentation is done in software at the pod-side veth
- Offload is set at ADD time. Pods created by a plugin version that does not turn off TX checksum offload keep offload on until they are recreated. CHECK reports such a pod as failed
- A pod with `NET_ADMIN` can turn offload back on. If it does, that pod's UDP and TCP may stop arriving

`txChecksumOffload: true` is meant for networks whose underlay uses only devices that finish checksums at the `csum_start` position. virtio-net, for example, passes `csum_start` and `csum_offset` to the host, and the host finishes the checksum at that position. The `pkg/cni` kernel test checks this with the virtio-net header of a tap. With this setting TSO stays on too. With generic XDP, TSO packets larger than the MTU are dropped by the redirect, and TCP is delayed until retransmission recovers. In the kernel test, the pod retransmitted on a 64 KiB send. The drop site (the MTU check in `xdp_ok_fwd_dev`) was confirmed by reading the source.

The same applies in general when a headend is put on a veth or tap that the local stack sends on. A headend on the receive side of a physical NIC is not affected, because packets received from external equipment already have finished checksums.

## Limitations

- IPv4 only. If IPAM returns IPv6, ADD fails (in L2 mode too; IPv6/ND can be carried as Ethernet traffic)
- A pod cannot have two NADs with the same subnet (or the same `routes` destination). A pod has one routing table, so the second ADD fails. In L3 mode it fails because the route to the same destination cannot be added; in L2 mode the plugin checks the pod's routes before adding the address, and fails if a route for the same subnet is on another interface. If the subnets only overlap and are not identical, ADD succeeds, but destinations in the overlapping range use the network with the longer prefix
- After a vinberod restart, the bindings created from network configurations, the ACs the plugin added and the VRFs' vrf_ids come back from the state file, so pods are classified into the same VRF and advertised with the same RD and RT after the restart. If the config binds the same VRF, the config's binding is used
- On a node restart, kubelet may recreate a pod's sandbox before Multus rewrites the CNI configuration. That pod becomes Running with only the primary network and has no net1. The `k8s.v1.cni.cncf.io/network-status` annotation keeps its old value, so after a restart check for net1 inside the pod, and recreate the pod if it is missing
- On a node where any bridge domain runs in xdp mode (`settings.l2.bum_mode: xdp` or a `settings.l2.bridge_domains[]` override, on a host that supports xdp mode), the host veth attach mode must match `internal.bpf.device_mode`. On a node with `device_mode: driver`, ADD fails unless you set `deviceMode: driver`
- With `deviceMode: driver` (native XDP on the veth), the pod-side veth also needs an XDP program or GRO to receive the frames redirected to the host veth. The plugin does not set that up, so use the default `generic`
- The MTU assumes an SRH with one SID. When an SR Policy adds transport SIDs, or the underlay MTU is different, set `mtu`. L2 mode defaults to 1422, 14 bytes smaller to leave room for the inner Ethernet
- L2 mode BUM defaults to TC (`settings.l2.bum_mode: tc`), and the attach mode to generic. L2 pods with XDP BUM and native attach need separate handling of immediate MAC withdrawal and of the pod-side veth's receive conditions, so use TC/generic for now
- Within an L2 mode bridge domain, pods share one L2 and are not isolated from each other. NetworkPolicy belongs to the primary network and has no effect on net1

## Related documents

- [device_attach.md](device_attach.md): `DeviceService` and runtime attach
- [vrf.md](vrf.md): VRF objects and ACs
- [srv6_bgp.md](srv6_bgp.md): VPNv4 auto-advertise
- [fdb_vrf.md](fdb_vrf.md): End.DT2 / bridge domain data plane (L2 mode)
- [bridge_domain.md](bridge_domain.md): bridge domains and MAC learning
- [bum_mode.md](bum_mode.md): BUM replication and flood slots
- [persistence.md](persistence.md): what survives a restart
- [examples/cni-l3](../../../examples/cni-l3/): two-PE E2E for L3 mode
- [examples/cni-l2](../../../examples/cni-l2/): two-PE E2E for L2 mode
