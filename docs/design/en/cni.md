# CNI plugin

The `vinbero` CNI plugin connects pods to Vinbero tenants. It is meant to be used as a Multus secondary network. The cluster's primary CNI keeps handling ClusterIP, DNS and NetworkPolicy, and Vinbero takes only the extra per-tenant interface, such as `net1`.

There are two modes.

- L3 mode, the default (`mode: l3`), connects pods to a Vinbero VRF and advertises each pod address as a /32 VPNv4 route. Pods on other nodes are reached over SRv6 L3VPN using End.DT4.
- L2 mode (`mode: l2`) connects pods to an EVPN bridge domain. Pods in one network share the same Ethernet segment even on different nodes: the same subnet, ARP/ND across nodes, and MAC routes distributed over BGP. Pods on other nodes are reached over SRv6 L2VPN using End.DT2U/DT2M. See [L2 mode](#l2-mode).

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

- The pod side gets the IPAM address as a /32. The prefix IPAM returned, for example /16, and IPAM's `routes` become `onlink` routes via the gateway `169.254.1.1`, which is not assigned to any interface. The gateway neighbour is set as permanent with the host veth's MAC, so the pod sends no ARP. At creation the host veth gets an explicit random locally-administered unicast MAC (`IFLA_ADDRESS`, `NET_ADDR_SET`), preventing systemd-udev's default `MACAddressPolicy=persistent` from rewriting the MAC afterwards. The primary network's default route is not touched. If IPAM returns `0.0.0.0/0` or a route with the same destination as a primary route, ADD fails rather than replacing that route.
- The host-side veth is enslaved to the VRF device. Traffic between pods on the same node turns around in the kernel's VRF table. vinberod creates the VRF through `VrfCreate` or the config's `vrfs.entries[]`. Unless `no_unreachable_default` is set, `internal.bpf.fib_lookup_tbid` is `off`, or the kernel lacks `BPF_FIB_LOOKUP_TBID`, the table ends with IPv4 and IPv6 unreachable defaults; see [vrf.md](vrf.md#kernel-device-facet) and [Tenant isolation](#tenant-isolation). While the unreachable defaults are present, if a pod sends a packet on `net1` to a destination in neither the VRF table nor the headend table, the node's kernel stops the packet with ICMP unreachable instead of falling through to the main table.
- On the host side, the pod's /32 goes into the VRF table with `proto static`. vinberod's route watcher picks up only `RTPROT_STATIC` for redistribute `static`, so this route triggers the VPNv4 advertisement. The pod's permanent neighbour is added as well so `bpf_fib_lookup` after End.DT4 decap does not hit `NO_NEIGH`. If the binding's `endpoint_behavior` names a control-plane plugin codepoint, the same /32 is advertised with the plugin's SID instead of the End.DT4 SID as described in [srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal). The CNI plugin behaves the same either way.
- The host veth is put on XDP / TC with `DeviceAttach` and becomes an ingress AC of the VRF with `VrfAcAdd`.
- The MTU defaults to 1436: a 1500 underlay minus the 40-byte outer IPv6 header and a 24-byte SRH carrying one SID.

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
| `mtu` | 1436 | MTU of both veth ends: 1280..65535, where 0 uses the default. The kernel creates no IPv6 state on an interface below 1280, so the outer IPv6 route lookup with the host veth as ingress would fail; ADD rejects values below 1280 |
| `txChecksumOffload` | `false` | `true` keeps TX checksum offload on the pod-side interface. By default ADD turns it off; see [Pod TX checksum offload](#pod-tx-checksum-offload) |
| `dataDir` | `/var/lib/vinbero/cni` | Directory for attachment records. There is one record file per container ID and interface name, read by DEL and CHECK. The record also holds the ADD network configuration and `CNI_ARGS` for cleaning up pods whose DEL never arrives; see [When a pod disappears without a DEL](#when-a-pod-disappears-without-a-del) |
| `opLog` | none | Absolute path of a file that receives one JSON line per ADD / DEL / CHECK; see [Operation log](#operation-log) |
| `ipam` | required | Configuration of the IPAM plugin to delegate to |

Bindings are handled as follows.

- If `rd`, `rts`, and `locator` are given and the VRF has no binding, ADD creates one with `redistribute: [static]`.
- An existing binding is not rewritten. ADD checks that the RD, locator, route targets of the families given in the NAD, and `maxPrefixes` (when set) match, and that `static` is redistributed. If anything differs, ADD fails because the binding may belong to the vinberod config or another NAD.
- RD and RT are written as described in [srv6_bgp.md](srv6_bgp.md#writing-rd-and-rt). When using AS numbers above 65535, run the same version of the plugin and vinberod. An older plugin treats dotted `1.4464:100` and the `70000:100` returned by vinberod as different values and fails ADD.
- If they are omitted, the binding is left alone. This is used when vinberod config declares the VRF and binding.
- When using a binding defined on vinberod with a plugin's `endpoint_behavior`, where `default_locator` can be omitted, leave `rd`, `rts`, and `locator` out of the NAD and let vinberod own the binding. If you write them in the NAD, the match check requires the same `default_locator` name as vinberod's binding.
- While no binding has a vpnv4 / vpnv6 RT, all VPN routes of that family are accepted. When creating or deleting a binding changes the import decision for that family, vinberod re-evaluates the received routes of that family. Accept-all ends with the first binding, so routes that no VRF imports disappear from the data plane. Re-evaluation runs asynchronously outside the ADD RPC; failures are logged and retried. See [srv6_bgp.md](srv6_bgp.md#re-evaluation-when-bindings-or-locators-change).

## ADD / DEL / CHECK

ADD proceeds in this order.

1. Records the attachment in `dataDir` without an address. Because the record includes the network configuration and `CNI_ARGS`, DEL and the sweep can still release the lease if the plugin or node stops partway through. The sweep also cleans up under runtimes such as containerd that do not send DEL to a sandbox whose CNI result was not saved.
2. Gets an IPv4 address with IPAM ADD and writes it to the record. Failures after this point roll back with the same steps as DEL.
3. Creates the veth, turns off TX checksum offload on the pod side unless `txChecksumOffload: true` is set, and configures the pod side. If the check right after creation fails, the plugin deletes the veth and rolls back only the IPAM lease and the record. If the veth is already gone when deleting it, that counts as deleted.
4. Calls `VrfCreate` if the VRF does not exist, and `VrfBgpBind` if needed.
5. Confirms that the VRF device exists on the host as a VRF with the `tableId` table, enslaves the host veth, and calls `VrfAcAdd` and `DeviceAttach`. The AC gets a `remove_with_interface` mark so vinberod removes it when the veth disappears.
6. Finally adds the /32 and permanent neighbour to the VRF table. The advertisement goes out only after the veth is on the data plane.

If IPAM ADD fails in steps 1 and 2, a lease may have been allocated before the failure, so the plugin runs IPAM DEL, removes the record, and returns the error. If the IPAM plugin could not start, the CNI skips IPAM DEL and removes the record. If the 2-minute deadline or a signal killed the plugin before it replied, the CNI leaves IPAM DEL to a later DEL or sweep. The record is kept when a lease may still remain:

- The IPAM plugin stopped before replying due to the 2-minute deadline or a signal
- The result could not be parsed and the follow-up IPAM DEL also failed
- IPAM DEL returned CNI error code 11 (try again later)

When both ADD and IPAM DEL return any other error, the record is removed so bad configurations do not accumulate records across pod retries.

If this ADD created the VRF in step 4 and vinberod then rejects the bind, the plugin deletes the VRF it created so a VRF with a wrong `tableId` does not block later ADDs after the configuration is fixed. The same applies if an earlier ADD created the VRF and exited before receiving a bind reply due to a timeout or crash.

Before binding, the plugin marks any VRF it created in `dataDir/.unbound-vrf-<vrf>`. When a later ADD has its bind rejected, it deletes a marked VRF. The mark records the device's ifindex and the kernel's boot ID, and is cleared once the VRF has a binding, when the VRF is recreated, or when the node reboots.

The following VRFs are not deleted on bind rejection:

- A VRF whose mark has been cleared
- A VRF where an ADD with a different `tableId` stopped at the table check before the bind
- A VRF that already existed in the kernel before the ADD
- A VRF that has other interfaces enslaved to it

If the configuration was fixed before a bind rejection occurred, delete the VRF with `vinbero vrf delete`.

Because vinberod answers whether a VRF exists from its own records, ADD checks the host device before binding. If the device was deleted or recreated outside Vinbero, ADD returns an error. To recover, restart vinberod so it recreates the missing device and reallocates the SIDs used for advertisement. Recreate any manually added SIDs pointing to that VRF as described in [vrf.md](vrf.md). If another device of the same name is not a VRF or uses another table, delete that device before starting vinberod.

DEL reads the record and, in reverse order, removes the /32 and neighbour (withdraw), calls `DeviceDetach` and `VrfAcRemove`, deletes the veth, and runs IPAM DEL. Every step treats an already-gone resource as success. When a pod's netns is deleted, the kernel removes the veth pair slightly later, so a host veth that DEL found can disappear right afterwards; the /32, neighbour, and veth itself are still treated as deleted.

Without a record (if ADD stopped partway or DEL is rerun), the data plane side is still cleaned up because the veth name can be derived. If a step in the middle fails, DEL keeps the record and returns an error. If `VrfAcRemove` fails, DEL neither deletes the veth nor runs IPAM DEL. If the veth cannot be deleted, DEL does not run IPAM DEL because the pod can still use the address. This also holds in L2 mode and when vinberod is unreachable; see [When vinberod is unreachable](#when-vinberod-is-unreachable).

When there is neither a record nor a host veth with the derived name, or when the record comes from an ADD that stopped before creating the veth (no veth MAC recorded) and no host veth exists, only the lease remains on the node. In this case DEL runs IPAM DEL and asks vinberod once to remove the veth's attach and AC, waiting for one RPC timeout or until the outage deadline. Even if no reply or an error comes back, DEL returns success because vinberod cleans up the AC, attach, and L2 circuit of a vanished veth by itself. The same applies in L2 mode. If IPAM DEL fails, DEL returns an error and waits for the runtime to retry.

When a DEL fails without a record or with an undecodable record, it writes the derived values, the command's network configuration, and `CNI_ARGS` to a record marked as created by DEL. Even if the runtime does not rerun DEL, the sweep cleans up that record once the veth disappears. The next DEL or ADD uses its own network configuration instead of this record, so retrying with a fixed configuration releases the lease.

IPAM DEL runs with the ADD network configuration and `CNI_ARGS` saved in the record. Because the lease lives in the pool and store named by the ADD's `ipam` section, a later DEL with an edited `ipam` section still releases the original lease. The same applies when ADD cleans up a previous attachment. If there is no record, or an older plugin's record lacks a network configuration, the command's network configuration and `CNI_ARGS` are used.

DEL does not apply ADD's validation to the network configuration, so it can clean up after configurations that ADD rejected or that became invalid after edits or plugin upgrades. A field with the wrong type, such as `tableId` written as a string, produces a warning and is ignored. A wrong type for `dataDir` still fails because the record path is unknown. If `ipam.type` is absent from both the record and the command's configuration, DEL fails without cleaning up. An `opLog` that is not an absolute path produces a warning and is ignored. The sweep reads recorded configurations the same way.

If a record file cannot be decoded, such as an empty file left when an older plugin stopped mid-write, the plugin logs a warning to stderr, cleans up using the no-record path, and deletes the file. When ADD cannot decode a previous attachment's record, it cleans up the same way before connecting the pod. Records are written by flushing to disk, renaming into place, and flushing the rename to disk before proceeding.

Whether a DEL that vinberod answered with an error is retried depends on the runtime. A runtime that reruns DEL cleans up the rest on the next attempt. The Multus thick plugin does not propagate delegate DEL failures to the runtime, so no rerun arrives; instead, once the pod's netns disappears, the sweep in [When a pod disappears without a DEL](#when-a-pod-disappears-without-a-del) cleans up the record, IPAM lease, and AC.

The VRF and binding stay even after the last pod is gone.

CHECK verifies the record, IPAM CHECK (ignoring `not implemented` from IPAM plugins such as whereabouts that do not implement CHECK), the pod-side address, host-side VRF membership and /32, and the attach in `DeviceList`. When `txChecksumOffload` is `false`, it also checks that TX checksum offload is off on the pod side. It does not check whether the pod-side gateway neighbour (`169.254.1.1`) matches the host veth's MAC. To verify MAC matching on an existing pod created under `MACAddressPolicy=persistent`, compare `ip -n <pod-netns> neigh show 169.254.1.1 dev <ifname>` inside the pod with `ip link show dev <host-veth>` on the host.

### When vinberod is unreachable

An L3 mode DEL that cannot connect to vinberod, or gets no reply in time while vinberod is stopped or restarting, cleans up in the following order and returns success. L2 mode behavior is described in [ADD / DEL / CHECK in L2 mode](#add--del--check-1). Because the Multus thick plugin does not report delegate DEL failures back to the runtime, failing DEL would leave no further chance to clean up remaining resources.

1. Deletes the /32 and the neighbour. This step does not need vinberod.
2. If `DeviceDetach` and `VrfAcRemove` do not get through, deletes the veth right away (which also removes the pod's interface) and runs IPAM DEL.
3. Waits for vinberod to reply and retries `DeviceDetach` and `VrfAcRemove`. The wait lasts until 10 seconds after the plugin first failed to reach vinberod during that outage. If vinberod comes back, DEL finishes like a normal DEL.
4. If the deadline passes with no reply, DEL still deletes the record and returns success. It writes a warning to stderr and sets `daemonUnreachable` in the op log.

Outage state is tracked per `dataDir`. When L3 mode cleanup proceeds without reaching vinberod, it writes the outage start time and the last failure time to `dataDir/.daemon-unreachable`. This covers DEL, ADD rollback, cleanup of a previous attachment, and sweeps triggered by L2 mode commands. A successful ADD, or an L3 mode cleanup or L3 mode CHECK that gets a reply from vinberod, deletes this file unless another command recorded an unreachable failure after that call started. CHECK never writes the file. L2 CHECK does not read it either. L2 cleanup never updates it and reads it only to forget an unwired attachment with no host veth.

A command that takes the attachment lock ([Locks](#locks)) within 2 seconds of the last failure time is part of the same outage. A command that takes the lock more than 2 seconds later and fails to reach vinberod starts a new outage. The outage deadline limits waits for `.node.lock` during ADD and calls to vinberod during L2 and L3 ADD and the first L3 cleanup attempt.
Netlink operations have no outage deadline. Deleting the VRF after a rejected bind can take the full RPC timeout. If less than 1 second remains before the deadline, the cutoff is 1 second. L2 cleanup uses the outage deadline only when the host veth is absent and the record contains neither a host ifindex nor either veth MAC (including when there is no record). CHECK in either mode uses the normal RPC timeout.

With a stopped vinberod that refuses connections, concurrent or back-to-back L3 mode DELs do not each wait 10 seconds. They share the same deadline while commands for other pods proceed. A DEL that takes the lock after the deadline within the same outage proceeds without waiting, whereas a gap of more than 2 seconds starts a new outage with a fresh 10-second wait. If vinberod recovers and stops again, that counts as a new outage, except when the recovery and second stop happen within a single command. Delay between taking the lock and discovering vinberod is unreachable, such as a slow IPAM ADD, does not split an outage.

With a vinberod that accepts connections but does not reply, each RPC waits for its 10-second timeout. The first L3 mode DEL of an outage takes 20 seconds across `DeviceDetach` and `VrfAcRemove`, and subsequent L3 mode DELs are cut off at the deadline or after 1 second. An L2 mode DEL takes 30 seconds across three RPCs, except that if `VrfAcRemove` fails to get through it does not call bridge member removal. Because L2 mode cleanup and CHECK do not record outages, a command arriving after they waited more than 2 seconds starts a new outage. In a `dataDir` used only by L2 mode networks, outages are not tracked and every command waits for the per-RPC timeout.

vinberod cleans up the leftover AC and attach by itself. Because the AC carries `remove_with_interface`, vinberod removes an AC whose veth is gone during startup reconcile or on the next AC RPC; see [vrf.md](vrf.md#ingress-facet). Deleting the veth before the wait ensures that if vinberod starts during the wait, startup reconcile can remove the AC right away. As described in [device_attach.md](device_attach.md#cleaning-up-after-interfaces-that-disappear), the attach is also removed on link deletion or restart. A /32 deleted during the outage is not advertised because vinberod re-reads the VRF table at startup.

If vinberod did not return the mark in the `VrfAcAdd` reply (an older vinberod without mark support), or if the record comes from an older plugin and lacks a network configuration (other than a pre-veth stopped ADD record), vinberod will not delete the AC automatically. In that case DEL does not follow the steps above; it keeps the veth, IPAM lease, and record, and returns an error until `VrfAcRemove` succeeds.

If vinberod becomes unreachable partway through an L3 mode ADD, ADD also cleans up the veth, IPAM lease, and record without waiting before returning the ADD error. The AC was either not added yet or already carries the mark. An L2 mode ADD rolls back in the same order as an L2 mode DEL, so if vinberod is unreachable it keeps the record and returns an error.

### When a pod disappears without a DEL

A runtime crash or a node restart can delete a pod's netns without any DEL arriving. Because the veth pair disappears with the netns, any record whose host veth is missing belongs to a pod that no longer has an interface. When 10 seconds or more have elapsed since the previous sweep, ADD and DEL inspect `dataDir` after their own work and clean up records with a missing host veth using the same steps as DEL. The time of the previous sweep is stored in the mtime of `dataDir/.swept`, and the count of swept records is logged in the op log field `swept`.

During the sweep, IPAM DEL runs with the ADD configuration and `CNI_ARGS` from the record for that pod's container ID and interface name. vinberod is called once without waiting, using the current command's `server` rather than the record's `server`: a node has one vinberod, and if its address changed after the record was written, the old address would not respond.

Sweep behavior depends on the mode:

- L3 mode records have their lease and record cleaned up even when vinberod is unreachable; vinberod removes the AC automatically as described above.
- L2 mode records, and L3 mode records where vinberod did not return the mark, keep their lease and record until vinberod is reachable and are retried on the next sweep.
- Records without a veth MAC (from an ADD that stopped before creating the veth) release their lease and delete the record regardless of mode, as described in [ADD / DEL / CHECK](#add--del--check).

Each sweep stops after 5 seconds and leaves the rest to the next sweep. Because the sweep runs before the command returns, this cap keeps a pod's ADD within the runtime deadline even when many records remain after a node restart. The cap also applies to IPAM DEL and vinberod RPCs; when hit, the plugin stops the IPAM plugin process and keeps the record. vinberod RPCs wait at most 2 seconds per record. If vinberod does not reply, the rest of that sweep skips calling vinberod: records needing a reply are deferred to the next sweep, and only records that do not need a reply are cleaned up. The sweep varies its processing order each time so one stuck record does not starve the rest.

When the kernel deletes a /32 together with the pod's netns, vinberod detects the link deletion, re-reads the VRF table, and withdraws the advertisement; see [srv6_bgp.md](srv6_bgp.md#advertisement-and-withdrawal). The same applies when DEL arrives after the netns is gone.

The sweep cleans up an attachment only when it can take that attachment's lock without waiting, and only after rechecking that the record still exists and the host veth is still missing. While a command for that attachment is running (including an ADD between writing the record and creating the veth), the sweep skips it and retries next time. Older records without a network configuration are skipped. Unreadable files, undecodable files, and files whose name does not match their contents are also skipped, with their paths logged as warnings on stderr.

The sweep runs inside ADDs and DELs that use the same `dataDir`. If no CNI command arrives on the node after a pod disappears without a DEL, the record and lease stay until the next command. The AC is still removed at vinberod's next startup or on the next AC RPC.

CNI 1.1 GC (`cni.dev/valid-attachments`) is not supported. containerd's CRI does not call GC, and Multus passes GC only to the cluster network, so GC never reaches a secondary network plugin.

### Locks

ADD / DEL / CHECK hold the lock for their target attachment (container ID and interface name) from start to finish. The lock is a flock on a per-attachment file under `dataDir/locks/`. This serializes commands for the same attachment so the record, veth, address, and vinberod state do not race.

The IPAM plugin process inherits this lock. If the runtime kills only the plugin when a deadline expires, the kernel stops the IPAM process via `PR_SET_PDEATHSIG`, releasing the lock only after that process exits. A leftover IPAM process therefore cannot write a lease after a subsequent DEL has completed. Commands for different attachments run in parallel, including IPAM calls and vinberod RPCs. IPAM plugins already expect concurrent invocations, and vinberod serializes its own RPCs safely.

Two locks in `dataDir` protect state shared across attachments.

- `.node.lock` serializes `VrfCreate` and `VrfBgpBind`, and guards the marks of unbound VRFs (`.unbound-vrf-<vrf>`). An ADD that sees a VRF already bound removes the mark only if it can take the lock without waiting, leaving it to a later ADD otherwise. ADD first calls `VrfShow` and `VrfBgpList` without the lock, taking the lock only when something is missing to recheck and create it. Because `VrfBgpBind` replaces an existing binding, when the first pods of a VRF arrive concurrently only one binds and the rest verify the existing binding. Running the initial check outside the lock ensures concurrent ADDs against an unresponsive vinberod time out in parallel rather than queuing one by one. `VrfShow` sets `skip_member_check` so vinberod does not read every host interface; see [vrf.md](vrf.md).
- `.marker.lock` guards reading and writing the outage marker (`.daemon-unreachable`) and the sweep marker (`.swept`). It is never held across an RPC, so attachment cleanup never waits on another command's RPC.

The bridge domain check and bridge hardening in L2 mode take no lock. Hardening writes fixed values, so concurrent runs produce the same result.

Lock ordering always goes from an attachment lock to a `dataDir` lock, never the reverse. A command never holds both `dataDir` locks at once, and the sweep tries other attachment locks without waiting, so deadlocks cannot occur.

Lock waits are bounded. Attachment locks and `.node.lock` wait up to 1 minute, except `.node.lock` before ADD's `VrfCreate` during an outage, which waits until the wiring deadline. If the lock cannot be taken, the command fails with an error containing the lock path. `.marker.lock` waits up to 1 second; on failure, the command logs a warning and continues without reading or writing the marker. A command that deletes an attachment record removes the lock file before releasing the lock. Any waiting command detects the removal after acquiring the lock and reopens the file, preventing duplicate locks for one attachment.

An older plugin holds `dataDir/.lock` exclusively for the whole command. A command of this version holds `.lock` shared for its whole run, so commands of this version run in parallel with each other while preventing concurrent execution with an older plugin during upgrades.

### Operation log

When `opLog` is set, the plugin appends one JSON line in JSON Lines format to that file for every ADD / DEL / CHECK it runs. The attachment record is deleted when DEL succeeds, but this file keeps DEL entries too. In environments that do not pass DEL failures back to the runtime, such as the Multus thick plugin, this file shows which pod's DEL failed and why.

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

Bindings created from a network configuration are saved in the state file and come back with the same contents after a daemon restart; see [persistence.md](persistence.md#vrf-bgp-bindings). Bindings declared in the config also survive a restart, and in both cases the /32s still in the VRF table are advertised again. The host veth attaches and the ACs the plugin added also come back from the state file; those whose veth disappeared while vinberod was stopped are removed instead of restored.

Declare the network configuration's `locator` in the config's `bgp.locators`, or register it with `vinbero locator create`. Locators registered over the API are also saved in the state file and come back before the bindings on restart, so bindings that use them keep being advertised as described in [persistence.md](persistence.md#locator). Declaring the VRF, binding, and locator in the config makes the node's setup visible from the config alone.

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

With `vrfs.default_deny: true`, every packet from an interface that is not an AC of some VRF is dropped. This includes the underlay interface, so make it an AC of the `global` VRF; otherwise both SRv6 and BGP stop as described in [vrf.md](vrf.md).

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

`bpf_fib_lookup` fails on an interface where forwarding is disabled, so both sysctls are required. XDP handles SRv6, so `seg6_enabled` is not needed, except on a node that another node's prober probes through an SR Policy of two or more SIDs; see [ecmp.md](ecmp.md#prober).

If the primary CNI masquerades traffic to destinations outside the cluster CIDR, as kindnet's kind-masq-agent does, insert the following exemptions before its `MASQUERADE` rules at every boot.
On a dual-stack cluster, apply both the `iptables` and `ip6tables` rules if the CNI masquerades both IPv4 and IPv6.

Packets that the kernel forwards between pods on the same node pass through the node's netfilter rules.
Exclude traffic to the host veths from NAT. Use `vb+` only if all interfaces starting with `vb` are Vinbero host veths. Otherwise, specify each host veth by name.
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

If the CNI also masquerades IPv6 traffic from the node, preserve the BGP loopback as the TCP source so that the peer can match its configured neighbor.
On node 1, match only packets from a local socket using `2001:db8::1/128` and addressed to the nodes' loopback range.
Substitute each node's own address.
Matching just the source range would also exempt forwarded packets and skip `KUBE-POSTROUTING` for unrelated destinations.

```bash
ip6tables -t nat -I POSTROUTING 1 -m owner --socket-exists -s 2001:db8::1/128 -d 2001:db8::/64 -j RETURN
```

If the [prober](ecmp.md#prober) sends from the same loopback through an SR Policy, also exempt its local probes to the first SID's locator where necessary.
For example, on node 1 use the following rule if the first SID is in `fd00:2::/48`.
Substitute the source loopback and locator for your path.

```bash
ip6tables -t nat -I POSTROUTING 1 -m owner --socket-exists -s 2001:db8::1/128 -d fd00:2::/48 -j RETURN
```

## Installation

1. Prepare each node as described in [Preparing nodes](#preparing-nodes).
2. Copy `out/bin/vinbero-cni` from `make build` onto each node as `/opt/cni/bin/vinbero`, where the `type` value is the binary name. Releases from v0.2.0 on also publish it as `vinbero-cni_<version>_linux_amd64`. Because `scripts/install_vinbero.sh` installs only `vinberod` and `vinbero`, the expected setup distributes this binary from a DaemonSet initContainer.
3. Run vinberod in the host network with `--bgp-enabled` and the configuration above.
4. Create the NAD.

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

A pod connects through the `k8s.v1.cni.cncf.io/networks: tenant-a` annotation. whereabouts allocates addresses cluster-wide, so the same range can be used across nodes. With host-local, give each node a non-overlapping range. Adding the cluster-wide range to `routes` lets pods reach pods on other nodes over `net1`.

## Tenant isolation

Each NAD gets its own VRF, and pod traffic stays inside that VRF as follows.

- The pod's /32 goes into the VRF table of the NAD's `tableId`, and the permanent neighbour sits on the per-pod host veth.
- The host veth is an AC of that VRF, so a packet the pod sends on `net1` is looked up only in that VRF's headend entries. If nothing matches, the packet is passed to the kernel without checking the global VRF or any other VRF, and the kernel looks it up in that VRF table. A destination not in the table stops at the unreachable default. If the config's `vrfs.entries[]` sets `no_unreachable_default` for the VRF, the kernel does not accept `BPF_FIB_LOOKUP_TBID`, or `internal.bpf.fib_lookup_tbid: "off"` is set, the unreachable default is not installed and unmatched destinations continue to the main table; see [vrf.md](vrf.md#outer-route-of-an-encap).
- The /32 of a pod on another node becomes a headend entry of that VRF only when the RT of the received route matches the VRF's import RT.

So over `net1` a pod reaches the pods of the same VRF (through the VRF table on the same node, over SRv6 on other nodes) and the destinations of routes that VRF imported. In the case above where the VRF table does not end with an unreachable default, it also reaches destinations in the main table. Even if a pod with `NET_ADMIN` adds a route via `net1`, its packets to pods in another VRF are not encapsulated. Packets from a tenant AC cannot use the node's local SIDs either, so a packet addressed to the End.DT4 SID of another VRF is not decapsulated; see [vrf.md](vrf.md#local-sids-and-acs).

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

L2 mode (`mode: l2`) connects pods to an EVPN bridge domain. The host-side veth becomes a port of the bridge, and the pod gets the IPAM address on-link. Pods of the same network share one Ethernet segment even on different nodes. Pods on other nodes are reached over SRv6 L2VPN (End.DT2U/DT2M); MAC routes are distributed with EVPN RT2, and BUM destinations with RT3. See [fdb_vrf.md](fdb_vrf.md) and [bridge_domain.md](bridge_domain.md).

### Bridge domain ownership

The bridge domain (bridge device and `bd_id`) is declared in advance in the node's vinberod config under `vrfs.entries[].bridge`. The plugin neither creates nor destroys the bridge domain, and leaves it in place even after the last pod is gone. The number of nodes participating in one network is therefore the number of nodes that declared that bridge domain, regardless of whether they currently run pods. Each node declaring the bridge domain consumes one flood slot on every other node, up to 32 remote PEs per bridge domain (33 nodes in total); see [bum_mode.md](bum_mode.md). Do not declare it on nodes that do not participate.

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
| `mode` | none | `l2` |
| `vrf` | required | Name of the VRF that holds the bridge domain. It must match the VRF whose bridge facet is declared in the config. `tableId` cannot be used |
| `bridge` / `bdId` | required | Bridge device name and `bd_id` (1..65535) declared in the config. The plugin checks that the VRF has this bridge facet and fails ADD if it does not |
| `rd` / `rts` / `locator` | optional | EVPN binding. Give all three together. `rts[].family` can only be `evpn`. If they are given and the VRF has no binding, ADD creates one without `redistribute`. If they are not given, the config's binding is used |
| `mtu` | 1422 | Range is 1280..65535, as in L3. The bridge MTU drops to that of its smallest port, and below 1280 the bridge's IPv6 settings used for hardening also disappear. The default is a 1500 underlay minus the outer IPv6 (40), an SRH with one SID (24), and the inner Ethernet (14) |
| `deviceMode` / `dataDir` / `opLog` / `server` / `maxPrefixes` / `txChecksumOffload` | same as L3 | Same behavior as L3 mode |
| `ipam` | required | IPv4 only. The IPAM to delegate to. One bridge domain needs allocations that do not overlap between nodes, such as whereabouts or host-local with a separate range per node |

Use node-specific RDs, and the same RTs for a tenant on every node. The recommended setup declares the node-specific binding and locator in the config, and puts the common bridge/`bdId`/VRF and the IPAM in the NAD.

### Connection layout

```
pod netns                               node (host netns)
  net1  10.200.1.5/16 (on-link)  <-veth->  vbXXXXXXXXXXX  master br-l2, XDP generic
  (no gateway; same subnet via ARP)        br-l2  bd_id 100  (no L3 role)
```

- The pod side gets the IPAM prefix as it is, on-link. No pseudo gateway and no permanent neighbour are used. Because L2 carries only the directly connected subnet, ADD fails if IPAM returns external routes or a default route. IPv6 IPAM is out of scope and fails ADD if IPAM returns IPv6, though IPv6/ND can still travel as Ethernet traffic.
- The host-side veth becomes a bridge member (`VrfBridgeMemberAdd`), a tenant AC `{veth, VLAN 0}` (`VrfAcAdd`), and a `headend_l2` circuit with `bd_id` (`HeadendL2Create`), and is attached to XDP with `DeviceAttach`.
- ADD registers the pod's MAC in the bridge's static FDB in both BUM modes. In tc BUM mode, vinberod can then advertise RT2 before the pod has sent a single frame, so even a silent pod is reachable from other nodes.
- This static FDB entry is sticky. Even if another port sends frames with this MAC as the source, the kernel does not move the entry to that port. If the entry moved, DEL would not find it on the pod's port, leaving the entry and RT2 advertisement behind.

Frames the pod sends on `net1` are processed by the host veth's XDP. If the destination MAC is known in the bridge domain (learned through RT2), the frame is SRv6-encapsulated with End.DT2U and sent to the remote node; unknown unicast and broadcast/multicast are flooded as BUM to the RT3 peers. On the remote node End.DT2U/DT2M decapsulates the frame and delivers it to the local pod through the bridge domain's FDB.

### Keeping L3 off the bridge (host stack isolation)

The bridge of a bridge domain is L2 only, with no IP address and no gateway. A bridge device still has the host's IP input path, though, so a frame a pod sends to the bridge's MAC reaches the host stack. Because forwarding is enabled for the underlay, leaving this path open would let frames addressed to another PE's SID be decapsulated into another tenant, or let IPv4 and GTP-U traffic reach node services or another PE's headend.

While keeping the pod side down, the plugin blocks both address families on the bridge device before adding the pod's port to the bridge, applies the port settings before bringing the port up, and verifies both in CHECK.

| setting | value | what it blocks |
|---|---|---|
| bridge tc ingress filter `vinbero_cni_drop` | drop everything | Every frame the bridge passes to the host stack, including IPv4, IPv6, ARP, and VLAN-tagged frames. Broadcasts from source 0.0.0.0 and link-local multicast, which the sysctls below do not stop, are stopped here too |
| `group_fwd_mask` of the pod port | 0xfffd | Frames to reserved group addresses (`01:80:c2:00:00:0X`). By default the bridge does not forward them and passes them to the host stack on the port, where the bridge settings do not apply. With this setting the bridge forwards them like other multicast, and the copy passed to the host stack is stopped by the filter above |
| `net.ipv6.conf.<bridge>.disable_ipv6` | 1 | The bridge's entire IPv6 stack: link-local, ND replies, and IPv6 forwarding. SRv6 to the SIDs of another BD is also stopped here |
| `net.ipv4.conf.<bridge>.forwarding` | 0 | Forwarding of IPv4 received on the bridge |
| `net.ipv4.conf.<bridge>.rp_filter` | 1 | Strict RPF. Because the bridge has no return route to pod sources, source validation drops packets sourced from pod addresses. The filter above stops broadcasts from 0.0.0.0, link-local multicast (224.0.0.0/24), and loose behavior on nodes with `conf.all.rp_filter=2` |
| `net.ipv4.conf.<bridge>.arp_ignore` | 8 | ARP replies for local addresses |
| `net.ipv4.conf.<bridge>.{accept_local,route_localnet,proxy_arp}` | 0 | Receiving local sources, routing 127/8, proxy ARP |
| `net.mpls.conf.<bridge>.input` | 0 | MPLS, when supported by the kernel |

None of these break L2 forwarding: the host veth's XDP runs before the host stack, the decap redirect to the bridge is an L2 transmit that does not pass bridge ingress, and FDB learning stays purely L2. The bridge's filter and sysctls are attributes of the bridge device and survive a daemon restart; if a bridge recreation or node restart clears them, the next ADD reapplies them. `group_fwd_mask` persists only while the port is in the bridge. Pod ports created by an older plugin version, or left over when a bridge was recreated, do not get it until the pod is recreated, and CHECK reports them as failed.

The filter uses `cls_bpf` and the `clsact` qdisc at priority 1, handle 1. ADD fails when the kernel lacks these or when another filter already occupies that slot. Other tc filters on bridge ingress at priority 2 or higher never run because this filter drops everything first. Keep priority 1 dedicated to this filter, and do not add later filters at the same priority or attach a TCX ingress program to the bridge device because they run ahead of it. On a node with `br_netfilter` enabled, IP packets crossing the bridge traverse netfilter rules before reaching this filter.

The filter is on the bridge rather than on the port because vinberod puts a TCX program on host veth ingress whose verdict skips subsequent tc filters. Frames to reserved group addresses (LLDP, LACP, 802.1X, and so on) now also reach other pods in the same bridge domain, while continuing to reach other nodes as BUM. Even with STP enabled on the bridge, BPDUs from pod ports are forwarded without being processed. A VLAN interface on top of the bridge receives no frames from pods. Operators must not put an IP address or gateway on the bridge because that breaks isolation.

For the same reason, a bridge domain with an EVPN IRB gateway (`vinbero vrf irb-attach`) cannot carry an L2 network. IRB puts an anycast MAC and anycast addresses on the bridge so the node stack handles ARP, ND, and routed packets. Hardening disables IPv6, suppresses ARP replies, and drops everything delivered to the stack, which breaks the gateway.

ADD and CHECK therefore reject any bridge domain where `VrfShow` reports an IRB, and vinberod rejects attaching an IRB to a bridge that carries the `vinbero_cni_drop` filter. Because those two checks are not one transaction, an IRB attach and the first pod's ADD running concurrently can both succeed; a subsequent CHECK and vinberod restart catch that state. Hardening remains on the bridge after the last pod is gone. To repurpose the bridge for IRB, detach and re-attach the bridge facet to recreate the bridge as described in [vrf.md](vrf.md#bridge-facet).

When an operator builds a bridge domain directly with `headend-l2` and similar commands, the same exposure exists unless the bridge is enslaved to a VRF device. This is one case of an AC that is not enslaved to a VRF device in [vrf.md](vrf.md#local-sids-and-acs). Apply the same sysctls and drop-all tc ingress filter to the bridge, and the same `group_fwd_mask` to each port.

### ADD / DEL / CHECK

ADD runs in the following order. The pod side stays down until the end to avoid exposure to VRF 0.

1. Records the attachment without an address, then gets an IPv4 address with IPAM ADD and writes it to the record, as in L3 mode.
2. Checks the bridge facet in the config.
3. Hardens the bridge. vinberod answers whether the bridge exists from its own records, so if the device of that name is not a bridge, or was recreated outside Vinbero with a different ifindex from vinberod's record, ADD fails without changing anything or creating the binding. Because vinberod's FDB watch and End.DT2U/DT2M SIDs would still point at the old bridge, tc BUM MAC advertisements and traffic from other nodes would stop working. Restart vinberod to adopt the new bridge. CHECK verifies the same condition.
4. If a binding is configured, checks it and creates it if missing.
5. Creates the veth and, unless `txChecksumOffload: true` is set, turns off TX checksum offload on the pod side while it is still down.
6. Makes the host veth a bridge member, sets `group_fwd_mask` on the port so reserved group addresses are forwarded, and brings it up.
7. Sets up the front door with `VrfAcAdd`, `HeadendL2Create` (`bd_id`), and `DeviceAttach`.
8. Registers the pod MAC in the bridge's static FDB.
9. Finally gives the pod side its on-link address and brings it up.

Each entry in `headend_l2_map`, `dx2v_map`, and `esi_map` belongs to the last writer through the API, and CNI manages only the VLAN 0 circuit on its own host veth.

DEL follows the recorded mode and checks the host veth by name and ifindex. If the record lacks an ifindex, DEL checks the MAC instead. With neither value, DEL checks only whether the link is a veth, so rerunning DEL after the record is gone can remove another veth with the same name. On a match, DEL runs the full teardown; if the host veth is gone, it skips circuit and veth deletion; if another interface owns the name, it only releases the lease and deletes the record.

A full teardown sets the host veth down first, then in reverse order removes the static FDB entry, calls `HeadendL2Delete`, `DeviceDetach`, and `VrfAcRemove`, removes the bridge member, deletes the veth, and runs IPAM DEL. Setting the veth down prevents a running pod from reaching the node's IP stack through a host veth that has left XDP and the bridge when only `net1` is detached. Forwarding is stopped before removing the AC and bridge member, and neither the veth nor the lease is released until both are gone. If setting the host veth down fails, DEL removes nothing and returns an error. If `VrfAcRemove` fails, DEL does not remove the veth from the bridge either.

`not_found` counts as success for each target. For a host veth where ADD failed before it joined the bridge, the kernel returns `EOPNOTSUPP` to static FDB deletion, which also counts as success because no entry exists. DEL handles vanished netns, veths disappearing mid-DEL, and repeated DEL calls. The bridge domain and binding stay after the last pod is gone.

When no host veth exists and there is either no record or a record without a veth MAC, DEL releases the lease and returns success, just as in L3 mode; see [ADD / DEL / CHECK](#add--del--check). Otherwise, even when vinberod is unreachable, L2 DEL does not use the flow in [When vinberod is unreachable](#when-vinberod-is-unreachable); it preserves the order above, keeps the record, and returns an error. Once the pod's netns and veth are gone, the sweep in [When a pod disappears without a DEL](#when-a-pod-disappears-without-a-del) cleans up the rest when vinberod becomes reachable.

CHECK verifies the record, IPAM CHECK, the pod's on-link address, and bridge hardening, along with the host veth's bridge membership and up state, the `bd_id` circuit, and device attach. When `txChecksumOffload` is `false`, it also checks that TX checksum offload is off on the pod side. Old records without `mode` are read as L3, so DEL and CHECK of attachments created by an older plugin keep working.

### Restart and limits

After a daemon restart, the bridge facet, its members, bindings, the VRF's `vrf_id`, runtime ACs, and L2 circuits come back from the state file. BGP then re-learns RT2, RT3, FDB, and peers, and the restarted daemon forwards existing L2 pods without CNI being called again; see [persistence.md](persistence.md).

A successful ADD does not mean every remote PE has installed this node's route yet. If a remote node's bridge domain has no free peer index (for example, all 32 flood slots are full), that route is not installed immediately and its daemon log records `EVPN route not installed: the bridge domain has no free peer index`; the route is installed once a peer index becomes free. Operators check participating nodes and installed peers with `vinbero bd-peer list --bd-id N` and the daemon log.

## Pod TX checksum offload

A veth has TX checksum offload. By default, the pod's stack therefore leaves UDP, TCP, and SCTP checksum calculation to the device, sending packets as `CHECKSUM_PARTIAL`. The headend on the host veth encapsulates those packets in XDP and redirects them, but nothing afterwards finishes the inner checksum:

- A generic XDP redirect hands the skb directly to the driver and bypasses the kernel's software fallback (`validate_xmit_skb`).
- With native XDP, the packet becomes a frame that carries no checksum state.
- The underlay NIC tries to complete it as the outer packet's L4 checksum and does not locate the inner transport header behind the SRv6 header. mlx5, for example, parses headers itself and does not use `csum_start`.

As a result, the receiving pod drops the packet because of a bad checksum. With a veth underlay the receiver trusts the skb's checksum state so the problem does not surface, but over a physical NIC the packet is dropped.

ADD therefore turns off TX checksum offload on the pod-side interface (`net1`) so the pod's stack computes checksums before transmitting. The inner checksum is then valid regardless of attach mode or underlay NIC. This setting has the following costs and limits:

- The pod's CPU computes checksums for transmitted packets in software.
- Because TSO depends on checksum offload, TSO on `net1` is also turned off. GSO remains enabled, so segmentation happens in software at the pod-side veth.
- Offload is configured at ADD time. Pods created by an older plugin version that did not disable TX checksum offload keep it on until recreated, and CHECK reports them as failed.
- A pod with `NET_ADMIN` can turn offload back on, which can stop UDP and TCP delivery for that pod.

`txChecksumOffload: true` is meant for networks whose underlay uses only devices that finish checksums at the `csum_start` and `csum_offset` positions, such as virtio-net. With this setting TSO stays on too. Under generic XDP, however, TSO packets larger than the MTU are dropped on redirect, delaying TCP until retransmission recovers.

The same applies whenever a headend is attached to a veth or tap driven by a local stack. A headend on the receive side of a physical NIC is unaffected because packets arriving from external equipment already have completed checksums.

## Limitations

- IPv4 only. If IPAM returns IPv6, ADD fails in both L3 and L2 mode, though L2 mode can carry IPv6/ND as Ethernet frames.
- A pod cannot have two NADs with the same subnet or the same `routes` destination. Because a pod has one routing table, the second ADD fails: in L3 mode when adding the route, and in L2 mode during the pre-address route check. If two subnets overlap only partially rather than matching identically, ADD succeeds and the longer prefix handles the overlapping range.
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
