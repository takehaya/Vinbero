package cni

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/containernetworking/cni/pkg/skel"
	current "github.com/containernetworking/cni/pkg/types/100"
)

// setupL2 attaches a pod to a pre-declared EVPN bridge domain. The pod side
// is brought up last, once the host veth is a bridge member, an AC of the
// tenant and on the data plane, so a pod frame is never classified as global
// (vrf 0) or forwarded before the bridge domain owns it.
func (p *Plugin) setupL2(ctx context.Context, daemon Daemon, store *Store, conf *NetConf, args *skel.CmdArgs, a *Attachment, tmpIf string) (*current.Result, error) {
	if err := p.provisionBridgeDomain(ctx, daemon, store, conf); err != nil {
		return nil, vethNotCreatedError{err}
	}

	veth, err := p.createVeth(store, conf, args, a, tmpIf)
	if err != nil {
		return nil, err
	}

	if err := daemon.AddBridgeMember(ctx, conf.VRF, a.HostVeth); err != nil {
		return nil, err
	}
	// Before the port comes up: no frame of the pod reaches the node's stack.
	if err := p.Net.ForwardReservedGroups(a.HostVeth); err != nil {
		return nil, err
	}
	if err := p.Net.LinkUp(a.HostVeth); err != nil {
		return nil, err
	}
	// AC before the circuit and the device, so the front door classifies
	// the port to the tenant before any frame can arrive.
	if _, err := daemon.AddAC(ctx, conf.VRF, a.HostVeth); err != nil {
		return nil, err
	}
	if err := daemon.CreateL2Circuit(ctx, a.HostVeth, conf.BdID); err != nil {
		return nil, err
	}
	if err := daemon.AttachDevice(ctx, a.HostVeth, conf.DeviceMode); err != nil {
		return nil, err
	}
	// Pre-advertise the pod's MAC as an RT2, so a silent pod (one that never
	// sends) is still reachable from the other nodes.
	if err := p.Net.AddStaticFDB(a.HostVeth, veth.PodMAC); err != nil {
		return nil, err
	}
	// Last: bring the pod side up with its on-link address.
	if err := p.Net.ConfigurePodL2(PodL2Config{Netns: args.Netns, IfName: args.IfName, Address: a.Address}); err != nil {
		return nil, err
	}

	podIdx := 1
	return &current.Result{
		CNIVersion: current.ImplementedSpecVersion,
		Interfaces: []*current.Interface{
			{Name: a.HostVeth, Mac: a.HostMAC},
			{Name: args.IfName, Mac: a.PodMAC, Sandbox: args.Netns},
		},
		IPs: []*current.IPConfig{{
			Interface: &podIdx,
			Address:   *prefixToIPNet(a.Address),
		}},
		DNS: conf.DNS,
	}, nil
}

// provisionBridgeDomain makes sure of the bridge domain, the bridge's
// hardening and the binding, which every pod of the bridge domain shares.
// Only making the binding takes the node lock (see provisionVRF): the rest is
// a check, and fixed settings that ADDs at once write alike.
func (p *Plugin) provisionBridgeDomain(ctx context.Context, daemon Daemon, store *Store, conf *NetConf) error {
	// The bridge domain is declared in the node's vinberod config. Fail the
	// ADD if the facet is not there: the plugin never creates one.
	ifindex, err := daemon.EnsureBridgeDomain(ctx, conf.VRF, conf.Bridge, conf.BdID)
	if err != nil {
		return err
	}
	// Close the bridge's path into the host stack before any pod port joins
	// it (idempotent; the bridge may already carry other pods). It refuses
	// a device that is not the bridge vinberod has, before the binding is
	// made for it.
	if err := p.Net.HardenBridge(conf.Bridge, ifindex); err != nil {
		return err
	}
	if b := conf.binding(); b != nil {
		ready, err := daemon.BindingReady(ctx, *b)
		if err != nil {
			return err
		}
		if !ready {
			return store.withNodeLock(ctx, func() error { return daemon.EnsureBinding(ctx, *b) })
		}
	}
	return nil
}

// teardownL2 undoes an L2 attachment in reverse. The host veth goes down
// first: from the moment vinberod detaches the data plane and releases the
// port, a pod that still runs (its interface is detached alone) would
// otherwise reach the node's IP stack through a plain interface. Forwarding
// is stopped before the port is released: the static FDB, the circuit and the device go first,
// then the AC and the bridge membership. The veth and the lease are freed only
// once the AC and the membership are gone, so a retried DEL finishes them;
// that holds while vinberod does not answer too, and once the pod's network
// namespace is gone the sweep (sweepOrphans) retries.
func (p *Plugin) teardownL2(ctx context.Context, daemon Daemon, store *Store, a Attachment, u undo) error {
	present, matches, err := p.Net.HostVeth(a.HostVeth, a.HostIfindex, a.HostMAC)
	if err != nil {
		return err
	}
	var errs []error
	if matches {
		if err := p.Net.LinkDown(a.HostVeth); err != nil {
			return err // undo nothing of a port that still carries frames
		}
		if mac, err := net.ParseMAC(a.PodMAC); err == nil {
			errs = append(errs, p.Net.DelStaticFDB(a.HostVeth, mac))
		}
		// Recheck after the netlink work. The name can still change hands
		// between this check and vinberod resolving it for HeadendL2Delete.
		present, matches, err = p.Net.HostVeth(a.HostVeth, a.HostIfindex, a.HostMAC)
		if err != nil {
			return err
		}
	}
	dctx, cancel := u.askContext(ctx)
	defer cancel()
	switch {
	case !present:
		warnf("skip circuit delete on %s: host veth is gone", a.HostVeth)
	case !matches:
		warnf("skip circuit delete on %s: interface is not the pod's veth", a.HostVeth)
		return p.releaseUnusedAttachment(ctx, store, a, u)
	default:
		errs = append(errs, daemon.DeleteL2Circuit(dctx, a.HostVeth))
	}
	errs = append(errs, daemon.DetachDevice(dctx, a.HostVeth))
	acErr := daemon.RemoveAC(dctx, a.VRF, a.HostVeth)
	errs = append(errs, acErr)
	// The port stays in the bridge with its AC.
	if acErr == nil {
		memErr := daemon.RemoveBridgeMember(dctx, a.VRF, a.HostVeth)
		errs = append(errs, memErr)
		if memErr == nil {
			errs = append(errs, p.releaseL2Port(ctx, a, u, present))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	return store.Delete(a.ContainerID, a.IfName)
}

// The name may have been reused while we waited for vinberod. Deleting
// the new veth would also remove its circuits through the link watcher.
func (p *Plugin) releaseL2Port(ctx context.Context, a Attachment, u undo, present bool) error {
	if present {
		_, matches, err := p.Net.HostVeth(a.HostVeth, a.HostIfindex, a.HostMAC)
		if err != nil {
			return err
		}
		if matches {
			return p.releaseVethAndAddress(ctx, a, u)
		}
	}
	return p.IPAM.Del(ctx, u.ipamType, u.conf, u.owner)
}

// checkL2 verifies an L2 attachment against the record, netlink and the daemon.
func (p *Plugin) checkL2(ctx context.Context, daemon Daemon, conf *NetConf, args *skel.CmdArgs, a Attachment) error {
	if a.VRF != conf.VRF || a.Bridge != conf.Bridge || a.BdID != conf.BdID {
		return fmt.Errorf("attachment is in vrf %s bridge %s bd %d, the network configuration says vrf %s bridge %s bd %d",
			a.VRF, a.Bridge, a.BdID, conf.VRF, conf.Bridge, conf.BdID)
	}
	ifindex, err := daemon.EnsureBridgeDomain(ctx, conf.VRF, conf.Bridge, conf.BdID)
	if err != nil {
		return err
	}
	if err := p.IPAM.Check(ctx, conf.IPAM.Type, args.StdinData); err != nil && !checkNotImplemented(err) {
		return fmt.Errorf("ipam %s: %w", conf.IPAM.Type, err)
	}
	if err := p.Net.CheckPodL2(PodL2Config{
		Netns: args.Netns, IfName: args.IfName, Address: a.Address, TxChecksumOff: !conf.TxChecksumOffload,
	}); err != nil {
		return err
	}
	if err := p.Net.CheckBridgeHardening(conf.Bridge, ifindex); err != nil {
		return err
	}
	if err := p.Net.CheckL2Host(a.HostVeth, conf.Bridge); err != nil {
		return err
	}
	present, err := daemon.L2CircuitPresent(ctx, a.HostVeth, conf.BdID)
	if err != nil {
		return err
	}
	if !present {
		return fmt.Errorf("host veth %s has no bridge-domain circuit for bd %d", a.HostVeth, conf.BdID)
	}
	attached, err := daemon.DeviceAttached(ctx, a.HostVeth)
	if err != nil {
		return err
	}
	if !attached {
		return fmt.Errorf("host veth %s is not attached to the data plane", a.HostVeth)
	}
	return nil
}

// podAddressL2 picks the single IPv4 address IPAM handed out as the pod's
// on-link prefix. L2 mode carries only the directly-connected subnet, so a
// gateway or external route from IPAM is an error rather than silently
// dropped; IPv6 IPAM is out of scope.
func podAddressL2(r *current.Result) (netip.Prefix, error) {
	var addr netip.Prefix
	for _, ipc := range r.IPs {
		ip, ok := netip.AddrFromSlice(ipc.Address.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() {
			return netip.Prefix{}, fmt.Errorf("ipam returned %s: only IPv4 is supported", ipc.Address.String())
		}
		if addr.IsValid() {
			return netip.Prefix{}, fmt.Errorf("ipam returned more than one IPv4 address")
		}
		ones, _ := ipc.Address.Mask.Size()
		addr = netip.PrefixFrom(ip, ones)
	}
	if !addr.IsValid() {
		return netip.Prefix{}, fmt.Errorf("ipam returned no IPv4 address")
	}
	for _, rt := range r.Routes {
		dst, ok := netip.AddrFromSlice(rt.Dst.IP)
		if !ok {
			continue
		}
		ones, _ := rt.Dst.Mask.Size()
		pfx := netip.PrefixFrom(dst.Unmap(), ones).Masked()
		if pfx.Addr().Is4() && pfx != addr.Masked() {
			return netip.Prefix{}, fmt.Errorf("ipam route %s: an L2 bridge domain carries only its on-link subnet %s; a gateway or external route is out of scope", pfx, addr.Masked())
		}
	}
	return addr, nil
}
