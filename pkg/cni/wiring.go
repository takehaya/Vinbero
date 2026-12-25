package cni

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	"github.com/containernetworking/cni/pkg/types"
	current "github.com/containernetworking/cni/pkg/types/100"
)

// rpcTimeout bounds one RPC to vinberod.
const rpcTimeout = 10 * time.Second

// IPAM runs the delegated IPAM plugin named in the network configuration.
type IPAM interface {
	Add(ctx context.Context, ipamType string, conf []byte) (*current.Result, error)
	// Del releases the address of owner, which DEL passes as its own and
	// the sweep (sweepOrphans) as the gone pod's.
	Del(ctx context.Context, ipamType string, conf []byte, owner Owner) error
	Check(ctx context.Context, ipamType string, conf []byte) error
}

// Plugin wires a pod into a Vinbero VRF.
type Plugin struct {
	Net    Netops
	IPAM   IPAM
	Daemon func(serverURL string) Daemon
	Store  func(dir string) *Store
}

// NewPlugin returns a Plugin that drives the kernel, the IPAM plugin binary
// and the vinberod at the configured address.
func NewPlugin() *Plugin {
	return &Plugin{
		Net:    kernelNetops{},
		IPAM:   execIPAM{},
		Daemon: NewDaemon,
		Store:  func(dir string) *Store { return &Store{Dir: dir} },
	}
}

// vethNames derives the host veth name and the temporary name of the pod
// end from the attachment key, so DEL finds them without a record.
func vethNames(containerID, ifName string) (host, tmp string) {
	sum := sha256.Sum256([]byte(containerID + "/" + ifName))
	h := hex.EncodeToString(sum[:])
	return "vb" + h[:11], "vp" + h[:11]
}

// Add runs CNI ADD and records it in the opLog.
func (p *Plugin) Add(args *skel.CmdArgs) (*current.Result, error) {
	op := beginOp("ADD", args)
	res, err := p.add(args, op)
	op.finish(res, err)
	return res, err
}

func (p *Plugin) add(args *skel.CmdArgs, op *opRecorder) (*current.Result, error) {
	conf, err := ParseConf(args.StdinData)
	if err != nil {
		return nil, err
	}
	op.useConf(conf)
	if err := validIfname(args.IfName); err != nil {
		return nil, fmt.Errorf("CNI_IFNAME: %w", err)
	}
	store := p.Store(conf.DataDir)
	lock, err := store.LockAttachment(args.ContainerID, args.IfName)
	if err != nil {
		return nil, err
	}
	defer store.releaseAttachment(lock, args.ContainerID, args.IfName)
	op.lockHeld()
	ctx := withHeldLock(context.Background(), lock)
	daemon := p.Daemon(conf.Server)
	defer func() { op.swept(p.sweepOrphans(ctx, store, daemon, args.ContainerID, args.IfName)) }()
	u := undoFor(Attachment{}, conf, args, false)

	if err := p.undoPrevious(ctx, daemon, store, conf, args); err != nil {
		return nil, fmt.Errorf("clean up the previous attachment: %w", err)
	}

	a, routes, ipamRes, err := p.lease(ctx, store, conf, args, u)
	if err != nil {
		return nil, err
	}
	_, tmpIf := vethNames(args.ContainerID, args.IfName)
	// In an outage the wiring's RPCs get its deadline, as a teardown's do.
	wiring := time.Now()
	sctx, cancel := store.outageContext(ctx, wiring)
	var res *current.Result
	if conf.Mode == ModeL2 {
		res, err = p.setupL2(sctx, daemon, store, conf, args, &a, tmpIf)
	} else {
		res, err = p.setup(sctx, daemon, store, conf, args, &a, tmpIf, routes)
	}
	cancel()
	if res != nil && conf.DNS.IsEmpty() {
		res.DNS = ipamRes.DNS
	}
	if err != nil {
		var noVeth vethNotCreatedError
		if errors.As(err, &noVeth) {
			if terr := p.releaseUnusedAttachment(ctx, store, a, u); terr != nil {
				return nil, fmt.Errorf("%w (cleanup: %v)", err, terr)
			}
			return nil, err
		}
		withoutDaemon, terr := p.teardown(ctx, daemon, store, a, u)
		if withoutDaemon {
			op.withoutDaemon()
		}
		if terr != nil {
			return nil, fmt.Errorf("%w (cleanup: %v)", err, terr)
		}
		return nil, err
	}
	store.reachable(wiring)
	return res, nil
}

// lease records the attachment, gets its address from IPAM and records the
// address, and returns the record, the routes the pod sends through the
// host (L3 mode) and IPAM's result. The first record, before IPAM ADD,
// holds the network configuration and CNI_ARGS without an address: a crash
// or a kill between IPAM ADD and the second record leaves what DEL and the
// sweep release the lease with. A runtime that never sends DEL for a
// sandbox without a stored result (containerd) leaves it to the sweep.
func (p *Plugin) lease(ctx context.Context, store *Store, conf *NetConf, args *skel.CmdArgs, u undo) (Attachment, []netip.Prefix, *current.Result, error) {
	hostIf, _ := vethNames(args.ContainerID, args.IfName)
	a := Attachment{
		ContainerID: args.ContainerID,
		IfName:      args.IfName,
		Network:     conf.Name,
		Mode:        conf.Mode,
		VRF:         conf.VRF,
		TableID:     conf.TableID,
		Bridge:      conf.Bridge,
		BdID:        conf.BdID,
		HostVeth:    hostIf,
		Conf:        args.StdinData,
		CNIArgs:     args.Args,
	}
	if err := store.Put(a); err != nil {
		// The record may be there all the same: Put also fails when only
		// the rename did not reach the disk.
		p.dropLease(ctx, store, a, u, false)
		return Attachment{}, nil, nil, fmt.Errorf("record attachment: %w", err)
	}
	ipamRes, err := p.IPAM.Add(ctx, conf.IPAM.Type, args.StdinData)
	if err != nil {
		p.undoFailedIPAM(ctx, store, a, u, err)
		return Attachment{}, nil, nil, fmt.Errorf("ipam %s: %w", conf.IPAM.Type, err)
	}
	var routes []netip.Prefix
	if conf.Mode == ModeL2 {
		a.Address, err = podAddressL2(ipamRes)
	} else {
		a.Address, routes, err = podAddress(ipamRes)
	}
	if err != nil {
		p.dropLease(ctx, store, a, u, true)
		return Attachment{}, nil, nil, err
	}
	// Record the address before touching anything, so a DEL after a failed
	// ADD finds what to undo.
	if err := store.Put(a); err != nil {
		p.dropLease(ctx, store, a, u, true)
		return Attachment{}, nil, nil, fmt.Errorf("record attachment: %w", err)
	}
	return a, routes, ipamRes, nil
}

// undoFailedIPAM undoes lease after IPAM ADD failed with addErr. The plugin
// may have written a lease before it failed, or have succeeded with a result
// that does not decode, so IPAM DEL runs unless the plugin never ran. The
// record stays, for DEL and the sweep, when the lease may still be there: the
// plugin was killed (it may hang again, so IPAM DEL is left to them too), or
// IPAM DEL failed as well. When the plugin itself answered both with an
// error, and does not call the second transient, the record goes: a
// configuration it refuses would fail every later IPAM DEL alike, and each
// retry of the pod would leave one more record.
func (p *Plugin) undoFailedIPAM(ctx context.Context, store *Store, a Attachment, u undo, addErr error) {
	switch {
	case errors.Is(addErr, errIPAMKilled):
		return
	case errors.Is(addErr, errIPAMNotRun):
	default:
		err := p.IPAM.Del(ctx, u.ipamType, u.conf, u.owner)
		if err != nil {
			warnf("release the address of container %s interface %s after the failed IPAM ADD: %v", a.ContainerID, a.IfName, err)
		}
		if err != nil && (!ipamAnswered(addErr) || !ipamAnswered(err) || ipamSaysRetry(err)) {
			return
		}
	}
	p.dropLease(ctx, store, a, u, false)
}

// dropLease undoes lease after a failure: it releases the address if
// IPAM ADD got one (release), then removes the record. A failure is only
// warned about: what is left is a record without a veth, which DEL and the
// sweep undo.
func (p *Plugin) dropLease(ctx context.Context, store *Store, a Attachment, u undo, release bool) {
	if release {
		if err := p.IPAM.Del(ctx, u.ipamType, u.conf, u.owner); err != nil {
			warnf("release the address of container %s interface %s: %v", a.ContainerID, a.IfName, err)
			return
		}
	}
	if err := store.Delete(a.ContainerID, a.IfName); err != nil {
		warnf("remove the record of container %s interface %s: %v", a.ContainerID, a.IfName, err)
	}
}

// undoPrevious starts an ADD without a DEL before it from scratch, releasing
// the old address. A record that does not decode, or that a failed DEL
// derived, is undone as one without a record.
func (p *Plugin) undoPrevious(ctx context.Context, daemon Daemon, store *Store, conf *NetConf, args *skel.CmdArgs) error {
	old, ok, leftover, err := readRecord(store, args, conf)
	if err != nil || (!ok && !leftover) {
		return err
	}
	undoOld := p.teardown
	if !ok {
		undoOld = p.teardownUnrecorded
	}
	_, err = undoOld(ctx, daemon, store, old, undoFor(old, conf, args, false))
	return err
}

// releaseUnusedAttachment releases the IPAM lease and removes the store record
// when CreateVeth failed without leaving a newly created veth, avoiding
// teardown or deletion of an unrelated host interface.
func (p *Plugin) releaseUnusedAttachment(ctx context.Context, store *Store, a Attachment, u undo) error {
	if err := p.IPAM.Del(ctx, u.ipamType, u.conf, u.owner); err != nil {
		return err
	}
	return store.Delete(a.ContainerID, a.IfName)
}

// createVeth creates the pair, records its MACs and, unless the network
// keeps TX checksum offload, turns it off on the pod end before the pod
// interface comes up.
func (p *Plugin) createVeth(store *Store, conf *NetConf, args *skel.CmdArgs, a *Attachment, tmpIf string) (Veth, error) {
	veth, err := p.Net.CreateVeth(args.Netns, args.IfName, a.HostVeth, tmpIf, conf.MTU)
	if err != nil {
		return Veth{}, err
	}
	a.PodMAC, a.HostMAC = veth.PodMAC.String(), veth.HostMAC.String()
	if err := store.Put(*a); err != nil {
		return Veth{}, fmt.Errorf("record attachment: %w", err)
	}
	if !conf.TxChecksumOffload {
		if err := p.Net.DisablePodTxChecksum(args.Netns, args.IfName); err != nil {
			return Veth{}, err
		}
	}
	return veth, nil
}

func (p *Plugin) setup(ctx context.Context, daemon Daemon, store *Store, conf *NetConf, args *skel.CmdArgs, a *Attachment, tmpIf string, routes []netip.Prefix) (*current.Result, error) {
	veth, err := p.createVeth(store, conf, args, a, tmpIf)
	if err != nil {
		return nil, err
	}
	podIP := a.Address.Addr()
	if err := p.Net.ConfigurePod(PodConfig{
		Netns: args.Netns, IfName: args.IfName, Address: podIP, Routes: routes, GwMAC: veth.HostMAC,
	}); err != nil {
		return nil, err
	}

	if err := p.provisionVRF(ctx, daemon, store, conf); err != nil {
		return nil, err
	}
	if err := p.Net.EnslaveHost(a.HostVeth, conf.VRF, conf.TableID); err != nil {
		return nil, err
	}
	removedWithVeth, err := daemon.AddAC(ctx, conf.VRF, a.HostVeth)
	if err != nil {
		return nil, err
	}
	if !removedWithVeth {
		a.DaemonKeepsAC = true
		if err := store.Put(*a); err != nil {
			return nil, fmt.Errorf("record attachment: %w", err)
		}
	}
	if err := daemon.AttachDevice(ctx, a.HostVeth, conf.DeviceMode); err != nil {
		return nil, err
	}
	// Last: the static route is what vinberod advertises, so the pod is
	// announced only once its veth is on the data plane.
	if err := p.Net.AddHostRoute(HostConfig{
		Veth: a.HostVeth, VRF: conf.VRF, TableID: conf.TableID, PodIP: podIP, PodMAC: veth.PodMAC,
	}); err != nil {
		return nil, err
	}

	podIdx := 1
	res := &current.Result{
		CNIVersion: current.ImplementedSpecVersion,
		Interfaces: []*current.Interface{
			{Name: a.HostVeth, Mac: a.HostMAC},
			{Name: args.IfName, Mac: a.PodMAC, Sandbox: args.Netns},
		},
		IPs: []*current.IPConfig{{
			Interface: &podIdx,
			Address:   *prefixToIPNet(netip.PrefixFrom(podIP, 32)),
			Gateway:   net.IP(podGateway.AsSlice()),
		}},
		DNS: conf.DNS,
	}
	for _, r := range routes {
		res.Routes = append(res.Routes, &types.Route{Dst: *prefixToIPNet(r), GW: net.IP(podGateway.AsSlice())})
	}
	return res, nil
}

// provisionVRF makes sure of the VRF and, when the network configuration
// carries one, its BGP binding. Every pod of the VRF shares them, and all
// but the first find them in place: that is checked without a lock, so ADDs
// that find vinberod hung wait for it at once, not one after the other.
// What is missing is checked again and made under the node lock (makeVRF),
// so a second first pod checks the binding the first one made instead of
// binding again (VrfBgpBind replaces an existing binding). vinberod answers
// from its records, so the device is checked before anything is bound to it:
// a binding advertises the routes of whatever table the device has.
func (p *Plugin) provisionVRF(ctx context.Context, daemon Daemon, store *Store, conf *NetConf) error {
	b := conf.binding()
	ifindex, err := daemon.VRFReady(ctx, conf.VRF, conf.TableID)
	if err != nil {
		return err
	}
	if ifindex != 0 {
		if err := p.Net.CheckVRF(conf.VRF, conf.TableID, ifindex); err != nil || b == nil {
			return err
		}
		if bound, err := daemon.BindingReady(ctx, *b); err != nil || bound {
			return err
		}
	}
	return store.withNodeLock(ctx, func() error { return p.makeVRF(ctx, daemon, conf, b) })
}

// makeVRF creates the VRF and binds it (b may be nil), as far as they are
// missing. A VRF made here whose binding vinberod refuses is deleted again:
// it would keep the tableId of a configuration that never worked, and refuse
// the corrected one.
func (p *Plugin) makeVRF(ctx context.Context, daemon Daemon, conf *NetConf, b *Binding) error {
	// VrfCreate adopts a kernel VRF of the name: that one is not ours to
	// delete.
	hadDevice, err := p.Net.HasHostLink(conf.VRF)
	if err != nil {
		return err
	}
	ifindex, created, err := daemon.EnsureVRF(ctx, conf.VRF, conf.TableID)
	if err != nil {
		return err
	}
	if err := p.Net.CheckVRF(conf.VRF, conf.TableID, ifindex); err != nil || b == nil {
		return err
	}
	err = daemon.EnsureBinding(ctx, *b)
	if err != nil && created && !hadDevice && !daemonUnreachable(err) {
		// vinberod just answered: what is left of ctx does not matter.
		if derr := p.deleteUnusedVRF(context.WithoutCancel(ctx), daemon, conf, ifindex); derr != nil {
			warnf("vrf %s, created for a binding vinberod refused, stays: %v", conf.VRF, derr)
		}
	}
	return err
}

// deleteUnusedVRF deletes the VRF made with ifindex if it has no ports. An
// ADD of another pod whose network has no binding may have put its veth
// there meanwhile; vinberod does not know the port before its AC.
func (p *Plugin) deleteUnusedVRF(ctx context.Context, daemon Daemon, conf *NetConf, ifindex uint32) error {
	if err := p.Net.CheckVRF(conf.VRF, conf.TableID, ifindex); err != nil {
		return err
	}
	used, err := p.Net.HasPorts(conf.VRF)
	if err != nil {
		return err
	}
	if used {
		return fmt.Errorf("it has ports")
	}
	return daemon.DeleteVRF(ctx, conf.VRF)
}

// podAddress picks the IPv4 address from the IPAM result and the routes
// the pod sends through the host: the address's subnet plus the routes
// IPAM returned.
func podAddress(r *current.Result) (netip.Prefix, []netip.Prefix, error) {
	var addr netip.Prefix
	for _, ipc := range r.IPs {
		ip, ok := netip.AddrFromSlice(ipc.Address.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() {
			return netip.Prefix{}, nil, fmt.Errorf("ipam returned %s: only IPv4 is supported", ipc.Address.String())
		}
		if addr.IsValid() {
			return netip.Prefix{}, nil, fmt.Errorf("ipam returned more than one IPv4 address")
		}
		ones, _ := ipc.Address.Mask.Size()
		addr = netip.PrefixFrom(ip, ones)
	}
	if !addr.IsValid() {
		return netip.Prefix{}, nil, fmt.Errorf("ipam returned no IPv4 address")
	}
	routes := []netip.Prefix{addr.Masked()}
	for _, rt := range r.Routes {
		dst, ok := netip.AddrFromSlice(rt.Dst.IP)
		if !ok {
			continue
		}
		ones, _ := rt.Dst.Mask.Size()
		pfx := netip.PrefixFrom(dst.Unmap(), ones).Masked()
		if pfx.Addr().Is4() && pfx.Bits() == 0 {
			return netip.Prefix{}, nil, fmt.Errorf("ipam route %s would replace the default route of the primary network; list the prefixes this network reaches", pfx)
		}
		if pfx.Addr().Is4() && pfx != routes[0] {
			routes = append(routes, pfx)
		}
	}
	return addr, routes, nil
}

// Del runs CNI DEL and records it in the opLog. Every step treats
// "already gone" as done, so a DEL without a record, a repeated DEL or one
// after a failed ADD succeeds. A DEL vinberod does not answer for still
// undoes the attachment (teardownWithoutDaemon).
func (p *Plugin) Del(args *skel.CmdArgs) error {
	op := beginOp("DEL", args)
	err := p.del(args, op)
	op.finish(nil, err)
	return err
}

func (p *Plugin) del(args *skel.CmdArgs, op *opRecorder) error {
	conf, err := ParseTeardownConf(args.StdinData)
	if err != nil {
		return err
	}
	op.useConf(conf)
	store := p.Store(conf.DataDir)
	lock, err := store.LockAttachment(args.ContainerID, args.IfName)
	if err != nil {
		return err
	}
	defer store.releaseAttachment(lock, args.ContainerID, args.IfName)
	op.lockHeld()
	ctx := withHeldLock(context.Background(), lock)
	daemon := p.Daemon(conf.Server)
	defer func() { op.swept(p.sweepOrphans(ctx, store, daemon, args.ContainerID, args.IfName)) }()
	a, ok, _, err := readRecord(store, args, conf)
	if err != nil {
		return err
	}
	u := undoFor(a, conf, args, true)
	if err := u.check(); err != nil {
		return err
	}
	undoIt := p.teardown
	if !ok {
		undoIt = p.teardownUnrecorded
	}
	withoutDaemon, err := undoIt(ctx, daemon, store, a, u)
	if withoutDaemon {
		op.withoutDaemon()
	}
	return err
}

// readRecord returns the record of the command's attachment (ok). Without
// one, or when the file says nothing ADD recorded (leftover: it does not
// decode, reported with a warning, or a failed DEL derived it), it returns
// what can be derived without it: ADD never got far, the record was
// lost or a crash left it empty, or this DEL repeats one that finished. The
// veth name is derived, so the data-plane state can still be undone; the
// kernel drops the route with the veth. An AC this plugin added goes with
// the veth, so the veth may go first here too. Undoing the derived
// attachment removes a leftover file with it.
func readRecord(store *Store, args *skel.CmdArgs, conf *NetConf) (a Attachment, ok, leftover bool, err error) {
	a, ok, err = store.Get(args.ContainerID, args.IfName)
	switch {
	case errors.Is(err, errCorruptRecord):
		warnf("%v; undoing container %s interface %s as an attachment without a record", err, args.ContainerID, args.IfName)
		leftover = true
	case err != nil:
		return Attachment{}, false, false, err
	case ok && !a.Derived:
		return a, true, false, nil
	case ok:
		leftover = true
	}
	host, _ := vethNames(args.ContainerID, args.IfName)
	return Attachment{
		ContainerID: args.ContainerID, IfName: args.IfName,
		Mode: conf.Mode, VRF: conf.VRF, TableID: conf.TableID,
		Bridge: conf.Bridge, BdID: conf.BdID, HostVeth: host, Conf: args.StdinData, CNIArgs: args.Args,
	}, false, leftover, nil
}

// undo is how teardown releases an attachment's address, and whether it
// waits for an unreachable vinberod.
type undo struct {
	ipamType string
	// conf is the network configuration IPAM DEL reads.
	conf  []byte
	owner Owner
	// wait: DEL waits for vinberod (teardownWithoutDaemon); ADD and the
	// sweep do not.
	wait bool
	// ask bounds the vinberod calls of the sweep's teardowns together: zero
	// leaves each its own timeout, a negative one asks nothing and takes
	// vinberod as unreachable.
	ask time.Duration
}

// asks reports whether vinberod is asked at all. Without that, its silence
// says nothing about an outage.
func (u undo) asks() bool { return u.ask >= 0 }

// askContext bounds ctx by u.ask.
func (u undo) askContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if u.ask == 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, u.ask)
}

// check refuses an undo that could not release the address, before
// anything is undone: its IPAM DEL needs the IPAM plugin's name.
func (u undo) check() error {
	if u.ipamType == "" {
		return fmt.Errorf("ipam.type is required to release the address")
	}
	return nil
}

// undoFor is the undo of the command's own attachment a. Its IPAM DEL
// releases the address with the network configuration and CNI_ARGS ADD
// recorded: the IPAM plugin, pool and store the lease is in, whatever the
// command's configuration says now. A record without them (an older
// plugin's, or none) uses the command's.
func undoFor(a Attachment, conf *NetConf, args *skel.CmdArgs, wait bool) undo {
	u := undo{
		ipamType: conf.IPAM.Type,
		conf:     args.StdinData,
		owner:    Owner{ContainerID: args.ContainerID, IfName: args.IfName, Netns: args.Netns, Args: args.Args},
		wait:     wait,
	}
	if len(a.Conf) == 0 {
		return u
	}
	u.owner.Args = a.CNIArgs
	if bytes.Equal(a.Conf, args.StdinData) {
		return u
	}
	rec, err := ParseTeardownConf(a.Conf)
	if err != nil || rec.IPAM.Type == "" {
		warnf("container %s interface %s: the recorded network configuration names no IPAM plugin; releasing the address with the command's", args.ContainerID, args.IfName)
		return u
	}
	u.ipamType, u.conf = rec.IPAM.Type, a.Conf
	return u
}

// teardown undoes an attachment in the reverse order of setup and drops the
// record once every step succeeded; on error the record stays for a retry.
// It dispatches on the recorded mode, so DEL of an L2 attachment made by a
// newer plugin, and of an L3 one made by an older plugin with no mode field,
// both undo the right wiring. When vinberod does not answer and the veth may
// go first, an L3 teardown finishes without vinberod (teardownWithoutDaemon)
// and reports so; an L2 one keeps its order (teardownL2). An attachment that
// was never wired and has no veth only has its lease released
// (releaseUnwired).
func (p *Plugin) teardown(ctx context.Context, daemon Daemon, store *Store, a Attachment, u undo) (bool, error) {
	if handled, unreachable, err := p.releaseUnwired(ctx, daemon, store, a, u); handled {
		return unreachable, err
	}
	if a.isL2() {
		return false, p.teardownL2(ctx, daemon, store, a, u)
	}
	var errs []error
	if a.Address.IsValid() {
		errs = append(errs, p.Net.DelHostRoute(HostConfig{
			Veth: a.HostVeth, VRF: a.VRF, TableID: a.TableID, PodIP: a.Address.Addr(),
		}))
	}
	started := time.Now()
	actx, cancelAsk := u.askContext(ctx)
	dctx, cancel := store.outageContext(actx, started)
	detachErr, acErr := releaseDaemon(dctx, daemon, a)
	cancel()
	cancelAsk()
	if ctx.Err() != nil {
		// The sweep's time ran out, not vinberod's: no outage.
		return false, fmt.Errorf("the sweep ran out of time: %w", errors.Join(detachErr, acErr))
	}
	unreachable := daemonUnreachable(detachErr) || daemonUnreachable(acErr)
	if unreachable && a.vethMayGoFirst() {
		return p.teardownWithoutDaemon(ctx, daemon, store, a, u, started, errors.Join(detachErr, acErr), errs)
	}
	if !unreachable {
		store.reachable(started)
	}
	errs = append(errs, detachErr, acErr)
	// While vinberod keeps the AC, the veth stays, so the AC keeps
	// resolving, and the address stays leased with it. The retried DEL
	// finishes both.
	if acErr == nil {
		errs = append(errs, p.releaseVethAndAddress(ctx, a, u))
	}
	if err := errors.Join(errs...); err != nil {
		return false, err
	}
	return false, store.Delete(a.ContainerID, a.IfName)
}

// teardownUnrecorded undoes an attachment readRecord derived without a
// record (teardown; without its veth, releaseUnwired). When that fails, it
// records the derived attachment, so the sweep finishes it once the veth is
// gone even if the runtime never retries the DEL. The record is marked
// Derived: what it says is the command's, so the next command's
// configuration replaces it.
func (p *Plugin) teardownUnrecorded(ctx context.Context, daemon Daemon, store *Store, a Attachment, u undo) (bool, error) {
	unreachable, err := p.teardown(ctx, daemon, store, a, u)
	if err != nil {
		a.Derived = true
		if perr := store.Put(a); perr != nil {
			warnf("record container %s interface %s for the sweep: %v", a.ContainerID, a.IfName, perr)
		}
	}
	return unreachable, err
}

// neverWired reports whether the record has no veth MACs: ADD stopped (or
// failed) before it created the veth, so nothing of the attachment but,
// perhaps, its lease was made on the node, unless the veth is there after
// all (ADD killed between creating it and recording its MACs). Older plugins
// recorded the MACs at the same point. An attachment readRecord derived
// without a record has none either.
func (a Attachment) neverWired() bool { return a.HostMAC == "" && a.PodMAC == "" }

// releaseUnwired undoes an attachment that was never wired (neverWired)
// and whose host veth is not there: the ADD stopped before it created the
// veth or undid it itself, or the pod's network namespace went with it. It
// releases the address, asks vinberod once to forget the veth (forgetVeth),
// and succeeds whatever vinberod answers: nothing would be left to retry
// from. It reports whether it applied (handled) and whether vinberod did
// not answer.
func (p *Plugin) releaseUnwired(ctx context.Context, daemon Daemon, store *Store, a Attachment, u undo) (handled, unreachable bool, err error) {
	if !a.neverWired() {
		return false, false, nil
	}
	if there, err := p.Net.HasHostLink(a.HostVeth); err != nil || there {
		return false, false, nil
	}
	if err := p.IPAM.Del(ctx, u.ipamType, u.conf, u.owner); err != nil {
		return true, false, err
	}
	unreachable = forgetVeth(ctx, daemon, store, a, u)
	return true, unreachable, store.Delete(a.ContainerID, a.IfName)
}

// forgetVeth asks vinberod once, within one RPC timeout (or the outage's
// deadline), to forget a host veth that is gone, in teardownL2's order, and
// stops at the first call vinberod does not answer. vinberod forgets it by
// itself anyway: it removes the AC of a veth that is gone
// (remove_with_interface), drops the attachment and the circuit of a
// deleted link, and a bridge port goes with its veth. A failure is only
// warned about. Like an L3 teardown, an L3 attachment's try records or ends
// the outage (unreachableSince, reachable). It reports whether vinberod did
// not answer.
func forgetVeth(ctx context.Context, daemon Daemon, store *Store, a Attachment, u undo) bool {
	started := time.Now()
	actx, cancelAsk := u.askContext(ctx)
	defer cancelAsk()
	dctx, cancel := store.outageContext(actx, started)
	defer cancel()
	if _, bounded := dctx.Deadline(); !bounded {
		var cancelTry context.CancelFunc
		dctx, cancelTry = context.WithTimeout(dctx, rpcTimeout)
		defer cancelTry()
	}
	steps := []func() error{
		func() error { return daemon.DetachDevice(dctx, a.HostVeth) },
		func() error { return daemon.RemoveAC(dctx, a.VRF, a.HostVeth) },
	}
	if a.isL2() {
		steps = []func() error{
			func() error { return daemon.DeleteL2Circuit(dctx, a.HostVeth) },
			steps[0], steps[1],
			func() error { return daemon.RemoveBridgeMember(dctx, a.VRF, a.HostVeth) },
		}
	}
	var errs []error
	for _, step := range steps {
		err := step()
		errs = append(errs, err)
		if daemonUnreachable(err) {
			break
		}
	}
	err := errors.Join(errs...)
	if err != nil {
		warnf("container %s interface %s was never wired and has no veth %s; its address is released, and vinberod forgets the veth by itself: %v",
			a.ContainerID, a.IfName, a.HostVeth, err)
	}
	if ctx.Err() != nil {
		return false // the sweep's time ran out, not vinberod's: no outage
	}
	unreachable := slices.ContainsFunc(errs, daemonUnreachable)
	switch {
	case a.isL2(), !u.asks():
	case unreachable:
		store.unreachableSince(started, time.Now())
	default:
		store.reachable(started)
	}
	return unreachable
}

// checkNotImplemented recognizes an IPAM plugin without CHECK support:
// whereabouts answers every CHECK with "CNI CHECK method is not implemented".
// The address is still verified on the pod's interface.
func checkNotImplemented(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "not implemented")
}

// Check runs CNI CHECK and records it in the opLog.
func (p *Plugin) Check(args *skel.CmdArgs) error {
	op := beginOp("CHECK", args)
	err := p.check(args, op)
	op.finish(nil, err)
	return err
}

func (p *Plugin) check(args *skel.CmdArgs, op *opRecorder) error {
	conf, err := ParseConf(args.StdinData)
	if err != nil {
		return err
	}
	op.useConf(conf)
	store := p.Store(conf.DataDir)
	lock, err := store.LockAttachment(args.ContainerID, args.IfName)
	if err != nil {
		return err
	}
	defer store.releaseAttachment(lock, args.ContainerID, args.IfName)
	op.lockHeld()
	ctx := withHeldLock(context.Background(), lock)
	a, ok, err := store.Get(args.ContainerID, args.IfName)
	if err != nil {
		return err
	}
	if !ok || a.Derived {
		return fmt.Errorf("no attachment recorded for container %s interface %s", args.ContainerID, args.IfName)
	}
	if a.isL2() {
		return p.checkL2(ctx, p.Daemon(conf.Server), conf, args, a)
	}
	if a.VRF != conf.VRF || a.TableID != conf.TableID {
		return fmt.Errorf("attachment is in vrf %s table %d, the network configuration says vrf %s table %d",
			a.VRF, a.TableID, conf.VRF, conf.TableID)
	}
	if err := p.IPAM.Check(ctx, conf.IPAM.Type, args.StdinData); err != nil && !checkNotImplemented(err) {
		return fmt.Errorf("ipam %s: %w", conf.IPAM.Type, err)
	}
	if err := p.Net.CheckPod(PodConfig{
		Netns: args.Netns, IfName: args.IfName, Address: a.Address.Addr(), TxChecksumOff: !conf.TxChecksumOffload,
	}); err != nil {
		return err
	}
	if err := p.Net.CheckHost(HostConfig{
		Veth: a.HostVeth, VRF: a.VRF, TableID: a.TableID, PodIP: a.Address.Addr(),
	}); err != nil {
		return err
	}
	asked := time.Now()
	attached, err := p.Daemon(conf.Server).DeviceAttached(ctx, a.HostVeth)
	if !daemonUnreachable(err) {
		store.reachable(asked)
	}
	if err != nil {
		return err
	}
	if !attached {
		return fmt.Errorf("host veth %s is not attached to the data plane", a.HostVeth)
	}
	return nil
}
