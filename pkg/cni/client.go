package cni

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
)

// Binding is the BGP binding the plugin creates for a VRF that has none.
type Binding struct {
	VRF         string
	RD          string
	RTs         []RouteTarget
	Locator     string
	MaxPrefixes uint32
	// Redistribute is the redistribution list the binding must carry. L3
	// mode sets ["static"] (the pod /32s are redistributed as VPNv4); L2
	// mode leaves it nil (EVPN RT2 comes from MAC learning, not a route
	// table).
	Redistribute []string
}

// Daemon is the part of the vinberod API the plugin drives. Every call is
// idempotent, so a retried ADD or DEL converges.
type Daemon interface {
	// VRFReady returns the ifindex vinberod has for the VRF's device on the
	// table, so EnsureVRF would change nothing, or 0 without one. Another table is an error, and so is
	// another VRF on the table: both VRFs' pods would share its routes.
	VRFReady(ctx context.Context, name string, tableID uint32) (ifindex uint32, err error)
	// EnsureVRF creates the kernel VRF unless vinberod already has it
	// (VRFReady). It returns the ifindex vinberod has for the device, and
	// whether vinberod had no VRF of the name before (created).
	EnsureVRF(ctx context.Context, name string, tableID uint32) (ifindex uint32, created bool, err error)
	// DeleteVRF deletes a VRF nothing references.
	DeleteVRF(ctx context.Context, name string) error
	// BindingReady reports whether the VRF is bound already, so
	// EnsureBinding would change nothing. An existing binding is kept; it
	// must agree with b (checkBinding).
	BindingReady(ctx context.Context, b Binding) (bool, error)
	// EnsureBinding binds the VRF when it has no binding yet (BindingReady).
	EnsureBinding(ctx context.Context, b Binding) error
	// AddAC adds the veth as an AC of the VRF that vinberod removes once
	// the veth is gone, and reports whether vinberod said it will (a
	// vinberod without remove_with_interface keeps the AC).
	AddAC(ctx context.Context, vrf, ifname string) (removedWithVeth bool, err error)
	RemoveAC(ctx context.Context, vrf, ifname string) error
	AttachDevice(ctx context.Context, ifname, mode string) error
	// DetachDevice succeeds when the device is not attached.
	DetachDevice(ctx context.Context, ifname string) error
	DeviceAttached(ctx context.Context, ifname string) (bool, error)

	// --- L2 mode ---
	// EnsureBridgeDomain verifies that the VRF carries the pre-declared
	// bridge facet with the given bd_id. The plugin never creates or
	// destroys a bridge domain, so a missing or mismatched facet is an
	// error the operator fixes in the node's vinberod config. It returns
	// the ifindex vinberod has for the bridge (0 when it reports none).
	EnsureBridgeDomain(ctx context.Context, vrf, bridge string, bdID uint32) (ifindex uint32, err error)
	AddBridgeMember(ctx context.Context, vrf, ifname string) error
	// RemoveBridgeMember succeeds when the port is not a member.
	RemoveBridgeMember(ctx context.Context, vrf, ifname string) error
	// CreateL2Circuit registers the port as a BD circuit (headend_l2 with
	// bd_id; source and segments come from the peer, so they are omitted).
	CreateL2Circuit(ctx context.Context, ifname string, bdID uint32) error
	// DeleteL2Circuit succeeds when the circuit is already gone.
	DeleteL2Circuit(ctx context.Context, ifname string) error
	// L2CircuitPresent reports whether the port has a BD circuit for bd_id.
	L2CircuitPresent(ctx context.Context, ifname string, bdID uint32) (bool, error)
}

// rpcDaemon talks to vinberod over Connect RPC, like vbctl. Each RPC gets its
// own timeout, so a hung one fails alone instead of using up the time of
// the calls after it, and a hung daemon fails the CNI command instead of
// blocking the runtime.
type rpcDaemon struct {
	vrf     vinberov1connect.VrfServiceClient
	vrfBgp  vinberov1connect.VrfBgpServiceClient
	device  vinberov1connect.DeviceServiceClient
	hl2     vinberov1connect.HeadendL2ServiceClient
	timeout time.Duration
}

func (d *rpcDaemon) bound(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, d.timeout)
}

// NewDaemon returns a Daemon for the vinberod at serverURL.
func NewDaemon(serverURL string) Daemon {
	c := http.DefaultClient
	return &rpcDaemon{
		vrf:     vinberov1connect.NewVrfServiceClient(c, serverURL),
		vrfBgp:  vinberov1connect.NewVrfBgpServiceClient(c, serverURL),
		device:  vinberov1connect.NewDeviceServiceClient(c, serverURL),
		hl2:     vinberov1connect.NewHeadendL2ServiceClient(c, serverURL),
		timeout: rpcTimeout,
	}
}

// daemonUnreachable reports an error that says vinberod did not answer: no
// connection (it is stopped or restarting) or no reply in time. Any other
// error is vinberod's answer. Of joined errors, one is enough.
func daemonUnreachable(err error) bool {
	if err == nil {
		return false
	}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		return slices.ContainsFunc(joined.Unwrap(), daemonUnreachable)
	}
	switch connect.CodeOf(err) {
	case connect.CodeUnavailable, connect.CodeDeadlineExceeded:
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}

func opErrors(errs []*v1.OperationError) error {
	if len(errs) == 0 {
		return nil
	}
	reasons := make([]string, 0, len(errs))
	for _, e := range errs {
		reasons = append(reasons, e.GetReason())
	}
	return fmt.Errorf("%s", strings.Join(reasons, "; "))
}

func (d *rpcDaemon) VRFReady(ctx context.Context, name string, tableID uint32) (uint32, error) {
	ifindex, _, err := d.findVRF(ctx, name, tableID)
	return ifindex, err
}

// findVRF returns the ifindex vinberod has for the VRF's device on the table
// (0: none), and whether it has the VRF at all (known: a bridge domain or ACs
// without a device).
func (d *rpcDaemon) findVRF(ctx context.Context, name string, tableID uint32) (ifindex uint32, known bool, err error) {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	show, err := d.vrf.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{SkipMemberCheck: true}))
	if err != nil {
		return 0, false, fmt.Errorf("VrfShow: %w", err)
	}
	for _, v := range show.Msg.GetVrfs() {
		hasDevice := v.GetIfindex() != 0
		switch {
		case v.GetName() != name:
			if hasDevice && v.GetTableId() == tableID {
				return 0, false, fmt.Errorf("table %d is already the table of vrf %s; give vrf %s a tableId of its own", tableID, v.GetName(), name)
			}
		case !hasDevice:
			known = true
		case v.GetTableId() != tableID:
			return 0, true, fmt.Errorf("vrf %s exists with table %d, the network configuration says %d", name, v.GetTableId(), tableID)
		default:
			ifindex, known = v.GetIfindex(), true
		}
	}
	return ifindex, known, nil
}

func (d *rpcDaemon) EnsureVRF(ctx context.Context, name string, tableID uint32) (uint32, bool, error) {
	// VrfCreate on an existing VRF replaces its device facet with the
	// request's and writes the state file, so it only runs when needed.
	ifindex, known, err := d.findVRF(ctx, name, tableID)
	if err != nil || ifindex != 0 {
		return ifindex, false, err
	}
	ctx, cancel := d.bound(ctx)
	defer cancel()
	resp, err := d.vrf.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: name, TableId: tableID}},
	}))
	if err != nil {
		return 0, false, fmt.Errorf("VrfCreate %s: %w", name, err)
	}
	if err := opErrors(resp.Msg.GetErrors()); err != nil {
		return 0, false, fmt.Errorf("VrfCreate %s (table %d): %w", name, tableID, err)
	}
	for _, v := range resp.Msg.GetCreated() {
		ifindex = v.GetIfindex()
	}
	return ifindex, !known, nil
}

func (d *rpcDaemon) DeleteVRF(ctx context.Context, name string) error {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	resp, err := d.vrf.VrfDelete(ctx, connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{name}}))
	if err != nil {
		return fmt.Errorf("VrfDelete %s: %w", name, err)
	}
	if err := opErrors(resp.Msg.GetErrors()); err != nil {
		return fmt.Errorf("VrfDelete %s: %w", name, err)
	}
	return nil
}

func (d *rpcDaemon) BindingReady(ctx context.Context, b Binding) (bool, error) {
	// Checked here too, because a binding that exists is only compared: one an
	// earlier version saved may hold the same value that cannot be advertised.
	if _, err := vpnid.Parse(b.RD); err != nil {
		return false, fmt.Errorf("rd %w", err)
	}
	for _, rt := range b.RTs {
		if _, err := vpnid.Parse(rt.RT); err != nil {
			return false, fmt.Errorf("route target %w", err)
		}
	}
	ctx, cancel := d.bound(ctx)
	defer cancel()
	list, err := d.vrfBgp.VrfBgpList(ctx, connect.NewRequest(&v1.VrfBgpListRequest{}))
	if err != nil {
		return false, fmt.Errorf("VrfBgpList: %w", err)
	}
	for _, cur := range list.Msg.GetBindings() {
		if cur.GetVrfName() == b.VRF {
			if err := checkBinding(cur, b); err != nil {
				return false, otherBindingError{err}
			}
			return true, nil
		}
	}
	return false, nil
}

// otherBindingError is BindingReady's refusal of the binding the VRF has:
// the VRF is bound, only not as the network configuration says.
type otherBindingError struct{ error }

func (e otherBindingError) Unwrap() error { return e.error }

// hasBinding reports whether err says the VRF has a binding (another one).
func hasBinding(err error) bool {
	var other otherBindingError
	return errors.As(err, &other)
}

func (d *rpcDaemon) EnsureBinding(ctx context.Context, b Binding) error {
	if ready, err := d.BindingReady(ctx, b); err != nil || ready {
		return err
	}
	families := make(map[string]*v1.VrfBgpFamily)
	for _, rt := range b.RTs {
		f := families[rt.Family]
		if f == nil {
			f = &v1.VrfBgpFamily{}
			families[rt.Family] = f
		}
		f.RouteTargets = append(f.RouteTargets, &v1.VrfBgpRouteTarget{Rt: rt.RT, Direction: rt.Direction})
	}
	bindCtx, cancelBind := d.bound(ctx)
	defer cancelBind()
	resp, err := d.vrfBgp.VrfBgpBind(bindCtx, connect.NewRequest(&v1.VrfBgpBindRequest{
		Bindings: []*v1.VrfBgpBinding{{
			VrfName:        b.VRF,
			Rd:             b.RD,
			DefaultLocator: b.Locator,
			Redistribute:   b.Redistribute,
			MaxPrefixes:    b.MaxPrefixes,
			Families:       families,
		}},
	}))
	if err != nil {
		return fmt.Errorf("VrfBgpBind %s: %w", b.VRF, err)
	}
	if err := opErrors(resp.Msg.GetErrors()); err != nil {
		return fmt.Errorf("VrfBgpBind %s: %w", b.VRF, err)
	}
	return nil
}

// checkBinding refuses an existing binding the pod routes would not be
// advertised through as configured: another RD, locator, route targets or
// prefix limit, or no redistribution of static routes. The plugin never rewrites a binding: it
// may come from the vinberod config or another network.
func checkBinding(cur *v1.VrfBgpBinding, want Binding) error {
	// vinberod reports the canonical form, whatever spelling the binding was
	// made with.
	if vpnid.Canonical(cur.GetRd()) != vpnid.Canonical(want.RD) {
		return fmt.Errorf("vrf %s is already bound with rd %q, the network configuration says %q", want.VRF, cur.GetRd(), want.RD)
	}
	if cur.GetDefaultLocator() != want.Locator {
		return fmt.Errorf("vrf %s is already bound with locator %q, the network configuration says %q", want.VRF, cur.GetDefaultLocator(), want.Locator)
	}
	for _, r := range want.Redistribute {
		if !slices.Contains(cur.GetRedistribute(), r) {
			return fmt.Errorf("vrf %s is bound without redistribute %s, so pod routes would not be advertised", want.VRF, r)
		}
	}
	if want.MaxPrefixes != 0 && cur.GetMaxPrefixes() != want.MaxPrefixes {
		return fmt.Errorf("vrf %s is already bound with maxPrefixes %d, the network configuration says %d", want.VRF, cur.GetMaxPrefixes(), want.MaxPrefixes)
	}
	return checkRouteTargets(cur, want)
}

const (
	rtImport = 1 << iota
	rtExport
)

// rtDirection maps a direction to its bits; empty means both.
func rtDirection(direction string) int {
	switch direction {
	case "import":
		return rtImport
	case "export":
		return rtExport
	default:
		return rtImport | rtExport
	}
}

// checkRouteTargets compares the route targets of every family the network
// configuration names. Families it does not name are left to the binding.
func checkRouteTargets(cur *v1.VrfBgpBinding, want Binding) error {
	wanted := make(map[string]map[string]int)
	for _, rt := range want.RTs {
		if wanted[rt.Family] == nil {
			wanted[rt.Family] = make(map[string]int)
		}
		wanted[rt.Family][vpnid.CanonicalRouteTarget(rt.RT)] |= rtDirection(rt.Direction)
	}
	for family, rts := range wanted {
		have := make(map[string]int)
		for _, rt := range cur.GetFamilies()[family].GetRouteTargets() {
			have[vpnid.CanonicalRouteTarget(rt.GetRt())] |= rtDirection(rt.GetDirection())
		}
		if !maps.Equal(have, rts) {
			return fmt.Errorf("vrf %s is already bound with other %s route targets than the network configuration says", want.VRF, family)
		}
	}
	return nil
}

func (d *rpcDaemon) AddAC(ctx context.Context, vrf, ifname string) (bool, error) {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	resp, err := d.vrf.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
		Name: vrf, Ac: &v1.VrfAc{InterfaceName: ifname, RemoveWithInterface: true},
	}))
	if err != nil {
		return false, fmt.Errorf("VrfAcAdd %s/%s: %w", vrf, ifname, err)
	}
	return slices.ContainsFunc(resp.Msg.GetVrf().GetAcs(), func(ac *v1.VrfAc) bool {
		return ac.GetInterfaceName() == ifname && ac.GetVlan() == 0 && ac.GetRemoveWithInterface()
	}), nil
}

func (d *rpcDaemon) RemoveAC(ctx context.Context, vrf, ifname string) error {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	_, err := d.vrf.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: vrf, Ac: &v1.VrfAc{InterfaceName: ifname},
	}))
	if err != nil {
		return fmt.Errorf("VrfAcRemove %s/%s: %w", vrf, ifname, err)
	}
	return nil
}

func (d *rpcDaemon) AttachDevice(ctx context.Context, ifname, mode string) error {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	_, err := d.device.DeviceAttach(ctx, connect.NewRequest(&v1.DeviceAttachRequest{Name: ifname, Mode: mode}))
	if err != nil {
		return fmt.Errorf("DeviceAttach %s: %w", ifname, err)
	}
	return nil
}

func (d *rpcDaemon) DetachDevice(ctx context.Context, ifname string) error {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	_, err := d.device.DeviceDetach(ctx, connect.NewRequest(&v1.DeviceDetachRequest{Name: ifname}))
	if err != nil && connect.CodeOf(err) != connect.CodeNotFound {
		return fmt.Errorf("DeviceDetach %s: %w", ifname, err)
	}
	return nil
}

func (d *rpcDaemon) DeviceAttached(ctx context.Context, ifname string) (bool, error) {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	resp, err := d.device.DeviceList(ctx, connect.NewRequest(&v1.DeviceListRequest{}))
	if err != nil {
		return false, fmt.Errorf("DeviceList: %w", err)
	}
	return slices.ContainsFunc(resp.Msg.GetDevices(), func(dev *v1.Device) bool {
		return dev.GetName() == ifname
	}), nil
}

// EnsureBridgeDomain verifies the pre-declared bridge facet is on the VRF
// with the configured bd_id. The plugin does not create bridge domains, so a
// missing or mismatched facet is a node-configuration error, and so is an
// IRB on the VRF: hardening the bridge would take the gateway's addresses
// and its ARP and ND off the node. The ifindex it returns is the bridge
// vinberod watches and redirects to.
func (d *rpcDaemon) EnsureBridgeDomain(ctx context.Context, vrf, bridge string, bdID uint32) (uint32, error) {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	show, err := d.vrf.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{SkipMemberCheck: true}))
	if err != nil {
		return 0, fmt.Errorf("VrfShow: %w", err)
	}
	for _, v := range show.Msg.GetVrfs() {
		if v.GetName() != vrf {
			continue
		}
		br := v.GetBridge()
		if br == nil {
			return 0, fmt.Errorf("vrf %s has no bridge domain; declare it in the vinberod config (vrfs.entries[].bridge)", vrf)
		}
		if br.GetName() != bridge {
			return 0, fmt.Errorf("vrf %s has bridge %q, the network configuration says %q", vrf, br.GetName(), bridge)
		}
		if br.GetBdId() != bdID {
			return 0, fmt.Errorf("vrf %s bridge %s has bd_id %d, the network configuration says %d", vrf, bridge, br.GetBdId(), bdID)
		}
		if v.GetIrb() != nil {
			return 0, fmt.Errorf("vrf %s bridge %s carries an EVPN IRB gateway: an L2 network closes the bridge's path to the node's stack, which the gateway needs; "+
				"use another bridge domain for the network, or detach the IRB (vinbero vrf irb-detach --vrf %s)", vrf, bridge, vrf)
		}
		return br.GetIfindex(), nil
	}
	return 0, fmt.Errorf("vrf %s does not exist; declare it and its bridge domain in the vinberod config", vrf)
}

func (d *rpcDaemon) AddBridgeMember(ctx context.Context, vrf, ifname string) error {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	_, err := d.vrf.VrfBridgeMemberAdd(ctx, connect.NewRequest(&v1.VrfBridgeMemberAddRequest{
		VrfName: vrf, InterfaceName: ifname,
	}))
	if err != nil {
		return fmt.Errorf("VrfBridgeMemberAdd %s/%s: %w", vrf, ifname, err)
	}
	return nil
}

func (d *rpcDaemon) RemoveBridgeMember(ctx context.Context, vrf, ifname string) error {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	_, err := d.vrf.VrfBridgeMemberRemove(ctx, connect.NewRequest(&v1.VrfBridgeMemberRemoveRequest{
		VrfName: vrf, InterfaceName: ifname,
	}))
	// A port that is gone, or not a member, succeeds (see the RPC contract).
	if err != nil && connect.CodeOf(err) != connect.CodeNotFound {
		return fmt.Errorf("VrfBridgeMemberRemove %s/%s: %w", vrf, ifname, err)
	}
	return nil
}

func (d *rpcDaemon) CreateL2Circuit(ctx context.Context, ifname string, bdID uint32) error {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	resp, err := d.hl2.HeadendL2Create(ctx, connect.NewRequest(&v1.HeadendL2CreateRequest{
		HeadendL2S: []*v1.HeadendL2{{InterfaceName: ifname, VlanId: 0, BdId: bdID}},
	}))
	if err != nil {
		return fmt.Errorf("HeadendL2Create %s bd %d: %w", ifname, bdID, err)
	}
	if err := opErrors(resp.Msg.GetErrors()); err != nil {
		return fmt.Errorf("HeadendL2Create %s bd %d: %w", ifname, bdID, err)
	}
	return nil
}

func (d *rpcDaemon) DeleteL2Circuit(ctx context.Context, ifname string) error {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	resp, err := d.hl2.HeadendL2Delete(ctx, connect.NewRequest(&v1.HeadendL2DeleteRequest{
		Targets: []*v1.HeadendL2DeleteTarget{{InterfaceName: ifname, VlanId: 0}},
	}))
	if err != nil {
		return fmt.Errorf("HeadendL2Delete %s: %w", ifname, err)
	}
	// A circuit the link watcher already swept, or one on a vanished
	// interface, comes back as ReasonNotFound: that is the teardown's goal.
	for _, e := range resp.Msg.GetErrors() {
		if !strings.Contains(e.GetReason(), v1.ReasonNotFound) {
			return fmt.Errorf("HeadendL2Delete %s: %s", ifname, e.GetReason())
		}
	}
	return nil
}

func (d *rpcDaemon) L2CircuitPresent(ctx context.Context, ifname string, bdID uint32) (bool, error) {
	ctx, cancel := d.bound(ctx)
	defer cancel()
	resp, err := d.hl2.HeadendL2List(ctx, connect.NewRequest(&v1.HeadendL2ListRequest{}))
	if err != nil {
		return false, fmt.Errorf("HeadendL2List: %w", err)
	}
	return slices.ContainsFunc(resp.Msg.GetHeadendL2S(), func(h *v1.HeadendL2) bool {
		return h.GetInterfaceName() == ifname && h.GetVlanId() == 0 && h.GetBdId() == bdID
	}), nil
}
