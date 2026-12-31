package server

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/config"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/netresource"
	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/protobuf/proto"
)

// fakeProgrammer captures the last ingress_vrf_map / policy write so a
// VrfServer handler can be asserted without a live BPF map.
type fakeProgrammer struct {
	mapping     map[bpf.IngressACKey]uint32
	enabled     bool
	defaultDeny bool
	denyAction  uint8
	irbGateways map[bpf.BdIrbGwKey]bpf.BdIrbGwVal
	irbEnabled  bool
	irbErr      error
	calls       int
	onIngress   func() // runs during SetIngressVrf
}

func (f *fakeProgrammer) SetIngressVrf(mapping map[bpf.IngressACKey]uint32) error {
	f.mapping = mapping
	if f.onIngress != nil {
		f.onIngress()
	}
	return nil
}

func (f *fakeProgrammer) SetIngressPolicy(enabled, defaultDeny bool, denyAction uint8) error {
	f.enabled, f.defaultDeny, f.denyAction = enabled, defaultDeny, denyAction
	f.calls++
	return nil
}

func (f *fakeProgrammer) SetIrbGateways(gateways map[bpf.BdIrbGwKey]bpf.BdIrbGwVal) error {
	if f.irbErr != nil {
		return f.irbErr
	}
	f.irbGateways = gateways
	return nil
}

func (f *fakeProgrammer) SetIrbPolicy(enabled bool) error {
	f.irbEnabled = enabled
	return nil
}

// fakeResolver maps interface names to fixed ifindexes so Reconcile does not
// depend on the test host having those interfaces.
func fakeResolver(name string) (uint32, error) {
	switch name {
	case "eth0":
		return 10, nil
	case "eth1":
		return 11, nil
	}
	return 0, fmt.Errorf("%w: %q", vrf.ErrInterfaceGone, name)
}

// fakeVrfDeviceOps records device create/delete calls; create hands out
// sequential ifindexes starting at 100.
type fakeVrfDeviceOps struct {
	createErr  error
	deleteErr  error
	created    []string
	deleted    []string
	next       uint32
	deleteHook func() // when set, runs inside DeleteVrf
	// noUnreachable is the noUnreachableDefault of the last create, by name.
	noUnreachable map[string]bool
}

func (f *fakeVrfDeviceOps) CreateVrf(name string, tableID uint32, members []string, l3mdev *bool, noUnreachable bool) (uint32, error) {
	if f.createErr != nil {
		return 0, f.createErr
	}
	f.created = append(f.created, name)
	if f.noUnreachable == nil {
		f.noUnreachable = map[string]bool{}
	}
	f.noUnreachable[name] = noUnreachable
	f.next++
	return 99 + f.next, nil
}

// RecordedMembers reports no record, so the facets list the requested members.
func (f *fakeVrfDeviceOps) RecordedMembers() (vrfs, bridges map[string][]string) { return nil, nil }

func (f *fakeVrfDeviceOps) DeleteVrf(name string) error {
	if f.deleteHook != nil {
		f.deleteHook()
	}
	if f.deleteErr != nil {
		return f.deleteErr
	}
	f.deleted = append(f.deleted, name)
	return nil
}

// fakeSidTable serves findVrfReference / findBridgeReference: SID prefix ->
// the ifindex its aux references. l2 switches the entries to End.DT2 with an
// L2 aux (bridge references); default is End.DT4 with an l3vrf aux. auxErr
// makes every GetSidAux fail (the fail-closed path).
type fakeSidTable struct {
	refs         map[string]uint32 // prefix -> ifindex
	l2           bool
	action       uint8 // 0 = End.DT4 (or End.DT2 with l2)
	auxErr       error
	grantRefs    map[uint32]uint32             // aux index -> granted ifindex
	grantRefHook func()                        // when set, runs inside EndtVRFGrantReferences
	headends     map[uint32]bpf.HeadendVRFRefs // vrf_id -> what it holds
	headendHook  func()                        // when set, runs inside HeadendVRFInUse
	purged       []uint32                      // vrf_ids PurgeHeadendVRFs removed
}

func (f *fakeSidTable) HeadendVRFInUse(vrfID uint32) (bool, error) {
	if f.headendHook != nil {
		f.headendHook()
	}
	refs := f.headends[vrfID]
	return len(refs.Entries)+len(refs.OwnerOnly) > 0, nil
}

func (f *fakeSidTable) HeadendVRFRefs(vrfID uint32) (bpf.HeadendVRFRefs, error) {
	return f.headends[vrfID], nil
}

func (f *fakeSidTable) PurgeHeadendVRFs(keep func(uint32) bool) (map[uint32]int, error) {
	out := map[uint32]int{}
	for id, refs := range f.headends {
		if id == 0 || keep(id) {
			continue
		}
		for _, n := range refs.Entries {
			out[id] += n
		}
		for _, n := range refs.OwnerOnly {
			out[id] += n
		}
		f.purged = append(f.purged, id)
		delete(f.headends, id)
	}
	return out, nil
}

func (f *fakeSidTable) ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error) {
	action := f.action
	if action == 0 {
		action = uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4)
		if f.l2 {
			action = uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2)
		}
	}
	out := make(map[string]*bpf.SidFunctionEntry, len(f.refs))
	i := uint16(1)
	for prefix := range f.refs {
		out[prefix] = &bpf.SidFunctionEntry{
			Action:   action,
			AuxIndex: i,
		}
		i++
	}
	return out, nil
}

func (f *fakeSidTable) GetSidAux(index uint32) (*bpf.SidAuxEntry, error) {
	if f.auxErr != nil {
		return nil, f.auxErr
	}
	// Re-derive the same iteration pairing ListSidFunctions used. Map order is
	// unstable across calls in theory but stable enough within one process for
	// a single-entry table; tests use at most one referencing SID.
	i := uint32(1)
	for _, ifindex := range f.refs {
		if i == index {
			if f.l2 {
				return bpf.NewSidAuxL2(1, ifindex), nil
			}
			return bpf.NewSidAuxL3Vrf(ifindex), nil
		}
		i++
	}
	return nil, fmt.Errorf("no aux %d", index)
}

func (f *fakeSidTable) EndtVRFGrantReferences(ifindex uint32) (uint32, bool, error) {
	if f.grantRefHook != nil {
		f.grantRefHook()
	}
	for aux, granted := range f.grantRefs {
		if granted == ifindex {
			return aux, true, nil
		}
	}
	return 0, false, nil
}

// fakeBindings reports a binding for the names it holds. Full bindings (with
// families) take precedence; the names set yields a bare binding.
type fakeBindings struct {
	names    map[string]bool
	bindings map[string]vrfbgp.Binding
}

func (f *fakeBindings) Get(name string) (vrfbgp.Binding, bool) {
	if b, ok := f.bindings[name]; ok {
		return b, true
	}
	if f.names[name] {
		return vrfbgp.Binding{VRFName: name}, true
	}
	return vrfbgp.Binding{}, false
}

// fakeServerBridgeOps records bridge create/delete calls into the shared
// event log so ordering against the FDB registrar is assertable.
type fakeServerBridgeOps struct {
	ifindexes         map[string]uint32
	deleteErr         error
	deleteDropsRecord bool  // DeleteBridge removes the in-memory record before returning deleteErr
	persistErr        error // CreateBridge makes and records the bridge, then fails to save
	// vrfMembers is the VRF devices' record; DeleteBridge drops the bridge
	// from it, as the resource manager does.
	vrfMembers map[string][]string
	memberErr  error
	events     *[]string
	members    map[string][]string // the record, by bridge
	// runtime and runtimeErr answer EnslavedRuntimeMembers.
	runtime    map[string][]string
	runtimeErr error
}

func (f *fakeServerBridgeOps) EnslavedRuntimeMembers(bridge string) ([]string, error) {
	return f.runtime[bridge], f.runtimeErr
}

func (f *fakeServerBridgeOps) record(bridge string, members ...string) {
	if f.members == nil {
		f.members = map[string][]string{}
	}
	for _, mb := range members {
		if !slices.Contains(f.members[bridge], mb) {
			f.members[bridge] = append(f.members[bridge], mb)
		}
	}
}

func (f *fakeServerBridgeOps) CreateBridge(name string, bdID uint16, members []string, ownerVRF string) (uint32, error) {
	*f.events = append(*f.events, "create:"+name)
	f.record(name, members...)
	return f.ifindexes[name], f.persistErr
}

func (f *fakeServerBridgeOps) RecordedMembers() (vrfs, bridges map[string][]string) {
	bridges = map[string][]string{}
	for name, members := range f.members {
		bridges[name] = slices.Clone(members)
	}
	if f.vrfMembers != nil {
		vrfs = map[string][]string{}
		for name, members := range f.vrfMembers {
			vrfs[name] = slices.Clone(members)
		}
	}
	return vrfs, bridges
}

func (f *fakeServerBridgeOps) DeleteBridge(name string) error {
	if f.deleteErr != nil {
		if f.deleteDropsRecord {
			delete(f.members, name)
		}
		return f.deleteErr
	}
	*f.events = append(*f.events, "delete:"+name)
	delete(f.members, name)
	for vrfName, members := range f.vrfMembers {
		f.vrfMembers[vrfName] = slices.DeleteFunc(members, func(n string) bool { return n == name })
	}
	return nil
}

func (f *fakeServerBridgeOps) AddBridgeMember(bridge, member string) error {
	if f.memberErr != nil {
		return f.memberErr
	}
	*f.events = append(*f.events, "member-add:"+bridge+":"+member)
	f.record(bridge, member)
	return nil
}

func (f *fakeServerBridgeOps) RemoveBridgeMember(bridge, member string) error {
	*f.events = append(*f.events, "member-remove:"+bridge+":"+member)
	if members, ok := f.members[bridge]; ok {
		f.members[bridge] = slices.DeleteFunc(members, func(n string) bool { return n == member })
	}
	return nil
}

// fakeFdbRegistrar records register/unregister/forget into the shared event
// log. forgetErr fails ForgetBridgeDomain; forgotPorts is the port filter
// the last ForgetBridgeDomain got.
type fakeFdbRegistrar struct {
	events      *[]string
	byBd        map[uint16]int // bd -> last registered ifindex
	forgetErr   error
	forgotPorts func(oif uint32) bool
}

func (f *fakeFdbRegistrar) RegisterBridge(ifindex int, bdID uint16) {
	*f.events = append(*f.events, fmt.Sprintf("register:%d:%d", ifindex, bdID))
	if f.byBd == nil {
		f.byBd = map[uint16]int{}
	}
	f.byBd[bdID] = ifindex
}

func (f *fakeFdbRegistrar) UnregisterBridge(ifindex int) {
	*f.events = append(*f.events, fmt.Sprintf("unregister:%d", ifindex))
}

func (f *fakeFdbRegistrar) ForgetBridgeDomain(bdID uint16, onPort func(oif uint32) bool) error {
	*f.events = append(*f.events, fmt.Sprintf("forget:%d", bdID))
	f.forgotPorts = onPort
	return f.forgetErr
}

// noHostIfindex is the start of the indexes these tests give to fake
// interfaces that vanish: the server asks the kernel whether an interface with
// the index is still there under another name, and no host has one this high.
const noHostIfindex = 1 << 30

func newTestVrfServer() (*VrfServer, *fakeProgrammer) {
	s, prog, _ := newTestVrfServerFull()
	return s, prog
}

func newTestVrfServerFull() (*VrfServer, *fakeProgrammer, *fakeVrfDeviceOps) {
	prog := &fakeProgrammer{}
	dev := &fakeVrfDeviceOps{}
	events := []string{}
	s := NewVrfServer(vrf.NewManager(), prog, dev, &fakeSidTable{}, &fakeBindings{},
		&fakeServerBridgeOps{ifindexes: map[string]uint32{}, events: &events},
		&fakeFdbRegistrar{events: &events}, nil, nil, nil, nil)
	s.resolve = fakeResolver
	return s, prog, dev
}

// newTestVrfServerBridge wires the bridge-facet fakes with a shared ordered
// event log and returns the handles the attach/detach tests assert on. The
// coordinator's facet resolver reads the server's own vrf.Manager, so a facet
// committed by VrfBridgeAttach is visible to Enable, like the real wiring.
func newTestVrfServerBridge(hook EvpnBridgeHook) (*VrfServer, *fakeServerBridgeOps, *fakeFdbRegistrar, *fakeBindings, *[]string) {
	events := []string{}
	bridges := &fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 42}, events: &events}
	fdb := &fakeFdbRegistrar{events: &events}
	bindings := &fakeBindings{bindings: map[string]vrfbgp.Binding{}}
	mgr := vrf.NewManager()
	var evpn *EvpnCoordinator
	if hook != nil {
		evpn = NewEvpnCoordinator(hook, testFacetResolver(mgr), func(...int) error { return nil }, zap.NewNop())
	}
	s := NewVrfServer(mgr, &fakeProgrammer{}, &fakeVrfDeviceOps{}, &fakeSidTable{}, bindings, bridges, fdb, evpn, nil, nil, nil)
	s.resolve = fakeResolver
	return s, bridges, fdb, bindings, &events
}

// VrfAcAdd creates the VRF (allocating a non-zero id), and the reconcile
// programs ingress_vrf_map with {ifindex, vlan} -> vrf_id and enables the
// front door.
func TestVrfServer_AcAddProgramsMap(t *testing.T) {
	s, prog := newTestVrfServer()

	resp, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant-a",
		Ac:   &v1.VrfAc{InterfaceName: "eth0", Vlan: 100},
	}))
	if err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	id := resp.Msg.GetVrf().GetVrfId()
	if id == vrf.GlobalVRFID {
		t.Fatalf("VRF tenant-a got the global id %d, want a tenant id", id)
	}
	if !prog.enabled {
		t.Errorf("front door not enabled after an AC add")
	}
	want := map[bpf.IngressACKey]uint32{{Ifindex: 10, VlanId: 100}: id}
	if len(prog.mapping) != 1 || prog.mapping[bpf.IngressACKey{Ifindex: 10, VlanId: 100}] != id {
		t.Errorf("ingress_vrf_map = %v, want %v", prog.mapping, want)
	}
}

// A second AC on the same VRF shares its id; an AC on a new VRF gets a
// distinct id, and both appear in the programmed map.
func TestVrfServer_MultipleVRFs(t *testing.T) {
	s, prog := newTestVrfServer()
	add := func(name, iface string, vlan uint32) uint32 {
		t.Helper()
		resp, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
			Name: name, Ac: &v1.VrfAc{InterfaceName: iface, Vlan: vlan},
		}))
		if err != nil {
			t.Fatalf("VrfAcAdd(%s): %v", name, err)
		}
		return resp.Msg.GetVrf().GetVrfId()
	}
	idA := add("tenant-a", "eth0", 100)
	idA2 := add("tenant-a", "eth1", 100)
	idB := add("tenant-b", "eth1", 200)

	if idA != idA2 {
		t.Errorf("same VRF got two ids: %d and %d", idA, idA2)
	}
	if idA == idB {
		t.Errorf("distinct VRFs share id %d", idA)
	}
	if got := prog.mapping[bpf.IngressACKey{Ifindex: 10, VlanId: 100}]; got != idA {
		t.Errorf("eth0.100 -> %d, want %d", got, idA)
	}
	if got := prog.mapping[bpf.IngressACKey{Ifindex: 11, VlanId: 100}]; got != idA {
		t.Errorf("eth1.100 -> %d, want %d", got, idA)
	}
	if got := prog.mapping[bpf.IngressACKey{Ifindex: 11, VlanId: 200}]; got != idB {
		t.Errorf("eth1.200 -> %d, want %d", got, idB)
	}
}

// Removing the last AC empties the map; the front door stays enabled only
// while default-deny is on or some AC remains.
func TestVrfServer_AcRemoveDisablesWhenEmpty(t *testing.T) {
	s, prog := newTestVrfServer()
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 100},
	})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	if _, err := s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 100},
	})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}
	if len(prog.mapping) != 0 {
		t.Errorf("ingress_vrf_map = %v, want empty after removing the last AC", prog.mapping)
	}
	if prog.enabled {
		t.Errorf("front door still enabled with no ACs and default-deny off")
	}
}

// default-deny enables the front door even with no AC and programs the policy.
func TestVrfServer_SetPolicy(t *testing.T) {
	s, prog := newTestVrfServer()
	resp, err := s.VrfSetPolicy(context.Background(), connect.NewRequest(&v1.VrfSetPolicyRequest{
		Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(true), DenyAction: "pass"},
	}))
	if err != nil {
		t.Fatalf("VrfSetPolicy: %v", err)
	}
	if !prog.enabled || !prog.defaultDeny || prog.denyAction != vrf.DenyActionPass {
		t.Errorf("policy programmed enabled=%t defaultDeny=%t denyAction=%d, want true/true/%d",
			prog.enabled, prog.defaultDeny, prog.denyAction, vrf.DenyActionPass)
	}
	if got := resp.Msg.GetPolicy().GetDenyAction(); got != "pass" {
		t.Errorf("response deny_action = %q, want \"pass\"", got)
	}
}

// A VLAN past the 12-bit range and an unknown deny_action are both rejected at
// the RPC boundary (InvalidArgument) before any map write.
func TestVrfServer_InvalidInput(t *testing.T) {
	s, prog := newTestVrfServer()

	_, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 4096},
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("AcAdd vlan 4096: code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// VrfAcRemove must range-check too: a vlan past 4095 would wrap on the
	// uint16 cast and remove a different AC.
	_, err = s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 4096},
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("AcRemove vlan 4096: code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	// Empty name / interface on remove is a typo, not a legitimate idempotent
	// remove: reject rather than silently no-op.
	_, err = s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "", Ac: &v1.VrfAc{InterfaceName: "eth0"},
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("AcRemove empty name: code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	_, err = s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: ""},
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("AcRemove empty interface: code = %v, want InvalidArgument", connect.CodeOf(err))
	}

	_, err = s.VrfSetPolicy(context.Background(), connect.NewRequest(&v1.VrfSetPolicyRequest{
		Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(true), DenyAction: "bogus"},
	}))
	if connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Errorf("deny_action bogus: code = %v, want InvalidArgument", connect.CodeOf(err))
	}
	if prog.calls != 0 {
		t.Errorf("invalid input still programmed the policy %d times, want 0", prog.calls)
	}
}

// Once an AC added over the API has resolved, its interface vanishing must
// not fail the AC operations of other pods.
func TestVrfServer_VanishedRuntimeACDoesNotBlockOthers(t *testing.T) {
	s, prog := newTestVrfServer()
	present := map[string]uint32{"veth-a": noHostIfindex + 1, "veth-b": noHostIfindex + 2, "veth-c": noHostIfindex + 3}
	s.resolve = func(n string) (uint32, error) {
		if i, ok := present[n]; ok {
			return i, nil
		}
		return 0, fmt.Errorf("%w: %s", vrf.ErrInterfaceGone, n)
	}
	add := func(name string) error {
		_, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
			Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: name},
		}))
		return err
	}
	for _, n := range []string{"veth-a", "veth-b"} {
		if err := add(n); err != nil {
			t.Fatalf("add %s: %v", n, err)
		}
	}
	delete(present, "veth-a") // pod A's veth vanished before its DEL
	if err := add("veth-c"); err != nil {
		t.Errorf("add with a vanished runtime AC present: %v", err)
	}
	if _, err := s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "veth-b"},
	})); err != nil {
		t.Errorf("remove with a vanished runtime AC present: %v", err)
	}
	if _, ok := prog.mapping[bpf.IngressACKey{Ifindex: noHostIfindex + 2}]; ok {
		t.Errorf("veth-b still programmed: %v", prog.mapping)
	}
	// A fresh add of a missing interface still fails and rolls back.
	if err := add("does-not-exist"); connect.CodeOf(err) != connect.CodeInternal {
		t.Errorf("fresh add of a missing interface: %v, want Internal", err)
	}
	if _, err := s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "veth-a"},
	})); err != nil {
		t.Errorf("remove of the vanished AC: %v", err)
	}
	// Removing an AC the VRF does not have changes none, but still resolves
	// all others again: the refusal of a device attach relies on it.
	present["veth-c"] = noHostIfindex + 4
	if _, err := s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "veth-b"},
	})); err != nil {
		t.Errorf("remove of an absent AC: %v", err)
	}
	if _, ok := prog.mapping[bpf.IngressACKey{Ifindex: noHostIfindex + 4}]; !ok || len(prog.mapping) != 1 {
		t.Errorf("no reconcile on the remove of an absent AC: %v", prog.mapping)
	}
}

// The interface of an AC the config declares vanishing while vinberod runs
// must not fail the AC and policy operations of other VRFs, nor the removal of
// that AC; a removal that fails puts it back as it was.
func TestVrfServer_VanishedConfigACDoesNotBlockOthers(t *testing.T) {
	s, prog := newTestVrfServer()
	present := map[string]uint32{"eth1.100": noHostIfindex + 1, "veth-a": noHostIfindex + 2, "veth-b": noHostIfindex + 3}
	s.resolve = func(n string) (uint32, error) {
		if i, ok := present[n]; ok {
			return i, nil
		}
		return 0, fmt.Errorf("%w: %s", vrf.ErrInterfaceGone, n)
	}
	// As the boot does: the config's AC, without a runtime mark.
	cfg := vrf.AC{Interface: "eth1.100"}
	if _, err := s.mgr.AddAC("tenant-cfg", cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.mgr.Reconcile(s.resolve, prog); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	add := func(name string) error {
		_, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
			Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: name, RemoveWithInterface: true},
		}))
		return err
	}
	remove := func(vrfName, name string) error {
		_, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
			Name: vrfName, Ac: &v1.VrfAc{InterfaceName: name},
		}))
		return err
	}
	if err := add("veth-a"); err != nil {
		t.Fatal(err)
	}

	delete(present, "eth1.100")
	if err := add("veth-b"); err != nil {
		t.Errorf("add with a vanished config AC present: %v", err)
	}
	if err := remove("tenant-a", "veth-a"); err != nil {
		t.Errorf("remove with a vanished config AC present: %v", err)
	}
	if _, err := s.VrfSetPolicy(ctx, connect.NewRequest(&v1.VrfSetPolicyRequest{
		Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(true)},
	})); err != nil {
		t.Errorf("policy change with a vanished config AC present: %v", err)
	}
	if len(prog.mapping) != 1 || prog.mapping[bpf.IngressACKey{Ifindex: noHostIfindex + 3}] == 0 {
		t.Errorf("mapping = %v, want only veth-b", prog.mapping)
	}
	if err := add("does-not-exist"); connect.CodeOf(err) != connect.CodeInternal {
		t.Errorf("fresh add of a missing interface: %v, want Internal", err)
	}
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant-cfg", Ac: &v1.VrfAc{InterfaceName: cfg.Interface},
	})); connect.CodeOf(err) != connect.CodeInternal {
		t.Errorf("add of the vanished config AC: %v, want Internal", err)
	}

	resolve := s.resolve
	s.resolve = func(string) (uint32, error) { return 0, errors.New("netlink busy") }
	if err := remove("tenant-cfg", cfg.Interface); err == nil {
		t.Error("remove succeeded without a reconcile")
	}
	s.resolve = resolve
	if v, _ := s.mgr.Get("tenant-cfg"); !slices.Equal(v.ACs, []vrf.AC{cfg}) {
		t.Errorf("ACs after the failed remove = %v, want the config AC back", v.ACs)
	}
	if err := add("veth-b"); err != nil {
		t.Errorf("add after the failed remove: %v", err)
	}
	if err := remove("tenant-cfg", cfg.Interface); err != nil {
		t.Errorf("remove of the vanished config AC: %v", err)
	}
}

// The refused add of a vanished config AC still saves the removal of an AC
// gone with its interface that its reconcile made.
func TestVrfServer_RefusedConfigACAddSavesGoneACs(t *testing.T) {
	s, prog := newTestVrfServer()
	store := &lazyVrfStore{}
	s.mgr.SetStore(store)
	present := map[string]uint32{"eth1.100": noHostIfindex + 1, "vb-a": noHostIfindex + 2}
	s.resolve = func(n string) (uint32, error) {
		if i, ok := present[n]; ok {
			return i, nil
		}
		return 0, fmt.Errorf("%w: %s", vrf.ErrInterfaceGone, n)
	}
	if _, err := s.mgr.AddAC("tenant-a", vrf.AC{Interface: "eth1.100"}); err != nil {
		t.Fatal(err)
	}
	if err := s.mgr.Reconcile(s.resolve, prog); err != nil {
		t.Fatal(err)
	}
	add := func(ac *v1.VrfAc) error {
		_, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{Name: "tenant-a", Ac: ac}))
		return err
	}
	if err := add(&v1.VrfAc{InterfaceName: "vb-a", RemoveWithInterface: true}); err != nil {
		t.Fatal(err)
	}
	clear(present)
	if err := add(&v1.VrfAc{InterfaceName: "eth1.100"}); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("add of the vanished config AC: %v, want Internal", err)
	}
	if last := store.saved[len(store.saved)-1].VRFs[0]; len(last.RuntimeACs) != 0 {
		t.Errorf("saved %v, want vb-a removed", last.RuntimeACs)
	}
}

// An unresolvable AC interface fails the reconcile (Internal); the failed add
// is rolled back so the bad AC does not linger and poison every later
// reconcile, and a subsequent valid add still succeeds.
func TestVrfServer_UnresolvableInterfaceRollsBack(t *testing.T) {
	s, prog := newTestVrfServer()
	_, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "does-not-exist", Vlan: 0},
	}))
	if connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("unresolvable interface: code = %v, want Internal", connect.CodeOf(err))
	}
	// The bad AC must have been rolled out of the manager.
	for _, v := range s.mgr.List() {
		if len(v.ACs) != 0 {
			t.Errorf("failed add left AC behind on vrf %q: %+v", v.Name, v.ACs)
		}
	}
	// A subsequent valid add must succeed (the manager is not poisoned).
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 0},
	})); err != nil {
		t.Fatalf("valid add after a rolled-back failure: %v", err)
	}
	if prog.mapping[bpf.IngressACKey{Ifindex: 10, VlanId: 0}] == 0 {
		t.Errorf("valid AC not programmed after recovery; mapping=%v", prog.mapping)
	}
}

// An AC added to the reserved "global" VRF maps to vrf_id 0 (the underlay), so
// it can be expressed through the same RPC under default-deny.
func TestVrfServer_GlobalVRFAc(t *testing.T) {
	s, prog := newTestVrfServer()
	resp, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: vrf.GlobalVRFName,
		Ac:   &v1.VrfAc{InterfaceName: "eth0", Vlan: 0},
	}))
	if err != nil {
		t.Fatalf("VrfAcAdd global: %v", err)
	}
	if got := resp.Msg.GetVrf().GetVrfId(); got != vrf.GlobalVRFID {
		t.Errorf("global VRF id = %d, want 0", got)
	}
	if v, ok := prog.mapping[bpf.IngressACKey{Ifindex: 10, VlanId: 0}]; !ok || v != vrf.GlobalVRFID {
		t.Errorf("global AC programmed as (%d, %v), want explicit 0 entry", v, ok)
	}
}

// VrfShow lists every VRF (with its id and ACs) plus the global policy.
func TestVrfServer_Show(t *testing.T) {
	s, _ := newTestVrfServer()
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 100},
	})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	resp, err := s.VrfShow(context.Background(), connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatalf("VrfShow: %v", err)
	}
	if len(resp.Msg.GetVrfs()) != 1 {
		t.Fatalf("VrfShow returned %d VRFs, want 1", len(resp.Msg.GetVrfs()))
	}
	v := resp.Msg.GetVrfs()[0]
	if v.GetName() != "tenant-a" || len(v.GetAcs()) != 1 || v.GetAcs()[0].GetVlan() != 100 {
		t.Errorf("VrfShow vrf = %+v, want tenant-a with one AC on vlan 100", v)
	}
	if resp.Msg.GetPolicy() == nil {
		t.Errorf("VrfShow returned no policy")
	}
}

// VrfCreate drives DeviceOps, allocates a vrf_id, and returns both
// server-assigned ids; server-owned fields in the request are rejected.
func TestVrfServer_Create(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100, EnableL3MdevRule: proto.Bool(true)}},
	}))
	if err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	if len(resp.Msg.Errors) != 0 || len(resp.Msg.Created) != 1 {
		t.Fatalf("VrfCreate = created %d, errors %v", len(resp.Msg.Created), resp.Msg.Errors)
	}
	got := resp.Msg.Created[0]
	if got.GetVrfId() == 0 || got.GetIfindex() == 0 || got.GetTableId() != 100 {
		t.Errorf("created = %+v, want non-zero vrf_id/ifindex and table 100", got)
	}
	if len(dev.created) != 1 || dev.created[0] != "vrf-cust" {
		t.Errorf("DeviceOps created = %v, want [vrf-cust]", dev.created)
	}

	// Server-owned fields and invalid kernel-facet input are per-item errors.
	for _, bad := range []*v1.Vrf{
		{Name: "x", TableId: 7, Acs: []*v1.VrfAc{{InterfaceName: "eth0"}}},
		{Name: "x", TableId: 7, VrfId: 3},
		{Name: "x", TableId: 7, Ifindex: 9},
		{Name: "x"},                           // table_id 0
		{Name: vrf.GlobalVRFName, TableId: 7}, // reserved
	} {
		resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{bad}}))
		if err != nil {
			t.Fatalf("VrfCreate(%+v): %v", bad, err)
		}
		if len(resp.Msg.Errors) != 1 {
			t.Errorf("VrfCreate(%+v): want one per-item error, got %+v", bad, resp.Msg.Errors)
		}
	}
	if len(dev.created) != 1 {
		t.Errorf("rejected creates still hit DeviceOps: %v", dev.created)
	}
}

// portMovingDeviceOps records members as pkg/netresource does: a port a create
// names leaves the record of every other device.
type portMovingDeviceOps struct {
	*fakeVrfDeviceOps
	members map[string][]string
	// unsaved names a VRF whose create moves its ports and then fails to
	// persist, returning its ifindex with the error.
	unsaved string
}

func (o *portMovingDeviceOps) CreateVrf(name string, tableID uint32, members []string, l3mdev *bool, noUnreachable bool) (uint32, error) {
	for dev := range o.members {
		o.members[dev] = slices.DeleteFunc(o.members[dev], func(n string) bool { return slices.Contains(members, n) })
	}
	o.members[name] = append(o.members[name], members...)
	ifindex, err := o.fakeVrfDeviceOps.CreateVrf(name, tableID, members, l3mdev, noUnreachable)
	if err == nil && name == o.unsaved {
		return ifindex, errors.New("persist state after creating VRF " + name + ": no space left on device")
	}
	return ifindex, err
}

func (o *portMovingDeviceOps) RecordedMembers() (vrfs, bridges map[string][]string) {
	vrfs = map[string][]string{}
	for name, members := range o.members {
		vrfs[name] = slices.Clone(members)
	}
	return vrfs, nil
}

// The answer is the state after the whole request: a port a later item takes
// from the VRF of an earlier one is listed once.
func TestVrfServer_CreateListsAMovedPortOnce(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	s.dev = &portMovingDeviceOps{fakeVrfDeviceOps: dev, members: map[string][]string{"vrf-a": {"eth1", "eth2"}}}
	resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-a", TableId: 100}, {Name: "vrf-b", TableId: 200, Members: []string{"eth1"}}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 || len(resp.Msg.Created) != 2 {
		t.Fatalf("VrfCreate = %+v, %v, want two VRFs", resp, err)
	}
	for i, want := range [][]string{{"eth2"}, {"eth1"}} {
		if got := resp.Msg.Created[i]; !slices.Equal(got.GetMembers(), want) {
			t.Errorf("%s members = %v, want %v", got.GetName(), got.GetMembers(), want)
		}
	}
}

// A VRF whose device took a port but whose record was not saved is in the
// answer, with the port, and in its errors. Its id is recorded with the
// store, so the next write that succeeds has it.
func TestVrfServer_CreateListsAnUnsavedVRF(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	store := &fakeVrfStore{}
	s.mgr.SetStore(store)
	s.dev = &portMovingDeviceOps{fakeVrfDeviceOps: dev, members: map[string][]string{}, unsaved: "vrf-b"}
	resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-a", TableId: 100, Members: []string{"eth1"}}, {Name: "vrf-b", TableId: 200, Members: []string{"eth1"}}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if errs := resp.Msg.Errors; len(errs) != 1 || errs[0].GetTriggerPrefix() != "vrf-b" || !strings.Contains(errs[0].GetReason(), "not written") {
		t.Errorf("errors = %+v, want vrf-b not saved", errs)
	}
	created := resp.Msg.Created
	if len(created) != 2 || created[0].GetName() != "vrf-a" || len(created[0].GetMembers()) != 0 ||
		created[1].GetName() != "vrf-b" || !slices.Equal(created[1].GetMembers(), []string{"eth1"}) {
		t.Errorf("created = %v, want vrf-a without members and vrf-b with [eth1]", created)
	}
	if len(created) == 2 && (len(store.saved) == 0 || !slices.ContainsFunc(store.saved[len(store.saved)-1].VRFs, func(v vrf.PersistedVRF) bool {
		return v.Name == "vrf-b" && v.ID != 0 && v.ID == created[1].GetVrfId()
	})) {
		t.Errorf("recorded with the store: %+v, want vrf-b with vrf_id %d", store.saved, created[1].GetVrfId())
	}
}

// no_unreachable_default reaches DeviceOps and VrfShow; unset, the device is
// created with the unreachable default.
func TestVrfServer_CreateNoUnreachableDefault(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{
			{Name: "vrf-open", TableId: 100, NoUnreachableDefault: true},
			{Name: "vrf-closed", TableId: 200},
		},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	if !dev.noUnreachable["vrf-open"] || dev.noUnreachable["vrf-closed"] {
		t.Errorf("DeviceOps saw %v, want vrf-open opted out and vrf-closed not", dev.noUnreachable)
	}
	show, err := s.VrfShow(context.Background(), connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatalf("VrfShow: %v", err)
	}
	got := map[string]bool{}
	for _, v := range show.Msg.GetVrfs() {
		got[v.GetName()] = v.GetNoUnreachableDefault()
	}
	if !got["vrf-open"] || got["vrf-closed"] {
		t.Errorf("VrfShow no_unreachable_default = %v, want vrf-open only", got)
	}
}

// VrfDelete refuses while any reference exists, and tears the device down
// before dropping the identity once clear.
func TestVrfServer_DeleteRefusals(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	bindings := s.bindings.(*fakeBindings)
	bindings.names = map[string]bool{}
	if _, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	created, _ := s.mgr.Get("vrf-cust")

	del := func() *v1.VrfDeleteResponse {
		t.Helper()
		resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"vrf-cust"}}))
		if err != nil {
			t.Fatalf("VrfDelete: %v", err)
		}
		return resp.Msg
	}

	// 1. Remaining AC refuses.
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth0"},
	})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with AC: want refusal, got %+v", m)
	}
	if _, err := s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth0"},
	})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}

	// 2. Binding refuses.
	bindings.names["vrf-cust"] = true
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with binding: want refusal, got %+v", m)
	}
	delete(bindings.names, "vrf-cust")

	// 3. SID referencing the device ifindex refuses.
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00::/64": created.Device.Ifindex}}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with SID ref: want refusal, got %+v", m)
	}

	// 3a. A uT SID referencing the ifindex also refuses: uT reads the VRF
	// through the same l3vrf view, so deleting the device would leave it
	// forwarding by a stale (reusable) ifindex.
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00::/48": created.Device.Ifindex},
		action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT)}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with uT SID ref: want refusal, got %+v", m)
	}

	// 3a'. An End.T(REP) SID (stored as END_REPLACE with the VRF in the
	// aux leading word) referencing the ifindex also refuses.
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00:aabb:ccdd:1111:2222::/80": created.Device.Ifindex},
		action: uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE)}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with End.T(REP) SID ref: want refusal, got %+v", m)
	}

	// 3b. An unreadable aux fails closed: the reference check cannot prove
	// the VRF is unreferenced, so the delete is refused (not treated as
	// "no reference").
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00::/64": 12345}, auxErr: fmt.Errorf("aux boom")}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with unreadable aux: want refusal, got %+v", m)
	}

	// 3c. A plugin decap-VRF grant pointing at the device ifindex refuses:
	// a plugin handoff keeps its VRF in the grant map, not in l3vrf aux, so
	// deleting the device would dangle the grant.
	s.sids = &fakeSidTable{grantRefs: map[uint32]uint32{7: created.Device.Ifindex}}
	if m := del(); len(m.Errors) != 1 {
		t.Fatalf("delete with plugin decap-VRF grant: want refusal, got %+v", m)
	}
	s.sids = &fakeSidTable{}

	// All clear: device torn down, identity gone, DeviceOps hit.
	if m := del(); len(m.DeletedNames) != 1 {
		t.Fatalf("clear delete failed: %+v", m)
	}
	if len(dev.deleted) != 1 || dev.deleted[0] != "vrf-cust" {
		t.Errorf("DeviceOps deleted = %v, want [vrf-cust]", dev.deleted)
	}
	if _, ok := s.mgr.Get("vrf-cust"); ok {
		t.Error("identity still present after delete")
	}

	// Guard rails: unknown name and the reserved global refuse.
	for _, name := range []string{"ghost", vrf.GlobalVRFName, ""} {
		resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{name}}))
		if err != nil {
			t.Fatalf("VrfDelete(%q): %v", name, err)
		}
		if len(resp.Msg.Errors) != 1 {
			t.Errorf("VrfDelete(%q): want per-item error, got %+v", name, resp.Msg)
		}
	}
}

// VrfDelete holds the shared grant lease across both the grant-reference check
// and the device teardown, so a plugin's decap-grant install (which takes the
// same lock across its resolve+write) cannot slip a grant onto the ifindex
// being freed. Removing either lock acquisition makes this fail.
func TestVrfServer_DeleteHoldsGrantLease(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	var lease sync.Mutex
	s.grantLease = &lease

	// The lease must be held while the grant-reference check runs and while the
	// device is torn down. A TryLock from inside either step must fail, and a
	// competitor goroutine started during the check (standing in for a plugin
	// install) must not acquire the lease before the whole delete -- check,
	// teardown, manager removal -- has returned; an implementation that
	// released and re-took the lock between the steps would let it in.
	var competitorAcquired atomic.Bool
	competitorDone := make(chan struct{})
	checkHeld, teardownHeld := false, false
	sids := &fakeSidTable{grantRefHook: func() {
		checkHeld = true
		if lease.TryLock() {
			lease.Unlock()
			t.Error("grant lease not held during the grant-reference check")
		}
		go func() {
			lease.Lock()
			competitorAcquired.Store(true)
			lease.Unlock()
			close(competitorDone)
		}()
	}}
	s.sids = sids
	dev.deleteHook = func() {
		teardownHeld = true
		if lease.TryLock() {
			lease.Unlock()
			t.Error("grant lease not held during device teardown")
		}
		if competitorAcquired.Load() {
			t.Error("a competitor acquired the grant lease between the check and the teardown")
		}
	}

	if _, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"vrf-cust"}}))
	if err != nil {
		t.Fatalf("VrfDelete: %v", err)
	}
	if len(resp.Msg.DeletedNames) != 1 {
		t.Fatalf("delete did not succeed: %+v", resp.Msg)
	}
	if !checkHeld || !teardownHeld {
		t.Fatalf("hooks did not both run: check=%v teardown=%v", checkHeld, teardownHeld)
	}
	// Released once the delete returned: the competitor that was blocked for
	// the whole critical section now gets through.
	select {
	case <-competitorDone:
	case <-time.After(5 * time.Second):
		t.Fatal("grant lease still held after VrfDelete returned (competitor never acquired it)")
	}
}

// A deviceless (ingress-only) VRF deletes without touching DeviceOps; a
// failed device delete leaves the manager untouched so the delete can retry.
func TestVrfServer_DeleteDevicelessAndFailure(t *testing.T) {
	s, _, dev := newTestVrfServerFull()

	// Deviceless: create via an AC, remove the AC, then delete.
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "mup-vrf", Ac: &v1.VrfAc{InterfaceName: "eth0"},
	})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	if _, err := s.VrfAcRemove(context.Background(), connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "mup-vrf", Ac: &v1.VrfAc{InterfaceName: "eth0"},
	})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}
	resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"mup-vrf"}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("deviceless delete: err=%v resp=%+v", err, resp.Msg)
	}
	if len(dev.deleted) != 0 {
		t.Errorf("deviceless delete hit DeviceOps: %v", dev.deleted)
	}

	// Device delete failure: identity and facet must survive.
	if _, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-x", TableId: 7}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	dev.deleteErr = fmt.Errorf("netlink boom")
	resp, err = s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"vrf-x"}}))
	if err != nil || len(resp.Msg.Errors) != 1 {
		t.Fatalf("failing delete: err=%v resp=%+v", err, resp.Msg)
	}
	if v, ok := s.mgr.Get("vrf-x"); !ok || v.Device == nil {
		t.Errorf("failed device delete lost manager state: ok=%v v=%+v", ok, v)
	}
	dev.deleteErr = nil
}

// VrfShow renders the kernel-device facet alongside the ingress facet.
func TestVrfServer_ShowBothFacets(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	if _, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100, Members: []string{"eth1"}}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 200},
	})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	resp, err := s.VrfShow(context.Background(), connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatalf("VrfShow: %v", err)
	}
	if len(resp.Msg.Vrfs) != 1 {
		t.Fatalf("VrfShow returned %d VRFs, want 1", len(resp.Msg.Vrfs))
	}
	v := resp.Msg.Vrfs[0]
	if v.GetTableId() != 100 || v.GetIfindex() == 0 || len(v.GetMembers()) != 1 {
		t.Errorf("kernel facet = table %d ifindex %d members %v", v.GetTableId(), v.GetIfindex(), v.GetMembers())
	}
	if v.GetVrfId() == 0 || len(v.GetAcs()) != 1 || v.GetAcs()[0].GetVlan() != 200 {
		t.Errorf("ingress facet = vrf_id %d acs %+v", v.GetVrfId(), v.GetAcs())
	}
}

// VrfBridgeAttach validates before any netlink, registers the FDB watcher
// with the assigned ifindex, and fires the EVPN enable only when the binding
// actually advertises EVPN.
func TestVrfServer_BridgeAttach(t *testing.T) {
	hook := &fakeEvpnBridge{}
	s, _, fdb, bindings, _ := newTestVrfServerBridge(hook)

	// A bound VRF without EVPN export RTs: attach succeeds, FDB registers,
	// EVPN does NOT enable (the export-RT gate).
	bindings.bindings["evi-100"] = vrfbgp.Binding{VRFName: "evi-100"}
	resp, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100, Members: []string{"eth2"}},
	}))
	if err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	got := resp.Msg.GetVrf()
	if got.GetBridge().GetIfindex() != 42 || got.GetBridge().GetBdId() != 100 {
		t.Errorf("attached bridge = %+v, want ifindex 42 / bd 100", got.GetBridge())
	}
	if fdb.byBd[100] != 42 {
		t.Errorf("FDB registered ifindex = %d, want 42", fdb.byBd[100])
	}
	if len(hook.enabled) != 0 {
		t.Errorf("EVPN enabled without export RTs: %v", hook.enabled)
	}

	// Validation guards (fresh server so no facet exists yet).
	s2, _, _, _, _ := newTestVrfServerBridge(nil)
	for _, bad := range []*v1.VrfBridgeAttachRequest{
		{VrfName: "", Bridge: &v1.Bridge{Name: "br1", BdId: 1}},
		{VrfName: "x", Bridge: &v1.Bridge{BdId: 1}},                            // no device name
		{VrfName: "x", Bridge: &v1.Bridge{Name: "br1"}},                        // bd_id 0
		{VrfName: "x", Bridge: &v1.Bridge{Name: "br1", BdId: 65536}},           // wraps to 0
		{VrfName: "x", Bridge: &v1.Bridge{Name: "br1", BdId: 1, Ifindex: 9}},   // server-owned
		{VrfName: vrf.GlobalVRFName, Bridge: &v1.Bridge{Name: "br1", BdId: 1}}, // reserved
	} {
		if _, err := s2.VrfBridgeAttach(context.Background(), connect.NewRequest(bad)); err == nil {
			t.Errorf("VrfBridgeAttach(%+v): want error", bad)
		}
	}
}

// With a binding that exports EVPN RTs, the attach enables the bridge domain
// (the coordinator resolves the just-committed facet by VRF name).
func TestVrfServer_BridgeAttachEnablesEvpn(t *testing.T) {
	hook := &fakeEvpnBridge{}
	s, _, _, bindings, _ := newTestVrfServerBridge(hook)
	bindings.bindings["evi-100"] = vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	if !hook.enabled[100] {
		t.Errorf("EVPN not enabled on attach with export RTs: %v", hook.enabled)
	}
}

// VrfBridgeDetach refuses while a SID references the bridge (excluding the
// exporter's own lifecycle SIDs), keeps everything intact on a failed device
// delete, and on success unregisters the watcher only AFTER the delete and
// disables EVPN.
func TestVrfServer_BridgeDetach(t *testing.T) {
	hook := &fakeEvpnBridge{}
	s, bridges, _, _, events := newTestVrfServerBridge(hook)
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}

	detach := func() error {
		_, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"}))
		return err
	}

	// 1. A SID referencing the bridge ifindex refuses.
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00::/64": 42}, l2: true}
	if err := detach(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("detach with SID ref: code = %v, want FailedPrecondition", connect.CodeOf(err))
	}
	// 1b. Unreadable aux fails closed.
	s.sids = &fakeSidTable{refs: map[string]uint32{"fd00::/64": 12345}, l2: true, auxErr: fmt.Errorf("aux boom")}
	if err := detach(); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("detach with unreadable aux: code = %v, want Internal", connect.CodeOf(err))
	}
	s.sids = &fakeSidTable{}

	// 2. Device delete failure keeps facet, watcher and EVPN state intact.
	bridges.deleteErr = fmt.Errorf("netlink boom")
	if err := detach(); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("failing delete: code = %v, want Internal", connect.CodeOf(err))
	}
	if v, _ := s.mgr.Get("evi-100"); v.Bridge == nil {
		t.Fatal("failed delete cleared the facet")
	}
	for _, e := range *events {
		if e == "unregister:42" || e == "forget:100" {
			t.Fatalf("failed delete touched the FDB watcher: %s", e)
		}
	}
	bridges.deleteErr = nil

	// 3. Success: delete precedes unregister, which precedes the removal of
	// the bridge domain's learned MACs; EVPN disabled; facet gone.
	if err := detach(); err != nil {
		t.Fatalf("detach: %v", err)
	}
	delIdx, unregIdx, forgetIdx := -1, -1, -1
	for i, e := range *events {
		switch e {
		case "delete:br100":
			delIdx = i
		case "unregister:42":
			unregIdx = i
		case "forget:100":
			forgetIdx = i
		}
	}
	if delIdx == -1 || unregIdx == -1 || forgetIdx == -1 || delIdx > unregIdx || unregIdx > forgetIdx {
		t.Errorf("ordering events = %v, want delete, unregister, forget:100", *events)
	}
	if len(hook.disabled) != 1 || hook.disabled[0] != 100 {
		t.Errorf("EVPN disabled = %v, want [100]", hook.disabled)
	}
	if v, _ := s.mgr.Get("evi-100"); v.Bridge != nil {
		t.Error("facet still present after detach")
	}

	// 4. No facet: FailedPrecondition; unknown VRF: NotFound.
	if err := detach(); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("re-detach: code = %v, want FailedPrecondition", connect.CodeOf(err))
	}
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "ghost"})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Errorf("unknown vrf: code = %v, want NotFound", connect.CodeOf(err))
	}
}

// A detach whose removal of the learned MACs fails still completes, and
// says how to remove them: retrying it would find no bridge facet.
func TestVrfServer_BridgeDetachReportsUnflushedMACs(t *testing.T) {
	hook := &fakeEvpnBridge{}
	s, _, fdb, _, _ := newTestVrfServerBridge(hook)
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	fdb.forgetErr = errors.New("scan fdb map: boom")
	_, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"}))
	if connect.CodeOf(err) != connect.CodeInternal || !strings.Contains(err.Error(), "fdb flush --yes --keep-static --bd-id 100") {
		t.Fatalf("detach with a failed flush: %v, want Internal naming the fdb flush", err)
	}
	if v, _ := s.mgr.Get("evi-100"); v.Bridge != nil {
		t.Error("the facet stayed after a detach whose flush failed")
	}
	if len(hook.disabled) != 1 || hook.disabled[0] != 100 {
		t.Errorf("EVPN disabled = %v, want [100]", hook.disabled)
	}
}

// The flush of a detach covers the bridge itself, whose own address the
// watcher syncs on it, its ports as they were before its deletion, and the
// parent of a VLAN subinterface port, which XDP learns that subinterface's
// frames on. Another port of the bridge domain, such as
// an L2 circuit that is no bridge port, keeps its MACs. Without the
// interfaces, the flush covers every port.
func TestVrfServer_BridgeDetachFlushesTheBridgesPorts(t *testing.T) {
	s, _, fdb, _, _ := newTestVrfServerBridge(nil)
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	links := vrf.Links{
		42: {Name: "br100"},
		5:  {Name: "eth5", Master: 42},
		6:  {Name: "eth6.10", Master: 42, VLANOf: 7, VLANID: 10},
		7:  {Name: "eth6"},
		8:  {Name: "eth8"},
		9:  {Name: "eth9", Master: 43},
	}
	s.links = func() (vrf.Links, error) { return links, nil }
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfBridgeDetach: %v", err)
	}
	if fdb.forgotPorts == nil {
		t.Fatal("the flush got no port filter")
	}
	for oif, want := range map[uint32]bool{42: true, 5: true, 6: true, 7: true, 8: false, 9: false} {
		if got := fdb.forgotPorts(oif); got != want {
			t.Errorf("flush of port %d = %v, want %v", oif, got, want)
		}
	}

	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	s.links = func() (vrf.Links, error) { return nil, errors.New("netlink boom") }
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfBridgeDetach: %v", err)
	}
	if fdb.forgotPorts != nil {
		t.Error("without the interfaces, the flush did not cover every port")
	}

	// A bridge no longer among the interfaces has no ports to tell.
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	s.links = func() (vrf.Links, error) { return vrf.Links{8: {Name: "eth8"}}, nil }
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfBridgeDetach: %v", err)
	}
	if fdb.forgotPorts != nil {
		t.Error("with the bridge gone, the flush did not cover every port")
	}

	// A bridge re-created outside Vinbero under another ifindex: the old
	// one's ports cannot be told any more, so every port is flushed.
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	s.resolve = resolveAlso(map[string]uint32{"br100": 43}, nil)
	s.links = func() (vrf.Links, error) {
		return vrf.Links{43: {Name: "br100"}, 5: {Name: "eth5", Master: 43}, 8: {Name: "eth8"}}, nil
	}
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfBridgeDetach: %v", err)
	}
	if fdb.forgotPorts != nil {
		t.Error("with the recorded bridge gone, the flush did not cover every port")
	}

	// The recorded bridge renamed and another one made under its name: the
	// ports of both are flushed.
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	s.links = func() (vrf.Links, error) {
		return vrf.Links{
			42: {Name: "br100-old"}, 43: {Name: "br100"},
			5: {Name: "eth5", Master: 42}, 9: {Name: "eth9", Master: 43}, 8: {Name: "eth8"},
		}, nil
	}
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfBridgeDetach: %v", err)
	}
	if fdb.forgotPorts == nil {
		t.Fatal("the flush of a renamed bridge got no port filter")
	}
	for oif, want := range map[uint32]bool{42: true, 43: true, 5: true, 9: true, 8: false} {
		if got := fdb.forgotPorts(oif); got != want {
			t.Errorf("renamed bridge: flush of port %d = %v, want %v", oif, got, want)
		}
	}
}

// A detached bridge that was a member of a VRF device leaves that VRF's
// members, in the record and in what the server shows.
func TestVrfServer_BridgeDetachDropsTheBridgeFromVrfMembers(t *testing.T) {
	s, bridges, _, _, _ := newTestVrfServerBridge(nil)
	bridges.vrfMembers = map[string][]string{"red": {"br100", "eth1"}}
	if _, err := s.mgr.SetDevice("red", vrf.Device{TableID: 100, Ifindex: 100, Members: []string{"br100", "eth1"}}); err != nil {
		t.Fatalf("SetDevice: %v", err)
	}
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfBridgeDetach: %v", err)
	}
	if v, _ := s.mgr.Get("red"); v.Device == nil || !slices.Equal(v.Device.Members, []string{"eth1"}) {
		t.Fatalf("red after the detach = %+v, want members [eth1]", v.Device)
	}
}

// If DeleteBridge drops the device and in-memory record but fails to persist,
// VrfBridgeDetach leaves the bridge facet on the server. A subsequent
// VrfBridgeMemberRemove succeeds and must update both its response and VrfShow.
func TestVrfServer_BridgeMemberRemoveAfterUnsavedDetach(t *testing.T) {
	s, bridges, _, _, _ := newTestVrfServerBridge(nil)
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100",
		Bridge:  &v1.Bridge{Name: "br100", BdId: 100, Members: []string{"eth1", "eth2"}},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	bridges.deleteErr = errors.New("persist state after deleting bridge br100: no space left on device")
	bridges.deleteDropsRecord = true
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("VrfBridgeDetach persist failure: code = %v, want Internal", connect.CodeOf(err))
	}

	rmResp, err := s.VrfBridgeMemberRemove(context.Background(), connect.NewRequest(&v1.VrfBridgeMemberRemoveRequest{
		VrfName: "evi-100", InterfaceName: "eth1",
	}))
	if err != nil {
		t.Fatalf("VrfBridgeMemberRemove: %v", err)
	}
	if got := rmResp.Msg.GetVrf().GetBridge().GetMembers(); !slices.Equal(got, []string{"eth2"}) {
		t.Errorf("VrfBridgeMemberRemove members = %v, want [eth2]", got)
	}

	showResp, err := s.VrfShow(context.Background(), connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatalf("VrfShow: %v", err)
	}
	var gotShow []string
	for _, v := range showResp.Msg.GetVrfs() {
		if v.GetName() == "evi-100" {
			gotShow = v.GetBridge().GetMembers()
		}
	}
	if !slices.Equal(gotShow, []string{"eth2"}) {
		t.Errorf("VrfShow members = %v, want [eth2]", gotShow)
	}
}

// Moving a bridge domain to a different bd is detach -> attach: the detach
// disables the old bd's EVPN state and the re-attach enables the new bd,
// leaving no residue under the old bd (a direct re-attach with a changed bd
// is refused by the facet uniqueness check).
func TestVrfServer_BridgeDetachAttachMovesBd(t *testing.T) {
	hook := &fakeEvpnBridge{}
	s, _, _, bindings, _ := newTestVrfServerBridge(hook)
	bindings.bindings["evi-100"] = vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}
	attach := func(bd uint32) error {
		_, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
			VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: bd},
		}))
		return err
	}
	if err := attach(100); err != nil {
		t.Fatalf("attach bd 100: %v", err)
	}
	if !hook.enabled[100] {
		t.Fatalf("precondition: bd 100 enabled after attach; enabled=%v", hook.enabled)
	}
	// A direct re-attach with a different bd must refuse.
	if err := attach(200); err == nil {
		t.Fatal("re-attach with a changed bd must refuse (detach first)")
	}
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("VrfBridgeDetach: %v", err)
	}
	if err := attach(200); err != nil {
		t.Fatalf("attach bd 200 after detach: %v", err)
	}
	if !slices.Contains(hook.disabled, uint16(100)) {
		t.Errorf("detach must Disable the old bd 100; disabled=%v", hook.disabled)
	}
	if hook.enabled[100] || !hook.enabled[200] {
		t.Errorf("after the move only bd 200 must be enabled; enabled=%v", hook.enabled)
	}
}

// VrfDelete refuses while the bridge facet is attached (the 4th gate).
func TestVrfServer_DeleteRefusesWithBridge(t *testing.T) {
	s, _, _, _, _ := newTestVrfServerBridge(nil)
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"evi-100"}}))
	if err != nil {
		t.Fatalf("VrfDelete: %v", err)
	}
	if len(resp.Msg.Errors) != 1 {
		t.Fatalf("delete with bridge facet: want refusal, got %+v", resp.Msg)
	}
}

// VrfBridgeAttach fires the EVPN loc-rib replay only when the VRF's binding
// imports EVPN RTs: the attach completes the import surface, so routes
// dropped fail-closed while the facet was missing get rescued. A binding
// without EVPN import RTs (or no binding) must not trigger a rib scan.
func TestVrfServer_BridgeAttachFiresEvpnReplay(t *testing.T) {
	newServer := func() (*VrfServer, *fakeBindings, *int) {
		events := []string{}
		bindings := &fakeBindings{bindings: map[string]vrfbgp.Binding{}}
		replays := 0
		s := NewVrfServer(vrf.NewManager(), &fakeProgrammer{}, &fakeVrfDeviceOps{}, &fakeSidTable{}, bindings,
			&fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 42}, events: &events},
			&fakeFdbRegistrar{events: &events}, nil, func() { replays++ }, nil, nil)
		s.resolve = fakeResolver
		return s, bindings, &replays
	}
	attach := func(t *testing.T, s *VrfServer) {
		t.Helper()
		if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
			VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
		})); err != nil {
			t.Fatalf("VrfBridgeAttach: %v", err)
		}
	}

	// Binding with an EVPN import RT: replay fires once.
	s, bindings, replays := newServer()
	bindings.bindings["evi-100"] = vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionImport}}},
	}}
	attach(t, s)
	if *replays != 1 {
		t.Errorf("attach with an EVPN import RT: replays = %d, want 1", *replays)
	}

	// Export-only EVPN binding: the receive surface did not widen.
	s, bindings, replays = newServer()
	bindings.bindings["evi-100"] = vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
		bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}},
	}}
	attach(t, s)
	if *replays != 0 {
		t.Errorf("attach with an export-only binding: replays = %d, want 0", *replays)
	}

	// No binding at all: nothing can match, no replay.
	s, _, replays = newServer()
	attach(t, s)
	if *replays != 0 {
		t.Errorf("attach without a binding: replays = %d, want 0", *replays)
	}
}

// VrfBridgeDetach asks for a replay of the EVPN loc-rib, after the facet is
// gone, when the VRF's binding imports EVPN RTs: the routes installed into
// the bridge domain resolved through the facet, and the import filter does
// not change. Without such a binding nothing was installed through it.
func TestVrfServer_BridgeDetachRequestsEvpnReplay(t *testing.T) {
	detach := func(t *testing.T, b *vrfbgp.Binding) [][]bgp.Family {
		t.Helper()
		events := []string{}
		bindings := &fakeBindings{bindings: map[string]vrfbgp.Binding{}}
		mgr := vrf.NewManager()
		s := NewVrfServer(mgr, &fakeProgrammer{}, &fakeVrfDeviceOps{}, &fakeSidTable{}, bindings,
			&fakeServerBridgeOps{ifindexes: map[string]uint32{"br100": 42}, events: &events},
			&fakeFdbRegistrar{events: &events}, nil, nil, &sync.Mutex{}, nil)
		s.resolve = fakeResolver
		var requests [][]bgp.Family
		s.SetReplayRequest(func(families []bgp.Family) {
			if v, ok := mgr.Get("evi-100"); ok && v.Bridge != nil {
				t.Error("replay requested while the facet is still attached")
			}
			requests = append(requests, families)
		})
		if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
			VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
		})); err != nil {
			t.Fatalf("VrfBridgeAttach: %v", err)
		}
		if b != nil {
			bindings.bindings["evi-100"] = *b
		}
		if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
			t.Fatalf("VrfBridgeDetach: %v", err)
		}
		return requests
	}
	binding := func(dir vrfbgp.Direction) *vrfbgp.Binding {
		return &vrfbgp.Binding{VRFName: "evi-100", Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: dir}}},
		}}
	}
	if got := detach(t, binding(vrfbgp.DirectionImport)); len(got) != 1 || !slices.Equal(got[0], []bgp.Family{bgp.FamilyEVPN}) {
		t.Errorf("detach with an EVPN import RT requested %v, want one EVPN replay", got)
	}
	if got := detach(t, binding(vrfbgp.DirectionExport)); len(got) != 0 {
		t.Errorf("detach with an export-only binding requested %v, want none", got)
	}
	if got := detach(t, nil); len(got) != 0 {
		t.Errorf("detach without a binding requested %v, want none", got)
	}
}

type fakeVrfStore struct {
	saved []vrf.State
	err   error
}

func (f *fakeVrfStore) SaveVRFState(st vrf.State) error {
	if f.err != nil {
		return f.err
	}
	f.saved = append(f.saved, st)
	return nil
}

// StageVRFState and Synced make the fake a vrf.StateStore whose writes are
// done (or fail) when they are recorded.
func (f *fakeVrfStore) StageVRFState(s vrf.State) func() error {
	err := f.SaveVRFState(s)
	return func() error { return err }
}

func (f *fakeVrfStore) Synced() func() error { return func() error { return nil } }

// A runtime AC reaches the state file with its VRF, and leaves it again.
func TestVrfServer_RuntimeACsArePersisted(t *testing.T) {
	s, _ := newTestVrfServer()
	store := &fakeVrfStore{}
	s.mgr.SetStore(store)
	ctx := context.Background()
	ac := &v1.VrfAc{InterfaceName: "eth1"}
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: "tenant-a", Ac: ac})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	if len(store.saved) != 1 {
		t.Fatalf("saves after add = %d, want 1", len(store.saved))
	}
	got := store.saved[0].VRFs
	if len(got) != 1 || got[0].Name != "tenant-a" || got[0].ID == 0 ||
		!slices.Equal(got[0].RuntimeACs, []vrf.AC{{Interface: "eth1"}}) {
		t.Fatalf("saved %+v, want tenant-a with eth1", got)
	}
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "tenant-a", Ac: ac})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}
	last := store.saved[len(store.saved)-1].VRFs
	if len(last) != 1 || len(last[0].RuntimeACs) != 0 || last[0].ID != got[0].ID {
		t.Errorf("after remove %+v, want the VRF kept without ACs", last)
	}
}

// A failed save is the caller's error, and repeating the call writes it.
func TestVrfServer_AcAddSaveFailureIsReportedAndRetryable(t *testing.T) {
	s, _ := newTestVrfServer()
	store := &fakeVrfStore{err: errors.New("disk full")}
	s.mgr.SetStore(store)
	ctx := context.Background()
	req := func() *connect.Request[v1.VrfAcAddRequest] {
		return connect.NewRequest(&v1.VrfAcAddRequest{Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "eth1"}})
	}
	if _, err := s.VrfAcAdd(ctx, req()); connect.CodeOf(err) != connect.CodeInternal {
		t.Fatalf("VrfAcAdd with a failing store: %v, want Internal", err)
	}
	store.err = nil
	if _, err := s.VrfAcAdd(ctx, req()); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(store.saved) != 1 || len(store.saved[0].VRFs[0].RuntimeACs) != 1 {
		t.Errorf("retry saved %+v, want the AC", store.saved)
	}
}

// Deleting a VRF is saved, so the retired id cannot return after a restart.
func TestVrfServer_DeleteIsPersisted(t *testing.T) {
	s, _ := newTestVrfServer()
	store := &fakeVrfStore{}
	s.mgr.SetStore(store)
	id := mustEnsure(t, s.mgr, "tenant-a").ID
	if _, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"tenant-a"}})); err != nil {
		t.Fatalf("VrfDelete: %v", err)
	}
	last := store.saved[len(store.saved)-1]
	if len(last.VRFs) != 0 || last.NextID <= id {
		t.Errorf("saved %+v, want no VRFs and a next id above %d", last, id)
	}
}

// A removal whose save fails stays in effect in memory and in the data plane,
// still emits the uncovered-member warning for a closed VRF with an attached
// port, returns an error saying the write failed, and the retry after the disk
// recovers saves it.
func TestVrfServer_AcRemoveSaveFailureKeepsTheRemoval(t *testing.T) {
	s, prog, _ := newTestVrfServerFull()
	store := &fakeVrfStore{}
	s.mgr.SetStore(store)
	fixture := func() (vrf.Links, error) {
		return vrf.Links{
			11:  {Name: "eth1", XDP: true, Master: 100},
			100: {Name: "tenant-a", IsVrf: true, VrfTable: 100},
		}, nil
	}
	s.links = fixture
	s.members = portsOf(fixture)
	s.linkByName = linkOf(fixture)
	s.linkByIndex = linkByIndexOf(fixture)
	s.SetDeviceAttached(func(name string) (uint32, bool) {
		if name == "eth1" {
			return 11, true
		}
		return 0, false
	})
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))
	ctx := context.Background()
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	ac := &v1.VrfAc{InterfaceName: "eth1"}
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: "tenant-a", Ac: ac})); err != nil {
		t.Fatal(err)
	}
	logs.TakeAll()
	store.err = errors.New("disk full")
	remove := func() error {
		_, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "tenant-a", Ac: ac}))
		return err
	}
	err := remove()
	if connect.CodeOf(err) != connect.CodeInternal || !strings.Contains(err.Error(), "not written") {
		t.Fatalf("VrfAcRemove with a failing store: %v, want Internal saying the file was not written", err)
	}
	if v, _ := s.mgr.Get("tenant-a"); len(v.ACs) != 0 || len(prog.mapping) != 0 {
		t.Fatalf("removal not in effect: ACs %v, map %v", v.ACs, prog.mapping)
	}
	if got := logs.FilterMessageSnippet("is not an access circuit of its VRF").All(); len(got) != 1 || got[0].ContextMap()["interface"] != "eth1" {
		t.Errorf("warnings on save-failing VrfAcRemove = %v, want one for eth1", logs.All())
	}
	store.err = nil
	if err := remove(); err != nil {
		t.Fatalf("retry after the disk recovered: %v", err)
	}
	if last := store.saved[len(store.saved)-1].VRFs; len(last) != 1 || len(last[0].RuntimeACs) != 0 {
		t.Errorf("saved %+v, want tenant-a without ACs", last)
	}
}

// A delete whose save fails is reported as deleted and as not saved, and the
// retry saves it instead of calling the VRF unknown.
func TestVrfServer_DeleteSaveFailureIsDeletedAndRetryable(t *testing.T) {
	s, _ := newTestVrfServer()
	store := &fakeVrfStore{}
	s.mgr.SetStore(store)
	mustEnsure(t, s.mgr, "tenant-a")
	if err := s.mgr.Save(); err != nil {
		t.Fatal(err)
	}
	store.err = errors.New("disk full")
	del := func() *v1.VrfDeleteResponse {
		resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"tenant-a"}}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	got := del()
	if !slices.Equal(got.DeletedNames, []string{"tenant-a"}) || len(got.Errors) != 1 || !strings.Contains(got.Errors[0].Reason, "not written") {
		t.Fatalf("delete with a failing store = %+v, want deleted plus a not-saved error", got)
	}
	if _, ok := s.mgr.Get("tenant-a"); ok {
		t.Fatal("VRF still present")
	}
	got = del() // the disk is still full
	if !slices.Equal(got.DeletedNames, []string{"tenant-a"}) || len(got.Errors) != 1 {
		t.Fatalf("retry with a failing store = %+v", got)
	}
	store.err = nil
	if got = del(); len(got.Errors) != 0 || !slices.Equal(got.DeletedNames, []string{"tenant-a"}) {
		t.Fatalf("retry after the disk recovered = %+v, want deleted", got)
	}
	if last := store.saved[len(store.saved)-1]; len(last.VRFs) != 0 {
		t.Errorf("saved %+v, want the VRF gone", last)
	}
	if got = del(); len(got.Errors) != 1 || !strings.Contains(got.Errors[0].Reason, "unknown VRF") {
		t.Errorf("delete after the save = %+v, want unknown VRF", got)
	}
}

// A create whose save fails returns the VRF it created with the error, and
// the retry saves it.
func TestVrfServer_CreateSaveFailureReturnsTheVRF(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	store := &fakeVrfStore{err: errors.New("disk full")}
	s.mgr.SetStore(store)
	create := func() *v1.VrfCreateResponse {
		resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf-a", TableId: 100}}}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	got := create()
	if len(got.Created) != 1 || got.Created[0].GetVrfId() == 0 || len(got.Errors) != 1 || !strings.Contains(got.Errors[0].Reason, "not written") {
		t.Fatalf("create with a failing store = %+v, want the VRF plus a not-saved error", got)
	}
	id := got.Created[0].GetVrfId()
	store.err = nil
	if got = create(); len(got.Errors) != 0 || len(got.Created) != 1 || got.Created[0].GetVrfId() != id {
		t.Fatalf("retry = %+v, want vrf-a with id %d", got, id)
	}
	if last := store.saved[len(store.saved)-1]; len(last.VRFs) != 1 || last.VRFs[0].ID != id {
		t.Errorf("saved %+v", last)
	}
}

// A bridge attach whose save fails stays attached, and the retry saves it.
func TestVrfServer_BridgeAttachSaveFailureIsRetryable(t *testing.T) {
	s, _, fdb, _, _ := newTestVrfServerBridge(nil)
	store := &fakeVrfStore{err: errors.New("disk full")}
	s.mgr.SetStore(store)
	attach := func() error {
		_, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
			VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100}}))
		return err
	}
	if err := attach(); connect.CodeOf(err) != connect.CodeInternal || !strings.Contains(err.Error(), "not written") {
		t.Fatalf("attach with a failing store: %v", err)
	}
	if v, ok := s.mgr.Get("evi-100"); !ok || v.Bridge == nil || fdb.byBd[100] != 42 {
		t.Fatalf("attach not in effect: %+v, registered %v", v, fdb.byBd)
	}
	store.err = nil
	if err := attach(); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if last := store.saved[len(store.saved)-1]; len(last.VRFs) != 1 || last.VRFs[0].Name != "evi-100" {
		t.Errorf("saved %+v", last)
	}
}

// An attach whose bridge is in place but whose record could not be saved
// attaches the facet, registers the bridge and reports that the state file
// was not written; the facet then blocks the VRF delete and can be detached.
func TestVrfServer_BridgeAttachUnsavedBridgeRecordKeepsTheFacet(t *testing.T) {
	hook := &fakeEvpnBridge{}
	s, bridges, fdb, bindings, _ := newTestVrfServerBridge(hook)
	bindings.bindings["evi-100"] = vrfbgp.Binding{
		VRFName: "evi-100",
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionBoth}}},
		},
	}
	bridges.persistErr = errors.New("disk full")
	_, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100}}))
	if connect.CodeOf(err) != connect.CodeInternal || !strings.Contains(err.Error(), "not written") || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("attach with an unsaved bridge record: %v, want Internal not written", err)
	}
	if v, ok := s.mgr.Get("evi-100"); !ok || v.Bridge == nil || v.Bridge.Ifindex != 42 || fdb.byBd[100] != 42 || !hook.enabled[100] {
		t.Fatalf("attach not in effect: %+v, registered %v, EVPN %v", v, fdb.byBd, hook.enabled)
	}
	// The VRF delete is refused while the bridge is attached; the binding
	// would refuse it too, so it goes first.
	delete(bindings.bindings, "evi-100")
	resp, err := s.VrfDelete(context.Background(), connect.NewRequest(&v1.VrfDeleteRequest{Names: []string{"evi-100"}}))
	if err != nil || len(resp.Msg.Errors) != 1 || !strings.Contains(resp.Msg.Errors[0].Reason, "bridge") {
		t.Fatalf("delete of the VRF: %v %+v, want refused while the bridge is attached", err, resp)
	}
	if _, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"})); err != nil {
		t.Fatalf("detach: %v", err)
	}
}

// An AC add whose reconcile fails takes back the VRF it created and saves the
// retired id, so a restart cannot hand it to another VRF.
func TestVrfServer_AcAddReconcileFailureSavesTheRetiredID(t *testing.T) {
	s, _ := newTestVrfServer()
	store := &fakeVrfStore{}
	s.mgr.SetStore(store)
	_, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{Name: "typo", Ac: &v1.VrfAc{InterfaceName: "typo0"}}))
	if err == nil {
		t.Fatal("VrfAcAdd of an unresolvable interface succeeded")
	}
	if _, ok := s.mgr.Get("typo"); ok {
		t.Error("the VRF the failed add created is still there")
	}
	if len(store.saved) == 0 {
		t.Fatal("nothing saved after the failed add")
	}
	if last := store.saved[len(store.saved)-1]; len(last.VRFs) != 0 || last.NextID < 2 {
		t.Errorf("saved %+v, want no VRF and the id 1 retired", last)
	}
	// An existing VRF stays when an AC add to it fails.
	mustEnsure(t, s.mgr, "kept")
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{Name: "kept", Ac: &v1.VrfAc{InterfaceName: "typo0"}})); err == nil {
		t.Fatal("VrfAcAdd of an unresolvable interface succeeded")
	}
	if _, ok := s.mgr.Get("kept"); !ok {
		t.Error("a failed AC add removed an existing VRF")
	}
}

func mustEnsure(t *testing.T, m *vrf.Manager, name string) vrf.VRF {
	t.Helper()
	v, err := m.Ensure(name)
	if err != nil {
		t.Fatalf("Ensure(%q): %v", name, err)
	}
	return v
}

// The member check: the normal sequence (create with members, then add the
// AC) warns nothing; VrfShow lists the uncovered member meanwhile; an AC
// removal that leaves the attached member uncovered warns once, naming it.
func TestVrfServer_MemberChecks(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	// The first create gets device ifindex 100; eth1 (ifindex 11) is its
	// attached member.
	s.links = func() (vrf.Links, error) {
		return vrf.Links{11: {Name: "eth1", XDP: true, Master: 100}, 100: {Name: "vrf-cust", IsVrf: true, VrfTable: 100}}, nil
	}
	s.members = portsOf(s.links)
	s.linkByName = linkOf(s.links)
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))
	ctx := context.Background()
	if _, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100, Members: []string{"eth1"}}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	show := func() []string {
		t.Helper()
		resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{}))
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range resp.Msg.GetVrfs() {
			if v.GetName() == "vrf-cust" {
				return v.GetMembersWithoutAc()
			}
		}
		return nil
	}
	if got := show(); !slices.Equal(got, []string{"eth1"}) {
		t.Errorf("VrfShow before the AC: members_without_ac = %v, want [eth1]", got)
	}
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth1"}})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	if got := show(); len(got) != 0 {
		t.Errorf("VrfShow with the AC: members_without_ac = %v, want none", got)
	}
	if logs.Len() != 0 {
		t.Errorf("create then ac-add warned: %v", logs.All())
	}
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth1"}})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}
	got := logs.FilterMessageSnippet("is not an access circuit of its VRF").All()
	if len(got) != 1 || got[0].ContextMap()["interface"] != "eth1" || got[0].ContextMap()["vrf"] != "vrf-cust" {
		t.Errorf("warnings after the removal = %v, want one for vrf-cust / eth1", logs.All())
	}
}

// VrfShow lists an open VRF's attached member without an AC too: local SIDs
// take its packets. An AC removal from an open VRF still warns nothing.
func TestVrfServer_ShowListsAnOpenVRFPort(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	s.links = func() (vrf.Links, error) {
		return vrf.Links{11: {Name: "eth1", XDP: true, Master: 100}, 100: {Name: "vrf-open", IsVrf: true, VrfTable: 100}}, nil
	}
	s.members = portsOf(s.links)
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))
	ctx := context.Background()
	if _, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-open", TableId: 100, Members: []string{"eth1"}, NoUnreachableDefault: true}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if v := resp.Msg.GetVrfs(); len(v) != 1 || !slices.Equal(v[0].GetMembersWithoutAc(), []string{"eth1"}) {
		t.Errorf("VrfShow = %v, want vrf-open with members_without_ac [eth1]", v)
	}
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: "vrf-open", Ac: &v1.VrfAc{InterfaceName: "eth1"}})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "vrf-open", Ac: &v1.VrfAc{InterfaceName: "eth1"}})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}
	if logs.Len() != 0 {
		t.Errorf("an open VRF's AC removal warned: %v", logs.All())
	}
}

// portsOf answers the member read from a full set of links as the kernel
// does: the ports of the device, and the parents of their VLAN
// subinterfaces.
func portsOf(links func() (vrf.Links, error)) func(uint32) (vrf.Links, error) {
	return func(dev uint32) (vrf.Links, error) {
		all, err := links()
		if err != nil {
			return nil, err
		}
		out := vrf.Links{}
		for i, l := range all {
			if l.Master == dev {
				out[i] = l
			}
		}
		var vlans []vrf.LinkInfo
		for _, l := range out {
			vlans = append(vlans, l)
		}
		for _, l := range vlans {
			if p, ok := all[l.VLANOf]; ok && l.VLANOf != 0 {
				out[l.VLANOf] = p
			}
		}
		return out, nil
	}
}

// linkOf answers a single-interface lookup from a full set of links as
// SnapshotLink does.
func linkOf(links func() (vrf.Links, error)) func(string) (vrf.Links, error) {
	return func(name string) (vrf.Links, error) {
		all, err := links()
		if err != nil {
			return nil, err
		}
		for i, l := range all {
			if l.Name == name {
				return vrf.Links{i: l}, nil
			}
		}
		return vrf.Links{}, nil
	}
}

// linkByIndexOf answers a single-interface lookup by ifindex from a full set
// of links as SnapshotLinkByIndex does.
func linkByIndexOf(links func() (vrf.Links, error)) func(uint32) (vrf.Links, error) {
	return func(ifindex uint32) (vrf.Links, error) {
		all, err := links()
		if err != nil {
			return nil, err
		}
		if l, ok := all[ifindex]; ok {
			return vrf.Links{ifindex: l}, nil
		}
		return vrf.Links{}, nil
	}
}

// An AC removal on an attached interface checks only what the removed AC
// covered: an untagged AC reads only that one link by ifindex (no VRF port
// dump), a VLAN AC reads the VRF's ports and warns only for the removed VLAN
// (without re-warning unrelated uncovered members), and a VRF that opted out
// of the unreachable default reads nothing.
func TestVrfServer_ACRemoveReadsOnlyTheVRFPorts(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	fixture := func() (vrf.Links, error) {
		return vrf.Links{
			11:  {Name: "eth1", XDP: true, Master: 100},
			10:  {Name: "eth0", XDP: true},
			13:  {Name: "eth0.7", Master: 100, VLANOf: 10, VLANID: 7},
			100: {Name: "vrf-cust", IsVrf: true, VrfTable: 100},
		}, nil
	}
	full := 0
	s.links = func() (vrf.Links, error) { full++; return fixture() }
	var read []uint32
	ports := portsOf(fixture)
	s.members = func(dev uint32) (vrf.Links, error) { read = append(read, dev); return ports(dev) }
	var lookedUp []uint32
	byIndex := linkByIndexOf(fixture)
	s.linkByIndex = func(idx uint32) (vrf.Links, error) { lookedUp = append(lookedUp, idx); return byIndex(idx) }
	// The only read by name is the closed VRF's device, once per removal.
	var byName []string
	devByName := linkOf(fixture)
	s.linkByName = func(name string) (vrf.Links, error) { byName = append(byName, name); return devByName(name) }
	s.SetDeviceAttached(func(name string) (uint32, bool) {
		switch name {
		case "eth0":
			return 10, true
		case "eth1":
			return 11, true
		default:
			return 0, false
		}
	})
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))
	ctx := context.Background()
	for _, v := range []*v1.Vrf{{Name: "vrf-cust", TableId: 100}, {Name: "vrf-open", TableId: 200, NoUnreachableDefault: true}} {
		if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{v}})); err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("VrfCreate %s: %v %v", v.Name, err, resp.Msg.GetErrors())
		}
	}
	for _, ac := range []struct {
		vrf string
		ac  *v1.VrfAc
	}{
		{"vrf-cust", &v1.VrfAc{InterfaceName: "eth1"}},
		{"vrf-cust", &v1.VrfAc{InterfaceName: "eth0", Vlan: 7}},
		{"vrf-open", &v1.VrfAc{InterfaceName: "eth0", Vlan: 9}},
	} {
		if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: ac.vrf, Ac: ac.ac})); err != nil {
			t.Fatalf("VrfAcAdd %s %v: %v", ac.vrf, ac.ac, err)
		}
	}
	full, read, lookedUp, byName = 0, nil, nil, nil
	logs.TakeAll()

	for _, ac := range []*v1.VrfAc{{InterfaceName: "eth1"}, {InterfaceName: "eth0", Vlan: 7}} {
		if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "vrf-cust", Ac: ac})); err != nil {
			t.Fatalf("VrfAcRemove %v: %v", ac, err)
		}
	}
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "vrf-open", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 9}})); err != nil {
		t.Fatalf("VrfAcRemove vrf-open: %v", err)
	}
	if full != 0 {
		t.Errorf("the AC removals listed every link %d times, want 0", full)
	}
	if !slices.Equal(lookedUp, []uint32{11}) {
		t.Errorf("single-link lookups %v, want [11] for the untagged AC", lookedUp)
	}
	if !slices.Equal(read, []uint32{100}) {
		t.Errorf("member dumps %v, want [100] only for the VLAN AC removal", read)
	}
	if !slices.Equal(byName, []string{"vrf-cust", "vrf-cust"}) {
		t.Errorf("reads by name %v, want the closed VRF's device once per removal, none for the open VRF", byName)
	}
	var warned []string
	for _, e := range logs.FilterMessageSnippet("is not an access circuit of its VRF").All() {
		warned = append(warned, e.ContextMap()["interface"].(string))
	}
	if !slices.Equal(warned, []string{"eth1", "eth0.7"}) {
		t.Errorf("warned for %v, want [eth1 eth0.7] without re-warning eth1", warned)
	}
}

// TestVrfServer_ACRemoveSkipsRTNLWhenDetached verifies the Pod DEL path: once
// DetachDevice has cleanly removed the pod veth from Vinbero's attached set,
// removing its AC from a closed VRF makes zero RTNL calls (neither dumpPorts
// nor single-link lookup) and emits no warning, while VrfShow still reports
// any uncovered attached member.
func TestVrfServer_ACRemoveSkipsRTNLWhenDetached(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	s.resolve = func(name string) (uint32, error) {
		switch name {
		case "eth1":
			return 11, nil
		case "vb0":
			return 20, nil
		default:
			return 0, fmt.Errorf("no such interface %q", name)
		}
	}
	attached := map[string]uint32{"vb0": 20, "eth1": 11}
	fixture := func() (vrf.Links, error) {
		_, vbAttached := attached["vb0"]
		return vrf.Links{
			11:  {Name: "eth1", XDP: true, Master: 100},
			20:  {Name: "vb0", XDP: vbAttached, Master: 100},
			100: {Name: "vrf-cust", IsVrf: true, VrfTable: 100},
		}, nil
	}
	fullCalls, memberCalls, linkNameCalls, linkIdxCalls := 0, 0, 0, 0
	s.links = func() (vrf.Links, error) { fullCalls++; return fixture() }
	ports := portsOf(fixture)
	byName := linkOf(fixture)
	byIndex := linkByIndexOf(fixture)
	s.members = func(dev uint32) (vrf.Links, error) { memberCalls++; return ports(dev) }
	s.linkByName = func(name string) (vrf.Links, error) { linkNameCalls++; return byName(name) }
	s.linkByIndex = func(idx uint32) (vrf.Links, error) { linkIdxCalls++; return byIndex(idx) }
	s.SetDeviceAttached(func(name string) (uint32, bool) { idx, ok := attached[name]; return idx, ok })
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))

	ctx := context.Background()
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "vb0"},
	})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}

	// Pod DEL order: DetachDevice runs first, then VrfAcRemove.
	delete(attached, "vb0")
	fullCalls, memberCalls, linkNameCalls, linkIdxCalls = 0, 0, 0, 0
	logs.TakeAll()

	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "vb0"},
	})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}
	if fullCalls != 0 || memberCalls != 0 || linkNameCalls != 0 || linkIdxCalls != 0 {
		t.Fatalf("detached VrfAcRemove made RTNL calls: full=%d members=%d byName=%d byIndex=%d, want 0/0/0/0",
			fullCalls, memberCalls, linkNameCalls, linkIdxCalls)
	}
	if logs.Len() != 0 {
		t.Errorf("detached VrfAcRemove logged warnings (should not re-warn eth1): %v", logs.All())
	}

	// VrfShow still inspects kernel links and reports the uncovered eth1.
	resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatalf("VrfShow: %v", err)
	}
	if got := resp.Msg.GetVrfs()[0].GetMembersWithoutAc(); !slices.Equal(got, []string{"eth1"}) {
		t.Errorf("VrfShow members_without_ac = %v, want [eth1]", got)
	}

	// Warning runs after VrfServer.mu is unlocked: a callback inside linkByIndex
	// must be able to acquire s.mu without deadlocking.
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth1"},
	})); err != nil {
		t.Fatalf("VrfAcAdd eth1: %v", err)
	}
	lockFree := false
	s.linkByIndex = func(idx uint32) (vrf.Links, error) {
		s.mu.Lock()
		lockFree = true
		s.mu.Unlock()
		return byIndex(idx)
	}
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth1"},
	})); err != nil {
		t.Fatalf("VrfAcRemove eth1: %v", err)
	}
	if !lockFree {
		t.Error("warnMembersWithoutAC did not run linkByIndex")
	}
	if got := logs.FilterMessageSnippet("is not an access circuit of its VRF").All(); len(got) != 1 || got[0].ContextMap()["interface"] != "eth1" {
		t.Errorf("attached eth1 removal warnings = %v, want one for eth1", logs.All())
	}
}

// TestVrfServer_ACRemoveWarnsOnRenamedAttachedInterface verifies that removing
// an AC by its original name still warns if the attached interface was renamed
// in the kernel — both for untagged ports (checked by ifindex, 0 dumps) and
// for VLAN subinterfaces whose parent was renamed (without warning unrelated
// members or sibling VLANs).
func TestVrfServer_ACRemoveWarnsOnRenamedAttachedInterface(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	eth1Name := "eth1"
	eth0Name := "eth0"
	fixture := func() (vrf.Links, error) {
		return vrf.Links{
			11:  {Name: eth1Name, XDP: true, Master: 100},
			10:  {Name: eth0Name, XDP: true},
			13:  {Name: "eth0.7", Master: 100, VLANOf: 10, VLANID: 7},
			14:  {Name: "eth0.8", Master: 100, VLANOf: 10, VLANID: 8},
			15:  {Name: "eth2", XDP: true, Master: 100},
			100: {Name: "vrf-cust", IsVrf: true, VrfTable: 100},
		}, nil
	}
	fullCalls := 0
	var memberCalls, idxCalls []uint32
	s.links = func() (vrf.Links, error) { fullCalls++; return fixture() }
	ports := portsOf(fixture)
	byIndex := linkByIndexOf(fixture)
	s.members = func(dev uint32) (vrf.Links, error) { memberCalls = append(memberCalls, dev); return ports(dev) }
	s.linkByIndex = func(idx uint32) (vrf.Links, error) { idxCalls = append(idxCalls, idx); return byIndex(idx) }
	s.linkByName = linkOf(fixture) // the VRF's device, read by name
	s.SetDeviceAttached(func(name string) (uint32, bool) {
		switch name {
		case "eth0":
			return 10, true
		case "eth1":
			return 11, true
		default:
			return 0, false
		}
	})
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))
	ctx := context.Background()
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	for _, ac := range []*v1.VrfAc{{InterfaceName: "eth1"}, {InterfaceName: "eth0", Vlan: 7}} {
		if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: "vrf-cust", Ac: ac})); err != nil {
			t.Fatalf("VrfAcAdd %v: %v", ac, err)
		}
	}

	// Rename both attached interfaces in the kernel; ifindexes 11 and 10 stay
	// unchanged and Vinbero's attachment records still track them under the
	// names used at AttachDevice time.
	eth1Name = "eth1-renamed"
	eth0Name = "eth0-renamed"
	fullCalls, memberCalls, idxCalls = 0, nil, nil
	logs.TakeAll()

	// 1. Untagged AC removed under old name "eth1": must look up ifindex 11 and warn.
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth1"},
	})); err != nil {
		t.Fatalf("VrfAcRemove untagged eth1: %v", err)
	}
	if fullCalls != 0 || len(memberCalls) != 0 || !slices.Equal(idxCalls, []uint32{11}) {
		t.Fatalf("renamed untagged AC calls: full=%d members=%v byIndex=%v, want 0/[]/[11]",
			fullCalls, memberCalls, idxCalls)
	}
	if got := logs.FilterMessageSnippet("is not an access circuit of its VRF").All(); len(got) != 1 || got[0].ContextMap()["interface"] != "eth1-renamed" {
		t.Fatalf("renamed untagged AC warnings = %v, want single warning for eth1-renamed", logs.All())
	}

	// 2. VLAN AC removed under old parent name "eth0" VLAN 7: must warn eth0.7
	// only (not sibling eth0.8 and not unrelated eth2 or eth1-renamed).
	logs.TakeAll()
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 7},
	})); err != nil {
		t.Fatalf("VrfAcRemove VLAN eth0.7: %v", err)
	}
	if !slices.Equal(memberCalls, []uint32{100}) {
		t.Fatalf("renamed VLAN AC member dumps = %v, want [100]", memberCalls)
	}
	if got := logs.FilterMessageSnippet("is not an access circuit of its VRF").All(); len(got) != 1 || got[0].ContextMap()["interface"] != "eth0.7" {
		t.Fatalf("renamed VLAN AC warnings = %v, want single warning for eth0.7", logs.All())
	}
}

// TestVrfServer_ACRemoveWarnsOnUncertainDetach verifies both conservative
// fallbacks when attachment state is uncertain: a known ifindex (e.g. failed
// Unpin on detach) queries that link by ifindex and warns if XDP is still
// active, and an unknown ifindex (0, true) falls back to checking the VRF's
// ports.
func TestVrfServer_ACRemoveWarnsOnUncertainDetach(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	s.resolve = func(name string) (uint32, error) {
		switch name {
		case "vb0":
			return 20, nil
		case "eth1":
			return 11, nil
		default:
			return 0, fmt.Errorf("no such interface %q", name)
		}
	}
	fixture := func() (vrf.Links, error) {
		return vrf.Links{
			20:  {Name: "vb0", XDP: true, Master: 100},
			11:  {Name: "eth1", XDP: true, Master: 100},
			100: {Name: "vrf-cust", IsVrf: true, VrfTable: 100},
		}, nil
	}
	var memberCalls, idxCalls []uint32
	ports := portsOf(fixture)
	byIndex := linkByIndexOf(fixture)
	s.links = fixture
	s.members = func(dev uint32) (vrf.Links, error) { memberCalls = append(memberCalls, dev); return ports(dev) }
	s.linkByIndex = func(idx uint32) (vrf.Links, error) { idxCalls = append(idxCalls, idx); return byIndex(idx) }
	s.linkByName = linkOf(fixture) // the VRF's device, read by name
	s.SetDeviceAttached(func(name string) (uint32, bool) {
		switch name {
		case "vb0":
			return 20, true // failed detach retained ifindex
		case "eth1":
			return 0, true // uncertain with unknown ifindex
		default:
			return 0, false
		}
	})
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))
	ctx := context.Background()
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	for _, ifname := range []string{"vb0", "eth1"} {
		if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
			Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: ifname},
		})); err != nil {
			t.Fatalf("VrfAcAdd %s: %v", ifname, err)
		}
	}
	logs.TakeAll()

	// 1. Uncertain detach with known ifindex 20: checks ifindex 20 and warns.
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "vb0"},
	})); err != nil {
		t.Fatalf("VrfAcRemove vb0: %v", err)
	}
	if !slices.Equal(idxCalls, []uint32{20}) || len(memberCalls) != 0 {
		t.Fatalf("known-ifindex uncertain detach calls: byIndex=%v members=%v, want [20]/[]", idxCalls, memberCalls)
	}
	if got := logs.FilterMessageSnippet("is not an access circuit of its VRF").All(); len(got) != 1 || got[0].ContextMap()["interface"] != "vb0" {
		t.Fatalf("known-ifindex uncertain detach warnings = %v, want one for vb0", logs.All())
	}

	// 2. Uncertain attach with unknown ifindex (0, true): falls back to VRF port dump.
	logs.TakeAll()
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "vrf-cust", Ac: &v1.VrfAc{InterfaceName: "eth1"},
	})); err != nil {
		t.Fatalf("VrfAcRemove eth1: %v", err)
	}
	if !slices.Equal(memberCalls, []uint32{100}) {
		t.Fatalf("unknown-ifindex uncertain attach member dumps = %v, want [100]", memberCalls)
	}
	var warned []string
	for _, e := range logs.FilterMessageSnippet("is not an access circuit of its VRF").All() {
		warned = append(warned, e.ContextMap()["interface"].(string))
	}
	if !slices.Contains(warned, "eth1") {
		t.Fatalf("unknown-ifindex uncertain attach warnings = %v, want eth1 included", warned)
	}
}

// A create refuses to enslave a port that carries an L2 headend circuit
// into a VRF whose table ends in the unreachable default; with the opt-out,
// or with the tables open, it goes ahead.
func TestVrfServer_CreateRefusesL2CircuitMember(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	s.SetL2CircuitPorts(func() ([]uint32, error) { return []uint32{10}, nil }) // eth0
	ctx := context.Background()
	resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-a", TableId: 100, Members: []string{"eth0"}}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Errors) != 1 || !strings.Contains(resp.Msg.Errors[0].Reason, "carries an L2 headend circuit") || len(dev.created) != 0 {
		t.Errorf("errors = %v, created = %v; want the L2-circuit refusal before any device", resp.Msg.Errors, dev.created)
	}
	resp, err = s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-b", TableId: 200, Members: []string{"eth0"}, NoUnreachableDefault: true}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Errorf("opted-out create: %v %v", err, resp.Msg.GetErrors())
	}
	s.mgr.SetTablesClosed(false)
	resp, err = s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-c", TableId: 300, Members: []string{"eth0"}}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Errorf("create with open tables: %v %v", err, resp.Msg.GetErrors())
	}
}

// The L2 guard also covers an adopt: a port the kernel already has in the
// device carries a circuit, the request names no members. And an opted-out
// VRF on a table another managed VRF closes is closed too.
func TestVrfServer_CreateRefusesL2CircuitOnExistingPort(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	s.SetL2CircuitPorts(func() ([]uint32, error) { return []uint32{51}, nil })
	s.links = func() (vrf.Links, error) {
		return vrf.Links{50: {Name: "vrf-u", IsVrf: true, VrfTable: 100}, 51: {Name: "eth5", Master: 50}}, nil
	}
	ctx := context.Background()
	resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf-u", TableId: 100}}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Errors) != 1 || !strings.Contains(resp.Msg.Errors[0].Reason, `port "eth5" carries an L2 headend circuit`) || len(dev.created) != 0 {
		t.Errorf("adopt: errors %v, created %v; want the refusal for eth5", resp.Msg.Errors, dev.created)
	}

	s.SetL2CircuitPorts(func() ([]uint32, error) { return []uint32{10}, nil }) // eth0
	if resp, err = s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf-closed", TableId: 600}}})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate vrf-closed: %v %v", err, resp.Msg.GetErrors())
	}
	resp, err = s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{
		Name: "vrf-shared", TableId: 600, Members: []string{"eth0"}, NoUnreachableDefault: true,
	}}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Errors) != 1 || !strings.Contains(resp.Msg.Errors[0].Reason, "carries an L2 headend circuit") {
		t.Errorf("opted-out VRF on a closed table: errors %v, want the refusal", resp.Msg.Errors)
	}
}

// Closing a table checks the ports of every VRF device on it: vrf-a (here a
// device Vinbero does not manage, or one that opted out) on table 600 has a
// circuit on eth6, and vrf-b on the same table without the opt-out would
// close the table under that circuit.
func TestVrfServer_CreateRefusesClosingSharedTable(t *testing.T) {
	s, _, dev := newTestVrfServerFull()
	s.SetL2CircuitPorts(func() ([]uint32, error) { return []uint32{61}, nil })
	s.links = func() (vrf.Links, error) {
		return vrf.Links{
			60: {Name: "vrf-a", IsVrf: true, VrfTable: 600},
			61: {Name: "eth6", Master: 60},
		}, nil
	}
	ctx := context.Background()
	resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf-b", TableId: 600}}}))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Errors) != 1 || !strings.Contains(resp.Msg.Errors[0].Reason, `port "eth6" carries an L2 headend circuit`) || len(dev.created) != 0 {
		t.Errorf("errors %v, created %v; want the refusal for vrf-a's eth6", resp.Msg.Errors, dev.created)
	}
	// With the opt-out the table stays open: allowed.
	resp, err = s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf-c", TableId: 600, NoUnreachableDefault: true}}}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Errorf("opted-out create: %v %v", err, resp.Msg.GetErrors())
	}
}

// VrfShow reports a table the boot held open for an L2 headend circuit on
// the VRFs that ask for the unreachable default.
func TestVrfServer_ShowTableHeldOpen(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	ctx := context.Background()
	for _, v := range []*v1.Vrf{{Name: "vrf-a", TableId: 600}, {Name: "vrf-o", TableId: 600, NoUnreachableDefault: true}} {
		if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{v}})); err != nil || len(resp.Msg.Errors) != 0 {
			t.Fatalf("VrfCreate %s: %v %v", v.Name, err, resp.Msg.GetErrors())
		}
	}
	s.mgr.SetTablesHeldOpen(func() map[uint32]string {
		return map[uint32]string{600: "L2 headend circuit {eth6, vlan 0} on a port of VRF vrf-a"}
	})
	resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range resp.Msg.Vrfs {
		got[v.Name] = v.TableHeldOpen
	}
	if !strings.Contains(got["vrf-a"], "{eth6, vlan 0}") || got["vrf-o"] != "" {
		t.Errorf("table_held_open = %v, want the circuit on vrf-a only", got)
	}
}

// VrfShow reports the members the start dropped on the VRF whose device or
// bridge recorded them.
func TestVrfServer_ShowDroppedMembers(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	ctx := context.Background()
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{Vrfs: []*v1.Vrf{{Name: "vrf-a", TableId: 600}, {Name: "vrf-b", TableId: 601}}})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	if _, err := s.VrfBridgeAttach(ctx, connect.NewRequest(&v1.VrfBridgeAttachRequest{VrfName: "vrf-a", Bridge: &v1.Bridge{Name: "br-a", BdId: 100}})); err != nil {
		t.Fatal(err)
	}
	s.SetDroppedMembers(func() []netresource.DroppedMember {
		return []netresource.DroppedMember{
			{Device: "br-a", Name: "eth7", Reason: "its AC is in VRF vrf-b"},
			{Device: "vrf-a", Name: "eth6", Reason: "it has another master, br-op"},
			{Device: "br-gone", Name: "eth8"},
		}
	})
	resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{SkipMemberCheck: true}))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, v := range resp.Msg.Vrfs {
		for _, d := range v.DroppedMembers {
			got[v.Name] += d.InterfaceName + " of " + d.Device + ": " + d.Reason + "; "
		}
	}
	if want := "eth6 of vrf-a: it has another master, br-op; eth7 of br-a: its AC is in VRF vrf-b; "; got["vrf-a"] != want || len(got) != 1 {
		t.Errorf("dropped_members = %v, want %q on vrf-a only", got, want)
	}
}

func TestServerShowsTheStartsDroppedMembers(t *testing.T) {
	resMgr, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(&config.Config{}, nil, resMgr, nil, locator.NewManager(), vrfbgp.NewManager(), nil, nil, nil, nil, nil, nil, nil, nil, nil, zap.NewNop())
	s.Setup()
	if s.vrfSrv.dropped == nil {
		t.Error("the VRF service does not list the members the start dropped")
	}
}

// An AC added with remove_with_interface says so in the answers, is saved
// with the mark, and goes at the next AC change after its interface is gone;
// a repeated add takes the request's mark.
func TestVrfServer_AcRemovedWithInterface(t *testing.T) {
	s, _ := newTestVrfServer()
	store := &fakeVrfStore{}
	s.mgr.SetStore(store)
	present := map[string]uint32{"vb-a": noHostIfindex + 1, "vb-b": noHostIfindex + 2, "tap0": noHostIfindex + 3}
	s.resolve = func(n string) (uint32, error) {
		if i, ok := present[n]; ok {
			return i, nil
		}
		return 0, fmt.Errorf("%w: %s", vrf.ErrInterfaceGone, n)
	}
	ctx := context.Background()
	add := func(name string, withIf bool) *v1.Vrf {
		t.Helper()
		resp, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
			Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: name, RemoveWithInterface: withIf},
		}))
		if err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
		return resp.Msg.GetVrf()
	}
	marked := func(v *v1.Vrf, name string) bool {
		return slices.ContainsFunc(v.GetAcs(), func(ac *v1.VrfAc) bool {
			return ac.GetInterfaceName() == name && ac.GetRemoveWithInterface()
		})
	}
	if v := add("vb-a", true); !marked(v, "vb-a") {
		t.Errorf("VrfAcAdd answer %v does not mark vb-a", v.GetAcs())
	}
	add("tap0", false)
	if v := add("vb-b", false); marked(v, "vb-b") {
		t.Error("vb-b marked without asking")
	}
	if v := add("vb-b", true); !marked(v, "vb-b") {
		t.Error("a repeated add did not take the mark")
	}
	saved := store.saved[len(store.saved)-1].VRFs[0]
	if !slices.Equal(saved.RemoveWithInterface, []vrf.AC{{Interface: "vb-a"}, {Interface: "vb-b"}}) {
		t.Errorf("saved marks %v, want vb-a and vb-b", saved.RemoveWithInterface)
	}

	delete(present, "vb-a")
	delete(present, "tap0")
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "vb-b"},
	})); err != nil {
		t.Fatalf("remove vb-b: %v", err)
	}
	show, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatalf("VrfShow: %v", err)
	}
	var acs []string
	for _, v := range show.Msg.GetVrfs() {
		for _, ac := range v.GetAcs() {
			acs = append(acs, ac.GetInterfaceName())
		}
	}
	if !slices.Equal(acs, []string{"tap0"}) {
		t.Errorf("ACs after the change = %v, want only tap0 (vb-a went with its interface)", acs)
	}
	if last := store.saved[len(store.saved)-1].VRFs[0]; !slices.Equal(last.RuntimeACs, []vrf.AC{{Interface: "tap0"}}) {
		t.Errorf("saved %v, want only tap0", last.RuntimeACs)
	}
}

// A repeated add decides for its own reconcile: without the mark, an AC
// whose interface is already gone stays (skipped) instead of going.
func TestVrfServer_RepeatedAcAddDecidesBeforeTheReconcile(t *testing.T) {
	s, _ := newTestVrfServer()
	present := map[string]uint32{"vb-a": noHostIfindex + 1}
	s.resolve = func(n string) (uint32, error) {
		if i, ok := present[n]; ok {
			return i, nil
		}
		return 0, fmt.Errorf("%w: %s", vrf.ErrInterfaceGone, n)
	}
	ctx := context.Background()
	add := func(withIf bool) *v1.Vrf {
		t.Helper()
		resp, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
			Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "vb-a", RemoveWithInterface: withIf},
		}))
		if err != nil {
			t.Fatalf("add: %v", err)
		}
		return resp.Msg.GetVrf()
	}
	add(true)
	delete(present, "vb-a")
	if v := add(false); len(v.GetAcs()) != 1 || v.GetAcs()[0].GetRemoveWithInterface() {
		t.Errorf("ACs after the add without the mark = %v, want vb-a kept and unmarked", v.GetAcs())
	}
	if v := add(true); len(v.GetAcs()) != 0 {
		t.Errorf("ACs after the add with the mark = %v, want vb-a gone with its interface", v.GetAcs())
	}
}

// gatedVrfStore holds every write until gate is closed, as a slow disk does,
// and counts the states recorded.
type gatedVrfStore struct {
	gate   chan struct{}
	staged atomic.Int32
}

func (g *gatedVrfStore) StageVRFState(vrf.State) func() error {
	g.staged.Add(1)
	return func() error { <-g.gate; return nil }
}

func (g *gatedVrfStore) Synced() func() error {
	return func() error { <-g.gate; return nil }
}

// AC changes wait for the state file after letting go of the VRF lock: a
// second VrfAcAdd records its change while the first one's write is still
// pending, neither answers before the write is done, and an add that
// changes nothing waits for it too.
func TestVrfServer_AcChangesWaitForTheWriteOutsideTheLock(t *testing.T) {
	s, _ := newTestVrfServer()
	store := &gatedVrfStore{gate: make(chan struct{})}
	s.mgr.SetStore(store)
	ctx := context.Background()
	add := func(ifname string) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
				Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: ifname},
			}))
			done <- err
		}()
		return done
	}
	first := add("eth1")
	deadline := time.Now().Add(2 * time.Second)
	for store.staged.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	second := add("eth0")
	for store.staged.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if store.staged.Load() != 2 {
		t.Fatalf("the second VrfAcAdd did not record its change while the first waited for its write (%d recorded)", store.staged.Load())
	}
	again := add("eth1") // no change: the AC is there
	select {
	case err := <-first:
		t.Fatalf("VrfAcAdd answered before its write was done: %v", err)
	case err := <-second:
		t.Fatalf("VrfAcAdd answered before its write was done: %v", err)
	case err := <-again:
		t.Fatalf("an add that changed nothing answered before the earlier write was done: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(store.gate)
	for _, done := range []<-chan error{first, second, again} {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// An AC add that finds an AC gone with its interface records the removal
// but does not wait for its write under the VRF lock: a second add records
// its change meanwhile, and both answer only after the write.
func TestVrfServer_GoneACRemovalWaitsOutsideTheLock(t *testing.T) {
	s, _ := newTestVrfServer()
	s.mgr.SetStore(&fakeVrfStore{})
	present := map[string]uint32{"vb-a": noHostIfindex + 1, "vb-b": noHostIfindex + 2, "vb-c": noHostIfindex + 3}
	s.resolve = func(n string) (uint32, error) {
		if i, ok := present[n]; ok {
			return i, nil
		}
		return 0, fmt.Errorf("%w: %s", vrf.ErrInterfaceGone, n)
	}
	ctx := context.Background()
	add := func(name string) <-chan error {
		done := make(chan error, 1)
		go func() {
			_, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
				Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: name, RemoveWithInterface: true},
			}))
			done <- err
		}()
		return done
	}
	if err := <-add("vb-a"); err != nil {
		t.Fatal(err)
	}
	store := &gatedVrfStore{gate: make(chan struct{})}
	s.mgr.SetStore(store)
	delete(present, "vb-a")
	first := add("vb-b") // drops vb-a, then adds vb-b
	second := add("vb-c")
	deadline := time.Now().Add(2 * time.Second)
	for store.staged.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if n := store.staged.Load(); n < 3 {
		t.Fatalf("%d states recorded; the removal's write held the VRF lock", n)
	}
	select {
	case err := <-first:
		t.Fatalf("VrfAcAdd answered before the write: %v", err)
	case err := <-second:
		t.Fatalf("VrfAcAdd answered before the write: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(store.gate)
	for _, done := range []<-chan error{first, second} {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := s.mgr.Get("tenant-a"); !ok || s.mgr.IsRuntimeAC("tenant-a", vrf.AC{Interface: "vb-a"}) {
		t.Error("vb-a was not removed with its interface")
	}
}

// lazyVrfStore writes a recorded state only when a wait asks for it, as the
// state file's group commit does when no other caller writes.
type lazyVrfStore struct {
	pending *vrf.State
	saved   []vrf.State
}

func (l *lazyVrfStore) StageVRFState(st vrf.State) func() error {
	l.pending = &st
	return l.flush
}

func (l *lazyVrfStore) Synced() func() error { return l.flush }

func (l *lazyVrfStore) flush() error {
	if l.pending != nil {
		l.saved = append(l.saved, *l.pending)
		l.pending = nil
	}
	return nil
}

// The removal of an AC gone with its interface that a reconcile records is
// written by the RPCs that have no save of their own after it: the policy
// RPC (its saver writes nothing for a policy the config owns) and an AC RPC
// that rolls back.
func TestVrfServer_GoneACRemovalWrittenWithoutASaveOfItsOwn(t *testing.T) {
	ctx := context.Background()
	for name, call := range map[string]func(s *VrfServer) error{
		"policy": func(s *VrfServer) error {
			_, err := s.VrfSetPolicy(ctx, connect.NewRequest(&v1.VrfSetPolicyRequest{Policy: &v1.VrfPolicy{DefaultDeny: proto.Bool(false)}}))
			return err
		},
		"rollback": func(s *VrfServer) error {
			_, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{
				Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "vb-b"},
			}))
			if err == nil {
				return errors.New("the remove did not fail")
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newTestVrfServer()
			store := &lazyVrfStore{}
			s.mgr.SetStore(store)
			present := map[string]uint32{"vb-a": noHostIfindex + 1, "vb-b": noHostIfindex + 2, "vb-c": noHostIfindex + 3}
			flaky := 0
			s.resolve = func(n string) (uint32, error) {
				if n == "vb-c" && flaky > 0 {
					flaky--
					return 0, errors.New("netlink busy")
				}
				if i, ok := present[n]; ok {
					return i, nil
				}
				return 0, fmt.Errorf("%w: %s", vrf.ErrInterfaceGone, n)
			}
			for _, ifname := range []string{"vb-a", "vb-b", "vb-c"} {
				if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{
					Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: ifname, RemoveWithInterface: true},
				})); err != nil {
					t.Fatal(err)
				}
			}
			delete(present, "vb-a")
			if name == "rollback" {
				flaky = 1 // the first reconcile fails, the second drops vb-a
			}
			if err := call(s); err != nil {
				t.Fatal(err)
			}
			last := store.saved[len(store.saved)-1].VRFs[0]
			if slices.Contains(last.RuntimeACs, vrf.AC{Interface: "vb-a"}) {
				t.Errorf("the removal of vb-a was not written: saved %v", last.RuntimeACs)
			}
		})
	}
}

// VrfShow reads the host's interfaces once for the member check, unless the
// request skips it: then members_without_ac is empty, nothing is read, and
// the rest of the answer is the same.
func TestVrfServer_ShowSkipMemberCheck(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	dumps := 0
	s.links = func() (vrf.Links, error) {
		dumps++
		return vrf.Links{11: {Name: "eth1", XDP: true, Master: 100}, 100: {Name: "vrf-cust", IsVrf: true, VrfTable: 100}}, nil
	}
	ctx := context.Background()
	if _, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100, Members: []string{"eth1"}}},
	})); err != nil {
		t.Fatalf("VrfCreate: %v", err)
	}
	show := func(skip bool) *v1.VrfShowResponse {
		t.Helper()
		dumps = 0
		resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{SkipMemberCheck: skip}))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Msg
	}
	full := show(false)
	if dumps != 1 || len(full.GetVrfs()) != 1 || !slices.Equal(full.GetVrfs()[0].GetMembersWithoutAc(), []string{"eth1"}) {
		t.Fatalf("full show: %d link reads, %v; want 1 read and eth1 uncovered", dumps, full.GetVrfs())
	}
	light := show(true)
	if dumps != 0 {
		t.Errorf("show skipping the member check read the links %d times", dumps)
	}
	want := proto.Clone(full).(*v1.VrfShowResponse)
	want.GetVrfs()[0].MembersWithoutAc = nil
	if !proto.Equal(light, want) {
		t.Errorf("show skipping the member check = %v, want %v", light, want)
	}
}

type l3mdevKeeperCalls struct{ need [][]string }

func (k *l3mdevKeeperCalls) KeepL3mdevRule(need, _ []string, _ map[string][]uint32) {
	k.need = append(k.need, need)
}

// VrfCreate that gives an ingress-only VRF with ACs its kernel device tells
// the l3mdev rule keeper, which then counts the VRF.
func TestVrfServer_CreateDeviceForAVRFWithACsKeepsTheL3mdevRule(t *testing.T) {
	s, _ := newTestVrfServer()
	k := &l3mdevKeeperCalls{}
	s.mgr.SetL3mdevRuleKeeper(k)
	if _, err := s.VrfAcAdd(context.Background(), connect.NewRequest(&v1.VrfAcAddRequest{
		Name: "tenant-a", Ac: &v1.VrfAc{InterfaceName: "eth0", Vlan: 100},
	})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	resp, err := s.VrfCreate(context.Background(), connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "tenant-a", TableId: 100}},
	}))
	if err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	if len(k.need) == 0 || !slices.Equal(k.need[len(k.need)-1], []string{"tenant-a"}) {
		t.Errorf("keeper calls %v, want the last one to need [tenant-a]", k.need)
	}
}

// After an AC removal, the check reads the ports of the VRF's device found
// by name, not of the ifindex its record stored (100 here, now a bridge's):
// a device that moved is read where it is, and a device that is gone has no
// members to warn about.
func TestVrfServer_ACRemoveFindsTheDeviceByName(t *testing.T) {
	for _, tc := range []struct {
		name       string
		live       bool
		wantRead   []uint32
		wantWarned []string
	}{
		{"device moved", true, []uint32{300}, []string{"eth0.7"}},
		{"device gone", false, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := newTestVrfServerFull()
			fixture := func() (vrf.Links, error) {
				l := vrf.Links{
					10:  {Name: "eth0", XDP: true},
					100: {Name: "br0"},
					13:  {Name: "eth0.7", Master: 100, VLANOf: 10, VLANID: 7},
				}
				if tc.live {
					l[300] = vrf.LinkInfo{Name: "vrf-cust", IsVrf: true, VrfTable: 100}
					l[13] = vrf.LinkInfo{Name: "eth0.7", Master: 300, VLANOf: 10, VLANID: 7}
				}
				return l, nil
			}
			s.links = fixture
			ports := portsOf(fixture)
			var read []uint32
			s.members = func(dev uint32) (vrf.Links, error) { read = append(read, dev); return ports(dev) }
			s.linkByName = linkOf(fixture)
			s.linkByIndex = linkByIndexOf(fixture)
			s.SetDeviceAttached(func(name string) (uint32, bool) { return 10, name == "eth0" })
			core, logs := observer.New(zap.WarnLevel)
			s.SetLogger(zap.New(core))
			ctx := context.Background()
			if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
				Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100}},
			})); err != nil || len(resp.Msg.Errors) != 0 {
				t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
			}
			if v, _ := s.mgr.Get("vrf-cust"); v.Device == nil || v.Device.Ifindex != 100 {
				t.Fatalf("vrf-cust's record = %+v, want the stored ifindex 100", v.Device)
			}
			ac := &v1.VrfAc{InterfaceName: "eth0", Vlan: 7}
			if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: "vrf-cust", Ac: ac})); err != nil {
				t.Fatalf("VrfAcAdd: %v", err)
			}
			read = nil
			logs.TakeAll()
			if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "vrf-cust", Ac: ac})); err != nil {
				t.Fatalf("VrfAcRemove: %v", err)
			}
			if !slices.Equal(read, tc.wantRead) {
				t.Errorf("member dumps %v, want %v", read, tc.wantRead)
			}
			var warned []string
			for _, e := range logs.FilterMessageSnippet("is not an access circuit of its VRF").All() {
				warned = append(warned, e.ContextMap()["interface"].(string))
			}
			if !slices.Equal(warned, tc.wantWarned) {
				t.Errorf("warned for %v, want %v", warned, tc.wantWarned)
			}
		})
	}
}

// VrfShow does not list a port of the link that took a closed VRF's stored
// ifindex after its device went outside Vinbero.
func TestVrfServer_ShowIgnoresAStaleDevice(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	s.links = func() (vrf.Links, error) {
		return vrf.Links{11: {Name: "eth1", XDP: true, Master: 100}, 100: {Name: "br0"}}, nil
	}
	ctx := context.Background()
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	resp, err := s.VrfShow(ctx, connect.NewRequest(&v1.VrfShowRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if v := resp.Msg.GetVrfs(); len(v) != 1 || len(v[0].GetMembersWithoutAc()) != 0 {
		t.Errorf("VrfShow = %v, want vrf-cust with no members_without_ac", v)
	}
}

// A closed VRF's device renamed outside Vinbero: the AC removal finds no
// device by name, reads the one link at the stored ifindex, and warns that
// the device is not found by name; it names no member under the VRF.
func TestVrfServer_ACRemoveWarnsAboutARenamedDevice(t *testing.T) {
	s, _, _ := newTestVrfServerFull()
	fixture := func() (vrf.Links, error) {
		return vrf.Links{
			10:  {Name: "eth0", XDP: true},
			100: {Name: "vrf-cust-renamed", IsVrf: true, VrfTable: 100},
			13:  {Name: "eth0.7", Master: 100, VLANOf: 10, VLANID: 7},
		}, nil
	}
	s.links = fixture
	ports := portsOf(fixture)
	var read []uint32
	s.members = func(dev uint32) (vrf.Links, error) { read = append(read, dev); return ports(dev) }
	s.linkByName = linkOf(fixture)
	byIndex := linkByIndexOf(fixture)
	var lookedUp []uint32
	s.linkByIndex = func(idx uint32) (vrf.Links, error) { lookedUp = append(lookedUp, idx); return byIndex(idx) }
	s.SetDeviceAttached(func(name string) (uint32, bool) { return 10, name == "eth0" })
	core, logs := observer.New(zap.WarnLevel)
	s.SetLogger(zap.New(core))
	ctx := context.Background()
	if resp, err := s.VrfCreate(ctx, connect.NewRequest(&v1.VrfCreateRequest{
		Vrfs: []*v1.Vrf{{Name: "vrf-cust", TableId: 100}},
	})); err != nil || len(resp.Msg.Errors) != 0 {
		t.Fatalf("VrfCreate: %v %v", err, resp.Msg.GetErrors())
	}
	ac := &v1.VrfAc{InterfaceName: "eth0", Vlan: 7}
	if _, err := s.VrfAcAdd(ctx, connect.NewRequest(&v1.VrfAcAddRequest{Name: "vrf-cust", Ac: ac})); err != nil {
		t.Fatalf("VrfAcAdd: %v", err)
	}
	read, lookedUp = nil, nil
	logs.TakeAll()
	if _, err := s.VrfAcRemove(ctx, connect.NewRequest(&v1.VrfAcRemoveRequest{Name: "vrf-cust", Ac: ac})); err != nil {
		t.Fatalf("VrfAcRemove: %v", err)
	}
	if len(read) != 0 || !slices.Equal(lookedUp, []uint32{100}) {
		t.Errorf("reads: member dumps %v, by ifindex %v; want none and [100]", read, lookedUp)
	}
	if n := logs.FilterMessageSnippet("is not an access circuit of its VRF").Len(); n != 0 {
		t.Errorf("%d member warnings, want none: %v", n, logs.All())
	}
	dev := logs.FilterMessageSnippet("VRF device not found by name").All()
	if len(dev) != 1 || dev[0].ContextMap()["vrf"] != "vrf-cust" || dev[0].ContextMap()["device"] != "vrf-cust-renamed" {
		t.Errorf("warnings = %v, want one that vrf-cust's device is not found by name", logs.All())
	}
}

// The check a SID add runs warns, from its one read, about a VRF whose
// device sits renamed at its stored ifindex, and names no port under it.
func TestVrfPortCheckWarnsAboutARenamedDevice(t *testing.T) {
	m := vrf.NewManager()
	if _, err := m.SetDevice("blue", vrf.Device{TableID: 100, Ifindex: 20, NoUnreachableDefault: true}); err != nil {
		t.Fatal(err)
	}
	reads := 0
	read := func() (vrf.Links, error) {
		reads++
		return vrf.Links{
			9:  {Name: "eth9", XDP: true, Master: 20},
			20: {Name: "blue-renamed", IsVrf: true, VrfTable: 100},
		}, nil
	}
	core, logs := observer.New(zap.WarnLevel)
	ports, err := vrfPortCheck(m, &sync.Mutex{}, read, zap.New(core))()
	if err != nil || len(ports) != 0 || reads != 1 {
		t.Errorf("check = %v, %v after %d reads; want no port after one read", ports, err, reads)
	}
	if n := logs.FilterMessageSnippet("VRF device not found by name").Len(); n != 1 {
		t.Errorf("warnings = %v, want one that blue's device is not found by name", logs.All())
	}
}

// A bridge an IRB record still names cannot be deleted: that refusal is a
// precondition, not an internal failure, and the error names the detach that
// frees the bridge.
func TestVrfServer_BridgeDetachIRBInUseIsFailedPrecondition(t *testing.T) {
	s, bridges, _, _, _ := newTestVrfServerBridge(nil)
	if _, err := s.VrfBridgeAttach(context.Background(), connect.NewRequest(&v1.VrfBridgeAttachRequest{
		VrfName: "evi-100", Bridge: &v1.Bridge{Name: "br100", BdId: 100},
	})); err != nil {
		t.Fatalf("VrfBridgeAttach: %v", err)
	}
	bridges.deleteErr = fmt.Errorf("br100 is the bridge of the IRB on bridge br100 (VRF evi-100): %w; detach the IRB first (vinbero vrf irb-detach --vrf evi-100)", netresource.ErrIRBInUse)
	_, err := s.VrfBridgeDetach(context.Background(), connect.NewRequest(&v1.VrfBridgeDetachRequest{VrfName: "evi-100"}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition || !strings.Contains(err.Error(), "irb-detach") {
		t.Fatalf("detach with an IRB using the bridge: %v, want FailedPrecondition naming the IRB detach", err)
	}
}
