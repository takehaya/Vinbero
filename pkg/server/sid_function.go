package server

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf/btf"
	"github.com/vishvananda/netlink"
	"go.uber.org/zap"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// sidFunctionErrorIdentifier picks a stable string for the OperationError
// TriggerPrefix field so a batched SidFunctionCreate response can be
// correlated back to its input. trigger_prefix is the natural choice
// when it is set; for locator_ref requests that fail before
// materialization the prefix is empty, so we fall back to the locator
// name (prefixed) which is recoverable to the operator's input.
func sidFunctionErrorIdentifier(sidFunc *v1.SidFunction) string {
	if p := sidFunc.GetTriggerPrefix(); p != "" {
		return p
	}
	if ref := sidFunc.GetLocatorRef(); ref != nil {
		return "locator:" + ref.GetName()
	}
	return ""
}

// parseLocatorSID extracts the 128-bit address from a /128 trigger_prefix
// minted by resolveLocatorRef so it can be looked up against the binding
// table. Non-/128 prefixes (legacy operator-built SIDs) return an error
// the caller treats as "not a locator binding".
func parseLocatorSID(prefix string) (netip.Addr, error) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return netip.Addr{}, err
	}
	if p.Bits() != 128 {
		return netip.Addr{}, fmt.Errorf("locator SID must be /128, got %s", prefix)
	}
	return p.Addr(), nil
}

// AuxTypeLookup resolves a plugin slot to its BTF aux struct so the
// SidFunction handler can encode plugin_aux_json without a hard
// dependency on the full PluginServer. *PluginServer implements it.
type AuxTypeLookup interface {
	AuxType(mapType string, slot uint32) *btf.Struct
}

// SidFunctionServer implements the SidFunctionServiceHandler interface
type SidFunctionServer struct {
	mapOps     *bpf.MapOperations
	pluginAux  AuxTypeLookup
	locatorMgr *locator.Manager
	logger     *zap.Logger
	// mu serializes the create/delete/flush mutation handlers so the
	// proxy return-circuit lifecycle stays consistent: the same-SID
	// re-bind in CreateServiceIngress is a read-then-write, and the
	// capture-then-delete / capture-then-flush ordering would otherwise
	// race a concurrent unbind. Zero value is usable.
	mu sync.Mutex
	// locators keeps the locators registered over the API in the state
	// file; nil saves nothing. Called under mu.
	locators LocatorStore
	// afterCircuitRead runs between the proxy circuit read and the delete
	// in removeOneSidFunction; nil outside tests.
	afterCircuitRead func(prefix string)
	// afterCircuitBind runs between the proxy circuit bind and the SID
	// write in createOneSidFunction, and an error it returns fails the
	// create there; nil outside tests.
	afterCircuitBind func(prefix string) error
	// vrfPorts lists the VRF member ports whose packets local SIDs take
	// (vrf.Manager.SIDPortsWithoutAC); nil checks nothing.
	vrfPorts     func() ([]vrf.SIDPort, error)
	onClaimedSID func(netip.Addr)
	// followers re-advertise the routes whose attributes come from the SID
	// function covering their SID or from its locator, after a create,
	// delete, flush, hold release or locator change.
	followers []SidFunctionFollower
}

// SetSidFunctionFollowers installs the servers whose local routes take
// attributes from the SID function covering their SID (the MUP ISD and DSD).
// Call before serving.
func (s *SidFunctionServer) SetSidFunctionFollowers(f ...SidFunctionFollower) {
	s.followers = f
}

// followSidFunctions hands the trigger prefixes a create, delete, flush,
// hold release or locator change touched to the followers. It runs after mu is released, and whether or not
// the change succeeded: a follower only re-advertises what the maps now
// give another attribute.
func (s *SidFunctionServer) followSidFunctions(ctx context.Context, prefixes ...string) {
	if len(s.followers) == 0 {
		return
	}
	parsed := parseSidPrefixes(prefixes)
	if len(parsed) == 0 {
		return
	}
	ctx = context.WithoutCancel(ctx)
	for _, f := range s.followers {
		f.FollowSidFunctions(ctx, parsed)
	}
}

// SetVRFPortCheck installs the lister SidFunctionCreate uses to name the
// VRF member ports a new local SID without a VRF takes packets from. Call
// before serving.
func (s *SidFunctionServer) SetVRFPortCheck(fn func() ([]vrf.SIDPort, error)) {
	s.vrfPorts = fn
}

// LocatorStore keeps the locators registered over the API across a restart.
// Each call writes the state file and fails, changing nothing, when it
// cannot; a locator the config declares is not saved.
type LocatorStore interface {
	SaveLocator(loc locator.Locator) error
	ForgetLocator(name string) error
}

// SetLocatorStore hands the server the store LocatorCreate and LocatorDelete
// save to. Call before serving.
func (s *SidFunctionServer) SetLocatorStore(store LocatorStore) {
	s.locators = store
}

// NewSidFunctionServer creates a new SidFunctionServer. pluginAux may be
// nil (plugin_aux_json then fails loudly). locatorMgr may also be nil,
// in which case any SidFunctionCreate carrying a locator_ref is rejected
// with a clear error -- legacy direct trigger_prefix requests still go
// through. logger may be nil (a no-op logger is used).
func NewSidFunctionServer(mapOps *bpf.MapOperations, pluginAux AuxTypeLookup, locatorMgr *locator.Manager, logger *zap.Logger) *SidFunctionServer {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &SidFunctionServer{mapOps: mapOps, pluginAux: pluginAux, locatorMgr: locatorMgr, logger: logger}
}

// SidFunctionCreate creates SID function entries
func (s *SidFunctionServer) SidFunctionCreate(
	ctx context.Context,
	req *connect.Request[v1.SidFunctionCreateRequest],
) (*connect.Response[v1.SidFunctionCreateResponse], error) {
	resp, err := s.createSidFunctions(req.Msg.SidFunctions)
	// A request item names the prefix it wrote, also when a locator_ref
	// allocated it (resolveLocatorRef writes it in).
	prefixes := make([]string, 0, len(req.Msg.SidFunctions))
	for _, sf := range req.Msg.SidFunctions {
		prefixes = append(prefixes, sf.GetTriggerPrefix())
	}
	s.followSidFunctions(ctx, prefixes...)
	if err != nil {
		return nil, err
	}
	s.warnSIDPorts(resp.Created)
	s.warnIgnoredDXVrfName(resp.Created)
	return connect.NewResponse(resp), nil
}

// createSidFunctions is SidFunctionCreate's change, under mu.
func (s *SidFunctionServer) createSidFunctions(sidFuncs []*v1.SidFunction) (*v1.SidFunctionCreateResponse, error) {
	resp := &v1.SidFunctionCreateResponse{
		Created: make([]*v1.SidFunction, 0),
		Errors:  make([]*v1.OperationError, 0),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, sidFunc := range sidFuncs {
		// Named before resolveLocatorRef writes the allocated address in: a
		// failed locator_ref create is known by its locator, not by an
		// address it has already given back.
		ident := sidFunctionErrorIdentifier(sidFunc)
		if err := s.createOneSidFunction(sidFunc); err != nil {
			// A connect.Error means the request itself is malformed at
			// the server-config level (e.g. locator_ref given but
			// LocatorService not wired up) and per-item recovery is not
			// meaningful -- bubble up so the client sees the precise
			// status code instead of a per-entry error string.
			var cerr *connect.Error
			if errors.As(err, &cerr) {
				return nil, cerr
			}
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: ident,
				Reason:        err.Error(),
			})
			continue
		}
		resp.Created = append(resp.Created, sidFunc)
	}

	return resp, nil
}

// warnSIDPorts names the VRF member ports that the created local SIDs
// without a VRF take packets from: their lookups for those packets follow
// the host's rules, into the VRF's table with the l3mdev rule and into main
// without it. The links are read only when such a SID was created, and
// outside mu.
func (s *SidFunctionServer) warnSIDPorts(created []*v1.SidFunction) {
	if s.vrfPorts == nil {
		return
	}
	var sids []string
	for _, f := range created {
		if takesVRFPortPackets(f) {
			sids = append(sids, sidFunctionErrorIdentifier(f))
		}
	}
	if len(sids) == 0 {
		return
	}
	ports, err := s.vrfPorts()
	if err != nil {
		s.logger.Warn("cannot check the VRF member ports for the new local SIDs", zap.Error(err))
		return
	}
	if len(ports) == 0 {
		return
	}
	names := make([]string, 0, len(ports))
	for _, p := range ports {
		names = append(names, p.VRF+"/"+p.Interface)
	}
	s.logger.Warn("local SIDs without a VRF take packets from VRF member ports that are not access circuits: "+
		"their lookups for those packets follow the host's rules, into the VRF's table with the l3mdev rule "+
		"and into main without it; make each port an AC of its VRF (vbctl vrf ac-add / vrfs.entries[].acs) "+
		"or take it out of the VRF device",
		zap.Strings("sids", sids), zap.Strings("ports", names))
}

// warnIgnoredDXVrfName names the created End.DX4 and End.DX6 SIDs that
// were given a vrf_name. Neither behavior stores it or looks the
// decapsulated packet up in a VRF. Such SIDs are accepted because they
// forward today; the warning says that the field does nothing.
func (s *SidFunctionServer) warnIgnoredDXVrfName(created []*v1.SidFunction) {
	var sids []string
	for _, f := range created {
		if ignoresDXVrfName(f) {
			sids = append(sids, sidFunctionErrorIdentifier(f))
		}
	}
	if len(sids) == 0 {
		return
	}
	s.logger.Warn("End.DX4 / End.DX6 SIDs were created with vrf_name, which they ignore: "+
		"they do not look the decapsulated packet up in a VRF; use End.DT4 / End.DT6 for that",
		zap.Strings("sids", sids))
}

// ignoresDXVrfName reports an End.DX4 or End.DX6 that sets vrf_name,
// which neither behavior reads.
func ignoresDXVrfName(f *v1.SidFunction) bool {
	switch f.GetAction() {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX6:
		return f.GetVrfName() != ""
	}
	return false
}

// takesVRFPortPackets reports a local SID that looks a packet up on the
// port it came in on. vrf_name moves the lookup to the VRF's device only for
// the behaviours that use it (End.T, End.DT4/DT6/DT46, uT, End.T(REP)); the
// others ignore or refuse it. The L2 behaviours forward without a FIB lookup,
// End.AM sends to its static MAC, End.AS/End.AD look up only an L3 inner
// packet without a service_mac, and an unspecified action, End.M.GTP6.D.Di,
// End.BM, End.S and End.BPF hand their packets to the kernel. A vrf_name that names a device
// other than a VRF is taken as a VRF here.
func takesVRFPortPackets(f *v1.SidFunction) bool {
	switch f.GetAction() {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE:
		return f.GetVrfName() == ""
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2V,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM,
		// No program, or one that only checks the packet: it goes to the
		// kernel.
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_UNSPECIFIED,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D_DI,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_BM,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_S,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_BPF:
		return false
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD:
		return f.GetServiceMac() == "" && f.GetInnerType() != v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET
	}
	return true
}

// createOneSidFunction owns the per-entry lifecycle of a SidFunctionCreate
// request. The defer-based rollback ensures any locator function we
// claimed at the top is returned to the pool on any downstream failure,
// removing the need for hand-mirrored rollback calls at each error path.
func (s *SidFunctionServer) createOneSidFunction(sidFunc *v1.SidFunction) error {
	// Taken before resolveLocatorRef writes the allocated trigger_prefix in.
	id, err := operatorIdentity(sidFunc)
	if err != nil {
		return err
	}
	// Output only: the response echoes the request, whose index (a Get result
	// created again) is not the one this create allocates.
	sidFunc.AuxIndex = 0
	releaseLocatorSID, err := s.resolveLocatorRefFor(sidFunc, id, s.usableFor(id))
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			releaseLocatorSID()
		}
	}()
	// Every later step reads trigger_prefix; refuse an IPv4 or IPv4-mapped
	// one before any of them does (the install refuses it again).
	if err := bpf.ValidateSIDPrefix(sidFunc.TriggerPrefix); err != nil {
		return err
	}
	sidFunc.TriggerPrefix = sidPrefixText(sidFunc.TriggerPrefix)

	entry, aux, err := s.protoToEntry(sidFunc)
	if err != nil {
		return err
	}

	// A uA entry consumes a function CSID out of its locator just like a
	// service SID does, so claim it from the same allocator. A locator_ref
	// entry's allocation in resolveLocatorRef IS that claim; claiming again
	// would collide with itself.
	releaseUsidFn := func() {}
	if sidFunc.GetLocatorRef() == nil {
		releaseUsidFn, err = s.claimUsidFunction(sidFunc)
	}
	if err != nil {
		return err
	}
	defer func() {
		if !committed {
			releaseUsidFn()
		}
	}()

	// This upsert may be replacing a uA with a different action. The claim
	// above is a no-op then (only uA claims), and the later delete would not
	// release it either, because by then the entry is not a uA -- the CSID
	// would leak for good. Note the replacement here and undo it once the
	// new entry is live.
	hadUsidClaim, err := s.usidClaimIsOurs(sidFunc.TriggerPrefix)
	if err != nil {
		return err
	}
	replacesUsidClaim := hadUsidClaim &&
		!usidClaimAction(v1.Srv6LocalAction(entry.Action))

	// Capture the circuit the existing entry for this trigger_prefix (if
	// any) already owns. CreateSidFunction is an upsert, so a re-create
	// that moves the SID to a different circuit — or turns it into a
	// non-proxy action — must unbind the old circuit or it is orphaned
	// forever (a permanent black-hole on that port, surviving restart via
	// the pinned map).
	// The entry is also what learned the End.AD cache row of its circuit.
	replaced, hadOldCircuit := s.captureProxyEntry(sidFunc.TriggerPrefix)

	// Proxy SIDs bind their return circuit before the SID goes live so the
	// draft's one-proxy-per-IFACE-IN rule is enforced atomically
	// (CreateServiceIngress uses a no-exist update). The defer unbinds it
	// again when any later step fails.
	proxy := isProxyAction(v1.Srv6LocalAction(entry.Action))
	if proxy {
		unbind, err := s.bindProxyCircuit(sidFunc)
		if err != nil {
			return err
		}
		defer func() {
			if !committed {
				unbind()
			}
		}()
	}
	if s.afterCircuitBind != nil {
		if err := s.afterCircuitBind(sidFunc.TriggerPrefix); err != nil {
			return err
		}
	}

	if err := s.writeSidFunction(sidFunc, entry, aux, id); err != nil {
		return err
	}
	committed = true

	// The End.AD cache row of the circuit holds the outer header forward
	// packets had for the entry the write replaced, which took them until
	// now. Unless that entry was the same proxy on the same circuit with
	// the same inner type, the header is stale: drop the row. Deciding by
	// the replaced entry, not by the binding, also covers a binding
	// already changed by an earlier create that stopped before its write.
	if proxy && !replaced.learnsLike(entry, aux) {
		_ = s.mapOps.DeleteAdCache(sidFunc.GetIfaceIn(), uint16(sidFunc.GetVlanIn()))
	}

	// The uA that used to live here is gone, so its function CSID goes back
	// to the locator pool.
	if replacesUsidClaim && s.locatorMgr != nil {
		if p, err := netip.ParsePrefix(sidFunc.TriggerPrefix); err == nil {
			s.locatorMgr.ReleaseSID(p.Masked().Addr())
		}
	}

	// The SID is live on its new circuit. If it previously owned a
	// different circuit (moved, or became a non-proxy action), drop the
	// stale binding now. Skip when the circuit is unchanged: the bind
	// above already replaced it (same-SID re-bind).
	if hadOldCircuit {
		s.unbindSupersededCircuit(sidFunc, entry, replaced.svc.IfaceIn, replaced.svc.VlanIn)
	}
	return nil
}

// bindProxyCircuit binds the return circuit of the proxy SID sidFunc and
// returns how to undo the bind: a fresh bind is unbound, a same-SID re-bind
// restores the previous binding instead of leaving the circuit
// half-updated.
func (s *SidFunctionServer) bindProxyCircuit(sidFunc *v1.SidFunction) (undo func(), err error) {
	ingress, err := s.buildServiceIngress(sidFunc)
	if err != nil {
		return nil, err
	}
	ifaceIn := sidFunc.GetIfaceIn()
	vlanIn := uint16(sidFunc.GetVlanIn())
	prev, err := s.mapOps.CreateServiceIngress(ifaceIn, vlanIn, ingress)
	if err != nil {
		return nil, err
	}
	return func() {
		if prev == nil {
			_ = s.mapOps.DeleteServiceIngress(ifaceIn, vlanIn)
		} else {
			_ = s.mapOps.RestoreServiceIngress(ifaceIn, vlanIn, prev)
		}
	}, nil
}

// writeSidFunction writes the SID entry of sidFunc owned by the RPC and
// installed for id.
//
// plugin_aux_index path: aux already owned by the PluginAux RPC
// lifecycle. CreateSidFunctionWithAuxIndexAs verifies the owner tag
// atomically with the bind so a racing Free cannot reassign the idx.
// SID functions live in the endpoint LPM map, so the owner tag is
// always derived against MapTypeEndpoint. Headend plugins (if they
// gain a separate plugin_aux_index path in the future) will need
// their own bind helper with a different map_type.
func (s *SidFunctionServer) writeSidFunction(sidFunc *v1.SidFunction, entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, id sidhold.Identity) error {
	if sidFunc.PluginAuxIndex != 0 {
		owner := bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, uint32(sidFunc.Action))
		return s.mapOps.CreateSidFunctionWithAuxIndexAs(sidFunc.TriggerPrefix, entry, owner, bpf.OwnerRPC, id)
	}
	return s.mapOps.CreateSidFunctionAs(sidFunc.TriggerPrefix, entry, aux, bpf.OwnerRPC, id)
}

// unbindSupersededCircuit drops the binding of the circuit oldIf/oldVlan
// that the SID sidFunc owned before this create, unless the new entry is a
// proxy on that same circuit. A failed unbind is logged.
func (s *SidFunctionServer) unbindSupersededCircuit(sidFunc *v1.SidFunction, entry *bpf.SidFunctionEntry, oldIf uint32, oldVlan uint16) {
	newProxy := isProxyAction(v1.Srv6LocalAction(entry.Action))
	newIf := sidFunc.GetIfaceIn()
	newVlan := uint16(sidFunc.GetVlanIn())
	if newProxy && oldIf == newIf && oldVlan == newVlan {
		return
	}
	if err := s.mapOps.DeleteServiceIngress(oldIf, oldVlan); err != nil {
		s.logger.Warn("failed to unbind the superseded proxy return circuit",
			zap.String("trigger_prefix", sidFunc.TriggerPrefix),
			zap.Uint32("iface_in", oldIf), zap.Uint32("vlan_in", uint32(oldVlan)),
			zap.Error(err))
	}
}

func isReplaceLocatorAction(action v1.Srv6LocalAction) bool {
	switch action {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE:
		return true
	}
	return false
}

func (s *SidFunctionServer) getUsidLocator(name string, action v1.Srv6LocalAction) (locator.Locator, error) {
	loc, ok := s.locatorMgr.Get(name)
	if !ok {
		return locator.Locator{}, fmt.Errorf("locator %q: %w", name, locator.ErrLocatorNotFound)
	}
	if isReplaceLocatorAction(action) {
		if loc.Behavior != locator.BehaviorReplaceCSID && loc.Behavior != locator.BehaviorUSID {
			return locator.Locator{}, fmt.Errorf("locator %q: %s from locator_ref needs a replace_csid or usid locator; a classic locator's SIDs are /128 service SIDs", name, action)
		}
		return loc, nil
	}
	if loc.Behavior != locator.BehaviorUSID {
		return locator.Locator{}, fmt.Errorf("locator %q: %s from locator_ref needs a usid locator; a classic locator's SIDs are /128 service SIDs", name, action)
	}
	return loc, nil
}

func (s *SidFunctionServer) allocateUsidFunctionPrefix(
	sidFunc *v1.SidFunction,
	loc locator.Locator,
	action v1.Srv6LocalAction,
	requested *uint32,
	usable func(netip.Prefix) error,
) (func(), error) {
	noop := func() {}
	name := sidFunc.GetLocatorRef().GetName()
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA ||
		action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS {
		if err := applyUsidLocatorShape(sidFunc, loc, name); err != nil {
			return noop, err
		}
	} else {
		if err := applyReplaceCsidShape(sidFunc, loc, name); err != nil {
			return noop, err
		}
	}
	prefixBits := int(loc.BlockLen) + int(loc.NodeLen) + int(loc.FunctionLen)
	sid, _, err := s.locatorMgr.AllocateUsableSID(name, requested, usable)
	if err != nil {
		// SidFunctionCreate is an upsert: a pinned function whose CSID
		// is already held by this very entry re-resolves to the same
		// prefix without allocating (and without a rollback that would
		// release the live entry's claim).
		prefix, ours, oerr := s.pinnedFunctionIsOurs(loc, prefixBits, requested, err)
		if oerr != nil {
			return noop, oerr
		}
		if ours {
			sidFunc.TriggerPrefix = prefix
			return noop, nil
		}
		return noop, fmt.Errorf("locator %q: %w", name, err)
	}
	sidFunc.TriggerPrefix = netip.PrefixFrom(sid, prefixBits).String()
	return func() { s.locatorMgr.ReleaseSID(sid) }, nil
}

func applyUsidLocatorShape(sidFunc *v1.SidFunction, loc locator.Locator, name string) error {
	if sidFunc.UsidBlockLen != nil && *sidFunc.UsidBlockLen != uint32(loc.BlockLen) {
		return fmt.Errorf("usid_block_len %d contradicts locator %q (block %d)", *sidFunc.UsidBlockLen, name, loc.BlockLen)
	}
	if sidFunc.CsidLen != nil && *sidFunc.CsidLen != uint32(loc.NodeLen) {
		return fmt.Errorf("csid_len %d contradicts locator %q (csid %d)", *sidFunc.CsidLen, name, loc.NodeLen)
	}
	if sidFunc.UsidBlockLen == nil {
		bl := uint32(loc.BlockLen)
		sidFunc.UsidBlockLen = &bl
	}
	if sidFunc.CsidLen == nil {
		cl := uint32(loc.NodeLen)
		sidFunc.CsidLen = &cl
	}
	return nil
}

func applyReplaceCsidShape(sidFunc *v1.SidFunction, loc locator.Locator, name string) error {
	if loc.Behavior == locator.BehaviorReplaceCSID {
		return applyReplaceCsidLocatorShape(sidFunc, loc, name)
	}
	if uint16(loc.NodeLen)+uint16(loc.FunctionLen) != 32 {
		return fmt.Errorf("locator %q (node_len=%d, function_len=%d) cannot mint a 32-bit REPLACE-CSID (requires node_len + function_len == 32)",
			name, loc.NodeLen, loc.FunctionLen)
	}
	if sidFunc.CsidLen != nil && *sidFunc.CsidLen != 32 {
		return fmt.Errorf("locator_ref REPLACE-CSID mints csid_len 32 only (got %d)", *sidFunc.CsidLen)
	}
	if sidFunc.UsidBlockLen != nil && *sidFunc.UsidBlockLen != uint32(loc.BlockLen) {
		return fmt.Errorf("usid_block_len %d contradicts locator %q (block %d)", *sidFunc.UsidBlockLen, name, loc.BlockLen)
	}
	if sidFunc.UsidBlockLen == nil {
		bl := uint32(loc.BlockLen)
		sidFunc.UsidBlockLen = &bl
	}
	return nil
}

func applyReplaceCsidLocatorShape(sidFunc *v1.SidFunction, loc locator.Locator, name string) error {
	csidBits, ok := loc.ReplaceCSIDLenBits()
	if !ok {
		return fmt.Errorf("locator %q (node_len=%d, function_len=%d) has unsupported REPLACE-CSID length",
			name, loc.NodeLen, loc.FunctionLen)
	}
	wantCSID := uint32(csidBits)
	if sidFunc.CsidLen != nil && *sidFunc.CsidLen != wantCSID {
		return fmt.Errorf("csid_len %d contradicts locator %q (csid %d)", *sidFunc.CsidLen, name, wantCSID)
	}
	if sidFunc.UsidBlockLen != nil && *sidFunc.UsidBlockLen != uint32(loc.BlockLen) {
		return fmt.Errorf("usid_block_len %d contradicts locator %q (block %d)", *sidFunc.UsidBlockLen, name, loc.BlockLen)
	}
	if sidFunc.UsidBlockLen == nil {
		bl := uint32(loc.BlockLen)
		sidFunc.UsidBlockLen = &bl
	}
	if sidFunc.CsidLen == nil {
		sidFunc.CsidLen = &wantCSID
	}
	return nil
}

// pinnedFunctionIsOurs reports, for an allocation of the pinned function
// requested that failed with allocErr, whether the function is in use by
// the uA entry at its own prefix (prefixBits long), and returns that
// prefix. Any other failure, or a function whose prefix cannot be built,
// is not ours. The error is that of the claim lookup.
func (s *SidFunctionServer) pinnedFunctionIsOurs(loc locator.Locator, prefixBits int, requested *uint32, allocErr error) (string, bool, error) {
	if requested == nil || !errors.Is(allocErr, locator.ErrFunctionInUse) {
		return "", false, nil
	}
	reSid, berr := loc.BuildSID(*requested)
	if berr != nil {
		return "", false, nil
	}
	prefix := netip.PrefixFrom(reSid, prefixBits).String()
	ours, oerr := s.usidClaimIsOurs(prefix)
	if oerr != nil {
		return "", false, oerr
	}
	return prefix, ours, nil
}

// pinnedAddressIsOurs reports the /128 prefix a pinned classic locator_ref
// address materializes to when id's own installed entry holds that address:
// the repeat of a request that was installed already. An unpinned request,
// any other allocation failure, and an address the locator cannot build are
// not ours.
func (s *SidFunctionServer) pinnedAddressIsOurs(name string, requested *uint32, allocErr error, id sidhold.Identity) (string, error) {
	if requested == nil || s.mapOps == nil || id == sidhold.Anonymous ||
		!errors.Is(allocErr, locator.ErrFunctionInUse) {
		return "", nil
	}
	loc, ok := s.locatorMgr.Get(name)
	if !ok {
		return "", nil
	}
	sid, err := loc.BuildSID(*requested)
	if err != nil {
		return "", nil
	}
	prefix := sid.String() + "/128"
	owner, identity, installed, err := s.mapOps.SidFunctionIdentity(prefix)
	if err != nil {
		return "", fmt.Errorf("read the SID at %s: %w", prefix, err)
	}
	if !installed || owner != bpf.OwnerRPC || identity != id {
		return "", nil
	}
	return prefix, nil
}

// resolveLocatorRef materializes a SID prefix from sidFunc.LocatorRef and
// returns the rollback that undoes whatever it allocated. It is
// resolveLocatorRefFor without an identity or a usable check. The shape is
// action-dependent:
//
//   - classic actions: mint a full 128-bit service SID, materialized as a
//     /128 trigger_prefix (works for both locator behaviors; a uSID
//     locator's zero-padded /128 is exactly the terminal-uDT/uDX form)
//   - uN / uT: the uSID locator's own prefix (block + node, e.g. /48).
//     Nothing is allocated -- the locator prefix IS the trigger.
//   - uA and the /64-shaped REPLACE behaviors: mint a function CSID from
//     the uSID locator and materialize block + node + function as a /64.
//     The allocation doubles as the uSID claim, so claimUsidFunction is
//     skipped for locator_ref entries.
func (s *SidFunctionServer) resolveLocatorRef(sidFunc *v1.SidFunction) (func(), error) {
	return s.resolveLocatorRefFor(sidFunc, sidhold.Anonymous, nil)
}

// usableFor returns the check an allocation for the request identity id
// makes before handing out an address (R16), or nil without map operations.
func (s *SidFunctionServer) usableFor(id sidhold.Identity) func(netip.Prefix) error {
	if s.mapOps == nil {
		return nil
	}
	return func(fn netip.Prefix) error { return s.mapOps.SidAddressUsable(fn, bpf.OwnerRPC, id) }
}

// resolveLocatorRefFor is resolveLocatorRef with usable asked about every
// address it allocates (AllocateUsableSID), and with a pinned address that
// allocation refuses accepted when id's own entry is installed there: a
// client that lost the response repeats the same request, and the repeat is
// an upsert of the address the pinned function names.
func (s *SidFunctionServer) resolveLocatorRefFor(sidFunc *v1.SidFunction, id sidhold.Identity, usable func(netip.Prefix) error) (func(), error) {
	noop := func() {}
	ref := sidFunc.GetLocatorRef()
	if ref == nil {
		if sidFunc.GetTriggerPrefix() == "" {
			return noop, fmt.Errorf("either trigger_prefix or locator_ref must be set")
		}
		return noop, nil
	}
	if s.locatorMgr == nil {
		return noop, connect.NewError(connect.CodeFailedPrecondition,
			errors.New("locator_ref requires LocatorService to be wired up"))
	}
	if sidFunc.GetTriggerPrefix() != "" {
		return noop, fmt.Errorf("locator_ref and trigger_prefix are mutually exclusive")
	}
	var requested *uint32
	if ref.Function != nil {
		v := ref.GetFunction()
		requested = &v
	}

	action := v1.Srv6LocalAction(sidFunc.Action)
	switch action {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS:
		loc, err := s.getUsidLocator(ref.GetName(), action)
		if err != nil {
			return noop, err
		}
		if requested != nil {
			return noop, fmt.Errorf("uN/uT/End.LBS carry no function CSID; locator_ref.function is not applicable")
		}
		if err := applyUsidLocatorShape(sidFunc, loc, ref.GetName()); err != nil {
			return noop, err
		}
		sidFunc.TriggerPrefix = loc.Prefix.String()
		return noop, nil

	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE:
		loc, err := s.getUsidLocator(ref.GetName(), action)
		if err != nil {
			return noop, err
		}
		return s.allocateUsidFunctionPrefix(sidFunc, loc, action, requested, usable)
	}

	sid, _, err := s.locatorMgr.AllocateUsableSID(ref.GetName(), requested, usable)
	if err != nil {
		// The repeat of a request that pinned this function finds its own
		// entry at the address and is an upsert of it, not a collision.
		ours, oerr := s.pinnedAddressIsOurs(ref.GetName(), requested, err, id)
		if oerr != nil {
			return noop, oerr
		}
		if ours != "" {
			sidFunc.TriggerPrefix = ours
			return noop, nil
		}
		return noop, fmt.Errorf("locator %q: %w", ref.GetName(), err)
	}
	// 128-bit SID materializes as a /128 trigger_prefix so the rest of
	// the pipeline (sid_function_map LPM key build, audit log, etc.)
	// works without further locator awareness.
	sidFunc.TriggerPrefix = sid.String() + "/128"
	return func() { s.locatorMgr.ReleaseSID(sid) }, nil
}

// reportLbs rewrites a listed entry whose aux carries a target block as
// the corresponding LBS behavior (the inverse of the protoToEntry
// mapping), attaching the target block prefix.
func reportLbs(sf *v1.SidFunction, base v1.Srv6LocalAction, tgt [16]uint8, tgtLen uint8) {
	// The aux is map data: a corrupted or future-version length must not
	// panic the listing (netip.PrefixFrom rejects bits > 128).
	if tgtLen == 0 || tgtLen > 15 {
		return
	}
	var mapped v1.Srv6LocalAction
	switch base {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN:
		mapped = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA:
		mapped = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE:
		mapped = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE:
		mapped = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE
	default:
		return
	}
	sf.Action = mapped
	block := netip.PrefixFrom(netip.AddrFrom16(tgt), int(tgtLen)*8).String()
	sf.TargetBlock = &block
}

// cloneSidFunctionWithAction clones sidFunc with the action replaced, so
// the LBS mapping does not mutate the caller's request.
func cloneSidFunctionWithAction(sf *v1.SidFunction, a v1.Srv6LocalAction) *v1.SidFunction {
	c := proto.Clone(sf).(*v1.SidFunction)
	c.Action = a
	return c
}

// parseTargetBlock validates an End.LBS/End.XLBS target block against the
// geometry of the (already mapped) base action: byte-aligned length, zero
// bits beyond it, and enough room left for what the data plane writes
// after the block -- the Argument for the NEXT-C-SID shapes (m_bytes <=
// arg_off, i.e. the base SID's block+node[+function] width), the C-SID
// plus the index byte for REPLACE.
func parseTargetBlock(raw string, base v1.Srv6LocalAction, sidFunc *v1.SidFunction) ([16]uint8, uint8, error) {
	var tgt [16]uint8
	p, err := netip.ParsePrefix(raw)
	if err != nil {
		return tgt, 0, fmt.Errorf("target_block: %w", err)
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return tgt, 0, fmt.Errorf("target_block must be an IPv6 prefix, got %q", raw)
	}
	bits := p.Bits()
	if bits == 0 || bits%8 != 0 {
		return tgt, 0, fmt.Errorf("target_block /%d must be a non-zero multiple of 8", bits)
	}
	if p.Addr() != p.Masked().Addr() {
		return tgt, 0, fmt.Errorf("target_block has non-zero bits beyond /%d", bits)
	}
	m := uint8(bits / 8)
	var limit uint8
	switch base {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN:
		format, err := resolveUsidGeometry(sidFunc)
		if err != nil {
			return tgt, 0, err
		}
		limit = format.BlockLenBytes() + format.CSIDLenBytes()
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA:
		format, err := resolveUsidGeometry(sidFunc)
		if err != nil {
			return tgt, 0, err
		}
		limit = format.BlockLenBytes() + 2*format.CSIDLenBytes()
	default: // REPLACE shapes: C-SID after the block, index in byte 15
		csid := uint8(4)
		if sidFunc.CsidLen != nil {
			csid = uint8(*sidFunc.CsidLen / 8)
		}
		limit = 15 - csid
	}
	if m > limit {
		return tgt, 0, fmt.Errorf("target_block /%d leaves no room after the block (max /%d for this shape)", bits, limit*8)
	}
	copy(tgt[:], p.Addr().AsSlice())
	// A target equal to the SID's own leading bytes would recompose the
	// same DA: the entry re-matches itself with an unchanged argument and
	// the data plane burns its loop bound dropping every packet. Surface
	// the misconfiguration at create time instead.
	if tp, err := netip.ParsePrefix(sidFunc.TriggerPrefix); err == nil {
		own := tp.Masked().Addr().As16()
		// Compare up to the SHORTER of the two lengths: a target longer
		// than the trigger prefix but sharing its leading bytes still
		// recomposes a DA that re-matches the same entry.
		cmp := int(m)
		if tb := tp.Bits() / 8; tb < cmp {
			cmp = tb
		}
		if string(own[:cmp]) == string(tgt[:cmp]) {
			return tgt, 0, fmt.Errorf("target_block %s shares the SID's own leading %d bytes; the swap would loop on itself", raw, cmp)
		}
	}
	return tgt, m, nil
}

// adjacency is a nexthop of End.X, uA, End.X(REP), End.DX4 or End.DX6 as
// the data plane keeps it: the address and, for a link-local IPv6 one, the
// ifindex of the device it is reached on (sid_aux_entry nexthop.oif and
// usid.oif). bpf_fib_lookup never answers for a link-local address, so the
// data plane hands each packet for such an adjacency to tc, which sends it
// there with bpf_redirect_neigh.
type adjacency struct {
	addr  netip.Addr // without its zone
	oif   uint32
	zoned bool
}

func (adj adjacency) nexthop() [16]uint8 { return adj.addr.As16() }

func isLinkLocal6(a netip.Addr) bool { return a.Is6() && !a.Is4In6() && a.IsLinkLocalUnicast() }

// parseAdjacency parses the nexthop of End.X, uA, End.X(REP), End.DX4 and
// End.DX6; family is the one its error names. It refuses only a string that
// is no IP address and a zone or oif that names no interface or two
// different ones. A link-local IPv6 nexthop names its device with a zone (fe80::1%eth0, or %2 by ifindex), with oif,
// or with both naming the same device. oif with any other address is
// ignored, as it always was; so is a zone, once checked, and the caller
// decides whether to accept one there.
func parseAdjacency(who, family, raw string, oif uint32) (adjacency, error) {
	a, err := netip.ParseAddr(raw)
	if err != nil {
		return adjacency{}, fmt.Errorf("%s requires an %s nexthop, got %q", who, family, raw)
	}
	adj := adjacency{addr: a.WithZone(""), zoned: a.Zone() != ""}
	linkLocal := isLinkLocal6(adj.addr)
	if !adj.zoned && (oif == 0 || !linkLocal) {
		return adj, nil
	}
	idx, err := adjacencyDevice(a.Zone(), oif)
	if err != nil {
		return adjacency{}, fmt.Errorf("%s nexthop %q: %w", who, raw, err)
	}
	if linkLocal {
		adj.oif = idx
	}
	return adj, nil
}

// unusable says why the data plane cannot forward to adj as an IPv4 (v4)
// or IPv6 adjacency, or returns "" when it can. bpf_fib_lookup answers
// NOT_FWDED for a link-local address with no device, a multicast, loopback
// or reserved one, and one of the other family.
func (adj adjacency) unusable(v4 bool) string {
	a := adj.addr
	if v4 {
		a = a.Unmap()
	}
	switch {
	case a.Is4() != v4 || a.Is4In6():
		return "is of the other address family"
	case isLinkLocal6(a) && adj.oif == 0:
		return "is link-local and names no interface (fe80::1%eth0, or oif)"
	case a.IsMulticast() || a.IsLoopback() || (v4 && !ipv4UnicastNexthop(a.As4())):
		return "is a multicast, loopback or reserved address"
	}
	return ""
}

// parseEndXAdjacency parses the IPv6 adjacency of End.X, uA and End.X(REP).
// One the data plane cannot forward to is kept with a warning, as it always
// was: End.X and a uA that is the last uSID of its container hand such
// packets to the kernel, which routes them by the destination address
// instead of via the nexthop.
func (s *SidFunctionServer) parseEndXAdjacency(who string, sidFunc *v1.SidFunction) (adjacency, error) {
	adj, err := parseAdjacency(who, "IPv6", sidFunc.Nexthop, sidFunc.Oif)
	if err != nil {
		return adjacency{}, err
	}
	if a := adj.addr; !a.Is6() || a.Is4In6() || a.IsUnspecified() {
		return adjacency{}, fmt.Errorf("%s requires an IPv6 nexthop, got %q", who, sidFunc.Nexthop)
	}
	if adj.zoned && !isLinkLocal6(adj.addr) {
		return adjacency{}, fmt.Errorf("%s nexthop %q: only a link-local nexthop names its interface", who, sidFunc.Nexthop)
	}
	if why := adj.unusable(false); why != "" {
		s.logger.Warn(who+" nexthop "+why+", so the data plane never forwards to it: End.X and a uA that is the "+
			"last uSID of its container hand their packets to the kernel, which routes them by the destination "+
			"address; a uA that shifts, End.X(REP) and USD drop them",
			zap.String("sid", sidFunc.TriggerPrefix), zap.String("nexthop", sidFunc.Nexthop))
	}
	return adj, nil
}

// adjacencyDevice resolves the device of a link-local nexthop from its zone
// (a device name or an ifindex) and oif.
func adjacencyDevice(zone string, oif uint32) (uint32, error) {
	idx := oif
	if zone != "" {
		z, err := zoneIfindex(zone)
		if err != nil {
			return 0, err
		}
		if oif != 0 && oif != z {
			return 0, fmt.Errorf("the zone names ifindex %d, oif %d", z, oif)
		}
		idx = z
	}
	if _, err := net.InterfaceByIndex(int(idx)); err != nil {
		return 0, fmt.Errorf("no interface has ifindex %d", idx)
	}
	return idx, nil
}

// zoneIfindex reads a zone as Go's net package does: a device name, or
// else an ifindex.
func zoneIfindex(zone string) (uint32, error) {
	if iface, err := net.InterfaceByName(zone); err == nil {
		return uint32(iface.Index), nil
	}
	if n, err := strconv.ParseUint(zone, 10, 32); err == nil {
		return uint32(n), nil
	}
	return 0, fmt.Errorf("no interface is named %q", zone)
}

// parseIPv6Address parses an address the data plane writes into a packet
// or forwards to as IPv6: the empty string, an IPv4 or IPv4-mapped literal,
// the unspecified address and a zone are refused instead of becoming ::
// or ::ffff:a.b.c.d.
func parseIPv6Address(who, raw string) ([16]uint8, error) {
	a, err := netip.ParseAddr(raw)
	if err != nil || !a.Is6() || a.Is4In6() || a.IsUnspecified() || a.Zone() != "" {
		return [16]uint8{}, fmt.Errorf("%s must be an IPv6 address, got %q", who, raw)
	}
	return a.As16(), nil
}

// parseSIDSegments parses the segment list of an End.B6 policy or an End.AS
// cache, each segment checked by parseIPv6Address.
func parseSIDSegments(segs []string) ([bpf.MaxSegments][bpf.IPv6AddrLen]uint8, uint8, error) {
	for i, seg := range segs {
		if _, err := parseIPv6Address(fmt.Sprintf("segment %d", i), seg); err != nil {
			return [bpf.MaxSegments][bpf.IPv6AddrLen]uint8{}, 0, err
		}
	}
	return bpf.ParseSegments(segs)
}

// usidClaimAction reports whether an action participates in the uSID
// function-CSID claim: uA (/64 inside an F3216 locator), and the
// REPLACE-CSID behaviors, whose block + C-SID prefix can equally cover a
// locator's function space. For REPLACE only a /64-shaped SID engages
// (anything longer fails the locator's ParseSID zero-tail check and is
// skipped); the claim is keyed on the locator's own 16-bit function
// field, which is conservative for 32-bit C-SIDs.
// The LBS aliases are included because claimUsidFunction receives the
// caller's request before the base-action remap; the map-side checks see
// only base actions, which the first three cover.
func usidClaimAction(a v1.Srv6LocalAction) bool {
	switch a {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE:
		return true
	}
	return false
}

// claimUsidFunction reserves the entry's function CSID in the uSID
// locator that owns its prefix (uA and the /64-shaped REPLACE behaviors;
// see usidClaimAction), and returns the release for the failure path. uN
// needs no claim: its prefix is the locator prefix itself and carries no
// function.
//
// Without the claim the allocator would still consider that CSID free and
// hand it to a service SID (`vinbero sid create --locator-ref LOC
// --locator-function 0xc001`). The resulting /128 wins the LPM match over the claiming /64
// for the terminal DA, so the End.X fall-through (or the REPLACE walk)
// would be silently replaced by the service behavior -- a data-plane
// mis-forward with no error at registration time.
//
// A missing locator is not an error: an entry registered outside any
// uSID locator has no allocator to collide with.
func (s *SidFunctionServer) claimUsidFunction(sidFunc *v1.SidFunction) (func(), error) {
	noop := func() {}
	if s.locatorMgr == nil ||
		!usidClaimAction(v1.Srv6LocalAction(sidFunc.GetAction())) {
		return noop, nil
	}
	// protoToEntry already validated the prefix shape, so anything that
	// fails to parse here cannot reach the map either.
	p, err := netip.ParsePrefix(sidFunc.GetTriggerPrefix())
	if err != nil {
		return noop, nil
	}
	sid := p.Masked().Addr()
	loc, ok := s.longestCSIDLocator(sid)
	if !ok {
		return noop, nil
	}
	fn, ok, err := loc.ParseSID(sid)
	if err != nil || !ok {
		return noop, nil
	}
	if _, _, err := s.locatorMgr.AllocateSID(loc.Name, &fn); err != nil {
		// SidFunctionCreate is an upsert, so the CSID may already be held by
		// this very uA entry. Anything else holding it (a service SID, or a
		// different action at this prefix) is the collision this claim
		// exists to catch.
		if ours, ourErr := s.usidClaimIsOurs(sidFunc.GetTriggerPrefix()); ourErr != nil {
			return noop, ourErr
		} else if ours {
			return noop, nil
		}
		return noop, fmt.Errorf("function CSID 0x%04x in locator %q: %w", fn, loc.Name, err)
	}
	return func() { s.locatorMgr.ReleaseSID(sid) }, nil
}

// longestCSIDLocator returns the most specific NEXT-C-SID or REPLACE-C-SID
// locator containing sid. Manager.FindByContaining is behavior-agnostic, so a
// classic locator nested inside a compressed-SID one would win the longest
// match and make the claim a no-op, leaving the enclosing allocator free to
// reissue the same CSID as a service SID.
func (s *SidFunctionServer) longestCSIDLocator(sid netip.Addr) (locator.Locator, bool) {
	var best locator.Locator
	found := false
	for _, loc := range s.locatorMgr.List() {
		if (loc.Behavior != locator.BehaviorUSID && loc.Behavior != locator.BehaviorReplaceCSID) || !loc.Prefix.Contains(sid) {
			continue
		}
		if !found || loc.Prefix.Bits() > best.Prefix.Bits() {
			best = loc
			found = true
		}
	}
	return best, found
}

// usidClaimIsOurs reports whether a uA entry occupies exactly this prefix,
// which makes an existing CSID claim a re-create of that same entry rather
// than a collision with someone else's SID.
//
// The lookup has to be an exact one. sid_function_map is an LPM trie, so
// GetSidFunction answers with the covering entry: a /128 created under a uA
// /64 would look like that uA and its claim would be released out from under
// a live SID. There is no exact-match lookup for an LPM trie, hence the
// scan; it runs once per create and once per delete, never on the data path.
func (s *SidFunctionServer) usidClaimIsOurs(prefix string) (bool, error) {
	want, err := netip.ParsePrefix(prefix)
	if err != nil {
		return false, nil
	}
	owner, ok, err := s.usidClaimOwner(want.Masked().Addr())
	if err != nil {
		return false, err
	}
	return ok && owner == want.Masked(), nil
}

// usidClaimOwner returns the uA entry that owns the locator claim recorded
// at addr, if any. A claim is keyed by the masked address of the uA's /64,
// which a /128 at that same address shares, so both the delete path and the
// upsert path have to ask who owns it before releasing anything.
//
// A failed lookup is an error, never "nobody owns it": treating it as the
// latter would release a live uA's claim on the delete path.
func (s *SidFunctionServer) usidClaimOwner(addr netip.Addr) (netip.Prefix, bool, error) {
	if s.mapOps == nil {
		return netip.Prefix{}, false, nil
	}
	entries, err := s.mapOps.ListSidFunctions()
	if err != nil {
		return netip.Prefix{}, false, fmt.Errorf("list SID functions: %w", err)
	}
	for p, entry := range entries {
		if !usidClaimAction(v1.Srv6LocalAction(entry.Action)) {
			continue
		}
		got, err := netip.ParsePrefix(p)
		if err != nil || got.Masked().Addr() != addr {
			continue
		}
		return got.Masked(), true, nil
	}
	return netip.Prefix{}, false, nil
}

// SidFunctionDelete deletes SID function entries
func (s *SidFunctionServer) SidFunctionDelete(
	ctx context.Context,
	req *connect.Request[v1.SidFunctionDeleteRequest],
) (*connect.Response[v1.SidFunctionDeleteResponse], error) {
	resp := s.deleteSidFunctions(req.Msg.TriggerPrefixes)
	s.followSidFunctions(ctx, req.Msg.TriggerPrefixes...)
	return connect.NewResponse(resp), nil
}

// deleteSidFunctions is SidFunctionDelete's change, under mu.
func (s *SidFunctionServer) deleteSidFunctions(prefixes []string) *v1.SidFunctionDeleteResponse {
	resp := &v1.SidFunctionDeleteResponse{
		DeletedTriggerPrefixes: make([]string, 0),
		Errors:                 make([]*v1.OperationError, 0),
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, prefix := range prefixes {
		if err := s.deleteOneSidFunction(prefix); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: prefix,
				Reason:        err.Error(),
			})
			continue
		}
		resp.DeletedTriggerPrefixes = append(resp.DeletedTriggerPrefixes, prefix)
	}
	return resp
}

// entryRemainsAt reports whether an installed SID entry (another prefix
// length) is still at addr after a delete, so the function it uses must not
// go back to the pool. An unreadable map counts as yes.
func (s *SidFunctionServer) entryRemainsAt(addr netip.Addr) bool {
	entries, err := s.mapOps.ListSidFunctions()
	if err != nil {
		return true
	}
	for prefix := range entries {
		if p, err := netip.ParsePrefix(prefix); err == nil && p.Masked().Addr() == addr {
			return true
		}
	}
	return false
}

// removeOneSidFunction removes one SID and unbinds its proxy return
// circuit. The circuit is captured before the delete (the aux that holds
// iface_in/vlan_in is gone afterwards) and unbound only after the delete
// succeeds, so a non-RPC-owned SID (which DeleteSidFunction refuses) keeps
// its circuit. Caller holds s.mu.
//
// It reports whether this call removed the SID. The proxy circuit is read
// before the delete takes the SID lock, so another writer may remove the
// SID in between: the circuit is unbound only when this call removed it.
func (s *SidFunctionServer) removeOneSidFunction(prefix string) (bool, error) {
	prefix = sidPrefixText(prefix)
	circuitIf, circuitVlan, hasCircuit := s.captureProxyCircuit(prefix)
	if s.afterCircuitRead != nil {
		s.afterCircuitRead(prefix)
	}
	// A uA claim is keyed by the masked address of its /64, which is also
	// the address a locator-minted /128 service SID would use. Decide from
	// the entry being deleted, before it is gone, so deleting some unrelated
	// /64 at that address cannot free a live service SID's function.
	releasesUsidClaim, err := s.usidClaimIsOurs(prefix)
	if err != nil {
		return false, err
	}
	// Ask who owns the claim before the entry is gone, and refuse to touch
	// the map at all when that answer is unavailable.
	var claimedByOtherUA bool
	if p, perr := netip.ParsePrefix(prefix); perr == nil {
		_, owned, oerr := s.usidClaimOwner(p.Masked().Addr())
		if oerr != nil {
			return false, oerr
		}
		claimedByOtherUA = owned && !releasesUsidClaim
	}
	// Take the binding this SID holds before the entry is gone. It goes back
	// to the pool only for a SID this call removed, and only while that very
	// binding is still the one recorded: an allocation that took the address
	// in between (the BGP exporter can hold one whose entry it has not
	// written yet) keeps its own, and a delete that removed nothing -- a
	// repeated delete, a mistyped prefix -- releases nothing.
	var bound locator.Binding
	boundFound := false
	if s.locatorMgr != nil {
		if p, perr := netip.ParsePrefix(prefix); perr == nil && !claimedByOtherUA {
			if releasesUsidClaim || p.Bits() == 128 {
				bound, boundFound = s.locatorMgr.BindingOf(p.Masked().Addr())
			}
		}
	}
	// A SID removed before a later step failed is finished here too (P3a):
	// a retry finds no entry and could not find its circuit.
	removed, err := s.mapOps.RemoveSidFunction(prefix, bpf.OwnerRPC)
	if err != nil && !removed {
		return false, err
	}
	// Locator-minted SIDs return their function value to the pool, and so
	// does a uA entry that claimed its function CSID. An entry another SID
	// sharing the address still depends on keeps its function.
	if removed && boundFound {
		if p, perr := netip.ParsePrefix(prefix); perr == nil && !s.entryRemainsAt(p.Masked().Addr()) {
			s.locatorMgr.ReleaseBinding(p.Masked().Addr(), bound)
		}
	}
	// End.B6 policy is cleaned up automatically with the aux entry.
	if hasCircuit && removed {
		if err := s.mapOps.DeleteServiceIngress(circuitIf, circuitVlan); err != nil {
			s.logger.Warn("failed to unbind the proxy return circuit on delete",
				zap.String("trigger_prefix", prefix),
				zap.Uint32("iface_in", circuitIf), zap.Uint32("vlan_in", uint32(circuitVlan)),
				zap.Error(err))
		}
	}
	return removed, err
}

// sidPrefixText writes an IPv6 prefix that only the maps' parser reads (a
// bare address, which is a /128, or a length such as /0128) so that netip
// reads it too, as the steps around the map write do (the release of a
// locator's function among them). Other text is returned as it is.
func sidPrefixText(prefix string) string {
	if _, err := netip.ParsePrefix(prefix); err == nil {
		return prefix
	}
	ip, bits, err := bpf.ParseCIDR(prefix)
	if err != nil || ip.To4() != nil {
		return prefix
	}
	return fmt.Sprintf("%s/%d", ip, bits)
}

// deleteOneSidFunction is removeOneSidFunction for a caller that needs only
// the error.
func (s *SidFunctionServer) deleteOneSidFunction(prefix string) error {
	_, err := s.removeOneSidFunction(prefix)
	return err
}

// SidFunctionList lists all SID function entries
func (s *SidFunctionServer) SidFunctionList(
	ctx context.Context,
	req *connect.Request[v1.SidFunctionListRequest],
) (*connect.Response[v1.SidFunctionListResponse], error) {
	snaps, err := s.mapOps.ListSidSnapshots()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	resp := &v1.SidFunctionListResponse{
		SidFunctions: make([]*v1.SidFunction, 0, len(snaps)),
	}

	for prefix, snap := range snaps {
		sidFunc := s.snapshotToProto(prefix, snap)
		resp.SidFunctions = append(resp.SidFunctions, sidFunc)
	}

	return connect.NewResponse(resp), nil
}

// SidFunctionGet retrieves a specific SID function entry
func (s *SidFunctionServer) SidFunctionGet(
	ctx context.Context,
	req *connect.Request[v1.SidFunctionGetRequest],
) (*connect.Response[v1.SidFunctionGetResponse], error) {
	// Only the SID at exactly this prefix: the map is an LPM trie, and a
	// covering SID is another SID.
	if _, _, err := bpf.ParseCIDR(req.Msg.TriggerPrefix); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	prefix := sidPrefixText(req.Msg.TriggerPrefix)
	snap, ok, err := s.mapOps.GetSidSnapshot(prefix)
	if err != nil {
		// Not NotFound: whether a SID is there is unknown.
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound,
			fmt.Errorf("no SID function at %s", prefix))
	}

	resp := &v1.SidFunctionGetResponse{
		SidFunction: s.snapshotToProto(prefix, snap),
	}

	return connect.NewResponse(resp), nil
}

// SidFunctionFlush removes every SID function entry and releases aux.
func (s *SidFunctionServer) SidFunctionFlush(
	ctx context.Context,
	req *connect.Request[v1.SidFunctionFlushRequest],
) (*connect.Response[v1.SidFunctionFlushResponse], error) {
	defer s.followSidFunctions(ctx, "::/0")
	s.mu.Lock()
	defer s.mu.Unlock()

	// Flush per-prefix through the same owner-scoped delete the Delete RPC
	// uses, so a circuit is unbound only for a SID actually flushed. The
	// previous implementation collected circuits from every owner's SIDs
	// and unbound them all, which orphaned nothing but stole the return
	// circuit of a still-live BGP-owned proxy SID (a plaintext-leaking
	// fail-open). It also swallowed a ListSidFunctions failure, silently
	// leaking every circuit; that is now a hard error.
	entries, err := s.mapOps.ListSidFunctions()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	resp, err := s.flushAndReleaseLocked(entries, req.Msg.ReleaseHolds)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(resp), nil
}

// flushAndReleaseLocked removes the RPC-owned SIDs among entries and, when
// asked, ends the operator's holds. A SID that cannot be removed does not
// keep the holds from being released: the error then says how many were.
// Caller holds s.mu.
func (s *SidFunctionServer) flushAndReleaseLocked(entries map[string]*bpf.SidFunctionEntry, releaseHolds bool) (*v1.SidFunctionFlushResponse, error) {
	count, flushErr := s.flushSidFunctionsLocked(entries)
	if !releaseHolds {
		return &v1.SidFunctionFlushResponse{DeletedCount: count}, flushErr
	}
	released, err := s.releaseOperatorHolds()
	if err != nil {
		return nil, errors.Join(flushErr, fmt.Errorf("released %d holds, then: %w", released, err))
	}
	if flushErr != nil {
		return nil, fmt.Errorf("%w; released %d holds", flushErr, released)
	}
	return &v1.SidFunctionFlushResponse{DeletedCount: count, ReleasedHoldCount: released}, nil
}

// flushSidFunctionsLocked removes the RPC-owned SIDs among entries and
// returns how many it removed. A SID that cannot be removed does not stop
// the others: the error names each failed prefix (the first few) and how
// many SIDs were removed, counting one that is gone although a later cleanup
// step failed. A held address, or a SID another writer removed after the
// list, is not counted. Caller holds s.mu.
func (s *SidFunctionServer) flushSidFunctionsLocked(entries map[string]*bpf.SidFunctionEntry) (uint32, error) {
	const shown = 5
	var count uint32
	var failed int
	var first error
	for prefix := range entries {
		removed, err := s.removeOneSidFunction(prefix)
		if removed {
			count++
		}
		if err == nil || errors.Is(err, bpf.ErrEntryOwnerMismatch) {
			continue // not RPC-owned: leave the SID and its circuit alone
		}
		failed++
		if failed <= shown {
			first = errors.Join(first, fmt.Errorf("%s: %w", prefix, err))
		}
	}
	if failed == 0 {
		return count, nil
	}
	return count, fmt.Errorf("flush removed %d SIDs and reports an error for %d (the first %d follow): %w",
		count, failed, min(failed, shown), first)
}

// remapLbsSidFunction maps LBS behaviors onto their base behavior plus the
// target_block property (RFC 9800 Sec.7).
func remapLbsSidFunction(sidFunc *v1.SidFunction) (*v1.SidFunction, string, error) {
	baseMap := map[v1.Srv6LocalAction]v1.Srv6LocalAction{
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS:          v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS:         v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_LBS_REPLACE:  v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_XLBS_REPLACE: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
	}
	if base, ok := baseMap[v1.Srv6LocalAction(sidFunc.Action)]; ok {
		if sidFunc.TargetBlock == nil || *sidFunc.TargetBlock == "" {
			return nil, "", fmt.Errorf("the LBS behaviors require target_block")
		}
		return cloneSidFunctionWithAction(sidFunc, base), *sidFunc.TargetBlock, nil
	}
	if sidFunc.TargetBlock != nil {
		return nil, "", fmt.Errorf("target_block is only valid for the LBS behaviors")
	}
	return sidFunc, "", nil
}

func validateSidActionFields(sidFunc *v1.SidFunction) error {
	action := v1.Srv6LocalAction(sidFunc.Action)
	if sidFunc.UsidBlockLen != nil {
		switch action {
		case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE:
		default:
			return fmt.Errorf("usid_block_len is only valid for END_UN / END_UA / END_UT / END_REPLACE / END_X_REPLACE / END_T_REPLACE")
		}
	}
	if sidFunc.CsidLen != nil {
		switch action {
		case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
			v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE:
		default:
			return fmt.Errorf("csid_len is only valid for END_UN / END_UA / END_UT / END_LBS / END_XLBS / END_REPLACE / END_X_REPLACE / END_T_REPLACE / END_LBS_REPLACE / END_XLBS_REPLACE")
		}
	}
	switch sidFunc.Flavor {
	case v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_UNSPECIFIED,
		v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_NONE,
		v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_PSP,
		v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_USP,
		v1.Srv6LocalFlavor_SRV6_LOCAL_FLAVOR_USD:
	default:
		return fmt.Errorf("unknown flavor %d", sidFunc.Flavor)
	}
	exclusives := 0
	if len(sidFunc.PluginAuxRaw) > 0 {
		exclusives++
	}
	if sidFunc.PluginAuxJson != "" {
		exclusives++
	}
	if sidFunc.PluginAuxIndex != 0 {
		exclusives++
	}
	if exclusives > 1 {
		return fmt.Errorf("plugin_aux_raw / plugin_aux_json / plugin_aux_index are mutually exclusive")
	}
	// A built-in program reads its aux in its own layout, so plugin bytes
	// there would bypass the checks its fields get (an End.B6 policy of 200
	// segments, an End.DT4 VRF that was never resolved).
	if (len(sidFunc.PluginAuxRaw) > 0 || sidFunc.PluginAuxJson != "") && !isPluginAction(action) {
		return fmt.Errorf("plugin_aux_raw / plugin_aux_json require an action in [%d, %d) (endpoint plugin range), got %d",
			bpf.EndpointPluginBase, bpf.EndpointProgMax, action)
	}
	return nil
}

// validateSidAction refuses an action no program runs: the dispatcher's
// tail call to an empty slot fails and the packet is not processed
// (dropped when the kernel would forward it, handed to the kernel
// otherwise). That covers 0 (an update that forgot its action), the
// built-in values without a program (End.BM, End.S, End.BPF, 31) and
// anything at or past EndpointProgMax that is not a mapped alias. A plugin
// slot is accepted before its plugin is registered, as it was.
func validateSidAction(action v1.Srv6LocalAction) error {
	if isPluginAction(action) || action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE ||
		bpf.HasEndpointBuiltinProgram(uint32(action)) {
		return nil
	}
	return fmt.Errorf("action %s has no data-plane program", action)
}

// isPluginAction reports an action in the endpoint plugin slot range.
func isPluginAction(action v1.Srv6LocalAction) bool {
	return uint32(action) >= bpf.EndpointPluginBase && uint32(action) < bpf.EndpointProgMax
}

func bytesAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func resolveUsidGeometry(sidFunc *v1.SidFunction) (locator.CSIDFormat, error) {
	blockLen := uint32(32)
	if sidFunc.UsidBlockLen != nil {
		blockLen = *sidFunc.UsidBlockLen
	}
	csidLen := uint32(16)
	if sidFunc.CsidLen != nil {
		csidLen = *sidFunc.CsidLen
	}
	if blockLen <= 255 && csidLen <= 255 {
		if format, ok := locator.LookupNextCSIDFormatByGeometry(uint8(blockLen), uint8(csidLen)); ok {
			return format, nil
		}
	}
	return locator.CSIDFormat{}, fmt.Errorf(
		"uSID geometry block_len=%d csid_len=%d is not supported (supported: F3216 32/16, F4816 48/16, F3232 32/32)",
		blockLen, csidLen,
	)
}

func validateUsidTriggerPrefix(action v1.Srv6LocalAction, triggerPrefix string, format locator.CSIDFormat) error {
	p, err := netip.ParsePrefix(triggerPrefix)
	if err != nil {
		return fmt.Errorf("trigger_prefix: %w", err)
	}
	if !p.Addr().Is6() || p.Addr().Is4In6() {
		return fmt.Errorf("trigger_prefix must be an IPv6 prefix, got %q", triggerPrefix)
	}
	isUA := action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA
	if err := checkUsidPrefixBits(isUA, p.Bits(), format); err != nil {
		return err
	}
	p16 := p.Masked().Addr().As16()
	blockBytes := int(format.BlockLenBytes())
	csidBytes := int(format.CSIDLenBytes())
	if bytesAllZero(p16[blockBytes : blockBytes+csidBytes]) {
		return fmt.Errorf("uSID node CSID must be non-zero (0 is the container terminator)")
	}
	if isUA && bytesAllZero(p16[blockBytes+csidBytes:blockBytes+2*csidBytes]) {
		return fmt.Errorf("uA function CSID must be non-zero (0 is the container terminator)")
	}
	return nil
}

func checkUsidPrefixBits(isUA bool, gotBits int, format locator.CSIDFormat) error {
	if isUA {
		wantBits := int(format.FunctionPrefixBits())
		if gotBits != wantBits {
			return fmt.Errorf("uA trigger_prefix must be /%d (block + node + function), got /%d", wantBits, gotBits)
		}
		return nil
	}
	wantBits := int(format.PrefixBits())
	if gotBits != wantBits {
		return fmt.Errorf("uN/uT trigger_prefix must be /%d (block + node), got /%d", wantBits, gotBits)
	}
	return nil
}

func (s *SidFunctionServer) resolveUsidNexthop(action v1.Srv6LocalAction, sidFunc *v1.SidFunction) (adjacency, error) {
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA {
		return s.parseEndXAdjacency("uA", sidFunc)
	}
	if sidFunc.Nexthop != "" {
		return adjacency{}, fmt.Errorf("uN/uT do not take a nexthop (use uA)")
	}
	return adjacency{}, nil
}

func validateUsidVrfScope(action v1.Srv6LocalAction, vrfName string) error {
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT {
		if vrfName == "" {
			return fmt.Errorf("uT requires a vrf_name")
		}
		return requireVrfDevice(vrfName)
	}
	if vrfName != "" {
		return fmt.Errorf("uN/uA do not take a vrf_name (use uT)")
	}
	return nil
}

func (s *SidFunctionServer) buildUsidAux(action v1.Srv6LocalAction, sidFunc *v1.SidFunction, vrfIfindex uint32) (*bpf.SidAuxEntry, error) {
	format, err := resolveUsidGeometry(sidFunc)
	if err != nil {
		return nil, err
	}
	if err := validateUsidTriggerPrefix(action, sidFunc.TriggerPrefix, format); err != nil {
		return nil, err
	}
	adj, err := s.resolveUsidNexthop(action, sidFunc)
	if err != nil {
		return nil, err
	}
	if err := validateUsidVrfScope(action, sidFunc.VrfName); err != nil {
		return nil, err
	}
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT {
		return bpf.SidAuxMarkVrfDevice(
			bpf.NewSidAuxUsidVrfWithCSID(vrfIfindex, format.BlockLenBytes(), format.CSIDLenBytes()),
		), nil
	}
	return bpf.SidAuxSetAdjacencyOif(
		bpf.NewSidAuxUsidWithCSID(adj.nexthop(), format.BlockLenBytes(), format.CSIDLenBytes()), adj.oif), nil
}

func (s *SidFunctionServer) buildReplaceAux(action v1.Srv6LocalAction, sidFunc *v1.SidFunction, vrfIfindex uint32) (*bpf.SidAuxEntry, uint8, error) {
	isTReplace := action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE
	if err := validateReplaceVrfScope(action, sidFunc); err != nil {
		return nil, 0, err
	}
	blockLen, csidLen, err := resolveReplaceGeometry(sidFunc)
	if err != nil {
		return nil, 0, err
	}
	if err := validateReplaceTriggerPrefix(sidFunc.TriggerPrefix, blockLen, csidLen); err != nil {
		return nil, 0, err
	}
	adj, err := s.resolveReplaceNexthop(action, sidFunc)
	if err != nil {
		return nil, 0, err
	}
	if isTReplace {
		return bpf.SidAuxMarkVrfDevice(bpf.NewSidAuxReplaceVrf(vrfIfindex, uint8(blockLen/8), uint8(csidLen/8))),
			uint8(v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE), nil
	}
	return bpf.SidAuxSetAdjacencyOif(bpf.NewSidAuxReplace(adj.nexthop(), uint8(blockLen/8), uint8(csidLen/8)), adj.oif),
		uint8(action), nil
}

// validateReplaceVrfScope checks which REPLACE behaviors may name a VRF and,
// for END_T_REPLACE, that the named device is a VRF.
func validateReplaceVrfScope(action v1.Srv6LocalAction, sidFunc *v1.SidFunction) error {
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE {
		if sidFunc.Nexthop != "" {
			return fmt.Errorf("END_REPLACE / END_T_REPLACE do not take a nexthop (use END_X_REPLACE)")
		}
		if sidFunc.VrfName == "" {
			return fmt.Errorf("END_T_REPLACE requires a vrf_name")
		}
		return requireVrfDevice(sidFunc.VrfName)
	}
	if sidFunc.VrfName != "" {
		return fmt.Errorf("END_REPLACE / END_X_REPLACE do not take a vrf_name (use END_T_REPLACE)")
	}
	return nil
}

// resolveReplaceGeometry reads the locator block and C-SID lengths in bits,
// defaulting csid_len to 32 and rejecting unsupported values.
func resolveReplaceGeometry(sidFunc *v1.SidFunction) (uint32, uint32, error) {
	if sidFunc.UsidBlockLen == nil {
		return 0, 0, fmt.Errorf("REPLACE-CSID requires usid_block_len (the locator block length in bits)")
	}
	blockLen := *sidFunc.UsidBlockLen
	csidLen := uint32(32)
	if sidFunc.CsidLen != nil {
		csidLen = *sidFunc.CsidLen
	}
	if csidLen != 32 && csidLen != 16 {
		return 0, 0, fmt.Errorf("csid_len %d is not supported (RFC 9800: 32 or 16)", csidLen)
	}
	if blockLen == 0 || blockLen%8 != 0 || blockLen+csidLen > 120 {
		return 0, 0, fmt.Errorf("usid_block_len %d is invalid for REPLACE-CSID (byte-aligned, block + csid_len <= 120)", blockLen)
	}
	return blockLen, csidLen, nil
}

// validateReplaceTriggerPrefix parses trigger_prefix, checks that its width is
// block + csid_len, and rejects an all-zero C-SID.
func validateReplaceTriggerPrefix(triggerPrefix string, blockLen, csidLen uint32) error {
	p, err := netip.ParsePrefix(triggerPrefix)
	if err != nil {
		return fmt.Errorf("trigger_prefix: %w", err)
	}
	if p.Bits() != int(blockLen+csidLen) {
		return fmt.Errorf("REPLACE-CSID trigger_prefix must be /%d (block + csid), got /%d", blockLen+csidLen, p.Bits())
	}
	p16 := p.Masked().Addr().As16()
	for i := blockLen / 8; i < (blockLen+csidLen)/8; i++ {
		if p16[i] != 0 {
			return nil
		}
	}
	return fmt.Errorf("REPLACE-CSID C-SID must be non-zero (0 is the container terminator)")
}

// resolveReplaceNexthop parses the nexthop for END_X_REPLACE and rejects one on
// the other REPLACE behaviors.
func (s *SidFunctionServer) resolveReplaceNexthop(action v1.Srv6LocalAction, sidFunc *v1.SidFunction) (adjacency, error) {
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE {
		return s.parseEndXAdjacency("END_X_REPLACE", sidFunc)
	}
	if sidFunc.Nexthop != "" {
		return adjacency{}, fmt.Errorf("END_REPLACE / END_T_REPLACE do not take a nexthop (use END_X_REPLACE)")
	}
	return adjacency{}, nil
}

func buildGtp4eAux(sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	argsOffset, err := gtpArgsOffset(sidFunc, "END_M_GTP4_E", 9, true)
	if err != nil {
		return nil, err
	}
	hasSrcPos := sidFunc.GtpV4SrcPosition != nil
	switch {
	case sidFunc.GtpV4SrcAddr == "" && !hasSrcPos:
		return nil, fmt.Errorf("END_M_GTP4_E requires gtp_v4_src_addr or gtp_v4_src_position")
	case sidFunc.GtpV4SrcAddr != "" && hasSrcPos:
		return nil, fmt.Errorf("gtp_v4_src_addr and gtp_v4_src_position are mutually exclusive")
	}
	if hasSrcPos {
		pos := sidFunc.GetGtpV4SrcPosition()
		if pos > 96 {
			return nil, fmt.Errorf("gtp_v4_src_position %d out of range (0..96)", pos)
		}
		return bpf.NewSidAuxGtp4e(argsOffset, [4]uint8{}, true, uint8(pos)), nil
	}
	gtpV4Src, err := bpf.ParseIPv4Optional(sidFunc.GtpV4SrcAddr)
	if err != nil {
		return nil, err
	}
	return bpf.NewSidAuxGtp4e(argsOffset, gtpV4Src, false, 0), nil
}

func buildEndAnAux(sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	name := sidFunc.GetServiceName()
	if name == "" {
		return nil, nil
	}
	if len(name) > bpf.SidAuxServiceNameMax {
		return nil, fmt.Errorf("service_name exceeds %d characters", bpf.SidAuxServiceNameMax)
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] > 0x7e {
			return nil, fmt.Errorf("service_name must be printable ASCII")
		}
	}
	return bpf.NewSidAuxServiceName(name), nil
}

// linkByIndex reads a link; tests replace it to fail the read.
var linkByIndex = netlink.LinkByIndex

// markIfVrfDevice marks aux as bound to a VRF device when the device at
// ifindex (resolved from name) is one. The data plane then looks the SID's
// packets up in that VRF's table only; on any other device it keeps the
// lookup through the ip rules. A device that cannot be read is an error,
// not "no VRF": the SID would otherwise follow the ip rules, possibly into
// another table, without a word.
func markIfVrfDevice(aux *bpf.SidAuxEntry, name string, ifindex uint32) (*bpf.SidAuxEntry, error) {
	link, err := linkByIndex(int(ifindex))
	if err != nil {
		return nil, fmt.Errorf("vrf %q: read the device: %w", name, err)
	}
	if _, ok := link.(*netlink.Vrf); ok {
		bpf.SidAuxMarkVrfDevice(aux)
	}
	return aux, nil
}

// buildEndXAux builds End.X's adjacency.
func (s *SidFunctionServer) buildEndXAux(sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	adj, err := s.parseEndXAdjacency("END_X", sidFunc)
	if err != nil {
		return nil, err
	}
	return bpf.SidAuxSetAdjacencyOif(bpf.NewSidAuxNexthop(adj.nexthop()), adj.oif), nil
}

func (s *SidFunctionServer) buildActionAux(
	action v1.Srv6LocalAction,
	sidFunc *v1.SidFunction,
	entry *bpf.SidFunctionEntry,
	vrfIfindex uint32,
) (*bpf.SidAuxEntry, error) {
	switch action {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46:
		if vrfIfindex != 0 {
			return markIfVrfDevice(bpf.NewSidAuxL3Vrf(vrfIfindex), sidFunc.VrfName, vrfIfindex)
		}
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X:
		return s.buildEndXAux(sidFunc)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT:
		return s.buildUsidAux(action, sidFunc, vrfIfindex)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE:
		aux, storedAction, err := s.buildReplaceAux(action, sidFunc, vrfIfindex)
		if err != nil {
			return nil, err
		}
		entry.Action = storedAction
		return aux, nil
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2:
		if sidFunc.Oif == 0 {
			// The program drops every frame of an End.DX2 without one.
			return nil, fmt.Errorf("END_DX2 requires oif")
		}
		aux := &bpf.SidAuxEntry{}
		binary.NativeEndian.PutUint32(aux.Nexthop.Nexthop[:4], sidFunc.Oif)
		return aux, nil
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2V:
		if sidFunc.TableId > 65535 {
			return nil, fmt.Errorf("table_id %d exceeds maximum 65535", sidFunc.TableId)
		}
		return bpf.NewSidAuxDx2v(uint16(sidFunc.TableId)), nil
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M:
		return buildL2Aux(sidFunc)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E:
		return buildGtp4eAux(sidFunc)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D_DI:
		return buildGtp6dAux(action, sidFunc)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_E:
		return buildGtp6eAux(sidFunc)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS:
		return s.buildB6Aux(sidFunc)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM:
		svc, err := s.buildServiceAux(sidFunc)
		if err != nil {
			return nil, err
		}
		return bpf.NewSidAuxService(svc), nil
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN:
		return buildEndAnAux(sidFunc)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX6:
		return s.buildDxAux(action, sidFunc)
	}
	return nil, nil
}

// buildDxAux builds the adjacency of End.DX4 and End.DX6 (RFC 8986 Sec.4.5
// and 4.4): the data plane decapsulates and sends the inner packet to that
// nexthop, an IPv4 one for End.DX4 and an IPv6 one for End.DX6 (a
// link-local one with its interface). Without a nexthop there is no aux,
// and the inner packet is looked up on the ingress interface. So it is with
// the unspecified address, which says "no nexthop" as in Linux (nh4
// 0.0.0.0, nh6 ::), and, with a warning, with a nexthop the data plane
// cannot forward to: such a SID forwarded that way before it kept its
// nexthop.
func (s *SidFunctionServer) buildDxAux(action v1.Srv6LocalAction, sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	if sidFunc.Nexthop == "" {
		return nil, nil
	}
	v4 := action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4
	who, family := "END_DX6", "IPv6"
	if v4 {
		who, family = "END_DX4", "IPv4"
	}
	adj, err := parseAdjacency(who, family, sidFunc.Nexthop, sidFunc.Oif)
	if err != nil || adj.addr.IsUnspecified() {
		return nil, err
	}
	if why := adj.unusable(v4); why != "" {
		s.logger.Warn(who+" nexthop "+why+", so it is not kept: the inner packet is looked up on the "+
			"ingress interface",
			zap.String("sid", sidFunc.TriggerPrefix), zap.String("nexthop", sidFunc.Nexthop))
		return nil, nil
	}
	if v4 {
		return bpf.NewSidAuxDx4Nexthop(adj.addr.Unmap().As4()), nil
	}
	return bpf.SidAuxSetAdjacencyOif(bpf.NewSidAuxNexthop(adj.nexthop()), adj.oif), nil
}

// ipv4UnicastNexthop tells an address an IPv4 adjacency can be from "this
// network" (0.0.0.0/8), loopback, multicast, reserved (240.0.0.0/4) and
// broadcast.
func ipv4UnicastNexthop(a [4]byte) bool {
	return a[0] != 0 && a[0] != 127 && a[0] < 224
}

func buildL2Aux(sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	// Range-check before the uint16 cast: a wrapped bd_id (65636 -> 100)
	// would forward and learn in another bridge domain, and 65536 -> 0
	// would turn remote MAC learning and split horizon off.
	if sidFunc.BdId > maxBdID {
		return nil, fmt.Errorf("bd_id %d out of range (max %d)", sidFunc.BdId, maxBdID)
	}
	bridgeIfindex := uint32(0)
	if sidFunc.BridgeName != "" {
		idx, err := resolveIfindex(sidFunc.BridgeName)
		if err != nil {
			return nil, fmt.Errorf("bridge %q: %w", sidFunc.BridgeName, err)
		}
		bridgeIfindex = idx
	}
	return bpf.NewSidAuxL2(uint16(sidFunc.BdId), bridgeIfindex), nil
}

// buildGtp6dAux builds the aux of End.M.GTP6.D and End.M.GTP6.D.Di.
// End.M.GTP6.D writes the arguments into the last SID, never its own DA, so
// its trigger prefix may be a /128; the write needs a non-zero offset
// (requireGtpArgsOffset). Drop-In never reads the offset, so it keeps 0.
// segments bind End.M.GTP6.D to SR Policy B and src_addr to its source S
// (RFC 9433 §6.3): a GTP-U/IPv6 packet without an SRH to the SID is then
// encapsulated into B. Without segments the SID takes only GTP-U inside an
// SRv6 packet, and src_addr is not used, as before.
func buildGtp6dAux(action v1.Srv6LocalAction, sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	argsOffset, err := gtpArgsOffset(sidFunc, "END_M_GTP6_D / END_M_GTP6_D_DI", 5, false)
	if err != nil {
		return nil, err
	}
	if action != v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D {
		return bpf.NewSidAuxGtp6d(argsOffset), nil
	}
	if err := requireGtpArgsOffset("END_M_GTP6_D", sidFunc.ArgsOffset); err != nil {
		return nil, err
	}
	if len(sidFunc.Segments) == 0 {
		return bpf.NewSidAuxGtp6d(argsOffset), nil
	}
	if sidFunc.HeadendMode != v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_UNSPECIFIED {
		return nil, fmt.Errorf("END_M_GTP6_D takes no headend_mode: its policy is always encapsulated as H.M.GTP6.D")
	}
	if srcAddrOmitted(sidFunc.SrcAddr) {
		return nil, fmt.Errorf("END_M_GTP6_D with segments requires src_addr, the IPv6 source of the encapsulation")
	}
	srcAddr, err := parseIPv6Address("END_M_GTP6_D src_addr", sidFunc.SrcAddr)
	if err != nil {
		return nil, err
	}
	segments, numSegments, err := parseSIDSegments(sidFunc.Segments)
	if err != nil {
		return nil, fmt.Errorf("END_M_GTP6_D segments: %w", err)
	}
	return bpf.NewSidAuxGtp6dPolicy(argsOffset, srcAddr, segments, numSegments), nil
}

func buildGtp6eAux(sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	argsOffset, err := gtpArgsOffset(sidFunc, "END_M_GTP6_E", 5, true)
	if err != nil {
		return nil, err
	}
	srcAddr, err := parseIPv6Address("END_M_GTP6_E src_addr", sidFunc.SrcAddr)
	if err != nil {
		return nil, err
	}
	dstAddr, err := parseIPv6Address("END_M_GTP6_E dst_addr", sidFunc.DstAddr)
	if err != nil {
		return nil, err
	}
	return bpf.NewSidAuxGtp6e(argsOffset, srcAddr, dstAddr), nil
}

// b6Shape is what one End.B6 action can carry out: the segment counts its
// program takes and the policy modes it runs. UNSPECIFIED runs the plain
// variant.
type b6Shape struct {
	maxSegments int
	modes       []v1.Srv6HeadendBehavior
}

var b6Shapes = map[v1.Srv6LocalAction]b6Shape{
	// H.Insert adds the packet's own destination to the SRH as one more
	// segment, so the End.B6 program takes one fewer than the array holds.
	v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6: {bpf.MaxSegments - 1, []v1.Srv6HeadendBehavior{
		v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_UNSPECIFIED,
		v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT,
		v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_INSERT_RED,
	}},
	v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS: {bpf.MaxSegments, []v1.Srv6HeadendBehavior{
		v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_UNSPECIFIED,
		v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS,
		v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_RED,
	}},
}

// validateB6Policy refuses an End.B6 policy its program would drop every
// packet of (no segments, too many) or run in another mode than the one
// asked for.
func validateB6Policy(sidFunc *v1.SidFunction) error {
	action := v1.Srv6LocalAction(sidFunc.Action)
	shape := b6Shapes[action]
	if n := len(sidFunc.Segments); n < 1 || n > shape.maxSegments {
		return fmt.Errorf("%s takes 1 to %d segments, got %d", action, shape.maxSegments, n)
	}
	if !slices.Contains(shape.modes, sidFunc.HeadendMode) {
		return fmt.Errorf("%s runs headend_mode %v, got %s", action, shape.modes[1:], sidFunc.HeadendMode)
	}
	return nil
}

func (s *SidFunctionServer) buildB6Aux(sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	if err := validateB6Policy(sidFunc); err != nil {
		return nil, err
	}
	policyEntry, err := s.buildPolicyEntry(sidFunc)
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return bpf.NewSidAuxB6Policy(policyEntry), nil
}

func (s *SidFunctionServer) buildPluginFallbackAux(sidFunc *v1.SidFunction) (*bpf.SidAuxEntry, error) {
	if len(sidFunc.PluginAuxRaw) > 0 {
		if len(sidFunc.PluginAuxRaw) > bpf.SidAuxPluginRawMax {
			return nil, fmt.Errorf(
				"plugin_aux_raw length %d exceeds maximum %d",
				len(sidFunc.PluginAuxRaw), bpf.SidAuxPluginRawMax,
			)
		}
		return bpf.NewSidAuxPluginRaw(sidFunc.PluginAuxRaw), nil
	}
	if sidFunc.PluginAuxJson != "" {
		raw, err := s.encodePluginAuxJSON(sidFunc)
		if err != nil {
			return nil, err
		}
		return bpf.NewSidAuxPluginRaw(raw), nil
	}
	return nil, nil
}

// protoToEntry converts a protobuf SidFunction to a BPF generic entry + optional aux entry
func (s *SidFunctionServer) protoToEntry(sidFunc *v1.SidFunction) (*bpf.SidFunctionEntry, *bpf.SidAuxEntry, error) {
	// SidFunctionEntry.Action is uint8, so any value > 255 (or negative) would
	// be silently truncated and produce an entry whose stored action disagrees
	// with the action used to derive the plugin owner tag. Reject up front.
	if sidFunc.Action < 0 || sidFunc.Action > 255 {
		return nil, nil, fmt.Errorf("action %d out of uint8 range [0, 255]", sidFunc.Action)
	}
	if err := validateProxyFieldScope(sidFunc); err != nil {
		return nil, nil, err
	}
	var lbsTarget string
	var err error
	if sidFunc, lbsTarget, err = remapLbsSidFunction(sidFunc); err != nil {
		return nil, nil, err
	}
	if err := validateSidActionFields(sidFunc); err != nil {
		return nil, nil, err
	}

	entry := &bpf.SidFunctionEntry{
		Action: uint8(sidFunc.Action),
		Flavor: uint8(sidFunc.Flavor),
	}

	if sidFunc.PluginAuxIndex != 0 {
		action := uint32(sidFunc.Action)
		if action < bpf.EndpointPluginBase || action >= bpf.EndpointProgMax {
			return nil, nil, fmt.Errorf("plugin_aux_index requires action in [%d, %d) (endpoint plugin range), got %d",
				bpf.EndpointPluginBase, bpf.EndpointProgMax, action)
		}
		if sidFunc.PluginAuxIndex > 0xFFFF {
			return nil, nil, fmt.Errorf("plugin_aux_index %d exceeds uint16 range", sidFunc.PluginAuxIndex)
		}
		entry.AuxIndex = uint16(sidFunc.PluginAuxIndex)
		return entry, nil, nil
	}
	if err := validateSidAction(v1.Srv6LocalAction(sidFunc.Action)); err != nil {
		return nil, nil, err
	}

	var vrfIfindex uint32
	if sidFunc.VrfName != "" {
		idx, err := resolveIfindex(sidFunc.VrfName)
		if err != nil {
			return nil, nil, fmt.Errorf("vrf %q: %w", sidFunc.VrfName, err)
		}
		vrfIfindex = idx
	}

	action := v1.Srv6LocalAction(sidFunc.Action)
	aux, err := s.buildActionAux(action, sidFunc, entry, vrfIfindex)
	if err != nil {
		return nil, nil, err
	}
	if aux == nil {
		aux, err = s.buildPluginFallbackAux(sidFunc)
		if err != nil {
			return nil, nil, err
		}
	}
	if lbsTarget != "" {
		tgt, tgtLen, err := parseTargetBlock(lbsTarget, action, sidFunc)
		if err != nil {
			return nil, nil, err
		}
		if aux == nil {
			return nil, nil, fmt.Errorf("internal: LBS base action produced no aux")
		}
		bpf.NewSidAuxUsidTarget(aux, tgt, tgtLen)
	}
	return entry, aux, nil
}

// gtpArgsOffset checks args_offset for a GTP behavior whose
// Args.Mob.Session is argsLen bytes long (9 for GTP4, 5 for GTP6): the
// arguments must fit the 16-byte SID, so the offset is at most 16 - argsLen.
// The check runs on the uint32 before the uint8 conversion, so a value such
// as 263 is refused instead of wrapping to 7. When the behavior reads the
// arguments from its own DA (argsInDA), the trigger prefix must also end at
// or before args_offset: a longer prefix covers argument bits and never
// matches a DA that carries arguments.
func gtpArgsOffset(sidFunc *v1.SidFunction, name string, argsLen uint32, argsInDA bool) (uint8, error) {
	off := sidFunc.ArgsOffset
	if maxOff := 16 - argsLen; off > maxOff {
		return 0, fmt.Errorf("%s args_offset %d out of range (0..%d)", name, off, maxOff)
	}
	if argsInDA {
		p, err := netip.ParsePrefix(sidFunc.TriggerPrefix)
		if err != nil {
			return 0, fmt.Errorf("trigger_prefix: %w", err)
		}
		if p.Bits() > int(off)*8 {
			return 0, fmt.Errorf("%s trigger_prefix /%d covers the Args.Mob.Session at args_offset %d (must be /%d or shorter)", name, p.Bits(), off, off*8)
		}
	}
	return uint8(off), nil
}

// requireGtpArgsOffset refuses an args_offset of 0 for a behavior that
// writes Args.Mob.Session into a SID it sends the packet to (End.M.GTP6.D,
// H.M.GTP4.D, H.M.GTP6.D): the first bytes of that SID are its locator, so
// arguments written at byte 0 replace the locator and the packet goes
// nowhere. An omitted args_offset is 0, so this also catches a create that
// forgot it. The behaviors that read the arguments from their own DA
// (End.M.GTP4.E, End.M.GTP6.E) need no such check: gtpArgsOffset already
// bounds their trigger prefix by the offset.
func requireGtpArgsOffset(name string, off uint32) error {
	if off == 0 {
		return fmt.Errorf("%s requires args_offset, the byte of the last SID where Args.Mob.Session starts, after its locator and function (0 would overwrite the locator)", name)
	}
	return nil
}

// validateProxyFieldScope rejects behavior-specific fields set on the
// wrong action, instead of silently accepting and dropping them. The
// nearby buildServiceIngress already rejects segments / src_addr on the
// dynamic behaviors with a teaching message; these three fields were the
// remaining ones that a caller could set with no effect and no error
// (hop_limit_margin is echoed only for AD, service_name only for AN, so a
// Get→Create round-trip would silently lose them — the exact
// protoToEntry/entryToProto asymmetry the project forbids).
func validateProxyFieldScope(sidFunc *v1.SidFunction) error {
	action := v1.Srv6LocalAction(sidFunc.Action)
	if sidFunc.HopLimitMargin != nil && action != v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD {
		return fmt.Errorf("hop_limit_margin applies to END_AD only (the dynamic cache refresh threshold)")
	}
	if sidFunc.ServiceName != nil && action != v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN {
		return fmt.Errorf("service_name applies to END_AN only (the NF-catalog metadata)")
	}
	if sidFunc.InnerType != v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_UNSPECIFIED && !isProxyAction(action) {
		return fmt.Errorf("inner_type applies to the proxy actions (END_AS / END_AD / END_AM) only")
	}
	return nil
}

// isProxyAction reports whether the action is a service-programming proxy
// that owns a return circuit in service_ingress_map.
func isProxyAction(action v1.Srv6LocalAction) bool {
	switch action {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM:
		return true
	default:
		return false
	}
}

// svcInnerBit maps the proto INNER-TYPE to the dataplane SVC_INNER_* bit.
func svcInnerBit(t v1.Srv6ProxyInnerType) (uint8, error) {
	switch t {
	case v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4:
		return bpf.SvcInnerIPv4, nil
	case v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6:
		return bpf.SvcInnerIPv6, nil
	case v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET:
		return bpf.SvcInnerEthernet, nil
	default:
		return 0, fmt.Errorf("proxy actions require inner_type (IPV4 / IPV6 / ETHERNET)")
	}
}

// buildServiceAux validates the proxy forward-direction config and builds
// the service aux variant. The IFACE-OUT source MAC is resolved here (from
// the oif device) so the data plane never needs neighbour state in static
// MAC mode.
func (s *SidFunctionServer) buildServiceAux(sidFunc *v1.SidFunction) (*bpf.SidAuxService, error) {
	if sidFunc.Oif == 0 {
		return nil, fmt.Errorf("proxy actions require oif (IFACE-OUT ifindex)")
	}
	if sidFunc.GetIfaceIn() == 0 {
		return nil, fmt.Errorf("proxy actions require iface_in (return circuit ifindex)")
	}
	if sidFunc.GetVlanIn() > 4095 {
		return nil, fmt.Errorf("vlan_in %d out of range (0..4095)", sidFunc.GetVlanIn())
	}
	innerBit, err := svcInnerBit(sidFunc.InnerType)
	if err != nil {
		return nil, err
	}

	// End.AM specifics, checked before the MAC resolution below so the
	// operator sees the behavioral error, not an interface lookup one.
	// The masqueraded DA names the chain's final destination, so the FIB
	// fallback would route straight past the service — the static MAC is
	// the only sound delivery. And the frames on an AM circuit are the SR
	// packets themselves (IPv6 with the SRH still attached), whatever the
	// chain's payload is.
	if v1.Srv6LocalAction(sidFunc.Action) == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM {
		if sidFunc.GetServiceMac() == "" {
			return nil, fmt.Errorf("END_AM requires service_mac (the masqueraded destination cannot be FIB-resolved towards the service)")
		}
		if innerBit != bpf.SvcInnerIPv6 {
			return nil, fmt.Errorf("END_AM requires inner_type IPV6 (the service sees the SR packet itself)")
		}
	}

	if sidFunc.GetHopLimitMargin() > 255 {
		return nil, fmt.Errorf("hop_limit_margin %d out of range (0..255)", sidFunc.GetHopLimitMargin())
	}

	svc := &bpf.SidAuxService{
		IfaceOut:       sidFunc.Oif,
		IfaceIn:        sidFunc.GetIfaceIn(),
		VlanIn:         uint16(sidFunc.GetVlanIn()),
		InnerType:      innerBit,
		HopLimitMargin: uint8(sidFunc.GetHopLimitMargin()),
	}

	if mac := sidFunc.GetServiceMac(); mac != "" {
		if innerBit == bpf.SvcInnerEthernet {
			return nil, fmt.Errorf("service_mac is only valid for L3 inner types (the L2 frame is forwarded untouched)")
		}
		hw, err := net.ParseMAC(mac)
		if err != nil || len(hw) != 6 {
			return nil, fmt.Errorf("invalid service_mac %q", mac)
		}
		oifDev, err := net.InterfaceByIndex(int(sidFunc.Oif))
		if err != nil {
			return nil, fmt.Errorf("resolve oif %d: %w", sidFunc.Oif, err)
		}
		if len(oifDev.HardwareAddr) != 6 {
			return nil, fmt.Errorf("oif %d (%s) has no usable MAC for static rewrite", sidFunc.Oif, oifDev.Name)
		}
		svc.Flags |= bpf.SvcAuxFStaticMac
		copy(svc.Dmac[:], hw)
		copy(svc.Smac[:], oifDev.HardwareAddr)
	}

	return svc, nil
}

// buildServiceIngress builds the return-circuit binding for a proxy SID.
// End.AS embeds the static CACHE (outer source + segment list) so the
// return path re-encapsulates in one lookup; End.AD learns it dynamically
// and leaves the embedded encap zeroed.
func (s *SidFunctionServer) buildServiceIngress(sidFunc *v1.SidFunction) (*bpf.ServiceIngressEntry, error) {
	innerBit, err := svcInnerBit(sidFunc.InnerType)
	if err != nil {
		return nil, err
	}
	sid, err := parseLocatorSID(sidFunc.TriggerPrefix)
	if err != nil {
		return nil, fmt.Errorf("proxy trigger_prefix must be a /128 SID: %w", err)
	}

	entry := &bpf.ServiceIngressEntry{
		InnerTypeMask: innerBit,
		Sid:           sid.As16(),
	}

	switch v1.Srv6LocalAction(sidFunc.Action) {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD:
		if len(sidFunc.Segments) > 0 || sidFunc.SrcAddr != "" {
			return nil, fmt.Errorf("END_AD learns the encapsulation dynamically; segments / src_addr are not accepted")
		}
		entry.Behavior = bpf.SvcRetAD
		return entry, nil

	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM:
		if len(sidFunc.Segments) > 0 || sidFunc.SrcAddr != "" {
			return nil, fmt.Errorf("END_AM carries the chain state inside the packet; segments / src_addr are not accepted")
		}
		entry.Behavior = bpf.SvcRetAM
		return entry, nil

	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS:
		if len(sidFunc.Segments) == 0 {
			return nil, fmt.Errorf("END_AS requires segments (the static CACHE the return path re-encapsulates with)")
		}
		if sidFunc.SrcAddr == "" {
			return nil, fmt.Errorf("END_AS requires src_addr (outer IPv6 source of the re-encapsulation)")
		}
		srcAddr, err := parseIPv6Address("END_AS src_addr", sidFunc.SrcAddr)
		if err != nil {
			return nil, err
		}
		segments, numSegments, err := parseSIDSegments(sidFunc.Segments)
		if err != nil {
			return nil, err
		}
		entry.Behavior = bpf.SvcRetAS
		entry.Encap = bpf.HeadendEntry{
			Mode:        uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS),
			NumSegments: numSegments,
			SrcAddr:     srcAddr,
			Segments:    segments,
		}
		return entry, nil

	default:
		// isProxyAction gates the call to exactly AS/AD/AM today; a new
		// proxy behavior added there but not here must fail loudly, not
		// fall through to an AS-shaped binding with a wrong-slot tail call.
		return nil, fmt.Errorf("action %s is not a service-programming proxy", v1.Srv6LocalAction(sidFunc.Action))
	}
}

// captureProxyCircuit returns the return circuit bound to prefix when it
// names a proxy SID, so delete/flush can clean service_ingress_map after
// the SID entry goes away.
func (s *SidFunctionServer) captureProxyCircuit(prefix string) (ifaceIn uint32, vlanIn uint16, ok bool) {
	p, ok := s.captureProxyEntry(prefix)
	return p.svc.IfaceIn, p.svc.VlanIn, ok
}

// proxyEntry is the live proxy SID entry of a prefix: its action and its
// service aux (return circuit, inner type).
type proxyEntry struct {
	action uint8
	svc    bpf.SidAuxService
}

// captureProxyEntry returns the proxy entry installed for prefix when it
// has a return circuit.
func (s *SidFunctionServer) captureProxyEntry(prefix string) (proxyEntry, bool) {
	entry, err := s.mapOps.GetSidFunction(prefix)
	if err != nil || entry == nil || entry.AuxIndex == 0 {
		return proxyEntry{}, false
	}
	if !isProxyAction(v1.Srv6LocalAction(entry.Action)) {
		return proxyEntry{}, false
	}
	aux, err := s.mapOps.GetSidAux(uint32(entry.AuxIndex))
	if err != nil || aux == nil {
		return proxyEntry{}, false
	}
	svc := bpf.SidAuxServiceData(aux)
	return proxyEntry{action: entry.Action, svc: *svc}, svc.IfaceIn != 0
}

// learnsLike reports whether the new proxy entry and aux would learn an
// End.AD cache row with the same outer header as p (the zero proxyEntry,
// no entry, never does): the same action on the same circuit with the
// same inner type.
func (p proxyEntry) learnsLike(entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry) bool {
	if p.svc.IfaceIn == 0 || aux == nil || p.action != entry.Action {
		return false
	}
	svc := bpf.SidAuxServiceData(aux)
	return p.svc.IfaceIn == svc.IfaceIn && p.svc.VlanIn == svc.VlanIn && p.svc.InnerType == svc.InnerType
}

// encodePluginAuxJSON resolves the plugin's BTF aux type and asks the
// encoder to turn the caller's JSON into the byte layout the plugin
// expects. The result is bounded by SidAuxPluginRawMax so it always fits
// inside sid_aux_entry.plugin_raw.
func (s *SidFunctionServer) encodePluginAuxJSON(sidFunc *v1.SidFunction) ([]byte, error) {
	if s.pluginAux == nil {
		return nil, fmt.Errorf("plugin_aux_json requires PluginService wiring")
	}
	action := uint32(sidFunc.Action)
	if action < bpf.EndpointPluginBase {
		return nil, fmt.Errorf("plugin_aux_json only valid for plugin actions (>= %d), got %d",
			bpf.EndpointPluginBase, action)
	}
	auxType := s.pluginAux.AuxType(bpf.MapTypeEndpoint, action)
	if auxType == nil {
		return nil, fmt.Errorf("plugin at slot %d does not declare <program>_aux BTF; register a plugin that uses VINBERO_PLUGIN_AUX_TYPE", action)
	}
	if auxType.Size > bpf.SidAuxPluginRawMax {
		return nil, fmt.Errorf("plugin aux struct is %d bytes, exceeds maximum %d",
			auxType.Size, bpf.SidAuxPluginRawMax)
	}
	payload, err := decodePluginAuxJSON(sidFunc.PluginAuxJson)
	if err != nil {
		return nil, fmt.Errorf("plugin_aux_json: %w", err)
	}
	return EncodePluginAux(auxType, payload)
}

// sidIfindexToName names the device a SID refers to (a test replaces it).
var sidIfindexToName = ifindexToName

// sidDeviceName reports the device a SID refers to in valid UTF-8. Linux
// takes any byte in a device name but '/', ':' and white space, and a name
// that is not UTF-8 would make the whole Get or List response unencodable.
func sidDeviceName(ifindex uint32) string {
	return strings.ToValidUTF8(sidIfindexToName(ifindex), "\uFFFD")
}

func populateUsidProto(sf *v1.SidFunction, action v1.Srv6LocalAction, aux *bpf.SidAuxEntry) {
	nexthop, blockLenBytes, csidLenBytes := bpf.SidAuxUsidData(aux)
	blockLen := uint32(blockLenBytes) * 8
	csidLen := uint32(csidLenBytes) * 8
	sf.UsidBlockLen = &blockLen
	sf.CsidLen = &csidLen
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA {
		sf.Nexthop = bpf.FormatIPv6(nexthop)
		sf.Oif = bpf.SidAuxAdjacencyOif(aux)
	}
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT {
		sf.VrfName = sidDeviceName(bpf.SidAuxL3VrfData(aux))
	}
	if tgt, tgtLen := bpf.SidAuxUsidTargetData(aux); tgtLen != 0 {
		reportLbs(sf, action, tgt, tgtLen)
	}
}

func populateReplaceProto(sf *v1.SidFunction, action v1.Srv6LocalAction, aux *bpf.SidAuxEntry) {
	nexthop, blockLenBytes, csidLenBytes := bpf.SidAuxReplaceData(aux)
	blockLen := uint32(blockLenBytes) * 8
	csidLen := uint32(csidLenBytes) * 8
	sf.UsidBlockLen = &blockLen
	sf.CsidLen = &csidLen
	if action == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE {
		sf.Nexthop = bpf.FormatIPv6(nexthop)
		sf.Oif = bpf.SidAuxAdjacencyOif(aux)
	} else if vrfIfindex := bpf.SidAuxL3VrfData(aux); vrfIfindex != 0 {
		sf.Action = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T_REPLACE
		sf.VrfName = sidDeviceName(vrfIfindex)
	}
	if tgt, tgtLen := bpf.SidAuxUsidTargetData(aux); tgtLen != 0 {
		reportLbs(sf, action, tgt, tgtLen)
	}
}

func (s *SidFunctionServer) populateServiceProto(sf *v1.SidFunction, prefix string, action v1.Srv6LocalAction, aux *bpf.SidAuxEntry) {
	svc := bpf.SidAuxServiceData(aux)
	sf.Oif = svc.IfaceOut
	ifaceIn := svc.IfaceIn
	sf.IfaceIn = &ifaceIn
	if svc.VlanIn != 0 {
		vlanIn := uint32(svc.VlanIn)
		sf.VlanIn = &vlanIn
	}
	switch svc.InnerType {
	case bpf.SvcInnerIPv4:
		sf.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV4
	case bpf.SvcInnerIPv6:
		sf.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_IPV6
	case bpf.SvcInnerEthernet:
		sf.InnerType = v1.Srv6ProxyInnerType_SRV6_PROXY_INNER_TYPE_ETHERNET
	}
	if svc.Flags&bpf.SvcAuxFStaticMac != 0 {
		mac := net.HardwareAddr(svc.Dmac[:]).String()
		sf.ServiceMac = &mac
	}
	switch action {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD:
		if svc.HopLimitMargin != 0 {
			margin := uint32(svc.HopLimitMargin)
			sf.HopLimitMargin = &margin
		}
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS:
		ing, err := s.mapOps.GetServiceIngress(svc.IfaceIn, svc.VlanIn)
		if err == nil && !circuitOf(ing, prefix) {
			// The SID was removed after its aux was read.
			err = errors.New("the circuit is bound to another SID")
		}
		if err == nil {
			sf.Segments = bpf.FormatSegments(ing.Encap.Segments, ing.Encap.NumSegments)
			sf.SrcAddr = bpf.FormatIPv6(ing.Encap.SrcAddr)
		} else {
			s.logger.Warn("END_AS SID has no return-circuit binding (its static CACHE is unreadable)",
				zap.String("trigger_prefix", prefix),
				zap.Uint32("iface_in", svc.IfaceIn), zap.Uint32("vlan_in", uint32(svc.VlanIn)),
				zap.Error(err))
		}
	}
}

// circuitOf reports whether the return circuit ing is the one of the /128
// proxy SID prefix.
func circuitOf(ing *bpf.ServiceIngressEntry, prefix string) bool {
	p, err := netip.ParsePrefix(prefix)
	return err == nil && p.Addr() == netip.AddrFrom16(ing.Sid)
}

func (s *SidFunctionServer) populateSidProtoFromAux(sf *v1.SidFunction, prefix string, action v1.Srv6LocalAction, aux *bpf.SidAuxEntry) {
	switch action {
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_T,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46:
		sf.VrfName = sidDeviceName(bpf.SidAuxL3VrfData(aux))
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X:
		sf.Nexthop = bpf.FormatIPv6(aux.Nexthop.Nexthop)
		sf.Oif = bpf.SidAuxAdjacencyOif(aux)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UN,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UA,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_UT:
		populateUsidProto(sf, action, aux)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_REPLACE,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_X_REPLACE:
		populateReplaceProto(sf, action, aux)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2:
		sf.Oif = binary.NativeEndian.Uint32(aux.Nexthop.Nexthop[:4])
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX4:
		sf.Nexthop = netip.AddrFrom4(bpf.SidAuxDx4NexthopData(aux)).String()
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX6:
		sf.Nexthop = bpf.FormatIPv6(aux.Nexthop.Nexthop)
		sf.Oif = bpf.SidAuxAdjacencyOif(aux)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DX2V:
		sf.TableId = uint32(bpf.SidAuxDx2vData(aux))
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT2M:
		bdID, bridgeIfindex := bpf.SidAuxL2Data(aux)
		sf.BdId = uint32(bdID)
		sf.BridgeName = sidDeviceName(bridgeIfindex)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E:
		argsOffset, gtpV4Src, fromOuter, srcPos := bpf.SidAuxGtp4eData(aux)
		sf.ArgsOffset = uint32(argsOffset)
		if fromOuter {
			pos := uint32(srcPos)
			sf.GtpV4SrcPosition = &pos
		} else {
			sf.GtpV4SrcAddr = bpf.FormatIPv4Optional(gtpV4Src)
		}
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_D_DI:
		argsOffset, srcAddr, segments, numSegments := bpf.SidAuxGtp6dData(aux)
		sf.ArgsOffset = uint32(argsOffset)
		if numSegments > 0 {
			sf.Segments = bpf.FormatSegments(segments, numSegments)
			sf.SrcAddr = bpf.FormatIPv6(srcAddr)
		}
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_E:
		argsOffset, srcAddr, dstAddr := bpf.SidAuxGtp6eData(aux)
		sf.ArgsOffset = uint32(argsOffset)
		sf.SrcAddr = bpf.FormatIPv6(srcAddr)
		sf.DstAddr = bpf.FormatIPv6(dstAddr)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS:
		policy := bpf.SidAuxB6PolicyData(aux)
		sf.Segments = bpf.FormatSegments(policy.Segments, policy.NumSegments)
		sf.HeadendMode = v1.Srv6HeadendBehavior(policy.Mode)
		sf.SrcAddr = bpf.FormatIPv6(policy.SrcAddr)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AS,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AD,
		v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AM:
		s.populateServiceProto(sf, prefix, action, aux)
	case v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_AN:
		// An earlier version stored plugin_aux_raw bytes here, and one
		// string that is not UTF-8 makes the whole response unencodable.
		if name := strings.ToValidUTF8(bpf.SidAuxServiceNameData(aux), "\uFFFD"); name != "" {
			sf.ServiceName = &name
		}
	}
}

// snapshotToProto converts a SID read from the BPF maps to a protobuf
// SidFunction.
func (s *SidFunctionServer) snapshotToProto(prefix string, snap bpf.SidSnapshot) *v1.SidFunction {
	entry := snap.Entry
	sf := &v1.SidFunction{
		Action:        v1.Srv6LocalAction(entry.Action),
		TriggerPrefix: prefix,
		Flavor:        v1.Srv6LocalFlavor(entry.Flavor),
	}

	// aux_index reports the index whoever owns it. A plugin SID's aux comes
	// back in the field a create takes it in: plugin_aux_index for an index
	// the plugin slot owns, and the bytes as plugin_aux_raw for one the
	// daemon allocated (plugin_aux_raw / plugin_aux_json, a control-plane
	// plugin's), whose index would fail that create's owner check.
	sf.AuxIndex = uint32(entry.AuxIndex)
	if snap.Aux == nil {
		return sf
	}
	if isPluginAction(sf.Action) {
		switch snap.AuxOwner {
		case bpf.AuxOwnerPluginTag(bpf.MapTypeEndpoint, uint32(entry.Action)):
			sf.PluginAuxIndex = uint32(entry.AuxIndex)
		case bpf.AuxOwnerBuiltin:
			sf.PluginAuxRaw = bpf.SidAuxPluginRawData(snap.Aux)
		}
	}
	s.populateSidProtoFromAux(sf, prefix, sf.Action, snap.Aux)
	return sf
}

// policySrcAddr parses the src_addr of an End.B6 policy. End.B6.Encaps
// writes it into the outer header it builds, so it must be an IPv6
// address. The insert program of End.B6 never reads it: it may be left out,
// and Get reports that as "::".
func policySrcAddr(sidFunc *v1.SidFunction) ([bpf.IPv6AddrLen]uint8, error) {
	if sidFunc.Action != v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_B6_ENCAPS && srcAddrOmitted(sidFunc.SrcAddr) {
		return [bpf.IPv6AddrLen]uint8{}, nil
	}
	return parseIPv6Address("src_addr", sidFunc.SrcAddr)
}

// srcAddrOmitted reports whether an End.B6 src_addr is left out: empty, or
// any spelling of :: (Get reports an omitted one as "::").
func srcAddrOmitted(addr string) bool {
	if addr == "" {
		return true
	}
	ip, err := netip.ParseAddr(addr)
	return err == nil && ip == netip.IPv6Unspecified()
}

// buildPolicyEntry creates a HeadendEntry for the End.B6 policy map
func (s *SidFunctionServer) buildPolicyEntry(sidFunc *v1.SidFunction) (*bpf.HeadendEntry, error) {
	srcAddr, err := policySrcAddr(sidFunc)
	if err != nil {
		return nil, err
	}

	segments, numSegments, err := parseSIDSegments(sidFunc.Segments)
	if err != nil {
		return nil, err
	}

	return &bpf.HeadendEntry{
		Mode:        uint8(sidFunc.HeadendMode),
		NumSegments: numSegments,
		SrcAddr:     srcAddr,
		Segments:    segments,
	}, nil
}

// DeleteLocatorGuarded removes a locator, refusing (unless forced) while
// any installed SID entry uses the locator's own prefix as its trigger --
// the uN/uT locator_ref shape, which holds no allocation binding for
// Manager.Delete to trip over. Runs under the SID mutex so a concurrent
// SidFunctionCreate cannot materialize such an entry in between; /64
// claims and /128 service SIDs are already bindings and stay Manager
// territory.
func (s *SidFunctionServer) DeleteLocatorGuarded(name string, force bool) error {
	if s.locatorMgr == nil {
		return errors.New("locator manager is not wired up")
	}
	if loc, ok := s.locatorMgr.Get(name); ok {
		defer s.followSidFunctions(context.Background(), loc.Prefix.String())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !force && s.mapOps != nil {
		if loc, ok := s.locatorMgr.Get(name); ok && loc.Behavior == locator.BehaviorUSID {
			entries, err := s.mapOps.ListSidFunctions()
			if err != nil {
				// Fail closed: an unlistable table might hold the
				// reference, and deleting under it would strand the entry.
				return fmt.Errorf("list SID functions: %w", err)
			}
			// Compare as masked prefix values, not strings: Manager.Add
			// normalizes stored prefixes, and the parse side must match
			// regardless of textual form.
			want := loc.Prefix.Masked()
			for prefix := range entries {
				if p, perr := netip.ParsePrefix(prefix); perr == nil && p.Masked() == want {
					also := s.locatorMgr.DescribeBindings(name)
					if also != "" {
						also = "; it also has " + also
					}
					return fmt.Errorf("locator %q is the trigger of SID entry %s; delete the entry first (or force)%s", name, prefix, also)
				}
			}
		}
	}
	// The record goes from the state file before the locator goes from
	// memory, under the manager's lock, so a failed write deletes nothing.
	var commit func() error
	if s.locators != nil {
		commit = func() error {
			if err := s.locators.ForgetLocator(name); err != nil {
				return fmt.Errorf("the locator is not deleted: %w", err)
			}
			return nil
		}
	}
	return s.locatorMgr.DeleteAndCommit(name, force, commit)
}

// SetOnClaimedSID registers a hook called for each pre-existing SID bound by
// AddLocatorAndClaim after the locator is committed.
func (s *SidFunctionServer) SetOnClaimedSID(fn func(netip.Addr)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onClaimedSID = fn
}

// AddLocatorAndClaim registers loc and, in the same critical section,
// claims the function of every installed SID inside it: uA and /64-shaped
// REPLACE-CSID entries for uSID locators, plus any canonical SID whose
// address matches loc.BuildSID(fn) for both Classic and uSID locators.
//
// Registration order is not fixed: explicit SIDs (uA, REPLACE, or pinned
// /128 service SIDs) may exist before the locator covering their prefix is
// registered. Without this pass those functions stay free and the new locator
// can reissue an address already present in sid_function_map.
//
// A failed claim rolls the locator back, so LocatorCreate either publishes
// a locator whose pre-existing SIDs are all reserved or reports an error.
func (s *SidFunctionServer) AddLocatorAndClaim(loc *locator.Locator) error {
	if s.locatorMgr == nil {
		return errors.New("locator manager is not wired up")
	}
	// The locator of a SID gives its SID Structure (sidStructureFromLocators).
	defer s.followSidFunctions(context.Background(), loc.Prefix.String())
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.locatorMgr.Add(loc); err != nil {
		return err
	}
	claimed, err := s.reconcileInstalledClaimsLocked(*loc)
	// The locator is saved last, still under s.mu: a failed write rolls it
	// back the way a failed claim does, so LocatorCreate succeeds only for a
	// locator that is in the state file too.
	if err == nil && s.locators != nil {
		if serr := s.locators.SaveLocator(*loc); serr != nil {
			err = fmt.Errorf("the locator is not created: %w", serr)
		}
	}
	// Roll back completely: the claims this pass did take have to go back
	// too, or the bindings outlive the locator (Manager.Delete leaves them)
	// and re-creating it fails on every one of them.
	if err != nil {
		for _, sid := range claimed {
			s.locatorMgr.ReleaseSID(sid)
		}
		_ = s.locatorMgr.Delete(loc.Name, true)
		return err
	}
	if s.onClaimedSID != nil {
		for _, sid := range claimed {
			s.onClaimedSID(sid)
		}
	}
	return nil
}

// reconcileInstalledClaimsLocked reserves functions in loc for pre-existing
// entries in sid_function_map and returns the bound SIDs for rollback.
// Caller holds s.mu.
func (s *SidFunctionServer) reconcileInstalledClaimsLocked(loc locator.Locator) ([]netip.Addr, error) {
	if s.mapOps == nil {
		return nil, nil
	}
	entries, err := s.mapOps.ListSidFunctions()
	if err != nil {
		return nil, fmt.Errorf("list SID functions: %w", err)
	}
	prefixes := sortedPrefixesLongestFirst(entries)
	var claimed []netip.Addr
	claimedFns := make(map[uint32]struct{})
	for _, prefix := range prefixes {
		sid, ok, err := s.claimInstalledEntryLocked(loc, prefix, entries[prefix], claimedFns)
		if err != nil {
			return claimed, err
		}
		if ok {
			claimed = append(claimed, sid)
		}
	}
	return claimed, nil
}

func sortedPrefixesLongestFirst(entries map[string]*bpf.SidFunctionEntry) []string {
	prefixes := make([]string, 0, len(entries))
	bits := make(map[string]int, len(entries))
	for prefix := range entries {
		prefixes = append(prefixes, prefix)
		if p, err := netip.ParsePrefix(prefix); err == nil {
			bits[prefix] = p.Bits()
		}
	}
	slices.SortFunc(prefixes, func(a, b string) int {
		if bits[a] != bits[b] {
			return cmp.Compare(bits[b], bits[a])
		}
		return cmp.Compare(a, b)
	})
	return prefixes
}

func (s *SidFunctionServer) claimInstalledEntryLocked(
	loc locator.Locator,
	prefix string,
	entry *bpf.SidFunctionEntry,
	claimedFns map[uint32]struct{},
) (netip.Addr, bool, error) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return netip.Addr{}, false, nil
	}
	fn, bindOwner, matched := s.matchInstalledClaim(loc, p, entry)
	if !matched {
		return netip.Addr{}, false, nil
	}
	if _, already := claimedFns[fn]; already {
		return netip.Addr{}, false, nil
	}
	if !bindOwner {
		if err := s.locatorMgr.Occupy(loc.Name, fn); err != nil && !errors.Is(err, locator.ErrFunctionInUse) {
			return netip.Addr{}, false, fmt.Errorf("%s holds function 0x%x in locator %q: %w",
				prefix, fn, loc.Name, err)
		}
		claimedFns[fn] = struct{}{}
		return netip.Addr{}, false, nil
	}
	allocSID, _, err := s.locatorMgr.AllocateSID(loc.Name, &fn)
	if err != nil {
		return netip.Addr{}, false, fmt.Errorf("%s holds function 0x%x in locator %q: %w",
			prefix, fn, loc.Name, err)
	}
	claimedFns[fn] = struct{}{}
	return allocSID, true, nil
}

func (s *SidFunctionServer) matchInstalledClaim(loc locator.Locator, p netip.Prefix, entry *bpf.SidFunctionEntry) (uint32, bool, bool) {
	sid := p.Masked().Addr()
	fn, ok, err := loc.ParseSID(sid)
	if err != nil || !ok {
		return 0, false, false
	}
	if (loc.Behavior == locator.BehaviorUSID || loc.Behavior == locator.BehaviorReplaceCSID) &&
		entry != nil && usidClaimAction(v1.Srv6LocalAction(entry.Action)) {
		owner, found := s.longestCSIDLocator(sid)
		if !found || owner.Name != loc.Name {
			return 0, false, false
		}
		built, err := loc.BuildSID(fn)
		if err != nil {
			return 0, false, false
		}
		_, hasBinding := s.locatorMgr.BindingOf(built)
		return fn, !hasBinding, true
	}
	built, err := loc.BuildSID(fn)
	if err != nil || built != sid {
		return 0, false, false
	}
	// Only /128 entries release their locator binding on SidFunctionDelete;
	// shorter non-uA prefixes must occupy without creating an unreleased binding.
	if p.Bits() != 128 {
		return fn, false, true
	}
	_, hasBinding := s.locatorMgr.BindingOf(sid)
	owner, found := s.longestCanonicalLocator(sid)
	bindOwner := !hasBinding && (!found || owner.Name == loc.Name)
	return fn, bindOwner, true
}

func (s *SidFunctionServer) longestCanonicalLocator(sid netip.Addr) (locator.Locator, bool) {
	var best locator.Locator
	found := false
	for _, cand := range s.locatorMgr.List() {
		fn, ok, err := cand.ParseSID(sid)
		if err != nil || !ok {
			continue
		}
		built, err := cand.BuildSID(fn)
		if err != nil || built != sid {
			continue
		}
		if !found || cand.Prefix.Bits() > best.Prefix.Bits() {
			best = cand
			found = true
		}
	}
	return best, found
}
