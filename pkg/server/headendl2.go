package server

import (
	"context"
	"errors"
	"fmt"
	"github.com/vishvananda/netlink"
	"math"
	"net"
	"sync"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/vinbero"
	"go.uber.org/zap"
)

// l2CircuitBook writes the circuits to headend_l2 and the state file
// together. *vinbero.L2Circuits satisfies it.
type l2CircuitBook interface {
	Create(vinbero.L2Circuit) error
	// CheckCreated warns about the bridge-domain setups that the circuits
	// one request created are part of.
	CheckCreated([]vinbero.L2Circuit)
	Delete(ifindex uint32, vlan uint16) error
	DeleteVanished(name string, vlan uint16) (bool, error)
	Flush() (uint32, error)
}

// HeadendL2Server implements the HeadendL2ServiceHandler interface
type HeadendL2Server struct {
	logger *zap.Logger
	dfMu   *sync.Mutex
	mapOps *bpf.MapOperations
	// circuits defaults to one over mapOps that saves nothing; SetCircuits
	// installs the daemon's, which saves them in the state file.
	circuits l2CircuitBook
	// lookupLink resolves an interface name; tests replace it.
	lookupLink func(name string) (vinbero.LinkID, error)
	// closedVRF names the managed VRF whose closed table (it ends in the
	// unreachable default) the interface is enslaved to. Nil (the default
	// until SetClosedVRFCheck) refuses nothing.
	closedVRF func(ifindex uint32) (string, bool, error)
	// vrfMu is VrfServer's mutation lock, held from the check to the write
	// so a concurrent VrfCreate cannot close the port's table in between
	// (or enslave the port after its own check).
	vrfMu *sync.Mutex
}

// SetClosedVRFCheck installs the check HeadendL2Create refuses a port with,
// and the VRF mutation lock it runs under (VrfServer's).
func (s *HeadendL2Server) SetClosedVRFCheck(fn func(ifindex uint32) (string, bool, error), vrfMu *sync.Mutex) {
	s.closedVRF = fn
	s.vrfMu = vrfMu
}

// NewHeadendL2Server creates a new HeadendL2Server
func NewHeadendL2Server(mapOps *bpf.MapOperations) *HeadendL2Server {
	s := &HeadendL2Server{logger: zap.NewNop(), mapOps: mapOps, lookupLink: linkByName}
	if mapOps != nil {
		s.circuits = vinbero.NewL2Circuits(mapOps, nil, nil)
	}
	return s
}

// SetCircuits installs the circuit book the daemon shares with its link
// watcher.
func (s *HeadendL2Server) SetCircuits(c l2CircuitBook) {
	s.circuits = c
}

// errLinkNotFound is lookupLink's answer for a name no interface has.
var errLinkNotFound = errors.New("no such interface")

func linkByName(name string) (vinbero.LinkID, error) {
	l, err := netlink.LinkByName(name)
	if errors.As(err, &netlink.LinkNotFoundError{}) {
		return vinbero.LinkID{}, fmt.Errorf("interface %q: %w", name, errLinkNotFound)
	}
	if err != nil {
		return vinbero.LinkID{}, fmt.Errorf("look up interface %q: %w", name, err)
	}
	a := l.Attrs()
	return vinbero.LinkID{Name: a.Name, Ifindex: uint32(a.Index), MAC: a.HardwareAddr}, nil
}

// deleteTarget removes one circuit. A name that resolves to nothing, or an
// interface with no such circuit, is reported as v1.ReasonNotFound: a typo
// and a renamed interface are visible, and the link watcher removes the
// circuits of a deleted interface, so a caller doing teardown treats it as
// already gone. A saved circuit whose interface is gone is removed.
func (s *HeadendL2Server) deleteTarget(name string, vlan uint16) error {
	if err := validateIfname(name); err != nil {
		return err
	}
	link, err := s.lookupLink(name)
	if errors.Is(err, errLinkNotFound) {
		removed, derr := s.circuits.DeleteVanished(name, vlan)
		if derr != nil || removed {
			return derr
		}
		return fmt.Errorf("%s: interface %q", v1.ReasonNotFound, name)
	}
	if err != nil {
		return err
	}
	err = s.circuits.Delete(link.Ifindex, vlan)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return fmt.Errorf("%s: interface %q has no entry for VLAN %d", v1.ReasonNotFound, name, vlan)
	}
	return err
}

// checkVLANKey refuses a vlan_id the uint16 key would wrap onto another
// circuit's (65636 onto 100). Get and Delete take every value the key
// holds, not only the 0-4095 Create takes: a version without that limit
// may have saved a circuit above it, which has to stay removable.
func checkVLANKey(vlan uint32) error {
	if vlan > math.MaxUint16 {
		return fmt.Errorf("vlan_id %d out of range (max %d)", vlan, math.MaxUint16)
	}
	return nil
}

// deleteChecked removes the circuit target names, after checkVLANKey.
func (s *HeadendL2Server) deleteChecked(target *v1.HeadendL2DeleteTarget) error {
	if err := checkVLANKey(target.VlanId); err != nil {
		return err
	}
	return s.deleteTarget(target.InterfaceName, uint16(target.VlanId))
}

// refuseVrfPort rejects an L2 circuit on a port enslaved to a managed VRF
// whose table ends in the unreachable default. An L2 circuit's encapsulations
// and BUM copies are looked up on the source port, so on such a port they go
// to the VRF table and stop there. Ports of other VRFs (unmanaged, opted
// out) work as they always have.
func (s *HeadendL2Server) refuseVrfPort(name string, ifindex uint32) error {
	if s.closedVRF == nil {
		return nil
	}
	vrf, closed, err := s.closedVRF(ifindex)
	if err != nil {
		return err
	}
	if closed {
		return fmt.Errorf("interface %q is a port of VRF %q, whose table ends in the unreachable default: "+
			"an L2 headend circuit on it would be dropped there (use a bridge port or a port in no VRF, or opt the VRF out)", name, vrf)
	}
	return nil
}

func resolveIfindex(name string) (uint32, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return 0, fmt.Errorf("interface %q not found: %w", name, err)
	}
	return uint32(iface.Index), nil
}

// requireVrfDevice verifies that name is an actual VRF device, not just
// any resolvable interface.
func requireVrfDevice(name string) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("vrf %q: %w", name, err)
	}
	if _, ok := link.(*netlink.Vrf); !ok {
		return fmt.Errorf("%q is a %s device, not a vrf", name, link.Type())
	}
	return nil
}

func ifindexToName(ifindex uint32) string {
	if ifindex == 0 {
		return ""
	}
	if iface, err := net.InterfaceByIndex(int(ifindex)); err == nil {
		return iface.Name
	}
	return ""
}

// HeadendL2Create creates Headend L2 entries. The setup check of the
// circuits it created reads the host's links once for the request, after
// the VRF lock is released.
func (s *HeadendL2Server) HeadendL2Create(
	ctx context.Context,
	req *connect.Request[v1.HeadendL2CreateRequest],
) (*connect.Response[v1.HeadendL2CreateResponse], error) {
	if len(req.Msg.HeadendL2S) == 0 && s.logger != nil {
		s.logger.Warn(v1.EmptyCreateWarning, zap.String("rpc", "HeadendL2Create"))
	}
	resp := &v1.HeadendL2CreateResponse{
		Created: make([]*v1.HeadendL2, 0),
		Errors:  make([]*v1.OperationError, 0),
	}
	created := s.createCircuits(req.Msg.HeadendL2S, resp)
	if len(created) > 0 {
		s.circuits.CheckCreated(created)
	}
	return connect.NewResponse(resp), nil
}

// createCircuits creates headends, one at a time, records each outcome in
// resp and returns the circuits it created, all under vrfMu.
func (s *HeadendL2Server) createCircuits(headends []*v1.HeadendL2, resp *v1.HeadendL2CreateResponse) []vinbero.L2Circuit {
	if s.vrfMu != nil {
		s.vrfMu.Lock()
		defer s.vrfMu.Unlock()
	}
	var created []vinbero.L2Circuit
	for _, headend := range headends {
		link, err := s.lookupLink(headend.InterfaceName)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: fmt.Sprintf("%s:vlan_%d", headend.InterfaceName, headend.VlanId),
				Reason:        err.Error(),
			})
			continue
		}

		if err := s.refuseVrfPort(headend.InterfaceName, link.Ifindex); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: fmt.Sprintf("%s:vlan_%d", headend.InterfaceName, headend.VlanId),
				Reason:        err.Error(),
			})
			continue
		}

		entry, err := s.protoToEntry(headend)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: fmt.Sprintf("%s:vlan_%d", headend.InterfaceName, headend.VlanId),
				Reason:        err.Error(),
			})
			continue
		}

		esi, err := bpf.ParseValidESI(headend.Esi)
		if err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: fmt.Sprintf("%s:vlan_%d", headend.InterfaceName, headend.VlanId),
				Reason:        err.Error(),
			})
			continue
		}

		// The book reads the interface again after the write: one deleted
		// in between would not have its entry removed by the link watcher.
		ckt := vinbero.L2Circuit{Link: link, VLAN: uint16(headend.VlanId), Entry: entry, ESI: esi, DFID: headend.DfId}
		err = s.createCircuit(ckt)
		if err != nil {
			reason := err.Error()
			if errors.Is(err, vinbero.ErrL2InterfaceGone) {
				reason = fmt.Sprintf("interface %q: %v", headend.InterfaceName, err)
			}
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: fmt.Sprintf("%s:vlan_%d", headend.InterfaceName, headend.VlanId),
				Reason:        reason,
			})
			continue
		}

		resp.Created = append(resp.Created, headend)
		created = append(created, ckt)
	}
	return created
}

func (s *HeadendL2Server) createCircuit(c vinbero.L2Circuit) error {
	if s.dfMu != nil {
		s.dfMu.Lock()
		defer s.dfMu.Unlock()
	}
	return s.circuits.Create(c)
}

// HeadendL2Delete deletes Headend L2 entries
func (s *HeadendL2Server) HeadendL2Delete(
	ctx context.Context,
	req *connect.Request[v1.HeadendL2DeleteRequest],
) (*connect.Response[v1.HeadendL2DeleteResponse], error) {
	resp := &v1.HeadendL2DeleteResponse{
		Deleted: make([]*v1.HeadendL2DeleteTarget, 0),
		Errors:  make([]*v1.OperationError, 0),
	}

	for _, target := range req.Msg.Targets {
		if err := s.deleteChecked(target); err != nil {
			resp.Errors = append(resp.Errors, &v1.OperationError{
				TriggerPrefix: fmt.Sprintf("%s:vlan_%d", target.InterfaceName, target.VlanId),
				Reason:        err.Error(),
			})
			continue
		}
		resp.Deleted = append(resp.Deleted, target)
	}

	return connect.NewResponse(resp), nil
}

// HeadendL2Flush removes every headend L2 entry.
func (s *HeadendL2Server) HeadendL2Flush(
	ctx context.Context,
	req *connect.Request[v1.HeadendL2FlushRequest],
) (*connect.Response[v1.HeadendL2FlushResponse], error) {
	count, err := s.circuits.Flush()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	return connect.NewResponse(&v1.HeadendL2FlushResponse{DeletedCount: count}), nil
}

// HeadendL2List lists all Headend L2 entries
func (s *HeadendL2Server) HeadendL2List(
	ctx context.Context,
	req *connect.Request[v1.HeadendL2ListRequest],
) (*connect.Response[v1.HeadendL2ListResponse], error) {
	entries, err := s.mapOps.ListHeadendL2()
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}

	resp := &v1.HeadendL2ListResponse{
		HeadendL2S: make([]*v1.HeadendL2, 0, len(entries)),
	}

	for key, entry := range entries {
		headend := s.entryToProto(key, entry)
		resp.HeadendL2S = append(resp.HeadendL2S, headend)
	}

	return connect.NewResponse(resp), nil
}

// HeadendL2Get retrieves a specific Headend L2 entry
func (s *HeadendL2Server) HeadendL2Get(
	ctx context.Context,
	req *connect.Request[v1.HeadendL2GetRequest],
) (*connect.Response[v1.HeadendL2GetResponse], error) {
	if err := checkVLANKey(req.Msg.VlanId); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	ifindex, err := resolveIfindex(req.Msg.InterfaceName)
	if err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}

	entry, err := s.mapOps.GetHeadendL2(ifindex, uint16(req.Msg.VlanId))
	if err != nil {
		return nil, headendGetError(err)
	}

	key := bpf.HeadendL2Key{Ifindex: ifindex, VlanId: uint16(req.Msg.VlanId)}
	resp := &v1.HeadendL2GetResponse{
		HeadendL2: s.entryToProto(key, entry),
	}

	return connect.NewResponse(resp), nil
}

// l2HeadendMode is the mode an L2 entry stores. UNSPECIFIED is
// H_ENCAPS_L2. Otherwise the mode must have a program in headend_l2_progs:
// H_ENCAPS_L2, H_ENCAPS_L2_RED or, with allowPlugin, a plugin slot.
//
// A circuit takes the two built-in modes only. The dispatcher treats a
// circuit with any other mode as no circuit: its frames would not be
// encapsulated for it but go on to the L3 path (or be dropped on a VLAN
// that only circuits take), and no BUM copy would leave. A
// headend_l2 plugin runs from the mode of the BD peer the dispatcher
// encapsulates towards, which is why a peer may name a slot.
func l2HeadendMode(mode v1.Srv6HeadendBehavior, allowPlugin bool) (uint8, error) {
	if mode == v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_UNSPECIFIED {
		return uint8(v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_ENCAPS_L2), nil
	}
	m, err := headendMode(bpf.MapTypeHeadendL2, mode)
	if !allowPlugin && (err != nil || isHeadendPluginSlot(m)) {
		return 0, fmt.Errorf("mode %s: a circuit takes H_ENCAPS_L2 or H_ENCAPS_L2_RED "+
			"(a headend_l2 plugin runs from the mode of a BD peer)", modeName(mode))
	}
	return m, err
}

// buildL2HeadendEntry builds an L2 entry with mode m and bridge domain
// bdID. With encaps the data plane puts the entry's own source and segments
// into the packets it sends, so they must name SRv6 nodes and there must be
// a segment. Without it no packet is sent with them, and any value an
// earlier version took still passes.
func buildL2HeadendEntry(srcAddrStr string, segments []string, m uint8, bdID uint32, encaps bool) (*bpf.HeadendEntry, error) {
	if bdID > maxBdID {
		return nil, fmt.Errorf("bd_id %d out of range (max %d)", bdID, maxBdID)
	}
	parseSrc, parseSegs := bpf.ParseIPv6, bpf.ParseSegments
	if encaps {
		parseSrc = func(s string) ([bpf.IPv6AddrLen]uint8, error) { return parseSRv6Addr("src_addr", s) }
		parseSegs = func(s []string) ([bpf.MaxSegments][bpf.IPv6AddrLen]uint8, uint8, error) {
			return parseSRv6Segments(s, 1)
		}
	}
	srcAddr, err := parseSrc(srcAddrStr)
	if err != nil {
		return nil, err
	}
	segs, numSegments, err := parseSegs(segments)
	if err != nil {
		return nil, err
	}
	// Only a direct circuit depends entirely on XDP headroom. A BD
	// peer can still receive BUM copies from tc with all ten segments.
	if limit := bpf.MaxHeadendSegments(uint32(m)); bdID == 0 && int(numSegments) > limit {
		return nil, fmt.Errorf("mode %s takes at most %d segments, got %d", modeName(v1.Srv6HeadendBehavior(m)), limit, numSegments)
	}
	return &bpf.HeadendEntry{
		Mode:        m,
		NumSegments: numSegments,
		SrcAddr:     srcAddr,
		Segments:    segs,
		BdId:        uint16(bdID),
	}, nil
}

// circuitEntry builds the entry of an L2 circuit. A circuit without a
// bridge domain encapsulates every frame with its own source and segments.
// A circuit in a bridge domain sends with those of the BD peers, so its
// own are not used for encapsulation and may be left out.
func circuitEntry(headend *v1.HeadendL2) (*bpf.HeadendEntry, error) {
	if headend.VlanId > maxVLANID {
		return nil, fmt.Errorf("vlan_id %d out of range (0..%d)", headend.VlanId, maxVLANID)
	}
	m, err := l2HeadendMode(headend.Mode, false)
	if err != nil {
		return nil, err
	}
	return buildL2HeadendEntry(headend.SrcAddr, headend.Segments, m, headend.BdId, headend.BdId == 0)
}

// protoToEntry converts a protobuf HeadendL2 to a BPF map entry
func (s *HeadendL2Server) protoToEntry(headend *v1.HeadendL2) (*bpf.HeadendEntry, error) {
	return circuitEntry(headend)
}

// entryToProto converts a BPF map entry to a protobuf HeadendL2
func (s *HeadendL2Server) entryToProto(key bpf.HeadendL2Key, entry *bpf.HeadendEntry) *v1.HeadendL2 {
	// Reverse-resolve ifindex to interface name (best-effort)
	ifaceName := fmt.Sprintf("ifindex:%d", key.Ifindex)
	if iface, err := net.InterfaceByIndex(int(key.Ifindex)); err == nil {
		ifaceName = iface.Name
	}

	out := &v1.HeadendL2{
		VlanId:        uint32(key.VlanId),
		SrcAddr:       bpf.FormatIPv6(entry.SrcAddr),
		Segments:      bpf.FormatSegments(entry.Segments, entry.NumSegments),
		BdId:          uint32(entry.BdId),
		InterfaceName: ifaceName,
		Mode:          v1.Srv6HeadendBehavior(entry.Mode),
	}
	if ext, err := s.mapOps.GetHeadendL2Ext(key.Ifindex, key.VlanId); err == nil {
		out.Esi = bpf.FormatESI(ext.Esi)
		if ext.DfId != 0 {
			out.DfId = &ext.DfId
		}
	}
	return out
}
