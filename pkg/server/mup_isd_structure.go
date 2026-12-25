package server

import (
	"errors"
	"fmt"
	"net/netip"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// SidFunctionReader reads the installed SID function that covers a SID
// (longest-prefix match, as the data plane dispatches it) and its aux entry.
// *bpf.MapOperations implements it.
type SidFunctionReader interface {
	GetSidFunction(triggerPrefix string) (*bpf.SidFunctionEntry, error)
	GetSidAux(index uint32) (*bpf.SidAuxEntry, error)
}

// Argument widths of the interwork behaviors (RFC 9433): End.M.GTP4.E reads
// the IPv4 DA and Args.Mob.Session (4+5 bytes), End.M.GTP6.E reads
// Args.Mob.Session alone (5 bytes).
const (
	gtp4eArgumentLen = 72
	gtp6eArgumentLen = 40
)

// isdSIDStructure returns the SID Structure of an ISD's interwork SID. It
// starts from the locator layout loc and replaces Function and Argument
// with what the End.M.GTP4.E / End.M.GTP6.E function covering the SID
// actually executes: the argument starts at that function's args_offset,
// so FL = args_offset*8 - (LBL+LNL) and AL is the behavior's argument width.
// The function must match the behavior the ISD advertises (End.M.GTP4.E for
// an IPv4 prefix, End.M.GTP6.E for an IPv6 one). FL must be positive: a
// receiver deriving the argument offset from the structure rejects a zero
// function length. An error means the layout cannot be derived and the
// caller keeps loc.
func isdSIDStructure(mr bgp.MUPRoute, loc bgp.SIDStructure, sids SidFunctionReader) (bgp.SIDStructure, error) {
	prefix, err := netip.ParsePrefix(mr.Prefix)
	if err != nil {
		return bgp.SIDStructure{}, fmt.Errorf("parse ISD prefix %q: %w", mr.Prefix, err)
	}
	want, argLen := v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E, gtp4eArgumentLen
	if prefix.Addr().Is6() {
		want, argLen = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_E, gtp6eArgumentLen
	}
	off, err := interworkArgsOffset(sids, mr.SRv6SID, want)
	if err != nil {
		return bgp.SIDStructure{}, err
	}
	locLen := int(loc.LocatorBlockLen) + int(loc.LocatorNodeLen)
	funcLen := int(off)*8 - locLen
	if funcLen <= 0 {
		return bgp.SIDStructure{}, fmt.Errorf("args_offset %d leaves no function bits after the %d-bit locator", off, locLen)
	}
	if locLen+funcLen+argLen > 128 {
		return bgp.SIDStructure{}, fmt.Errorf("args_offset %d leaves no room for the %d-bit argument", off, argLen)
	}
	return bgp.SIDStructure{
		LocatorBlockLen: loc.LocatorBlockLen,
		LocatorNodeLen:  loc.LocatorNodeLen,
		FunctionLen:     uint8(funcLen),
		ArgumentLen:     uint8(argLen),
	}, nil
}

// interworkArgsOffset returns the args_offset of the SID function covering
// sid, which must have action want (End.M.GTP4.E or End.M.GTP6.E). The entry
// and its aux are two map reads. A SID function upsert writes the new aux
// to a fresh index before it replaces the entry and frees the old index
// after, so the entry is read again: when it is unchanged, the aux read was
// the one that entry points at.
func interworkArgsOffset(sids SidFunctionReader, sid string, want v1.Srv6LocalAction) (uint8, error) {
	entry, err := sids.GetSidFunction(sid)
	if err != nil {
		return 0, fmt.Errorf("no SID function covers the SID: %w", err)
	}
	if got := v1.Srv6LocalAction(entry.Action); got != want {
		return 0, fmt.Errorf("SID function covering the SID is %s, the ISD advertises %s", got, want)
	}
	if entry.AuxIndex == 0 {
		return 0, errors.New("SID function has no aux entry")
	}
	aux, err := sids.GetSidAux(uint32(entry.AuxIndex))
	if err != nil {
		return 0, fmt.Errorf("read the SID function's aux entry %d: %w", entry.AuxIndex, err)
	}
	if again, err := sids.GetSidFunction(sid); err != nil || *again != *entry {
		return 0, errors.New("SID function changed while it was read")
	}
	if want == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E {
		off, _, _, _ := bpf.SidAuxGtp4eData(aux)
		return off, nil
	}
	off, _, _ := bpf.SidAuxGtp6eData(aux)
	return off, nil
}

// dsdBehaviors maps the decapsulating actions a DSD's SID function may have
// to the endpoint behavior the DSD signals.
var dsdBehaviors = map[v1.Srv6LocalAction]uint16{
	v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT4:  bgp.BehaviorEndDT4,
	v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT6:  bgp.BehaviorEndDT6,
	v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_DT46: bgp.BehaviorEndDT46,
}

// dsdEndpointBehavior returns the End.DT4 / End.DT6 / End.DT46 behavior of
// the SID function covering a DSD's SID. An error means no such function
// covers it: the encoder then signals End.DT4 or End.DT6 by the DSD's
// address family.
func dsdEndpointBehavior(sids SidFunctionReader, sid string) (uint16, error) {
	entry, err := sids.GetSidFunction(sid)
	if err != nil {
		return 0, fmt.Errorf("no SID function covers the SID: %w", err)
	}
	action := v1.Srv6LocalAction(entry.Action)
	behavior, ok := dsdBehaviors[action]
	if !ok {
		return 0, fmt.Errorf("SID function covering the SID is %s, not End.DT4, End.DT6 or End.DT46", action)
	}
	return behavior, nil
}

// replaceCSIDBehaviors maps an End.DT* codepoint to its REPLACE-C-SID
// flavor (RFC 9800 §12.1), which a SID of a REPLACE-C-SID locator signals.
var replaceCSIDBehaviors = map[uint16]uint16{
	bgp.BehaviorEndDT4:  bgp.BehaviorEndDT4ReplaceCSID,
	bgp.BehaviorEndDT6:  bgp.BehaviorEndDT6ReplaceCSID,
	bgp.BehaviorEndDT46: bgp.BehaviorEndDT46ReplaceCSID,
}

// fillMUPSIDAttrs gives mr the SID Structure (fillMUPSIDStructure) and, for a
// DSD, the endpoint behavior it is advertised with (dsdBehavior).
func fillMUPSIDAttrs(mr bgp.MUPRoute, locators *locator.Manager, layout mupSIDLayout) bgp.MUPRoute {
	mr.SIDStructure = fillMUPSIDStructure(mr, locators, layout)
	if mr.Type != bgp.MUPRouteTypeDSD || mr.SRv6SID == "" || mr.EndpointBehavior != 0 {
		return mr
	}
	mr.EndpointBehavior = dsdBehavior(mr, locators, layout)
	return mr
}

// dsdBehavior returns the behavior a DSD signals: the End.DT4 / End.DT6 /
// End.DT46 of the SID function covering its SID, in its REPLACE-C-SID flavor
// when the SID's locator is a REPLACE-C-SID one, as VPN routes signal it. When
// no End.DT* covers the SID, or the server reads no SID functions, it is the
// address family's End.DT4 / End.DT6: 0 (the encoder's default) on other
// locators.
func dsdBehavior(mr bgp.MUPRoute, locators *locator.Manager, layout mupSIDLayout) uint16 {
	var behavior uint16
	if layout.sids != nil {
		b, err := dsdEndpointBehavior(layout.sids, mr.SRv6SID)
		if err != nil {
			layout.logger.Warn("DSD signals the End.DT* behavior of its address family",
				zap.String("sid", mr.SRv6SID), zap.String("address", mr.Address), zap.Error(err))
		}
		behavior = b
	}
	loc, ok := locatorOfSIDString(mr.SRv6SID, locators)
	if !ok || loc.Behavior != locator.BehaviorReplaceCSID {
		return behavior
	}
	if behavior == 0 {
		behavior = bgp.BehaviorEndDT6
		if addr, err := netip.ParseAddr(mr.Address); err == nil && addr.Unmap().Is4() {
			behavior = bgp.BehaviorEndDT4
		}
	}
	return replaceCSIDBehaviors[behavior]
}

// formatSIDStructure renders a structure as LBL/LNL/FL/AL for the log.
func formatSIDStructure(st bgp.SIDStructure) string {
	return fmt.Sprintf("%d/%d/%d/%d", st.LocatorBlockLen, st.LocatorNodeLen, st.FunctionLen, st.ArgumentLen)
}

// mupSIDLayout holds what fillMUPSIDStructure reads besides the locators:
// the SID function maps (nil when the server has none) and the logger that
// reports the layout each ISD gets.
type mupSIDLayout struct {
	sids   SidFunctionReader
	logger *zap.Logger
}

func (l *mupSIDLayout) set(sids SidFunctionReader, logger *zap.Logger) {
	if logger == nil {
		logger = zap.NewNop()
	}
	l.sids, l.logger = sids, logger
}

// SetSidFunctionReader hands the server the SID function maps it derives an
// ISD's SID Structure from. Call before serving.
func (s *MupServer) SetSidFunctionReader(sids SidFunctionReader, logger *zap.Logger) {
	s.layout.set(sids, logger)
}

// SetSidFunctionReader hands the server the SID function maps it derives an
// ISD's SID Structure from. Call before serving.
func (s *BgpRouteServer) SetSidFunctionReader(sids SidFunctionReader, logger *zap.Logger) {
	s.layout.set(sids, logger)
}
