package server

import (
	"errors"
	"fmt"
	"net/netip"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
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
// an IPv4 prefix, End.M.GTP6.E for an IPv6 one). An error means the layout
// cannot be derived and the caller keeps loc.
func isdSIDStructure(mr bgp.MUPRoute, loc bgp.SIDStructure, sids SidFunctionReader) (bgp.SIDStructure, error) {
	prefix, err := netip.ParsePrefix(mr.Prefix)
	if err != nil {
		return bgp.SIDStructure{}, fmt.Errorf("parse ISD prefix %q: %w", mr.Prefix, err)
	}
	want, argLen := v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E, gtp4eArgumentLen
	if prefix.Addr().Is6() {
		want, argLen = v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP6_E, gtp6eArgumentLen
	}
	entry, err := sids.GetSidFunction(mr.SRv6SID)
	if err != nil {
		return bgp.SIDStructure{}, fmt.Errorf("no SID function covers the SID: %w", err)
	}
	if got := v1.Srv6LocalAction(entry.Action); got != want {
		return bgp.SIDStructure{}, fmt.Errorf("SID function covering the SID is %s, the ISD advertises %s", got, want)
	}
	if entry.AuxIndex == 0 {
		return bgp.SIDStructure{}, errors.New("SID function has no aux entry")
	}
	aux, err := sids.GetSidAux(uint32(entry.AuxIndex))
	if err != nil {
		return bgp.SIDStructure{}, fmt.Errorf("read the SID function's aux entry %d: %w", entry.AuxIndex, err)
	}
	var off uint8
	if want == v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END_M_GTP4_E {
		off, _, _, _ = bpf.SidAuxGtp4eData(aux)
	} else {
		off, _, _ = bpf.SidAuxGtp6eData(aux)
	}
	locLen := int(loc.LocatorBlockLen) + int(loc.LocatorNodeLen)
	funcLen := int(off)*8 - locLen
	if funcLen < 0 || locLen+funcLen+argLen > 128 {
		return bgp.SIDStructure{}, fmt.Errorf("args_offset %d does not fit the %d-bit locator and a %d-bit argument", off, locLen, argLen)
	}
	return bgp.SIDStructure{
		LocatorBlockLen: loc.LocatorBlockLen,
		LocatorNodeLen:  loc.LocatorNodeLen,
		FunctionLen:     uint8(funcLen),
		ArgumentLen:     uint8(argLen),
	}, nil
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
