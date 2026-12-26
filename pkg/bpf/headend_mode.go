package bpf

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	"github.com/cilium/ebpf"
)

// ErrHeadendMode is wrapped by ValidateHeadendMode for a mode the headend
// PROG_ARRAY of the map has nothing behind.
var ErrHeadendMode = errors.New("no headend program for this mode")

// The srv6_headend_behavior values this file names.
const (
	headendModeInsert    = 1  // H_INSERT
	headendModeInsertRed = 7  // H_INSERT_RED
	headendModeGtp4Teid  = 8  // H_M_GTP4_D_TEID
	headendModeGtp6Teid  = 10 // H_M_GTP6_D_TEID
)

// headendBuiltinTargets is, for each headend PROG_ARRAY, the built-in
// program at each mode (the srv6_headend_behavior value the dispatcher
// tail-calls with). populateProgArrays installs exactly these;
// HeadendBuiltinModes reads the modes from the same table, so the API
// accepts what the data plane runs.
func headendBuiltinTargets(objs *BpfObjects) map[string]map[uint32]*ebpf.Program {
	return map[string]map[uint32]*ebpf.Program{
		MapTypeHeadendV4: {
			2: objs.TailcallHeadendV4H_encaps,
			4: objs.TailcallHeadendV4H_mGtp4D,
			5: objs.TailcallHeadendV4H_encapsRed,
			8: objs.TailcallHeadendV4H_mGtp4D_teid,
		},
		MapTypeHeadendV6: {
			headendModeInsert: objs.TailcallHeadendV6H_insert,
			2:                 objs.TailcallHeadendV6H_encaps,
			5:                 objs.TailcallHeadendV6H_encapsRed,
			7:                 objs.TailcallHeadendV6H_insertRed,
			9:                 objs.TailcallHeadendV6H_mGtp6D,
			10:                objs.TailcallHeadendV6H_mGtp6D_teid,
		},
		// Only the L2 behaviors: the dispatcher in l2_headend.c drops a
		// frame it sends to an entry whose mode has no program here.
		MapTypeHeadendL2: {
			3: objs.TailcallHeadendL2H_encaps,
			6: objs.TailcallHeadendL2H_encapsRed,
		},
	}
}

// HeadendBuiltinModes returns, in ascending order, the modes the headend
// PROG_ARRAY of mapType (MapTypeHeadendV4, MapTypeHeadendV6 or
// MapTypeHeadendL2) holds a built-in program at; nil for another map type.
func HeadendBuiltinModes(mapType string) []uint32 {
	progs, ok := headendBuiltinTargets(&BpfObjects{})[mapType]
	if !ok {
		return nil
	}
	modes := make([]uint32, 0, len(progs))
	for mode := range progs {
		modes = append(modes, mode)
	}
	slices.Sort(modes)
	return modes
}

// ValidateHeadendMode refuses a mode an entry of the headend map mapType
// cannot use. The dispatcher tail-calls into the map's PROG_ARRAY at the
// entry's mode, so the mode must be one of the map's built-in programs or
// a plugin slot, [HeadendPluginBase, HeadendProgMax). Any other mode
// indexes an empty slot: the tail call fails, and the packet is dropped
// when the kernel would forward it and otherwise goes on unencapsulated
// (headend_v4, headend_v6; in a tenant VRF it goes on), or is dropped
// (headend_l2, for a BD peer; a circuit whose mode is not an L2 behavior is
// skipped before).
// Whether a plugin is registered in the slot is not checked: an entry may
// be written before its plugin. The mode is taken as the uint32 it is on
// the wire, so a value past the uint8 the map stores is refused instead of
// wrapping onto another program.
func ValidateHeadendMode(mapType string, mode uint32) error {
	builtin := HeadendBuiltinModes(mapType)
	if builtin == nil {
		return fmt.Errorf("unknown headend map type %q", mapType)
	}
	if slices.Contains(builtin, mode) || (mode >= HeadendPluginBase && mode < HeadendProgMax) {
		return nil
	}
	return fmt.Errorf("%w: mode %d in %s (built-in modes %v, plugin slots %d-%d)",
		ErrHeadendMode, mode, mapType, builtin, HeadendPluginBase, HeadendProgMax-1)
}

// headendModeEncapsL2 is H_ENCAPS_L2.
const headendModeEncapsL2 = 3

// MaxHeadendSegments is how many segments XDP can carry in this mode.
// A BD peer can still take MaxSegments for flooding in tc mode.
// H.Insert (non-reduced) also writes the original destination into the
// SRH, so it takes one less than the SRH holds and drops every packet of
// an entry with more. H.Encaps.L2 puts an Ethernet header, an IPv6 header
// and an SRH of all the segments in front of the frame: with 10 that is
// 14 + 40 + 168 = 222 bytes, and bpf_xdp_adjust_head leaves 216 on a driver
// with the usual 256 bytes of headroom (and in generic XDP), the rest being
// the struct xdp_frame the kernel keeps there. So it takes 9, and drops
// every frame of an entry with more. H.Encaps.L2.Red leaves the first
// segment out of the SRH and takes 10.
func MaxHeadendSegments(mode uint32) int {
	if mode == headendModeInsert || mode == headendModeEncapsL2 {
		return MaxSegments - 1
	}
	return MaxSegments
}

// HeadendModeReadsSrc reports whether the program of a headend_v4 or
// headend_v6 entry with mode writes the entry's src_addr into the packet.
// H.Insert and H.Insert.Red keep the packet's own source, and the F-TEID
// modes encapsulate with the source of the session they look up. A plugin
// slot is taken to read it.
func HeadendModeReadsSrc(mode uint32) bool {
	switch mode {
	case headendModeInsert, headendModeInsertRed, headendModeGtp4Teid, headendModeGtp6Teid:
		return false
	}
	return true
}

// IsSRv6NodeAddr reports whether a can be a segment or the source of an
// outer header: a unicast IPv6 address another node can be reached at.
// ::ffff:a.b.c.d, ::, ::1, multicast and link-local addresses, and one with
// a zone (which the 16 stored bytes lose) parse as IPv6 but name no SRv6
// node.
func IsSRv6NodeAddr(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && !a.IsUnspecified() &&
		!a.IsMulticast() && !a.IsLoopback() && !a.IsLinkLocalUnicast()
}

// IsSRv6Segment reports whether a can be segment i of a headend entry's
// list, in the order the entry stores it. Segment 0 is the outer
// destination and must name a node (IsSRv6NodeAddr). Any later segment
// only travels in the SRH, where RFC 9800 Section 4.2 lets an entry be
// either an IPv6 address or a REPLACE-C-SID container in packed format.
// A container's 128 bits can read as any address (::1, ::ffff:x:y, or ones
// starting with ff or fe80), so such a segment needs only 16 bytes that
// are there: an IPv4 address, :: and one with a zone (which the 16 stored
// bytes lose) are refused.
func IsSRv6Segment(i int, a netip.Addr) bool {
	if i == 0 {
		return IsSRv6NodeAddr(a)
	}
	return a.Is6() && a.Zone() == "" && !a.IsUnspecified()
}
