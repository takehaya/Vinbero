package bgp

import (
	"context"
	"fmt"
	"net/netip"
)

// MUPRouteType enumerates the BGP MUP SAFI (85) route types Vinbero consumes
// under Architecture Type 1 (3GPP-5G), per draft-mpmz-bess-mup-safi §3.1.
type MUPRouteType uint8

const (
	MUPRouteTypeISD  MUPRouteType = 1 // Interwork Segment Discovery (downlink interwork segment)
	MUPRouteTypeDSD  MUPRouteType = 2 // Direct Segment Discovery (uplink direct segment)
	MUPRouteTypeT1ST MUPRouteType = 3 // Type-1 Session Transformed (per-UE, downlink)
	MUPRouteTypeT2ST MUPRouteType = 4 // Type-2 Session Transformed (aggregate, uplink)
)

func (t MUPRouteType) String() string {
	switch t {
	case MUPRouteTypeISD:
		return "isd"
	case MUPRouteTypeDSD:
		return "dsd"
	case MUPRouteTypeT1ST:
		return "t1st"
	case MUPRouteTypeT2ST:
		return "t2st"
	default:
		return fmt.Sprintf("mup-type(%d)", uint8(t))
	}
}

// MUPRoute is a decoded BGP MUP NLRI (SAFI 85, 3GPP-5G).
//
// SegmentID2 and SegmentID4 hold the six octets of the Direct Segment
// Identifier of the BGP MUP Extended Community (draft-ietf-bess-mup-safi-01
// §3.2), split after the second octet, and SegmentIDType its sub-type, which
// gives the format: MUPSegmentID2OctetAS (SegmentID2 is the AS and SegmentID4
// the local administrator), MUPSegmentIDIPv4Address or MUPSegmentID4OctetAS
// (a 4-octet global and a 2-octet local administrator). All three are zero
// when the route carries none. A route Vinbero advertises carries the 2-octet
// AS form only.
//
// RTsFromBinding marks a local route whose RTs are its VRF binding's export
// route targets rather than its own, and NextHopFromDaemon one whose NextHop
// is the daemon's bgp.global.next_hop rather than its own. Neither is
// encoded, and a received route never has them.
type MUPRoute struct {
	Type              MUPRouteType
	RD                string
	RTs               []string
	RTsFromBinding    bool
	NextHopFromDaemon bool
	Prefix            string
	Address           string
	TEID              uint32
	TEIDLen           uint8
	QFI               uint8
	RQI               uint8
	Endpoint          string
	Source            string
	SegmentID2        uint16
	SegmentID4        uint32
	SegmentIDType     uint8
	SRv6SID           string
	NextHop           string
	SIDStructure      SIDStructure
	EndpointBehavior  uint16
}

// The Direct Segment Identifier sub-types of the BGP MUP Extended Community
// (draft-ietf-bess-mup-safi-01 §3.2), MUPRoute.SegmentIDType.
const (
	MUPSegmentID2OctetAS    uint8 = 0x00
	MUPSegmentIDIPv4Address uint8 = 0x01
	MUPSegmentID4OctetAS    uint8 = 0x02
)

// Family returns the address family (FamilyMUPIPv4 / FamilyMUPIPv6) the
// route belongs to, derived from its mobile-user-plane address field.
func (mr MUPRoute) Family() (Family, bool) {
	var s string
	switch mr.Type {
	case MUPRouteTypeISD, MUPRouteTypeT1ST:
		s = mr.Prefix
	case MUPRouteTypeDSD:
		s = mr.Address
	case MUPRouteTypeT2ST:
		s = mr.Endpoint
	default:
		return "", false
	}
	var addr netip.Addr
	if p, err := netip.ParsePrefix(s); err == nil {
		addr = p.Addr()
	} else if a, err := netip.ParseAddr(s); err == nil {
		addr = a
	} else {
		return "", false
	}
	if addr.Unmap().Is4() {
		return FamilyMUPIPv4, true
	}
	return FamilyMUPIPv6, true
}

// MUP withdraw keys identify a previously-advertised MUP route by the subset of
// NLRI fields that form its BGP route key (draft-mpmz-bess-mup-safi §3.1).
type (
	MUPISDKey struct {
		RD     string
		Prefix string
	}
	MUPDSDKey struct {
		RD      string
		Address string
	}
	// MUPT1STKey holds no TEID: the T1ST NLRI is keyed on the RD and
	// the prefix alone (draft-ietf-bess-mup-safi-01 §3.1.3), so a new TEID
	// for a prefix replaces the route of the old one.
	MUPT1STKey struct {
		RD     string
		Prefix string
	}
	// MUPT2STKey holds the TEID prefix: TEID's TEIDLen high-order bits
	// (MaskT2STTEID); the bits past TEIDLen are not part of the key.
	MUPT2STKey struct {
		RD       string
		Endpoint string
		TEID     uint32
		TEIDLen  uint8
	}
)

// MaskT2STTEID clears the bits of teid past its teidLen high-order ones.
// A T2ST carries a TEID prefix (draft-ietf-bess-mup-safi-01 §3.1.4): the
// receiver reads only the first teidLen bits, so two TEIDs that differ past
// them name one route. teidLen 0 gives 0, and one above 32 keeps every bit.
func MaskT2STTEID(teid uint32, teidLen uint8) uint32 {
	if teidLen >= 32 {
		return teid
	}
	return teid & ^(^uint32(0) >> teidLen)
}

// MUPController advertises Vinbero's local BGP MUP routes (SAFI 85).
type MUPController interface {
	PushMUPISD(ctx context.Context, r MUPRoute) error
	WithdrawMUPISD(ctx context.Context, key MUPISDKey) error
	PushMUPDSD(ctx context.Context, r MUPRoute) error
	WithdrawMUPDSD(ctx context.Context, key MUPDSDKey) error
	PushMUPT1ST(ctx context.Context, r MUPRoute) error
	WithdrawMUPT1ST(ctx context.Context, key MUPT1STKey) error
	PushMUPT2ST(ctx context.Context, r MUPRoute) error
	WithdrawMUPT2ST(ctx context.Context, key MUPT2STKey) error
}
