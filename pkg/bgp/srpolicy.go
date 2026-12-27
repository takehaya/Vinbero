package bgp

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
)

var ErrSRPolicyCapacity = errors.New("SR Policy capacity exhausted")

// Origin identifies what signaled a candidate path (RFC 9256 §2.4).
type Origin uint8

const (
	OriginPlugin Origin = 5
	OriginPCEP   Origin = 10
	OriginBGP    Origin = 20
	OriginLocal  Origin = 30
)

func (o Origin) String() string {
	switch o {
	case OriginPlugin:
		return "plugin"
	case OriginPCEP:
		return "pcep"
	case OriginBGP:
		return "bgp"
	case OriginLocal:
		return "local"
	default:
		return fmt.Sprintf("origin(%d)", uint8(o))
	}
}

// Originator is the node that provisioned or signaled a candidate path (RFC
// 9256 Section 2.4): its AS number and node address.
type Originator struct {
	ASN  uint32
	Node netip.Addr
}

func (o Originator) Compare(p Originator) int {
	return cmp.Or(cmp.Compare(o.ASN, p.ASN), o.Node.Compare(p.Node))
}

// SRPolicy is an SR Policy identified by {Color, Endpoint} (RFC 9256 §2.1).
type SRPolicy struct {
	Color            uint32
	Endpoint         netip.Addr
	Candidates       []CandidatePath
	AdvertiseNextHop netip.Addr
}

// SRPolicyDefaultPreference is the candidate path preference assumed when
// none is signaled (RFC 9256 §2.7).
const SRPolicyDefaultPreference = 100

// SRPolicySegmentMeta carries optional RFC 9830 SRv6 Endpoint Behavior and
// SID Structure metadata for a single segment in a Segment List.
type SRPolicySegmentMeta struct {
	EndpointBehavior uint16
	Structure        SIDStructure
}

// IsZero reports whether neither behavior nor structure is set.
func (m SRPolicySegmentMeta) IsZero() bool {
	return m.EndpointBehavior == 0 && m.Structure.IsZero()
}

// WeightedSegmentList is one Segment List of a candidate path with the
// share it takes (RFC 9256 §2.2).
type WeightedSegmentList struct {
	Segments    []netip.Addr
	SegmentMeta []SRPolicySegmentMeta
	Weight      uint32
}

type CandidatePath struct {
	Origin        Origin
	Originator    Originator
	Distinguisher uint32
	Preference    uint32
	SegmentList   []netip.Addr
	SegmentMeta   []SRPolicySegmentMeta
	SegmentLists  []WeightedSegmentList
	// InvalidSegmentLists are the Segment Lists of a received candidate
	// path that cannot be used, each with why (RFC 9256 Section 5.1). They
	// are not in SegmentLists; a candidate left with no valid list is
	// invalid.
	InvalidSegmentLists []InvalidSegmentList
	LLGRStale           bool
	// RouteTargets are the headends the candidate path is meant for, by BGP
	// Identifier: the IPv4 addresses of its IPv4-address-specific Route
	// Target extended communities (RFC 9830 Section 4.1). An advertised
	// candidate without one carries the NO_ADVERTISE community instead, so
	// it reaches only the peers it is sent to directly.
	RouteTargets []netip.Addr
	// OtherRouteTargets is set on a received candidate path that carries a
	// Route Target of another format than IPv4 address. It cannot name a BGP
	// Identifier, but it still makes the path one with route targets (RFC
	// 9830 Section 4.2.2).
	OtherRouteTargets bool
	// NoAdvertise is set on a received candidate path that carries the
	// NO_ADVERTISE community.
	NoAdvertise bool
	// NotForThisHeadend is set on a received candidate path whose route
	// targets name other headends only (RFC 9830 Section 4.2.2). It is
	// valid and kept, but never becomes active here.
	NotForThisHeadend bool
}

// InvalidSegmentList is a Segment List of a received candidate path that
// Vinbero cannot use, with the reason.
type InvalidSegmentList struct {
	// Index is the position of the list among the Segment List sub-TLVs of
	// the path, from 1. 0 stands for the path as a whole: it carries no SR
	// Policy tunnel, or a tunnel with no Segment List.
	Index  int
	Reason string
}

// String renders the list as "segment list <Index>: <Reason>", or the
// reason alone for Index 0.
func (l InvalidSegmentList) String() string {
	if l.Index == 0 {
		return l.Reason
	}
	return fmt.Sprintf("segment list %d: %s", l.Index, l.Reason)
}

// ForHeadend reports whether the candidate path is meant for the headend
// whose BGP Identifier is id: it carries no Route Target, or one of its
// IPv4-address Route Targets is id (RFC 9830 Section 4.2.2). A received
// candidate path with neither route targets nor NO_ADVERTISE, which Section
// 4.2.1 calls malformed, is taken as meant for every headend, as earlier
// releases sent their SR Policies so.
func (c CandidatePath) ForHeadend(id netip.Addr) bool {
	if len(c.RouteTargets) == 0 && !c.OtherRouteTargets {
		return true
	}
	return slices.Contains(c.RouteTargets, id)
}

// MaxSRPolicyRouteTargets bounds the route targets of an advertised SR
// Policy, as for other routes, so the UPDATE fits a BGP message.
const MaxSRPolicyRouteTargets = 128

// ParseSRPolicyRouteTargets parses the route targets of an SR Policy to
// advertise: each is a headend's BGP Identifier, a non-zero IPv4 address
// (RFC 9830 Section 4.2.2), and there are at most MaxSRPolicyRouteTargets.
// The result is sorted and without duplicates, or nil when there are none.
func ParseSRPolicyRouteTargets(in []string) ([]netip.Addr, error) {
	if len(in) == 0 {
		return nil, nil
	}
	if len(in) > MaxSRPolicyRouteTargets {
		return nil, fmt.Errorf("%d route targets, at most %d", len(in), MaxSRPolicyRouteTargets)
	}
	out := make([]netip.Addr, 0, len(in))
	for _, s := range in {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() || a.IsUnspecified() {
			return nil, fmt.Errorf("route target %q: want the BGP Identifier of a headend, a non-zero IPv4 address", s)
		}
		out = append(out, a)
	}
	slices.SortFunc(out, netip.Addr.Compare)
	return slices.Compact(out), nil
}

// Lists returns the candidate path's Segment Lists as the weighted set to
// select over, whatever shape the producer filled in.
func (c CandidatePath) Lists() []WeightedSegmentList {
	if len(c.SegmentLists) > 0 {
		return c.SegmentLists
	}
	if len(c.SegmentList) == 0 {
		return nil
	}
	return []WeightedSegmentList{{
		Segments:    c.SegmentList,
		SegmentMeta: c.SegmentMeta,
		Weight:      SRPolicyDefaultWeight,
	}}
}

// SRPolicyDefaultWeight is the share a Segment List takes when it carries
// no Weight sub-TLV (RFC 9256).
const SRPolicyDefaultWeight = 1

// SRPolicyKey identifies a previously-advertised SR Policy for withdrawal.
type SRPolicyKey struct {
	Color         uint32
	Endpoint      netip.Addr
	Distinguisher uint32
}

// SRPolicyController advertises local SR Policies into BGP (SAFI 73).
type SRPolicyController interface {
	PushPolicy(ctx context.Context, p SRPolicy) error
	WithdrawPolicy(ctx context.Context, key SRPolicyKey) error
}
