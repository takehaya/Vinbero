package bgp

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
)

// Origin identifies what signaled a candidate path (RFC 9256 §2.4).
type Origin uint8

const (
	OriginPCEP  Origin = 10
	OriginBGP   Origin = 20
	OriginLocal Origin = 30
)

func (o Origin) String() string {
	switch o {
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
	LLGRStale     bool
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
