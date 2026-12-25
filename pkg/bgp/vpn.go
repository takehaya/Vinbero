package bgp

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// RouteKey identifies a previously-advertised route for withdrawal.
type RouteKey struct {
	Family    Family
	Prefix    string
	RD        string
	OpaqueKey string
}

// VPNRoute is an L3VPN (VPNv4 / VPNv6) route carrying an SRv6 service SID.
type VPNRoute struct {
	Family              Family
	Prefix              string
	RD                  string
	RTs                 []string
	SRv6SID             string
	NextHop             string
	SIDStructure        SIDStructure
	Color               uint32
	EndpointBehavior    uint16
	PrefixSIDSubSubTLVs []PrefixSIDSubSubTLV
	LargeCommunities    []LargeCommunity
}

const (
	MinCustomPrefixSIDSubSubTLVType = 2
	MaxCustomPrefixSIDSubSubTLVType = 254
	MaxPrefixSIDSubSubTLVs          = 16
	MaxPrefixSIDSubSubTLVValueBytes = 256
	MaxLargeCommunities             = 32
)

// PrefixSIDSubSubTLV carries one custom SRv6 Information Sub-Sub-TLV
// (type 2..254) inside an RFC 9252 BGP Prefix-SID attribute.
type PrefixSIDSubSubTLV struct {
	Type  uint8
	Value []byte
}

func ValidatePrefixSIDSubSubTLV(t PrefixSIDSubSubTLV) error {
	if t.Type < MinCustomPrefixSIDSubSubTLVType || t.Type > MaxCustomPrefixSIDSubSubTLVType {
		return fmt.Errorf("Prefix-SID Sub-Sub-TLV type %d must be in [%d,%d]",
			t.Type, MinCustomPrefixSIDSubSubTLVType, MaxCustomPrefixSIDSubSubTLVType)
	}
	if len(t.Value) > MaxPrefixSIDSubSubTLVValueBytes {
		return fmt.Errorf("Prefix-SID Sub-Sub-TLV type %d value length %d exceeds limit %d",
			t.Type, len(t.Value), MaxPrefixSIDSubSubTLVValueBytes)
	}
	return nil
}

// LargeCommunity is one RFC 8092 BGP Large Community
// (GlobalAdministrator:LocalDataPart1:LocalDataPart2).
type LargeCommunity struct {
	GlobalAdmin uint32
	LocalData1  uint32
	LocalData2  uint32
}

// String renders the canonical "GA:LD1:LD2" decimal form.
func (c LargeCommunity) String() string {
	return fmt.Sprintf("%d:%d:%d", c.GlobalAdmin, c.LocalData1, c.LocalData2)
}

// ParseLargeCommunity parses a strict "GA:LD1:LD2" RFC 8092 Large Community.
func ParseLargeCommunity(s string) (LargeCommunity, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return LargeCommunity{}, fmt.Errorf("large community %q: want GA:LD1:LD2", s)
	}
	var vals [3]uint32
	for i, part := range parts {
		v, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return LargeCommunity{}, fmt.Errorf("large community %q part %d: %w", s, i+1, err)
		}
		vals[i] = uint32(v)
	}
	return LargeCommunity{GlobalAdmin: vals[0], LocalData1: vals[1], LocalData2: vals[2]}, nil
}

func (r VPNRoute) Key() RouteKey {
	return RouteKey{Family: r.Family, Prefix: r.Prefix, RD: r.RD}
}

// UnicastRoute is a plain IPv6 unicast route.
type UnicastRoute struct {
	Prefix           string
	NextHop          string
	LargeCommunities []LargeCommunity
}

// RouteAdvertiser pushes Vinbero's local state out to BGP peers.
type RouteAdvertiser interface {
	Advertise(ctx context.Context, r VPNRoute) error
	AdvertiseUnicast(ctx context.Context, r UnicastRoute) error
	Withdraw(ctx context.Context, key RouteKey) error
}

// BatchWithdrawer is a RouteAdvertiser that also withdraws several routes in
// one call. WithdrawMany returns one error per key, in the order of keys:
// nil where Withdraw would have returned nil.
type BatchWithdrawer interface {
	WithdrawMany(ctx context.Context, keys []RouteKey) []error
}
