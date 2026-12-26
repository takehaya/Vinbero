package cplane

import (
	"fmt"
	"strconv"
	"strings"
)

func formatUint32(v uint32) string { return strconv.FormatUint(uint64(v), 10) }

// ParseLargeCommunity parses a strict "GA:LD1:LD2" RFC 8092 Large Community.
func ParseLargeCommunity(s string) (LargeCommunity, error) {
	parts := strings.Split(s, ":")
	if len(parts) != 3 {
		return LargeCommunity{}, fmt.Errorf("cplane: large community %q: want GA:LD1:LD2", s)
	}
	var vals [3]uint32
	for i, part := range parts {
		v, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return LargeCommunity{}, fmt.Errorf("cplane: large community %q part %d: %w", s, i+1, err)
		}
		vals[i] = uint32(v)
	}
	return LargeCommunity{GlobalAdmin: vals[0], LocalData1: vals[1], LocalData2: vals[2]}, nil
}

// The host's limits on the metadata of one advertised route. The host
// refuses an advertisement set when one route goes past them.
const (
	MinPrefixSIDSubSubTLVType       = 2
	MaxPrefixSIDSubSubTLVType       = 254
	MaxPrefixSIDSubSubTLVs          = 16
	MaxPrefixSIDSubSubTLVValueBytes = 256
	MaxLargeCommunities             = 32
)

// CheckAdvertisedMetadata applies the host's rules for the metadata of one
// advertised route: at most MaxPrefixSIDSubSubTLVs Sub-Sub-TLVs, each of a
// type in [2,254] that appears once, with a value of at most
// MaxPrefixSIDSubSubTLVValueBytes bytes, and at most MaxLargeCommunities
// large communities, none of them twice. A configuration that breaks one of
// them can never be advertised, so a controller checks it when it starts.
func CheckAdvertisedMetadata(subs []PrefixSIDSubSubTLV, communities []LargeCommunity) error {
	if len(subs) > MaxPrefixSIDSubSubTLVs {
		return fmt.Errorf("%d Prefix-SID Sub-Sub-TLVs, limit %d", len(subs), MaxPrefixSIDSubSubTLVs)
	}
	seenType := make(map[uint8]bool, len(subs))
	for _, sub := range subs {
		if sub.Type < MinPrefixSIDSubSubTLVType || sub.Type > MaxPrefixSIDSubSubTLVType {
			return fmt.Errorf("Prefix-SID Sub-Sub-TLV type %d must be in [%d,%d]", sub.Type, MinPrefixSIDSubSubTLVType, MaxPrefixSIDSubSubTLVType)
		}
		if len(sub.Value) > MaxPrefixSIDSubSubTLVValueBytes {
			return fmt.Errorf("Prefix-SID Sub-Sub-TLV type %d value length %d exceeds limit %d", sub.Type, len(sub.Value), MaxPrefixSIDSubSubTLVValueBytes)
		}
		if seenType[sub.Type] {
			return fmt.Errorf("duplicate Prefix-SID Sub-Sub-TLV type %d", sub.Type)
		}
		seenType[sub.Type] = true
	}
	if len(communities) > MaxLargeCommunities {
		return fmt.Errorf("%d large communities, limit %d", len(communities), MaxLargeCommunities)
	}
	seen := make(map[LargeCommunity]bool, len(communities))
	for _, lc := range communities {
		if seen[lc] {
			return fmt.Errorf("duplicate large community %s", lc)
		}
		seen[lc] = true
	}
	return nil
}
