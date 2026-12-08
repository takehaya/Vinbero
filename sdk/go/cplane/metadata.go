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
