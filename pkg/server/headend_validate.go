package server

import (
	"errors"
	"fmt"
	"math"
	"net/netip"

	"connectrpc.com/connect"
	"github.com/cilium/ebpf"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// maxVLANID is the largest VLAN ID a tag carries (12 bits). The data plane
// keys a circuit by the tag's VID, so a larger vlan_id matches no frame.
const maxVLANID = 4095

// maxBdID is the largest bridge domain ID: the maps key it as a uint16.
const maxBdID = math.MaxUint16

// parseSRv6Addr parses an address an SRv6 header carries: an IPv6
// address that names a node (bpf.IsSRv6NodeAddr). Empty and "::" are the
// zero address, which the callers' fields take to mean "not set". An IPv4
// address is refused: it would be written as ::ffff:a.b.c.d.
func parseSRv6Addr(field, s string) ([bpf.IPv6AddrLen]uint8, error) {
	var out [bpf.IPv6AddrLen]uint8
	if s == "" {
		return out, nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || (!bpf.IsSRv6NodeAddr(a) && a != netip.IPv6Unspecified()) {
		return out, fmt.Errorf("%s %q is not an IPv6 address of an SRv6 node", field, s)
	}
	return a.As16(), nil
}

// parseSRv6Segments parses a segment list: at most bpf.MaxSegments of
// them, none empty or unspecified, and at least min. The first is the outer
// destination and must name a node; a later one may also be a packed
// REPLACE-C-SID container (bpf.IsSRv6Segment).
func parseSRv6Segments(segments []string, min int) ([bpf.MaxSegments][bpf.IPv6AddrLen]uint8, uint8, error) {
	var out [bpf.MaxSegments][bpf.IPv6AddrLen]uint8
	if len(segments) < min {
		return out, 0, fmt.Errorf("at least %d segment(s) required, got %d", min, len(segments))
	}
	if len(segments) > bpf.MaxSegments {
		return out, 0, fmt.Errorf("too many segments: %d (max %d)", len(segments), bpf.MaxSegments)
	}
	for i, s := range segments {
		if s == "" || s == "::" {
			return out, 0, fmt.Errorf("segment %d is empty or the unspecified address", i)
		}
		a, err := netip.ParseAddr(s)
		if err != nil || !bpf.IsSRv6Segment(i, a) {
			return out, 0, fmt.Errorf("segment %d %q is not %s", i, s, segmentKind(i))
		}
		out[i] = a.As16()
	}
	return out, uint8(len(segments)), nil
}

// segmentKind says what segment i of a list has to be, for an error.
func segmentKind(i int) string {
	if i == 0 {
		return "an IPv6 address of an SRv6 node (the outer destination)"
	}
	return "an IPv6 address or a packed C-SID container"
}

// headendMode checks mode against the PROG_ARRAY of the headend map
// mapType (bpf.ValidateHeadendMode) on the uint32 the wire carries, before
// it is narrowed to the uint8 the entry stores.
func headendMode(mapType string, mode v1.Srv6HeadendBehavior) (uint8, error) {
	if mode < 0 || mode > math.MaxUint8 {
		return 0, fmt.Errorf("mode %d out of range (0..%d)", mode, math.MaxUint8)
	}
	if err := bpf.ValidateHeadendMode(mapType, uint32(mode)); err != nil {
		return 0, fmt.Errorf("mode %s: %w", modeName(mode), err)
	}
	return uint8(mode), nil
}

// modeName names a mode for an error: the enum name when it has one.
func modeName(mode v1.Srv6HeadendBehavior) string {
	if _, ok := v1.Srv6HeadendBehavior_name[int32(mode)]; ok {
		return mode.String()
	}
	return fmt.Sprintf("%d", int32(mode))
}

// isHeadendPluginSlot reports whether mode selects a plugin slot of a
// headend PROG_ARRAY.
func isHeadendPluginSlot(mode uint8) bool {
	return uint32(mode) >= bpf.HeadendPluginBase && uint32(mode) < bpf.HeadendProgMax
}

// l3HeadendMinSegments is how many segments an entry of a headend_v4 or
// headend_v6 mode needs. A built-in mode encapsulates with the entry's own
// segments and drops the packet without one, except the F-TEID modes,
// which take the segments of the session they look up and only use the
// entry as the trigger. A plugin decides what it reads.
func l3HeadendMinSegments(mode uint8) int {
	switch v1.Srv6HeadendBehavior(mode) {
	case v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP4_D_TEID,
		v1.Srv6HeadendBehavior_SRV6_HEADEND_BEHAVIOR_H_M_GTP6_D_TEID:
		return 0
	}
	if isHeadendPluginSlot(mode) {
		return 0
	}
	return 1
}

// parseL3Source parses src_addr. It must name an SRv6 node only for a mode
// that writes it into the packet (bpf.HeadendModeReadsSrc); for the others
// any value an earlier version took still passes.
func parseL3Source(mode uint8, src string) ([bpf.IPv6AddrLen]uint8, error) {
	if !bpf.HeadendModeReadsSrc(uint32(mode)) {
		return bpf.ParseIPv6(src)
	}
	return parseSRv6Addr("src_addr", src)
}

// buildL3HeadendEntry checks and builds the entry of a headend_v4 or
// headend_v6 request: the mode against the map's programs, the source and
// the segments as addresses of SRv6 nodes, and the segment count the mode
// needs. No program reads dst_addr, so it is only parsed.
func buildL3HeadendEntry(mapType string, mode v1.Srv6HeadendBehavior, src, dst string, segments []string) (*bpf.HeadendEntry, error) {
	m, err := headendMode(mapType, mode)
	if err != nil {
		return nil, err
	}
	srcAddr, err := parseL3Source(m, src)
	if err != nil {
		return nil, err
	}
	dstAddr, err := bpf.ParseIPv6(dst)
	if err != nil {
		return nil, err
	}
	segs, n, err := parseSRv6Segments(segments, l3HeadendMinSegments(m))
	if err != nil {
		return nil, fmt.Errorf("mode %s: %w", modeName(mode), err)
	}
	if limit := bpf.MaxHeadendSegments(uint32(m)); int(n) > limit {
		return nil, fmt.Errorf("mode %s takes at most %d segments, got %d", modeName(mode), limit, n)
	}
	return &bpf.HeadendEntry{
		Mode:        m,
		NumSegments: n,
		SrcAddr:     srcAddr,
		DstAddr:     dstAddr,
		Segments:    segs,
	}, nil
}

// headendGetError maps a failed exact read to its code: only a prefix with
// no entry is NotFound. A caller that creates what is missing must not take
// a failed map read for that.
func headendGetError(err error) error {
	switch {
	case errors.Is(err, bpf.ErrInvalidHeadendPrefix):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, ebpf.ErrKeyNotExist):
		return connect.NewError(connect.CodeNotFound, err)
	}
	return connect.NewError(connect.CodeInternal, err)
}
