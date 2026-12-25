package gobgp

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func roundTripTunnelEncap(t *testing.T, attrs []gobgppkt.PathAttributeInterface) []gobgppkt.PathAttributeInterface {
	t.Helper()
	out := make([]gobgppkt.PathAttributeInterface, 0, len(attrs))
	for _, attr := range attrs {
		te, ok := attr.(*gobgppkt.PathAttributeTunnelEncap)
		if !ok {
			out = append(out, attr)
			continue
		}
		wire, err := te.Serialize()
		if err != nil {
			t.Fatalf("TunnelEncap.Serialize: %v", err)
		}
		decoded := &gobgppkt.PathAttributeTunnelEncap{}
		if err := decoded.DecodeFromBytes(wire); err != nil {
			t.Fatalf("TunnelEncap.DecodeFromBytes: %v", err)
		}
		out = append(out, decoded)
	}
	return out
}

func roundTripPrefixSID(t *testing.T, attrs []gobgppkt.PathAttributeInterface) []gobgppkt.PathAttributeInterface {
	t.Helper()
	out := make([]gobgppkt.PathAttributeInterface, 0, len(attrs))
	for _, attr := range attrs {
		psid, ok := attr.(*gobgppkt.PathAttributePrefixSID)
		if !ok {
			out = append(out, attr)
			continue
		}
		wire, err := psid.Serialize()
		if err != nil {
			t.Fatalf("PrefixSID.Serialize: %v", err)
		}
		decoded := &gobgppkt.PathAttributePrefixSID{}
		if err := decoded.DecodeFromBytes(wire); err != nil {
			t.Fatalf("PrefixSID.DecodeFromBytes: %v", err)
		}
		out = append(out, decoded)
	}
	return out
}

func TestSRPolicyReplaceCSID_WireRoundTrip(t *testing.T) {
	meta := []bgp.SRPolicySegmentMeta{
		{
			EndpointBehavior: bgp.BehaviorEndReplaceCSID,
			Structure:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48},
		},
		{
			EndpointBehavior: bgp.BehaviorEndXReplaceCSID,
			Structure:        bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48},
		},
		{}, // Classic segment in a mixed list: no SRv6EBS on the wire.
	}
	pol := bgp.SRPolicy{
		Color:            100,
		Endpoint:         netip.MustParseAddr("2001:db8::2"),
		AdvertiseNextHop: netip.MustParseAddr("2001:db8::1"),
		Candidates: []bgp.CandidatePath{{
			Origin:        bgp.OriginLocal,
			Distinguisher: 7,
			Preference:    200,
			SegmentList: []netip.Addr{
				netip.MustParseAddr("fd00:aabb:ccdd:1111:2222::"),
				netip.MustParseAddr("fd00:aabb:ccdd:3333:4444::"),
				netip.MustParseAddr("fd00:9:9::1"),
			},
			SegmentMeta: meta,
		}},
	}

	path, err := encodeSRPolicyPath(pol)
	if err != nil {
		t.Fatalf("encodeSRPolicyPath: %v", err)
	}

	// Verify RFC 9830 B-Flag (0x10) is set on segments with SRv6EBS and clear on the Classic segment.
	subTLVs, _ := findSRPolicyTunnel(path.Attrs)
	var segList *gobgppkt.TunnelEncapSubTLVSRSegmentList
	for _, st := range subTLVs {
		if sl, ok := st.(*gobgppkt.TunnelEncapSubTLVSRSegmentList); ok {
			segList = sl
			break
		}
	}
	if segList == nil || len(segList.Segments) != 3 {
		t.Fatalf("encoded segment list = %+v, want 3 Type B segments", segList)
	}
	for i, wantFlag := range []uint8{segmentTypeBBFlag, segmentTypeBBFlag, 0} {
		tb := segList.Segments[i].(*gobgppkt.SegmentTypeB)
		if tb.Flags != wantFlag {
			t.Errorf("segment[%d].Flags = %#02x, want %#02x", i, tb.Flags, wantFlag)
		}
		if (tb.SRv6EBS != nil) != (wantFlag != 0) {
			t.Errorf("segment[%d].SRv6EBS presence = %v, want %v", i, tb.SRv6EBS != nil, wantFlag != 0)
		}
	}

	// Wire Serialize -> DecodeFromBytes -> decodeSRPolicy round-trip.
	wirePath := &apiutil.Path{
		Family: path.Family,
		Nlri:   path.Nlri,
		Attrs:  roundTripTunnelEncap(t, path.Attrs),
	}
	got := decodeSRPolicy(wirePath)
	if got == nil || len(got.Candidates) != 1 {
		t.Fatalf("decodeSRPolicy = %+v", got)
	}
	cp := got.Candidates[0]
	if !slices.Equal(cp.SegmentList, pol.Candidates[0].SegmentList) {
		t.Fatalf("SegmentList = %v, want %v", cp.SegmentList, pol.Candidates[0].SegmentList)
	}
	if !slices.Equal(cp.SegmentMeta, meta) {
		t.Fatalf("SegmentMeta =\n  %+v\nwant:\n  %+v", cp.SegmentMeta, meta)
	}
	if len(cp.SegmentLists) != 1 || !slices.Equal(cp.SegmentLists[0].SegmentMeta, meta) {
		t.Fatalf("SegmentLists[0].SegmentMeta = %+v, want %+v", cp.SegmentLists[0].SegmentMeta, meta)
	}
}

func TestSRPolicyReplaceCSID_ClassicOmitsSegmentMeta(t *testing.T) {
	pol := bgp.SRPolicy{
		Color:            100,
		Endpoint:         netip.MustParseAddr("2001:db8::2"),
		AdvertiseNextHop: netip.MustParseAddr("2001:db8::1"),
		Candidates: []bgp.CandidatePath{{
			Origin:      bgp.OriginLocal,
			Preference:  100,
			SegmentList: []netip.Addr{netip.MustParseAddr("fd00:1::1")},
		}},
	}
	path, err := encodeSRPolicyPath(pol)
	if err != nil {
		t.Fatalf("encodeSRPolicyPath: %v", err)
	}
	wirePath := &apiutil.Path{Family: path.Family, Nlri: path.Nlri, Attrs: roundTripTunnelEncap(t, path.Attrs)}
	got := decodeSRPolicy(wirePath)
	if got == nil || len(got.Candidates) != 1 {
		t.Fatalf("decodeSRPolicy = %+v", got)
	}
	if got.Candidates[0].SegmentMeta != nil {
		t.Errorf("Classic policy SegmentMeta = %+v, want nil", got.Candidates[0].SegmentMeta)
	}
}

func TestSRPolicyReplaceCSID_EncodeRejectsMismatchedMetaLength(t *testing.T) {
	pol := bgp.SRPolicy{
		Color:            100,
		Endpoint:         netip.MustParseAddr("2001:db8::2"),
		AdvertiseNextHop: netip.MustParseAddr("2001:db8::1"),
		Candidates: []bgp.CandidatePath{{
			Origin:      bgp.OriginLocal,
			Preference:  100,
			SegmentList: []netip.Addr{netip.MustParseAddr("fd00:1::1"), netip.MustParseAddr("fd00:1::2")},
			SegmentMeta: []bgp.SRPolicySegmentMeta{{EndpointBehavior: bgp.BehaviorEndReplaceCSID}},
		}},
	}
	if _, err := encodeSRPolicyPath(pol); err == nil {
		t.Fatal("expected error when SegmentMeta length differs from SegmentList length")
	}
}

func TestVPNReplaceCSID_EncodeDecodeRoundTrip(t *testing.T) {
	cases := []struct {
		name   string
		family bgp.Family
		prefix string
		beh    uint16
		st     bgp.SIDStructure
	}{
		{
			name:   "VPNv4 End.DT4 REPLACE-CSID with 32/16/16/0",
			family: bgp.FamilyVPNv4,
			prefix: "10.10.0.0/24",
			beh:    bgp.BehaviorEndDT4ReplaceCSID,
			st:     bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
		},
		{
			name:   "VPNv6 End.DT6 REPLACE-CSID with 48/16/16/0",
			family: bgp.FamilyVPNv6,
			prefix: "2001:db8:10::/48",
			beh:    bgp.BehaviorEndDT6ReplaceCSID,
			st:     bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := bgp.VPNRoute{
				Family:           tc.family,
				Prefix:           tc.prefix,
				RD:               "65000:100",
				RTs:              []string{"65000:100"},
				SRv6SID:          "fd00:aabb:ccdd:1111::",
				NextHop:          "2001:db8::2",
				SIDStructure:     tc.st,
				EndpointBehavior: tc.beh,
			}
			path, err := encodeVPNPath(in)
			if err != nil {
				t.Fatalf("encodeVPNPath: %v", err)
			}
			wirePath := &apiutil.Path{Family: path.Family, Nlri: path.Nlri, Attrs: roundTripPrefixSID(t, path.Attrs)}
			got := decodeVPNRoute(wirePath, tc.family)
			if got.EndpointBehavior != tc.beh {
				t.Fatalf("EndpointBehavior = %#04x, want %#04x", got.EndpointBehavior, tc.beh)
			}
			if got.SIDStructure != tc.st {
				t.Fatalf("SIDStructure = %+v, want %+v", got.SIDStructure, tc.st)
			}
			if cls := got.SIDStructure.Classification(got.EndpointBehavior); cls != bgp.SIDClassReplaceCSID {
				t.Fatalf("Classification = %v, want SIDClassReplaceCSID", cls)
			}
		})
	}
}

func TestEVPNReplaceCSID_EncodeDecodeRoundTrip(t *testing.T) {
	st := bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16}

	t.Run("RT2 End.DT2U REPLACE-CSID", func(t *testing.T) {
		in := bgp.EVPNRoute{
			Type:             bgp.EVPNRouteTypeMACIP,
			RD:               "65000:200",
			RTs:              []string{"65000:200"},
			MAC:              "aa:bb:cc:dd:ee:01",
			SRv6SID:          "fd00:aabb:ccdd:1111:0001::",
			SIDStructure:     st,
			EndpointBehavior: bgp.BehaviorEndDT2UReplaceCSID,
			NextHop:          "2001:db8::2",
		}
		path, err := encodeEVPNMacPath(in)
		if err != nil {
			t.Fatalf("encodeEVPNMacPath: %v", err)
		}
		wirePath := &apiutil.Path{Family: path.Family, Nlri: path.Nlri, Attrs: roundTripPrefixSID(t, path.Attrs)}
		got := decodeEVPNRoute(wirePath)
		if got == nil || got.EndpointBehavior != bgp.BehaviorEndDT2UReplaceCSID {
			t.Fatalf("decoded RT2 = %+v, want behavior %#04x", got, bgp.BehaviorEndDT2UReplaceCSID)
		}
		if cls := got.SIDStructure.Classification(got.EndpointBehavior); cls != bgp.SIDClassReplaceCSID {
			t.Fatalf("Classification = %v, want SIDClassReplaceCSID", cls)
		}
	})

	t.Run("RT3 End.DT2M REPLACE-CSID", func(t *testing.T) {
		in := bgp.EVPNRoute{
			Type:             bgp.EVPNRouteTypeInclusiveMulticast,
			RD:               "65000:200",
			RTs:              []string{"65000:200"},
			SRv6SID:          "fd00:aabb:ccdd:1111:0002::",
			SIDStructure:     st,
			EndpointBehavior: bgp.BehaviorEndDT2MReplaceCSID,
			NextHop:          "2001:db8::2",
		}
		path, err := encodeEVPNMulticastPath(in)
		if err != nil {
			t.Fatalf("encodeEVPNMulticastPath: %v", err)
		}
		wirePath := &apiutil.Path{Family: path.Family, Nlri: path.Nlri, Attrs: roundTripPrefixSID(t, path.Attrs)}
		got := decodeEVPNRoute(wirePath)
		if got == nil || got.EndpointBehavior != bgp.BehaviorEndDT2MReplaceCSID {
			t.Fatalf("decoded RT3 = %+v, want behavior %#04x", got, bgp.BehaviorEndDT2MReplaceCSID)
		}
		if cls := got.SIDStructure.Classification(got.EndpointBehavior); cls != bgp.SIDClassReplaceCSID {
			t.Fatalf("Classification = %v, want SIDClassReplaceCSID", cls)
		}
	})

	t.Run("RT5 End.DT4/DT6/DT46 REPLACE-CSID", func(t *testing.T) {
		for _, tc := range []struct {
			prefix string
			beh    uint16
		}{
			{"10.20.0.0/24", bgp.BehaviorEndDT4ReplaceCSID},
			{"2001:db8:20::/48", bgp.BehaviorEndDT6ReplaceCSID},
			{"10.30.0.0/24", bgp.BehaviorEndDT46ReplaceCSID},
		} {
			in := bgp.EVPNRoute{
				Type:               bgp.EVPNRouteTypeIPPrefix,
				RD:                 "65000:300",
				RTs:                []string{"65000:300"},
				Prefix:             tc.prefix,
				L3SRv6SID:          "fd00:aabb:ccdd:1111:0003::",
				L3SIDStructure:     st,
				L3EndpointBehavior: tc.beh,
				NextHop:            "2001:db8::2",
			}
			path, _, err := encodeEVPNIPPrefixPath(in)
			if err != nil {
				t.Fatalf("encodeEVPNIPPrefixPath(%s): %v", tc.prefix, err)
			}
			wirePath := &apiutil.Path{Family: path.Family, Nlri: path.Nlri, Attrs: roundTripPrefixSID(t, path.Attrs)}
			got := decodeEVPNRoute(wirePath)
			if got == nil || got.L3EndpointBehavior != tc.beh {
				t.Fatalf("decoded RT5(%s) = %+v, want L3EndpointBehavior %#04x", tc.prefix, got, tc.beh)
			}
			if cls := got.L3SIDStructure.Classification(got.L3EndpointBehavior); cls != bgp.SIDClassReplaceCSID {
				t.Fatalf("Classification = %v, want SIDClassReplaceCSID", cls)
			}
		}
	})
}
