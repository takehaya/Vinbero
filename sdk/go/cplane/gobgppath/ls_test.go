package gobgppath

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
)

func lsRoute(nlri, attr []byte) cplane.Route {
	return cplane.Route{Family: "ls", Peer: "192.0.2.1", PathID: 7, BGPPath: &cplane.BGPPath{
		Codec: cplane.BGPPathCodec, AFI: 16388, SAFI: 71, NLRI: nlri, RouteKey: nlri, Attributes: [][]byte{{0x40, 1, 1, 0}, attr},
	}}
}

func lsSeeds(t testing.TB) ([][]byte, []byte) {
	t.Helper()
	sid := netip.MustParseAddr("2001:db8::42")
	var seeds [][]byte
	for _, kind := range []byte{1, 2, 3, 4, 6} {
		raw := []byte{0, kind, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 42, 1, 0, 0, 16, 2, 0, 0, 4, 0, 0, 0xfd, 0xe8, 2, 3, 0, 4, 10, 0, 0, 1}
		switch kind {
		case 2:
			raw = append(raw, 1, 1, 0, 8, 2, 3, 0, 4, 10, 0, 0, 2, 1, 2, 0, 8, 0, 0, 0, 9, 0, 0, 0, 10, 1, 3, 0, 4, 192, 0, 2, 3)
		case 3:
			raw = append(raw, 1, 9, 0, 4, 24, 192, 0, 2)
		case 4:
			raw = append(raw, 1, 9, 0, 5, 32, 0x20, 1, 0xd, 0xb8)
		case 6:
			raw = append(raw, 2, 6, 0, 16)
			raw = append(raw, sid.AsSlice()...)
		}
		binary.BigEndian.PutUint16(raw[2:], uint16(len(raw)-4))
		n, err := bgp.NLRIFromSlice(bgp.RF_LS, raw)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := n.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		seeds = append(seeds, encoded)
	}
	metric := uint32(0x12345)
	a := &bgp.PathAttributeLs{
		PathAttribute: bgp.PathAttribute{Flags: bgp.BGP_ATTR_FLAG_OPTIONAL, Type: bgp.BGP_ATTR_TYPE_LS},
		TLVs: []bgp.LsTLVInterface{
			bgp.NewLsTLVAdminGroup(&metric), bgp.NewLsTLVSrAlgorithm(&[]byte{0, 128}), bgp.NewLsTLVIGPMetric(&metric),
			bgp.NewLsTLVTEDefaultMetric(&metric), bgp.NewLsTLVPrefixMetric(&metric),
			bgp.NewLsTLVSrv6EndXSID(&bgp.LsSrv6EndXSID{EndpointBehavior: 5, Algorithm: 128, Weight: 2, SIDs: []netip.Addr{sid}, Srv6SIDStructure: bgp.LsSrv6SIDStructure{LocalBlock: 32}}),
			bgp.NewLsTLVSrv6EndpointBehavior(&bgp.LsSrv6EndpointBehavior{EndpointBehavior: 1, Algorithm: 128}),
		},
	}
	attr, err := a.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return seeds, attr
}

func TestDecodeLS(t *testing.T) {
	seeds, attr := lsSeeds(t)
	for _, b := range seeds {
		p, err := DecodeLS(lsRoute(b, attr))
		if err != nil {
			t.Fatal(err)
		}
		if p.ProtocolID != 3 || p.Identifier != 42 || p.Local.ASN != 65000 || p.Local.IGPRouterID != "\x0a\x00\x00\x01" || p.Key.PathID != 7 || p.Key.Destination != string(b) {
			t.Fatalf("%+v", p)
		}
		switch p.Type {
		case bgp.LS_NLRI_TYPE_LINK:
			if p.Remote.IGPRouterID != "\x0a\x00\x00\x02" || p.LinkIDs == nil || *p.LinkIDs != [2]uint32{9, 10} || p.Interface.String() != "192.0.2.3" {
				t.Fatalf("link: %+v", p)
			}
		case bgp.LS_NLRI_TYPE_PREFIX_IPV4:
			if p.Prefix.String() != "192.0.2.0/24" {
				t.Fatal(p.Prefix)
			}
		case bgp.LS_NLRI_TYPE_PREFIX_IPV6:
			if p.Prefix.String() != "2001:db8::/32" {
				t.Fatal(p.Prefix)
			}
		case bgp.LS_NLRI_TYPE_SRV6_SID:
			if p.SID.String() != "2001:db8::42" {
				t.Fatal(p.SID)
			}
		}
		a := p.Attributes
		if a.Discarded || a.AdminGroup != 0x12345 || a.IGPMetric == nil || *a.IGPMetric != 0x12345 || a.TEMetric == nil || *a.TEMetric != 0x12345 || a.PrefixMetric == nil || *a.PrefixMetric != 0x12345 || !bytes.Equal(a.Algorithms, []byte{0, 128}) {
			t.Fatalf("metrics %+v", a)
		}
		if a.End == nil || a.End.Behavior != 1 || a.End.Algorithm != 128 || len(a.EndX) != 1 || a.EndX[0].Behavior != 5 || a.EndX[0].Algorithm != 128 || a.EndX[0].Weight != 2 || a.EndX[0].SID.String() != "2001:db8::42" {
			t.Fatalf("SRv6 %+v", a)
		}
		for i := range b {
			if _, err := DecodeLS(lsRoute(b[:i], attr)); err == nil {
				t.Fatalf("NLRI cut at %d accepted", i)
			}
		}
	}
}

func TestLSUnknownTLVsAndAttributeDiscard(t *testing.T) {
	seeds, attr := lsSeeds(t)
	var keys []cplane.BGPPathKey
	for _, value := range []byte{1, 2} {
		n := append(bytes.Clone(seeds[1]), 0xfe, 0xed, 0, 1, value)
		n[3] += 5
		extended := append([]byte{0x90, 29, 0, attr[2] + 5, 0xfe, 0xed, 0, 1, value}, attr[3:]...)
		p, err := DecodeLS(lsRoute(n, extended))
		if err != nil || p.Attributes.IGPMetric == nil {
			t.Fatalf("unknown TLV: %v, %v", p, err)
		}
		keys = append(keys, p.Key)
		clear(n)
		clear(extended)
		if p.Attributes.Algorithms[1] != 128 || p.Local.IGPRouterID[0] != 10 {
			t.Fatal("borrowed event buffers")
		}
	}
	if keys[0] == keys[1] {
		t.Fatal("lost unknown descriptor")
	}
	for i := range attr {
		p, err := DecodeLS(lsRoute(seeds[1], attr[:i]))
		if err != nil || p.Attributes.IGPMetric != nil || i >= 2 && !p.Attributes.Discarded {
			t.Fatalf("attr cut at %d: %v, %v", i, p, err)
		}
	}
	// The envelope is valid. The last TLV overruns it, so even the earlier metric is lost.
	bad := append(bytes.Clone(attr), 0, 1, 0, 2, 0)
	bad[2] += 5
	p, err := DecodeLS(lsRoute(seeds[1], bad))
	if err != nil || !p.Attributes.Discarded || p.Attributes.IGPMetric != nil {
		t.Fatalf("partial attribute: %+v, %v", p, err)
	}
}

// GoBGP or the host may have discarded attribute 29 before delivery.
// Only a malformed attribute seen by DecodeLS can set Discarded.
func TestLSAttributeOmittedUpstream(t *testing.T) {
	seeds, _ := lsSeeds(t)
	route := lsRoute(seeds[0], nil)
	route.BGPPath.Attributes = route.BGPPath.Attributes[:1] // origin only
	p, err := DecodeLS(route)
	if err != nil {
		t.Fatal(err)
	}
	if p.Attributes.Discarded || p.Attributes.IGPMetric != nil || p.Key.Destination != string(seeds[0]) {
		t.Fatalf("missing LS attribute: %+v", p)
	}
}

func FuzzDecodeLS(f *testing.F) {
	seeds, attr := lsSeeds(f)
	for _, n := range seeds {
		f.Add(n, attr)
		for i := range n {
			f.Add(n[:i], attr)
		}
	}
	for i := range attr {
		f.Add(seeds[1], attr[:i])
	}
	f.Fuzz(func(t *testing.T, n, attr []byte) {
		p, err := DecodeLS(lsRoute(n, attr))
		if err == nil && p.Key.Destination != string(n) {
			t.Fatal("key differs from NLRI")
		}
	})
}
