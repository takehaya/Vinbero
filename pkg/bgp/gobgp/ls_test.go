package gobgp

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/pkg/bgp"
)

func TestLSFamily(t *testing.T) {
	f, err := bgp.ParseFamily("ls")
	if err != nil {
		t.Fatal(err)
	}
	api, err := familyToAPI(f)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := familyFromAPI(api); !ok || got != f {
		t.Fatalf("family %v got %v", api, got)
	}
	if got, err := vinberoFamilyToAPI(f); err != nil || got != gp.RF_LS {
		t.Fatalf("table %v, %v", got, err)
	}
	if slices.Contains(effectivePeerFamilies(bgp.PeerConfig{Neighbor: "192.0.2.1"}, nil), f) {
		t.Fatal("ls enabled by default")
	}
}

// An OSPF area is part of the key even though GoBGP omits it from String.
func TestLSDestinationKey(t *testing.T) {
	for _, area := range []byte{1, 2} {
		raw := lsNode(area)
		n, err := gp.NLRIFromSlice(gp.RF_LS, raw)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := packetRouteKey(n); err != nil || !bytes.Equal(got, raw) {
			t.Fatalf("key %x, want %x, err %v", got, raw, err)
		}
	}
}

// A plain GoBGP speaker originates two nodes with the same router ID.
// An explicit withdrawal and loss of the peer must each remove just one.
func TestLSWire(t *testing.T) {
	testLSWire(t, lsNode)
}

// Run the same lifecycle with identical known descriptors when the
// packet decoder can carry the distinguishing bytes into the RIB.
func TestLSWireUnknownDescriptor(t *testing.T) {
	node := func(value byte) []byte {
		b := lsNode(1)
		b[3] += 5
		return append(b, 0xee, 0xff, 0, 1, value)
	}
	n, err := gp.NLRIFromSlice(gp.RF_LS, node(1))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := n.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(raw, lsNode(1)) {
		t.Skip("the pinned GoBGP decoder drops unknown NLRI descriptors before RIB insertion")
	}
	t.Run("top level", func(t *testing.T) { testLSWire(t, node) })
	t.Run("node descriptor", func(t *testing.T) {
		testLSWire(t, func(value byte) []byte {
			b := node(value)
			b[16] += 5 // include the last TLV inside the local node descriptor
			return b
		})
	})
}

func testLSWire(t *testing.T, node func(byte) []byte) {
	t.Helper()
	port := freePort(t)
	s := startWithdrawSpeaker(t, port, []bgp.Family{bgp.FamilyLS})
	events := make(chan bgp.RouteEvent, 16)
	cancel, err := s.Subscribe(bgp.FamilyLS, func(e bgp.RouteEvent) {
		if !e.EndOfRIB {
			select {
			case events <- e:
			default:
			}
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cancel)
	peer := withdrawNeighbor(t, uint32(port), []*api.Family{{Afi: api.Family_AFI_LS, Safi: api.Family_SAFI_LS}})
	waitEstablishedWithNeighbor(t, s)
	receive := func(withdraw bool) []byte {
		t.Helper()
		select {
		case e := <-events:
			if e.IsWithdraw != withdraw || e.BGPPath == nil || e.Source.Peer.String() != "127.0.0.2" || e.BGPPath.EncodingError != "" || !bytes.Equal(e.BGPPath.NLRI, e.BGPPath.RouteKey) {
				t.Fatalf("bad event %+v, path %+v", e, e.BGPPath)
			}
			if !withdraw {
				hasLS := slices.ContainsFunc(e.BGPPath.Attributes, func(raw []byte) bool {
					return len(raw) >= 2 && raw[1] == byte(gp.BGP_ATTR_TYPE_LS)
				})
				if hasLS != bytes.Equal(e.BGPPath.NLRI, node(2)) {
					t.Fatalf("expected only the second node to carry attribute 29: %x", e.BGPPath.Attributes)
				}
			}
			return e.BGPPath.RouteKey
		case <-time.After(10 * time.Second):
			t.Fatalf("no event withdraw=%v", withdraw)
		}
		return nil
	}
	var paths []*apiutil.Path
	for _, area := range []byte{1, 2} {
		n, err := gp.NLRIFromSlice(gp.RF_LS, node(area))
		if err != nil {
			t.Fatal(err)
		}
		reach, err := gp.NewPathAttributeMpReachNLRI(gp.RF_LS, []gp.PathNLRI{{NLRI: n}}, netip.MustParseAddr("192.0.2.1"))
		if err != nil {
			t.Fatal(err)
		}
		p := &apiutil.Path{Family: gp.RF_LS, Nlri: n, Attrs: []gp.PathAttributeInterface{gp.NewPathAttributeOrigin(0), reach}}
		// The first export carries a truncated LS metric TLV. The session
		// and both NLRIs must survive attribute discard.
		metric := []byte{4, 71, 0, 2, 0, 1}
		if area == 1 {
			metric = metric[:5]
		}
		p.Attrs = append(p.Attrs, gp.NewPathAttributeUnknown(gp.BGP_ATTR_FLAG_OPTIONAL, gp.BGP_ATTR_TYPE_LS, metric))
		paths = append(paths, p)
		if _, err := peer.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{p}}); err != nil {
			t.Fatal(err)
		}
		if got := receive(false); !bytes.Equal(got, node(area)) {
			t.Fatalf("node %d: %x", area, got)
		}
	}
	snapshot := func(want int) {
		t.Helper()
		waitUntil(t, "LS snapshot", func() bool {
			keys := map[string]bool{}
			err := s.ListRoutes(bgp.FamilyLS, func(e bgp.RouteEvent) { keys[string(e.BGPPath.RouteKey)] = true })
			return err == nil && len(keys) == want && (want == 0 || keys[string(node(2))])
		})
	}
	snapshot(2)
	if err := peer.DeletePath(apiutil.DeletePathRequest{Paths: paths[:1]}); err != nil {
		t.Fatal(err)
	}
	if got := receive(true); !bytes.Equal(got, node(1)) {
		t.Fatalf("explicit withdraw: %x", got)
	}
	snapshot(1)
	if err := peer.StopBgp(context.Background(), &api.StopBgpRequest{}); err != nil {
		t.Fatal(err)
	}
	if got := receive(true); !bytes.Equal(got, node(2)) {
		t.Fatalf("peer down: %x", got)
	}
	snapshot(0)
}

func lsNode(area byte) []byte {
	return []byte{0, 1, 0, 29, 3, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 16, 2, 2, 0, 4, 0, 0, 0, area, 2, 3, 0, 4, 10, 0, 0, 1}
}

// The packet decoder can skip bytes without adjusting its length fields.
// Keep the NLRI and other attributes when discarding an invalid attribute 29.
func TestLSAttributeEncoding(t *testing.T) {
	n, err := gp.NLRIFromSlice(gp.RF_LS, lsNode(1))
	if err != nil {
		t.Fatal(err)
	}
	metric := []byte{4, 71, 0, 2, 0, 7}
	endX := []byte{4, 82, 0, 27, 0, 5, 0, 128, 1, 0}
	endX = append(endX, netip.MustParseAddr("2001:db8::1").AsSlice()...)
	endX = append(endX, 0xee, 0xff, 0, 1, 42)
	badStructure := bytes.Clone(endX)
	badStructure[26], badStructure[27] = 4, 228 // SID Structure must have length four
	truncated := bytes.Clone(endX[:27])
	truncated[3] = 23 // just one byte after the SID
	for _, tc := range []struct {
		name    string
		tail    []byte
		discard bool
	}{
		{"unknown End.X sub-TLV", endX, false},
		{"bad SID Structure", badStructure, true},
		{"trailing octet", []byte{9}, true},
		{"truncated sub-TLV header", truncated, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tlvs := append(bytes.Clone(metric), tc.tail...)
			a := new(gp.PathAttributeLs)
			if err := a.DecodeFromBytes(append([]byte{0x80, 29, byte(len(tlvs))}, tlvs...)); err != nil {
				if tc.discard {
					return // the packet decoder already rejected the attribute
				}
				t.Fatal(err)
			}
			got := encodeBGPPath(&apiutil.Path{Family: gp.RF_LS, Nlri: n, Attrs: []gp.PathAttributeInterface{gp.NewPathAttributeOrigin(0), a}}, false)
			if got.EncodingError != "" || !bytes.Equal(got.NLRI, lsNode(1)) || len(got.Attributes) == 0 || got.Attributes[0][1] != 1 {
				t.Fatalf("lost path or origin: %+v", got)
			}
			// If GoBGP lost the sub-TLV, the valid unknown and bad
			// SID Structure cases leave identical fields and lengths.
			_, lost := a.Serialize()
			if tc.discard || lost != nil {
				if len(got.Attributes) != 1 {
					t.Fatalf("partial LS attribute %x", got.Attributes)
				}
				return
			}
			if len(got.Attributes) != 2 || !bytes.HasPrefix(got.Attributes[1][3:], metric) || a.TLVs[1].GetLsTLV().Length != 27 {
				t.Fatalf("metric lost or shared path mutated: %+v", got)
			}
			decoded := new(gp.PathAttributeLs)
			if err := decoded.DecodeFromBytes(got.Attributes[1]); err != nil || len(decoded.TLVs) != 2 {
				t.Fatalf("End.X lost: %x %v", got.Attributes, err)
			}
		})
	}
}
