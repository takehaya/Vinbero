package gobgp

import (
	"bytes"
	"context"
	"errors"
	"testing"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	"github.com/osrg/gobgp/v4/pkg/apiutil"
	pkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/pkg/bgp"
)

// Read back from another BGP speaker. Inspect the raw fields before the
// Vinbero decoder discards the label or rejects :: as a forwarding SID.
func TestAutoESIWire(t *testing.T) {
	s := newTestSession(t)
	peer := peerWithRemoteEVPN(t, s)
	ctx := context.Background()
	adv := s.AsEVPNProducer(ProducerExport)
	r := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, AutoESIRoutes: true, ESI: [10]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, RD: "10.0.0.2:1", EthernetTag: bgp.EVPNMaxEthernetTag, RTs: []string{"65000:100"}, NextHop: "2001:db8::2"}
	if err := adv.PushEVPNEthernetAD(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.RD, r.EthernetTag, r.SRv6SID = "10.0.0.2:100", 0, "fd00:2:1:10::"
	r.SIDStructure = bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 64}
	if err := adv.PushEVPNEthernetAD(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.Type, r.MAC = bgp.EVPNRouteTypeMACIP, "02:00:00:00:00:10"
	if err := adv.PushEVPNMac(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.IPAddr, r.L3SRv6SID, r.RouterMAC = "10.0.1.1", "fd00:2:1:20::", "02:00:00:00:01:00"
	if err := adv.PushEVPNMac(ctx, r); err != nil {
		t.Fatal(err)
	}
	var paths []*apiutil.Path
	waitUntil(t, "both A-D and MAC routes over TCP", func() bool {
		paths = nil
		if err := peer.ListPath(apiutil.ListPathRequest{TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: pkt.RF_EVPN}, func(_ pkt.NLRI, p []*apiutil.Path) { paths = append(paths, p...) }); err != nil {
			t.Fatal(err)
		}
		return len(paths) == 4
	})
	for _, p := range paths {
		got := decodeEVPNRoute(p)
		if got == nil || got.ESI != r.ESI || got.NextHop != r.NextHop {
			t.Fatalf("bad ESI or next hop: %+v", got)
		}
		nlri := p.Nlri.(*pkt.EVPNNLRI)
		label, single, has := decodeESILabel(p.Attrs)
		if got.IsPerES() {
			if !has || single || label != 0x30 || nlri.RouteTypeData.(*pkt.EVPNEthernetAutoDiscoveryRoute).Label != 0 {
				t.Fatal("bad ESI label or per-ES NLRI label")
			}
			svc := firstServiceTLV(p.Attrs, pkt.TLVTypeSRv6L2Service)
			if svc == nil || len(svc.SubTLVs) != 1 {
				t.Fatal("missing per-ES Prefix-SID")
			}
			info := svc.SubTLVs[0].(*pkt.SRv6InformationSubTLV)
			if info.EndpointBehavior != uint16(pkt.END_DT2M) || !bytes.Equal(info.SID, make([]byte, 16)) {
				t.Fatalf("wrong local bias SID: %+v", info)
			}
			continue
		}
		if has || got.SRv6SID != r.SRv6SID || got.SIDStructure != r.SIDStructure || got.EndpointBehavior != uint16(pkt.END_DT2U) {
			t.Fatalf("bad unicast attributes %+v", got)
		}
		switch v := nlri.RouteTypeData.(type) {
		case *pkt.EVPNEthernetAutoDiscoveryRoute:
			if v.Label != 0x30 {
				t.Fatalf("per-EVI label %x", v.Label)
			}
		case *pkt.EVPNMacIPAdvertisementRoute:
			if got.IPAddr != "" && (len(v.Labels) != 2 || got.L3SRv6SID != r.L3SRv6SID || got.RouterMAC != r.RouterMAC) {
				t.Fatalf("IRB attributes lost: %+v", got)
			}
			for _, l := range v.Labels {
				if l != 0x30 {
					t.Fatalf("RT2 labels %x", v.Labels)
				}
			}
		}
	}
	// Replacing the learned circuit changes neither key nor sequence.
	r.ESI[9]++
	if err := adv.PushEVPNMac(ctx, r); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "one replacement for the same MAC and IP", func() bool {
		count, matched := 0, false
		if err := peer.ListPath(apiutil.ListPathRequest{TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: pkt.RF_EVPN}, func(_ pkt.NLRI, paths []*apiutil.Path) {
			for _, p := range paths {
				got := decodeEVPNRoute(p)
				if got != nil && got.MAC == r.MAC && got.IPAddr == r.IPAddr {
					count++
					matched = got.ESI == r.ESI
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		return count == 1 && matched
	})
}

func TestAutoESIManualFirst(t *testing.T) {
	s := newTestSession(t)
	startTestSession(t, s)
	ctx := context.Background()
	op, exp := s.AsEVPNProducer(ProducerOperator), s.AsEVPNProducer(ProducerExport)
	r := bgp.EVPNRoute{Type: bgp.EVPNRouteTypeEthernetAD, RD: "10.0.0.2:1", ESI: [10]byte{0, 1}, RTs: []string{"65000:100"}, NextHop: "2001:db8::2", SRv6SID: "fd00:2:1:10::"}
	if err := op.PushEVPNEthernetAD(ctx, r); err != nil {
		t.Fatal(err)
	}
	check := exp.(*evpnProducerSession)
	if err := check.CheckSegmentKeys(r.ESI, "10.0.0.2:2", []string{r.RD}, nil); !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
		t.Fatalf("operator RT1 missed: %v", err)
	}
	r.AutoESIRoutes = true
	if err := exp.PushEVPNEthernetAD(ctx, r); !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
		t.Fatalf("overwrote operator A-D: %v", err)
	}
	r.Type, r.MAC, r.AutoESIRoutes = bgp.EVPNRouteTypeMACIP, "02:00:00:00:00:10", false
	id := r.ESI
	r.ESI = [10]byte{}
	if err := op.PushEVPNMac(ctx, r); err != nil {
		t.Fatal(err)
	}
	r.ESI, r.AutoESIRoutes = id, true
	if err := exp.PushEVPNMac(ctx, r); !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
		t.Fatalf("overwrote operator RT2 with different ESI: %v", err)
	}
	if err := check.CheckSegmentKeys(id, "10.0.0.2:2", nil, []bgp.EVPNMACKey{{RD: r.RD, MAC: r.MAC}}); !errors.Is(err, bgp.ErrAdvertisedByAnotherProducer) {
		t.Fatalf("operator RT2 missed: %v", err)
	}
	var ad, mac bool
	if err := s.bgpServer().ListPath(apiutil.ListPathRequest{TableType: gobgpapi.TableType_TABLE_TYPE_GLOBAL, Family: pkt.RF_EVPN}, func(n pkt.NLRI, _ []*apiutil.Path) {
		switch v := n.(*pkt.EVPNNLRI).RouteTypeData.(type) {
		case *pkt.EVPNEthernetAutoDiscoveryRoute:
			ad = v.Label == 0
		case *pkt.EVPNMacIPAdvertisementRoute:
			mac = len(v.Labels) == 1 && v.Labels[0] == 0 && esiToArray(v.ESI) == ([10]byte{})
		}
	}); err != nil || !ad || !mac {
		t.Fatalf("operator labels or ESI changed: ad %v mac %v err %v", ad, mac, err)
	}
}
