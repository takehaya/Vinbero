package server

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
	"github.com/takehaya/vinbero/pkg/netresource"
)

// fakeAdvertiser records RouteAdvertiser calls instead of touching gobgp.
type fakeAdvertiser struct {
	vpn       []bgp.VPNRoute
	unicast   []bgp.UnicastRoute
	withdrawn []bgp.RouteKey
	err       error
}

var _ bgp.RouteAdvertiser = (*fakeAdvertiser)(nil)

func (f *fakeAdvertiser) Advertise(_ context.Context, r bgp.VPNRoute) error {
	if f.err != nil {
		return f.err
	}
	f.vpn = append(f.vpn, r)
	return nil
}

func (f *fakeAdvertiser) AdvertiseUnicast(_ context.Context, r bgp.UnicastRoute) error {
	if f.err != nil {
		return f.err
	}
	f.unicast = append(f.unicast, r)
	return nil
}

func (f *fakeAdvertiser) Withdraw(_ context.Context, k bgp.RouteKey) error {
	if f.err != nil {
		return f.err
	}
	f.withdrawn = append(f.withdrawn, k)
	return nil
}

// fakeSRPolicyAdv records SRPolicyController calls instead of touching gobgp.
type fakeSRPolicyAdv struct {
	pushed    []bgp.SRPolicy
	withdrawn []bgp.SRPolicyKey
	err       error
}

var _ bgp.SRPolicyController = (*fakeSRPolicyAdv)(nil)

func (f *fakeSRPolicyAdv) PushPolicy(_ context.Context, p bgp.SRPolicy) error {
	if f.err != nil {
		return f.err
	}
	f.pushed = append(f.pushed, p)
	return nil
}

func (f *fakeSRPolicyAdv) WithdrawPolicy(_ context.Context, k bgp.SRPolicyKey) error {
	if f.err != nil {
		return f.err
	}
	f.withdrawn = append(f.withdrawn, k)
	return nil
}

// fakeEvpnAdv records EVPNController calls instead of touching gobgp.
type fakeEvpnAdv struct {
	pushed          []bgp.EVPNRoute
	withdrawn       []bgp.EVPNMACKey
	mcastPushed     []bgp.EVPNRoute
	mcastWithdrawn  []bgp.EVPNMcastKey
	esPushed        []bgp.EVPNRoute
	esWithdrawn     []bgp.EVPNESKey
	adPushed        []bgp.EVPNRoute
	adWithdrawn     []bgp.EVPNADKey
	prefixPushed    []bgp.EVPNRoute
	prefixWithdrawn []bgp.EVPNIPPrefixKey
	err             error
}

var _ bgp.EVPNController = (*fakeEvpnAdv)(nil)

func (f *fakeEvpnAdv) PushEVPNMac(_ context.Context, r bgp.EVPNRoute) error {
	if f.err != nil {
		return f.err
	}
	f.pushed = append(f.pushed, r)
	return nil
}

func (f *fakeEvpnAdv) WithdrawEVPNMac(_ context.Context, k bgp.EVPNMACKey) error {
	if f.err != nil {
		return f.err
	}
	f.withdrawn = append(f.withdrawn, k)
	return nil
}

func (f *fakeEvpnAdv) PushEVPNInclusiveMulticast(_ context.Context, r bgp.EVPNRoute) error {
	if f.err != nil {
		return f.err
	}
	f.mcastPushed = append(f.mcastPushed, r)
	return nil
}

func (f *fakeEvpnAdv) WithdrawEVPNInclusiveMulticast(_ context.Context, k bgp.EVPNMcastKey) error {
	if f.err != nil {
		return f.err
	}
	f.mcastWithdrawn = append(f.mcastWithdrawn, k)
	return nil
}

func (f *fakeEvpnAdv) PushEVPNEthernetSegment(_ context.Context, r bgp.EVPNRoute) error {
	if f.err != nil {
		return f.err
	}
	f.esPushed = append(f.esPushed, r)
	return nil
}

func (f *fakeEvpnAdv) WithdrawEVPNEthernetSegment(_ context.Context, k bgp.EVPNESKey) error {
	if f.err != nil {
		return f.err
	}
	f.esWithdrawn = append(f.esWithdrawn, k)
	return nil
}

func (f *fakeEvpnAdv) PushEVPNEthernetAD(_ context.Context, r bgp.EVPNRoute) error {
	if f.err != nil {
		return f.err
	}
	f.adPushed = append(f.adPushed, r)
	return nil
}

func (f *fakeEvpnAdv) WithdrawEVPNEthernetAD(_ context.Context, k bgp.EVPNADKey) error {
	if f.err != nil {
		return f.err
	}
	f.adWithdrawn = append(f.adWithdrawn, k)
	return nil
}

func (f *fakeEvpnAdv) PushEVPNIPPrefix(_ context.Context, r bgp.EVPNRoute) error {
	if f.err != nil {
		return f.err
	}
	f.prefixPushed = append(f.prefixPushed, r)
	return nil
}

func (f *fakeEvpnAdv) WithdrawEVPNIPPrefix(_ context.Context, k bgp.EVPNIPPrefixKey) error {
	if f.err != nil {
		return f.err
	}
	f.prefixWithdrawn = append(f.prefixWithdrawn, k)
	return nil
}

func TestBgpRoute_EvpnDisabledWithoutController(t *testing.T) {
	s := NewBgpRouteServer(nil, nil, nil, nil, nil, nil)
	if _, err := s.BgpAdvertiseEvpnMac(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{})); err == nil {
		t.Error("BgpAdvertiseEvpnMac must fail when the EVPN controller is nil")
	}
}

func TestBgpRoute_AdvertiseEvpnMac(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpAdvertiseEvpnMac(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{Macs: []*v1.BgpEvpnMac{{
			Rd: "65000:100", RouteTargets: []string{"65000:100"},
			Mac: "aa:bb:cc:00:00:01", Sid: "fd00:2:2:d2::", NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseEvpnMac: %v", err)
	}
	if len(resp.Msg.Advertised) != 1 || len(fe.pushed) != 1 {
		t.Fatalf("advertised=%d pushed=%d, want 1/1", len(resp.Msg.Advertised), len(fe.pushed))
	}
	if fe.pushed[0].MAC != "aa:bb:cc:00:00:01" || fe.pushed[0].SRv6SID != "fd00:2:2:d2::" {
		t.Errorf("forwarded EVPN route = %+v", fe.pushed[0])
	}
}

// An invalid MAC is a per-item error and never reaches the controller.
func TestBgpRoute_AdvertiseEvpnMac_BadMacIsPerItemError(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpAdvertiseEvpnMac(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{Macs: []*v1.BgpEvpnMac{{
			Rd: "65000:100", Mac: "zz", Sid: "fd00:2:2:d2::", NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseEvpnMac: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || len(fe.pushed) != 0 {
		t.Errorf("a bad MAC must be a per-item error and not reach the controller")
	}
}

func TestBgpRoute_WithdrawEvpnMac(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpWithdrawEvpnMac(context.Background(),
		connect.NewRequest(&v1.BgpWithdrawEvpnMacRequest{Keys: []*v1.BgpEvpnMacKey{{
			Rd: "65000:100", Mac: "aa:bb:cc:00:00:01",
		}}}))
	if err != nil {
		t.Fatalf("BgpWithdrawEvpnMac: %v", err)
	}
	if len(resp.Msg.Withdrawn) != 1 || len(fe.withdrawn) != 1 {
		t.Fatalf("withdrawn=%d fake=%d, want 1/1", len(resp.Msg.Withdrawn), len(fe.withdrawn))
	}
	if fe.withdrawn[0].MAC != "aa:bb:cc:00:00:01" {
		t.Errorf("forwarded key = %+v", fe.withdrawn[0])
	}
}

// Advertise and withdraw must derive the same tracking key even when the MAC is
// given in a different textual form (gobgp keys advertised paths on the MAC
// string, so a format mismatch would make withdraw a no-op and strand the
// route). Both the advertise route and the withdraw key must carry the
// canonical net.HardwareAddr.String() form.
func TestBgpRoute_EvpnMac_NormalizedForTracking(t *testing.T) {
	const canonical = "aa:bb:cc:00:00:01"
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)

	// Advertise with upper-case, withdraw with a dotted form: both denote the
	// same MAC and must normalize to the same key.
	if _, err := s.BgpAdvertiseEvpnMac(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnMacRequest{Macs: []*v1.BgpEvpnMac{{
			Rd: "65000:100", RouteTargets: []string{"65000:100"},
			Mac: "AA:BB:CC:00:00:01", Sid: "fd00:2:2:d2::", NextHop: "2001:db8::1",
		}}})); err != nil {
		t.Fatalf("BgpAdvertiseEvpnMac: %v", err)
	}
	if len(fe.pushed) != 1 || fe.pushed[0].MAC != canonical {
		t.Fatalf("advertised MAC = %q, want canonical %q", fe.pushed[0].MAC, canonical)
	}

	if _, err := s.BgpWithdrawEvpnMac(context.Background(),
		connect.NewRequest(&v1.BgpWithdrawEvpnMacRequest{Keys: []*v1.BgpEvpnMacKey{{
			Rd: "65000:100", Mac: "aabb.cc00.0001",
		}}})); err != nil {
		t.Fatalf("BgpWithdrawEvpnMac: %v", err)
	}
	if len(fe.withdrawn) != 1 || fe.withdrawn[0].MAC != canonical {
		t.Fatalf("withdrawn MAC = %q, want canonical %q", fe.withdrawn[0].MAC, canonical)
	}
}

func TestBgpRoute_AdvertiseEvpnImet(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpAdvertiseEvpnImet(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnImetRequest{Imets: []*v1.BgpEvpnImet{{
			Rd: "65000:100", RouteTargets: []string{"65000:100"},
			Sid: "fd00:200:0:24::", NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseEvpnImet: %v", err)
	}
	if len(resp.Msg.Advertised) != 1 || len(fe.mcastPushed) != 1 {
		t.Fatalf("advertised=%d pushed=%d, want 1/1", len(resp.Msg.Advertised), len(fe.mcastPushed))
	}
	if fe.mcastPushed[0].Type != bgp.EVPNRouteTypeInclusiveMulticast || fe.mcastPushed[0].SRv6SID != "fd00:200:0:24::" {
		t.Errorf("forwarded RT3 route = %+v", fe.mcastPushed[0])
	}
}

func TestBgpRoute_WithdrawEvpnImet(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpWithdrawEvpnImet(context.Background(),
		connect.NewRequest(&v1.BgpWithdrawEvpnImetRequest{Keys: []*v1.BgpEvpnImetKey{{
			Rd: "65000:100", EthernetTag: 7,
		}}}))
	if err != nil {
		t.Fatalf("BgpWithdrawEvpnImet: %v", err)
	}
	if len(resp.Msg.Withdrawn) != 1 || len(fe.mcastWithdrawn) != 1 {
		t.Fatalf("withdrawn=%d fake=%d, want 1/1", len(resp.Msg.Withdrawn), len(fe.mcastWithdrawn))
	}
	if fe.mcastWithdrawn[0].RD != "65000:100" || fe.mcastWithdrawn[0].EthernetTag != 7 {
		t.Errorf("forwarded key = %+v", fe.mcastWithdrawn[0])
	}
}

func TestBgpRoute_AdvertiseEvpnEs(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpAdvertiseEvpnEs(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnEsRequest{Segments: []*v1.BgpEvpnEs{{
			Rd: "65000:1", Esi: "00:11:22:33:44:55:66:77:88:99",
			EsImportRt: "aa:bb:cc:dd:ee:ff", NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseEvpnEs: %v", err)
	}
	if len(resp.Msg.Advertised) != 1 || len(fe.esPushed) != 1 {
		t.Fatalf("advertised=%d pushed=%d, want 1/1", len(resp.Msg.Advertised), len(fe.esPushed))
	}
	if fe.esPushed[0].Type != bgp.EVPNRouteTypeEthernetSegment || fe.esPushed[0].ESImportRT != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("forwarded RT4 route = %+v", fe.esPushed[0])
	}
}

// An invalid ESI is a per-item error and never reaches the controller.
func TestBgpRoute_AdvertiseEvpnEs_BadEsiIsPerItemError(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpAdvertiseEvpnEs(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnEsRequest{Segments: []*v1.BgpEvpnEs{{
			Rd: "65000:1", Esi: "zz", EsImportRt: "aa:bb:cc:dd:ee:ff", NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseEvpnEs: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || len(fe.esPushed) != 0 {
		t.Errorf("a bad ESI must be a per-item error and not reach the controller")
	}
}

func TestBgpRoute_WithdrawEvpnEs(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpWithdrawEvpnEs(context.Background(),
		connect.NewRequest(&v1.BgpWithdrawEvpnEsRequest{Keys: []*v1.BgpEvpnEsKey{{
			Rd: "65000:1", Esi: "00:11:22:33:44:55:66:77:88:99",
		}}}))
	if err != nil {
		t.Fatalf("BgpWithdrawEvpnEs: %v", err)
	}
	if len(resp.Msg.Withdrawn) != 1 || len(fe.esWithdrawn) != 1 {
		t.Fatalf("withdrawn=%d fake=%d, want 1/1", len(resp.Msg.Withdrawn), len(fe.esWithdrawn))
	}
	if fe.esWithdrawn[0].RD != "65000:1" {
		t.Errorf("forwarded key = %+v", fe.esWithdrawn[0])
	}
}

func TestBgpRoute_AdvertiseEvpnAd(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpAdvertiseEvpnAd(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnAdRequest{Routes: []*v1.BgpEvpnAd{
			{
				Rd: "65000:100", RouteTargets: []string{"65000:100"},
				Esi: "00:11:22:33:44:55:66:77:88:99", EthernetTag: 0xFFFFFFFF,
				NextHop: "2001:db8::1",
			},
			{
				Rd: "65000:100", RouteTargets: []string{"65000:100"},
				Esi: "00:11:22:33:44:55:66:77:88:99", EthernetTag: 0,
				Sid: "fd00:100:0:2::", NextHop: "2001:db8::1",
			},
		}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseEvpnAd: %v", err)
	}
	if len(resp.Msg.Advertised) != 2 || len(fe.adPushed) != 2 {
		t.Fatalf("advertised=%d pushed=%d, want 2/2", len(resp.Msg.Advertised), len(fe.adPushed))
	}
	if !fe.adPushed[0].IsPerES() || fe.adPushed[0].SingleActive {
		t.Errorf("forwarded per-ES RT1 = %+v", fe.adPushed[0])
	}
	if fe.adPushed[1].IsPerES() || fe.adPushed[1].SRv6SID != "fd00:100:0:2::" {
		t.Errorf("forwarded per-EVI RT1 = %+v", fe.adPushed[1])
	}
}

// An invalid ESI is a per-item error and never reaches the controller.
func TestBgpRoute_AdvertiseEvpnAd_BadEsiIsPerItemError(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpAdvertiseEvpnAd(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseEvpnAdRequest{Routes: []*v1.BgpEvpnAd{{
			Rd: "65000:100", Esi: "zz", NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseEvpnAd: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || len(fe.adPushed) != 0 {
		t.Errorf("a bad ESI must be a per-item error and not reach the controller")
	}
}

func TestBgpRoute_WithdrawEvpnAd(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(nil, nil, fe, nil, nil, nil)
	resp, err := s.BgpWithdrawEvpnAd(context.Background(),
		connect.NewRequest(&v1.BgpWithdrawEvpnAdRequest{Keys: []*v1.BgpEvpnAdKey{{
			Rd: "65000:100", Esi: "00:11:22:33:44:55:66:77:88:99", EthernetTag: 0xFFFFFFFF,
		}}}))
	if err != nil {
		t.Fatalf("BgpWithdrawEvpnAd: %v", err)
	}
	if len(resp.Msg.Withdrawn) != 1 || len(fe.adWithdrawn) != 1 {
		t.Fatalf("withdrawn=%d fake=%d, want 1/1", len(resp.Msg.Withdrawn), len(fe.adWithdrawn))
	}
	if fe.adWithdrawn[0].RD != "65000:100" || fe.adWithdrawn[0].EthernetTag != 0xFFFFFFFF {
		t.Errorf("forwarded key = %+v", fe.adWithdrawn[0])
	}
}

func TestBgpRoute_DisabledWithoutAdvertiser(t *testing.T) {
	s := NewBgpRouteServer(nil, nil, nil, nil, nil, nil)
	_, err := s.BgpAdvertiseVpn(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseVpnRequest{}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("nil advertiser: got code %v, want FailedPrecondition", connect.CodeOf(err))
	}
}

func TestBgpRoute_SrPolicyDisabledWithoutController(t *testing.T) {
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, nil, nil, nil)
	_, err := s.BgpAdvertiseSrPolicy(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{}))
	if connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Errorf("nil SR Policy controller: got code %v, want FailedPrecondition", connect.CodeOf(err))
	}
}

func TestBgpRoute_AdvertiseSrPolicy(t *testing.T) {
	fp := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
	resp, err := s.BgpAdvertiseSrPolicy(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{Policies: []*v1.BgpSrPolicy{{
			Color:         100,
			Endpoint:      "2001:db8::2",
			Segments:      []string{"fd00:200:0:1::", "fd00:200:0:2::"},
			Preference:    200,
			Distinguisher: 1,
			NextHop:       "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseSrPolicy: %v", err)
	}
	if len(resp.Msg.Advertised) != 1 || len(fp.pushed) != 1 {
		t.Fatalf("advertised=%d fake.pushed=%d, want 1/1", len(resp.Msg.Advertised), len(fp.pushed))
	}
	got := fp.pushed[0]
	if got.Color != 100 || got.Endpoint.String() != "2001:db8::2" || got.AdvertiseNextHop.String() != "2001:db8::1" {
		t.Errorf("forwarded SRPolicy key = {%d, %s, nh %s}", got.Color, got.Endpoint, got.AdvertiseNextHop)
	}
	if len(got.Candidates) != 1 || got.Candidates[0].Preference != 200 || len(got.Candidates[0].SegmentList) != 2 {
		t.Errorf("forwarded candidate = %+v", got.Candidates)
	}
}

// A zero preference must map to the RFC 9256 default.
func TestBgpRoute_AdvertiseSrPolicy_DefaultPreference(t *testing.T) {
	fp := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
	if _, err := s.BgpAdvertiseSrPolicy(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{Policies: []*v1.BgpSrPolicy{{
			Color: 1, Endpoint: "2001:db8::2", Segments: []string{"fd00::1"}, NextHop: "2001:db8::1",
		}}})); err != nil {
		t.Fatalf("BgpAdvertiseSrPolicy: %v", err)
	}
	if len(fp.pushed) != 1 || fp.pushed[0].Candidates[0].Preference != bgp.SRPolicyDefaultPreference {
		t.Errorf("zero preference must default to %d", bgp.SRPolicyDefaultPreference)
	}
}

// A bad endpoint is a per-item error and must not reach the controller.
func TestBgpRoute_AdvertiseSrPolicy_BadEndpointIsPerItemError(t *testing.T) {
	fp := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
	resp, err := s.BgpAdvertiseSrPolicy(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{Policies: []*v1.BgpSrPolicy{{
			Color: 1, Endpoint: "not-an-ip", Segments: []string{"fd00::1"}, NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseSrPolicy: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || len(fp.pushed) != 0 {
		t.Errorf("bad endpoint must be a per-item error and not reach the controller")
	}
}

// A non-IPv6 transport segment is a per-item error, not a silent create that
// the data-plane write would later refuse.
func TestBgpRoute_AdvertiseSrPolicy_IPv4SegmentIsPerItemError(t *testing.T) {
	fp := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
	resp, err := s.BgpAdvertiseSrPolicy(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{Policies: []*v1.BgpSrPolicy{{
			Color: 1, Endpoint: "2001:db8::2", Segments: []string{"10.0.0.1"}, NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseSrPolicy: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || len(fp.pushed) != 0 {
		t.Errorf("an IPv4 transport segment must be a per-item error and not reach the controller")
	}
}

// An IPv4 next hop is a per-item error at the RPC boundary, matching the
// endpoint/segment constraint, rather than failing later in the controller.
func TestBgpRoute_AdvertiseSrPolicy_IPv4NextHopIsPerItemError(t *testing.T) {
	fp := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
	resp, err := s.BgpAdvertiseSrPolicy(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseSrPolicyRequest{Policies: []*v1.BgpSrPolicy{{
			Color: 1, Endpoint: "2001:db8::2", Segments: []string{"2001:db8::3"}, NextHop: "10.0.0.1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseSrPolicy: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || len(fp.pushed) != 0 {
		t.Errorf("an IPv4 next hop must be a per-item error and not reach the controller")
	}
}

func TestBgpRoute_WithdrawSrPolicy(t *testing.T) {
	fp := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
	resp, err := s.BgpWithdrawSrPolicy(context.Background(),
		connect.NewRequest(&v1.BgpWithdrawSrPolicyRequest{Keys: []*v1.BgpSrPolicyKey{{
			Color: 100, Endpoint: "2001:db8::2", Distinguisher: 1,
		}}}))
	if err != nil {
		t.Fatalf("BgpWithdrawSrPolicy: %v", err)
	}
	if len(resp.Msg.Withdrawn) != 1 || len(fp.withdrawn) != 1 {
		t.Fatalf("withdrawn=%d fake=%d, want 1/1", len(resp.Msg.Withdrawn), len(fp.withdrawn))
	}
	if fp.withdrawn[0].Color != 100 || fp.withdrawn[0].Distinguisher != 1 {
		t.Errorf("forwarded SR Policy key = %+v", fp.withdrawn[0])
	}
}

// An IPv4 withdraw endpoint is a per-item error, matching the advertise/create
// constraint, rather than a no-op reported as success.
func TestBgpRoute_WithdrawSrPolicy_IPv4EndpointIsPerItemError(t *testing.T) {
	fp := &fakeSRPolicyAdv{}
	s := NewBgpRouteServer(nil, fp, nil, nil, nil, nil)
	resp, err := s.BgpWithdrawSrPolicy(context.Background(),
		connect.NewRequest(&v1.BgpWithdrawSrPolicyRequest{Keys: []*v1.BgpSrPolicyKey{{
			Color: 100, Endpoint: "10.0.0.1", Distinguisher: 1,
		}}}))
	if err != nil {
		t.Fatalf("BgpWithdrawSrPolicy: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || len(resp.Msg.Withdrawn) != 0 || len(fp.withdrawn) != 0 {
		t.Errorf("an IPv4 endpoint must be a per-item error, not a no-op success")
	}
}

func TestBgpRoute_AdvertiseVpn(t *testing.T) {
	fa := &fakeAdvertiser{}
	s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
	resp, err := s.BgpAdvertiseVpn(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: []*v1.BgpVpnRoute{{
			Family:       "vpnv4",
			Prefix:       "10.0.0.0/24",
			Rd:           "65000:100",
			RouteTargets: []string{"65000:100"},
			Srv6Sid:      "fd00:1:1:a::",
			NextHop:      "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseVpn: %v", err)
	}
	if len(resp.Msg.Advertised) != 1 || len(fa.vpn) != 1 {
		t.Fatalf("advertised=%d fake.vpn=%d, want 1/1", len(resp.Msg.Advertised), len(fa.vpn))
	}
	if fa.vpn[0].Family != bgp.FamilyVPNv4 || fa.vpn[0].SRv6SID != "fd00:1:1:a::" {
		t.Errorf("forwarded VPNRoute = %+v", fa.vpn[0])
	}
}

func TestBgpRoute_AdvertiseVpn_BadFamilyIsPerItemError(t *testing.T) {
	fa := &fakeAdvertiser{}
	s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
	resp, err := s.BgpAdvertiseVpn(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: []*v1.BgpVpnRoute{{
			Family: "bogus", Prefix: "10.0.0.0/24",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseVpn: %v", err)
	}
	if len(resp.Msg.Errors) != 1 {
		t.Errorf("an unknown family must produce one per-item error, got %d", len(resp.Msg.Errors))
	}
	if len(fa.vpn) != 0 {
		t.Errorf("a rejected route must not reach the advertiser")
	}
}

// The handler leaves the family of a route to the session, so this runs the
// real one: naming a known family that is not a VPN family is an error of
// that route only.
func TestBgpRoute_AdvertiseVpn_NonVPNFamilyIsPerItemError(t *testing.T) {
	ctx := context.Background()
	session := gobgp.NewSession(zap.NewNop())
	if err := session.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = session.Stop(ctx) })
	s := NewBgpRouteServer(session.AsProducer(gobgp.ProducerOperator), nil, nil, nil, nil, nil)

	route := func(family string) *v1.BgpVpnRoute {
		return &v1.BgpVpnRoute{
			Family: family, Prefix: "10.0.0.0/24", Rd: "65000:1",
			Srv6Sid: "fd00::1", NextHop: "2001:db8::1",
		}
	}
	resp, err := s.BgpAdvertiseVpn(ctx, connect.NewRequest(&v1.BgpAdvertiseVpnRequest{
		Routes: []*v1.BgpVpnRoute{route("evpn"), route("vpnv4")},
	}))
	if err != nil {
		t.Fatalf("BgpAdvertiseVpn: %v", err)
	}
	if len(resp.Msg.Errors) != 1 || !strings.Contains(resp.Msg.Errors[0].Reason, "unsupported BGP family") {
		t.Errorf("errors = %v, want one that names the family", resp.Msg.Errors)
	}
	if len(resp.Msg.Advertised) != 1 || resp.Msg.Advertised[0].GetFamily() != "vpnv4" {
		t.Errorf("advertised = %v, want the vpnv4 route only", resp.Msg.Advertised)
	}
}

// canonicalPrefix must not mask an IPv4-mapped prefix such as ::ffff:10.0.0.1/0
// into ::/0 before validation, or an invalid advertise/withdraw would pass the
// encoder or remove a real persisted ::/0 route.
func TestBgpRoute_IPv4MappedPrefixDoesNotMaskToDefault(t *testing.T) {
	ctx := context.Background()
	session := gobgp.NewSession(zap.NewNop())
	if err := session.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = session.Stop(ctx) })

	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	s := NewBgpRouteServer(session.AsProducer(gobgp.ProducerOperator), nil, nil, nil, nil, nil)
	s.SetStore(res)

	if r, err := s.BgpAdvertiseVpn(ctx, connect.NewRequest(&v1.BgpAdvertiseVpnRequest{
		Routes: []*v1.BgpVpnRoute{{
			Family: "vpnv6", Prefix: "::/0", Rd: "65000:1", Srv6Sid: "fd00::1", NextHop: "2001:db8::1",
		}},
	})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("seed VPNv6 ::/0: err=%v opErrs=%v", err, r.Msg.Errors)
	}
	if r, err := s.BgpAdvertiseUnicast(ctx, connect.NewRequest(&v1.BgpAdvertiseUnicastRequest{
		Routes: []*v1.BgpUnicastRoute{{Prefix: "::/0", NextHop: "2001:db8::1"}},
	})); err != nil || len(r.Msg.Errors) != 0 {
		t.Fatalf("seed unicast ::/0: err=%v opErrs=%v", err, r.Msg.Errors)
	}

	if r, err := s.BgpAdvertiseVpn(ctx, connect.NewRequest(&v1.BgpAdvertiseVpnRequest{
		Routes: []*v1.BgpVpnRoute{{
			Family: "vpnv6", Prefix: "::ffff:10.0.0.1/0", Rd: "65000:1", Srv6Sid: "fd00::2", NextHop: "2001:db8::1",
		}},
	})); err != nil || len(r.Msg.Errors) != 1 || len(r.Msg.Advertised) != 0 {
		t.Fatalf("BgpAdvertiseVpn(::ffff:10.0.0.1/0): err=%v adv=%v errs=%v, want 1 error", err, r.Msg.Advertised, r.Msg.Errors)
	}
	if r, err := s.BgpAdvertiseUnicast(ctx, connect.NewRequest(&v1.BgpAdvertiseUnicastRequest{
		Routes: []*v1.BgpUnicastRoute{{Prefix: "::ffff:10.0.0.1/0", NextHop: "2001:db8::2"}},
	})); err != nil || len(r.Msg.Errors) != 1 || len(r.Msg.Advertised) != 0 {
		t.Fatalf("BgpAdvertiseUnicast(::ffff:10.0.0.1/0): err=%v adv=%v errs=%v, want 1 error", err, r.Msg.Advertised, r.Msg.Errors)
	}
	if r, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{
		Keys: []*v1.BgpRouteKey{
			{Family: "vpnv6", Prefix: "::ffff:10.0.0.1/0", Rd: "65000:1"},
			{Family: "ipv6_unicast", Prefix: "::ffff:10.0.0.1/0"},
		},
	})); err != nil || len(r.Msg.Errors) != 2 || len(r.Msg.Withdrawn) != 0 {
		t.Fatalf("BgpWithdraw(::ffff:10.0.0.1/0): err=%v wd=%v errs=%v, want 2 errors", err, r.Msg.Withdrawn, r.Msg.Errors)
	}

	saved := res.RuntimeBgpRoutes()
	if saved == nil || len(saved.VPN) != 1 || saved.VPN[0].SRv6SID != "fd00::1" ||
		len(saved.Unicast) != 1 || saved.Unicast[0].NextHop != "2001:db8::1" {
		t.Fatalf("persisted ::/0 routes were modified or removed: %+v", saved)
	}
}

// Legacy state files written by an earlier daemon may contain VPN or unicast
// routes whose family/prefix combination is now refused at Restore and parked
// in persist.unrestored. BgpWithdraw must let the operator clear those
// unrestored records while still rejecting mismatched keys that match nothing
// and never letting ipv4_unicast remove a valid unrestored IPv6 unicast record.
func TestBgpRoute_WithdrawClearsUnrestoredLegacyPrefixMismatch(t *testing.T) {
	ctx := context.Background()
	session := gobgp.NewSession(zap.NewNop())
	if err := session.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = session.Stop(ctx) })

	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewResourceManager: %v", err)
	}
	legacy := &netresource.ManagedBgpRoutes{
		VPN: []netresource.ManagedBgpVpnRoute{
			{Family: "vpnv6", Prefix: "10.0.0.0/24", RD: "065000:0001", SRv6SID: "fd00::1", NextHop: "2001:db8::1"},
			{Family: "vpnv4", Prefix: "::ffff:10.0.0.0/120", RD: "65000:2", SRv6SID: "fd00::1", NextHop: "2001:db8::1"},
			{Family: "vpnv6", Prefix: "::ffff:10.0.0.0/120", RD: "65000:3", SRv6SID: "fd00::1", NextHop: "2001:db8::1"},
			{Family: "ipv6_unicast", Prefix: "10.0.0.0/24", RD: "65000:4", SRv6SID: "fd00::1", NextHop: "2001:db8::1"},
		},
		Unicast: []netresource.ManagedBgpUnicastRoute{
			{Prefix: "::ffff:10.0.0.0/120", NextHop: "2001:db8::1"},
			{Prefix: "10.1.0.0/24", NextHop: "2001:db8::1"},
			// Valid IPv6 prefix that fails Restore due to multicast next hop.
			{Prefix: "2001:db8:99::/48", NextHop: "ff02::1"},
		},
	}
	if err := res.SaveRuntimeBgpRoutes(legacy); err != nil {
		t.Fatalf("SaveRuntimeBgpRoutes: %v", err)
	}

	s := NewBgpRouteServer(session.AsProducer(gobgp.ProducerOperator), nil, nil, nil, nil, nil)
	s.SetStore(res)
	if err := s.Restore(ctx, res.RuntimeBgpRoutes()); err == nil {
		t.Fatal("Restore unexpectedly succeeded for legacy invalid routes")
	}

	// ipv4_unicast must NOT remove a valid unrestored IPv6 unicast record.
	if r, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{
		Keys: []*v1.BgpRouteKey{{Family: "ipv4_unicast", Prefix: "2001:db8:99::/48"}},
	})); err != nil || len(r.Msg.Errors) != 1 || len(r.Msg.Withdrawn) != 0 {
		t.Fatalf("ipv4_unicast withdraw of unrestored IPv6 route: err=%v wd=%v errs=%v, want 1 error", err, r.Msg.Withdrawn, r.Msg.Errors)
	}

	// Each legacy unrestored record can be cleared by BgpWithdraw.
	clearKeys := []*v1.BgpRouteKey{
		{Family: "vpnv6", Prefix: "10.0.0.0/24", Rd: "65000:1"},
		{Family: "vpnv4", Prefix: "::ffff:10.0.0.1/120", Rd: "65000:2"},
		{Family: "vpnv6", Prefix: "::ffff:10.0.0.0/120", Rd: "65000:3"},
		{Family: "ipv6_unicast", Prefix: "10.0.0.0/24", Rd: "65000:4"},
		{Family: "ipv6_unicast", Prefix: "::ffff:10.0.0.1/120"},
		{Family: "ipv6_unicast", Prefix: "10.1.0.0/24"},
	}
	if r, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{Keys: clearKeys})); err != nil || len(r.Msg.Errors) != 0 || len(r.Msg.Withdrawn) != len(clearKeys) {
		t.Fatalf("clearing unrestored legacy routes: err=%v wd=%d errs=%v", err, len(r.Msg.Withdrawn), r.Msg.Errors)
	}

	saved := res.RuntimeBgpRoutes()
	if saved == nil || len(saved.VPN) != 0 || len(saved.Unicast) != 1 || saved.Unicast[0].Prefix != "2001:db8:99::/48" {
		t.Fatalf("saved routes after clearing legacy records = %+v, want only 2001:db8:99::/48", saved)
	}

	// Repeating the same mismatched withdraws once cleared must return errors again.
	if r, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{
		Keys: []*v1.BgpRouteKey{
			{Family: "vpnv6", Prefix: "10.0.0.0/24", Rd: "65000:1"},
			{Family: "ipv6_unicast", Prefix: "::ffff:10.0.0.0/120"},
		},
	})); err != nil || len(r.Msg.Errors) != 2 || len(r.Msg.Withdrawn) != 0 {
		t.Fatalf("second withdraw after clearing: err=%v wd=%v errs=%v, want 2 errors", err, r.Msg.Withdrawn, r.Msg.Errors)
	}
}

func TestBgpRoute_AdvertiseUnicast(t *testing.T) {
	fa := &fakeAdvertiser{}
	s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
	if _, err := s.BgpAdvertiseUnicast(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseUnicastRequest{Routes: []*v1.BgpUnicastRoute{{
			Prefix: "2001:db8:dead::/64", NextHop: "fd00:f1b::2",
		}}})); err != nil {
		t.Fatalf("BgpAdvertiseUnicast: %v", err)
	}
	if len(fa.unicast) != 1 || fa.unicast[0].Prefix != "2001:db8:dead::/64" {
		t.Errorf("forwarded UnicastRoute = %+v", fa.unicast)
	}
}

func TestBgpRoute_Withdraw(t *testing.T) {
	fa := &fakeAdvertiser{}
	s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
	resp, err := s.BgpWithdraw(context.Background(),
		connect.NewRequest(&v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{{
			Family: "vpnv4", Prefix: "10.0.0.0/24", Rd: "65000:100",
		}}}))
	if err != nil {
		t.Fatalf("BgpWithdraw: %v", err)
	}
	if len(resp.Msg.Withdrawn) != 1 || len(fa.withdrawn) != 1 {
		t.Errorf("withdrawn=%d fake=%d, want 1/1", len(resp.Msg.Withdrawn), len(fa.withdrawn))
	}
	if fa.withdrawn[0].Family != bgp.FamilyVPNv4 {
		t.Errorf("forwarded RouteKey = %+v", fa.withdrawn[0])
	}
}

func TestBgpRoute_AdvertiserErrorIsPerItem(t *testing.T) {
	fa := &fakeAdvertiser{err: errors.New("gobgp boom")}
	s := NewBgpRouteServer(fa, nil, nil, nil, nil, nil)
	resp, err := s.BgpAdvertiseVpn(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseVpnRequest{Routes: []*v1.BgpVpnRoute{{
			Family: "vpnv4", Prefix: "10.0.0.0/24", Rd: "65000:1", Srv6Sid: "fd00::1", NextHop: "2001:db8::1",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseVpn returned a top-level error, want per-item: %v", err)
	}
	if len(resp.Msg.Errors) != 1 {
		t.Errorf("advertiser failure must surface as a per-item error, got %d", len(resp.Msg.Errors))
	}
}

// fakeMup records pushed MUP routes so tests can assert what reached the
// controller (and what was rejected before it).
type fakeMup struct {
	isd, dsd, t1st, t2st []bgp.MUPRoute
}

func (f *fakeMup) PushMUPISD(_ context.Context, r bgp.MUPRoute) error {
	f.isd = append(f.isd, r)
	return nil
}
func (f *fakeMup) PushMUPDSD(_ context.Context, r bgp.MUPRoute) error {
	f.dsd = append(f.dsd, r)
	return nil
}
func (f *fakeMup) PushMUPT1ST(_ context.Context, r bgp.MUPRoute) error {
	f.t1st = append(f.t1st, r)
	return nil
}
func (f *fakeMup) PushMUPT2ST(_ context.Context, r bgp.MUPRoute) error {
	f.t2st = append(f.t2st, r)
	return nil
}
func (f *fakeMup) WithdrawMUPISD(context.Context, bgp.MUPISDKey) error   { return nil }
func (f *fakeMup) WithdrawMUPDSD(context.Context, bgp.MUPDSDKey) error   { return nil }
func (f *fakeMup) WithdrawMUPT1ST(context.Context, bgp.MUPT1STKey) error { return nil }
func (f *fakeMup) WithdrawMUPT2ST(context.Context, bgp.MUPT2STKey) error { return nil }

func TestBgpRoute_MupDisabledWithoutController(t *testing.T) {
	s := NewBgpRouteServer(nil, nil, nil, nil, nil, nil)
	if _, err := s.BgpAdvertiseMup(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseMupRequest{})); err == nil {
		t.Error("BgpAdvertiseMup must fail when the MUP controller is nil")
	}
}

func TestBgpRoute_AdvertiseMup_T2ST(t *testing.T) {
	fm := &fakeMup{}
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, fm, nil, nil)
	resp, err := s.BgpAdvertiseMup(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{{
			RouteType: "t2st", Rd: "65100:1", Endpoint: "172.16.0.254",
			Teid: 256, TeidLen: 32, SegmentId2: 1, SegmentId4: 2, NextHop: "2001:db8:ff::d",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseMup: %v", err)
	}
	if len(resp.Msg.Advertised) != 1 || len(fm.t2st) != 1 {
		t.Fatalf("advertised=%d fake.t2st=%d, want 1/1", len(resp.Msg.Advertised), len(fm.t2st))
	}
	if fm.t2st[0].Type != bgp.MUPRouteTypeT2ST || fm.t2st[0].TEIDLen != 32 || fm.t2st[0].SegmentID2 != 1 {
		t.Errorf("forwarded T2ST = %+v", fm.t2st[0])
	}
}

// An out-of-range proto value (teid_len=288) would wrap to uint8 32 and slip
// past the downstream "TEIDLen > 32" guard. It must be a per-item error and
// must never reach the controller.
func TestBgpRoute_AdvertiseMup_OutOfRangeIsPerItemError(t *testing.T) {
	fm := &fakeMup{}
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, nil, fm, nil, nil)
	resp, err := s.BgpAdvertiseMup(context.Background(),
		connect.NewRequest(&v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{{
			RouteType: "t2st", Rd: "65100:1", Endpoint: "172.16.0.254",
			Teid: 256, TeidLen: 288, NextHop: "2001:db8:ff::d",
		}}}))
	if err != nil {
		t.Fatalf("BgpAdvertiseMup returned a top-level error, want per-item: %v", err)
	}
	if len(resp.Msg.Errors) != 1 {
		t.Errorf("out-of-range teid_len must be a per-item error, got %d", len(resp.Msg.Errors))
	}
	if len(fm.t2st) != 0 {
		t.Errorf("a rejected route must not reach the controller: %+v", fm.t2st)
	}
}

func TestBgpRoute_AdvertiseAndWithdrawEvpnPrefix(t *testing.T) {
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, fe, nil, nil, nil)

	advResp, err := s.BgpAdvertiseEvpnPrefix(context.Background(), connect.NewRequest(&v1.BgpAdvertiseEvpnPrefixRequest{
		Prefixes: []*v1.BgpEvpnPrefix{{
			Rd: "65000:100", RouteTargets: []string{"65000:200"}, EthernetTag: 5,
			Prefix: "10.50.0.7/24", Sid: "fd00:1:1:40::", NextHop: "2001:db8::1",
			Color: 100, RouterMac: "02:AA:BB:CC:DD:EE", EndpointBehavior: 20,
		}},
	}))
	if err != nil {
		t.Fatalf("BgpAdvertiseEvpnPrefix: %v", err)
	}
	if len(advResp.Msg.Errors) != 0 || len(advResp.Msg.Advertised) != 1 || len(fe.prefixPushed) != 1 {
		t.Fatalf("advertised=%d errors=%v pushed=%d", len(advResp.Msg.Advertised), advResp.Msg.Errors, len(fe.prefixPushed))
	}
	got := fe.prefixPushed[0]
	if got.Type != bgp.EVPNRouteTypeIPPrefix || got.Prefix != "10.50.0.0/24" ||
		got.L3SRv6SID != "fd00:1:1:40::" || got.Color != 100 ||
		got.RouterMAC != "02:aa:bb:cc:dd:ee" || got.L3EndpointBehavior != 20 {
		t.Errorf("pushed EVPN RT5 = %+v", got)
	}

	wdResp, err := s.BgpWithdrawEvpnPrefix(context.Background(), connect.NewRequest(&v1.BgpWithdrawEvpnPrefixRequest{
		Keys: []*v1.BgpEvpnPrefixKey{{Rd: "65000:100", EthernetTag: 5, Prefix: "10.50.0.99/24"}},
	}))
	if err != nil {
		t.Fatalf("BgpWithdrawEvpnPrefix: %v", err)
	}
	if len(wdResp.Msg.Errors) != 0 || len(wdResp.Msg.Withdrawn) != 1 || len(fe.prefixWithdrawn) != 1 {
		t.Fatalf("withdrawn=%d errors=%v fake=%d", len(wdResp.Msg.Withdrawn), wdResp.Msg.Errors, len(fe.prefixWithdrawn))
	}
	if fe.prefixWithdrawn[0] != (bgp.EVPNIPPrefixKey{RD: "65000:100", EthernetTag: 5, Prefix: "10.50.0.0/24"}) {
		t.Errorf("withdrawn key = %+v", fe.prefixWithdrawn[0])
	}
}

// The Router's MAC of a manual RT5 names this PE's own MAC, so a multicast
// or all-zero one is refused, as for an RT2. One saved by an earlier version
// is reported at restore and kept, not advertised.
func TestBgpRoute_EvpnPrefixRefusesNonUnicastRouterMAC(t *testing.T) {
	for _, mac := range []string{"01:00:5e:00:00:01", "00:00:00:00:00:00"} {
		t.Run(mac, func(t *testing.T) {
			fe := &fakeEvpnAdv{}
			s := NewBgpRouteServer(&fakeAdvertiser{}, nil, fe, nil, nil, nil)
			resp, err := s.BgpAdvertiseEvpnPrefix(context.Background(), connect.NewRequest(&v1.BgpAdvertiseEvpnPrefixRequest{
				Prefixes: []*v1.BgpEvpnPrefix{{
					Rd: "65000:100", RouteTargets: []string{"65000:200"},
					Prefix: "10.50.0.0/24", Sid: "fd00:1:1:40::", NextHop: "2001:db8::1", RouterMac: mac,
				}},
			}))
			if err != nil {
				t.Fatalf("BgpAdvertiseEvpnPrefix: %v", err)
			}
			if len(resp.Msg.Errors) != 1 || len(fe.prefixPushed) != 0 {
				t.Fatalf("errors=%v pushed=%d, want one per-item error and nothing pushed", resp.Msg.Errors, len(fe.prefixPushed))
			}

			saved := netresource.ManagedBgpEvpnPrefix{
				RD: "65000:100", RouteTargets: []string{"65000:200"},
				Prefix: "10.50.0.0/24", SID: "fd00:1:1:40::", NextHop: "2001:db8::1", RouterMAC: mac,
			}
			if err := s.Restore(context.Background(), &netresource.ManagedBgpRoutes{EvpnPrefix: []netresource.ManagedBgpEvpnPrefix{saved}}); err == nil {
				t.Fatal("Restore of a saved RT5 with that router MAC returned no error to warn about")
			}
			if len(fe.prefixPushed) != 0 {
				t.Errorf("restore advertised the saved RT5: %+v", fe.prefixPushed)
			}
			if kept := s.persist.snapshot().EvpnPrefix; len(kept) != 1 || kept[0].RouterMAC != mac {
				t.Errorf("state after restore = %+v, want the saved RT5 kept", kept)
			}
		})
	}
}

// A mapped prefix shorter than /96 masks to a plain IPv6 prefix (/0 to
// ::/0). The RPC keeps it as given, so the encoder still sees, and refuses,
// the mapped form. A withdraw of a mapped prefix never reaches the session,
// where masking would name a real ::/0; it only clears a record an earlier
// version saved that restore kept back.
func TestBgpRoute_EvpnPrefixKeepsMappedPrefixUnmasked(t *testing.T) {
	ctx := context.Background()
	fe := &fakeEvpnAdv{}
	s := NewBgpRouteServer(&fakeAdvertiser{}, nil, fe, nil, nil, nil)
	if _, err := s.BgpAdvertiseEvpnPrefix(ctx, connect.NewRequest(&v1.BgpAdvertiseEvpnPrefixRequest{
		Prefixes: []*v1.BgpEvpnPrefix{{
			Rd: "65000:100", RouteTargets: []string{"65000:200"},
			Prefix: "::ffff:10.0.0.1/0", Sid: "fd00:1:1:40::", NextHop: "2001:db8::1",
		}},
	})); err != nil {
		t.Fatalf("BgpAdvertiseEvpnPrefix: %v", err)
	}
	if len(fe.prefixPushed) != 1 || fe.prefixPushed[0].Prefix != "::ffff:10.0.0.1/0" {
		t.Fatalf("pushed %+v, want the prefix ::ffff:10.0.0.1/0 as given", fe.prefixPushed)
	}

	withdraw := func(prefix string) *v1.BgpWithdrawEvpnPrefixResponse {
		t.Helper()
		resp, err := s.BgpWithdrawEvpnPrefix(ctx, connect.NewRequest(&v1.BgpWithdrawEvpnPrefixRequest{
			Keys: []*v1.BgpEvpnPrefixKey{{Rd: "65000:100", Prefix: prefix}},
		}))
		if err != nil {
			t.Fatalf("BgpWithdrawEvpnPrefix(%s): %v", prefix, err)
		}
		return resp.Msg
	}
	if resp := withdraw("::ffff:10.0.0.9/0"); len(resp.Errors) != 1 || len(fe.prefixWithdrawn) != 0 {
		t.Errorf("mapped withdraw without a saved record: errors=%v session withdraws=%+v, want one error and none", resp.Errors, fe.prefixWithdrawn)
	}

	// The fake refuses everything here; the real encoder refuses this
	// prefix (TestEncodeEVPNIPPrefix_RejectsInvalidInputs).
	fe.err = errors.New("refused")
	saved := netresource.ManagedBgpEvpnPrefix{RD: "65000:100", Prefix: "::ffff:10.0.0.0/120", SID: "fd00:1:1:40::", NextHop: "2001:db8::1"}
	if err := s.Restore(ctx, &netresource.ManagedBgpRoutes{EvpnPrefix: []netresource.ManagedBgpEvpnPrefix{saved}}); err == nil {
		t.Fatal("Restore with a refusing session returned no error")
	}
	fe.err = nil
	if resp := withdraw("::ffff:10.0.0.0/120"); len(resp.Errors) != 0 || len(resp.Withdrawn) != 1 || len(fe.prefixWithdrawn) != 0 {
		t.Errorf("withdraw of the kept record: errors=%v withdrawn=%d session withdraws=%+v, want it cleared without the session", resp.Errors, len(resp.Withdrawn), fe.prefixWithdrawn)
	}
	for _, r := range s.persist.snapshot().EvpnPrefix {
		if r.Prefix == "::ffff:10.0.0.0/120" {
			t.Errorf("the kept record is still saved: %+v", r)
		}
	}
}
