package cli

import (
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

type bgpRPCs struct {
	vpn          *rpc[v1.BgpAdvertiseVpnRequest, v1.BgpAdvertiseVpnResponse]
	unicast      *rpc[v1.BgpAdvertiseUnicastRequest, v1.BgpAdvertiseUnicastResponse]
	withdraw     *rpc[v1.BgpWithdrawRequest, v1.BgpWithdrawResponse]
	srPolicy     *rpc[v1.BgpAdvertiseSrPolicyRequest, v1.BgpAdvertiseSrPolicyResponse]
	srPolicyWd   *rpc[v1.BgpWithdrawSrPolicyRequest, v1.BgpWithdrawSrPolicyResponse]
	evpnMac      *rpc[v1.BgpAdvertiseEvpnMacRequest, v1.BgpAdvertiseEvpnMacResponse]
	evpnMacWd    *rpc[v1.BgpWithdrawEvpnMacRequest, v1.BgpWithdrawEvpnMacResponse]
	evpnImet     *rpc[v1.BgpAdvertiseEvpnImetRequest, v1.BgpAdvertiseEvpnImetResponse]
	evpnImetWd   *rpc[v1.BgpWithdrawEvpnImetRequest, v1.BgpWithdrawEvpnImetResponse]
	evpnEs       *rpc[v1.BgpAdvertiseEvpnEsRequest, v1.BgpAdvertiseEvpnEsResponse]
	evpnEsWd     *rpc[v1.BgpWithdrawEvpnEsRequest, v1.BgpWithdrawEvpnEsResponse]
	evpnAd       *rpc[v1.BgpAdvertiseEvpnAdRequest, v1.BgpAdvertiseEvpnAdResponse]
	evpnAdWd     *rpc[v1.BgpWithdrawEvpnAdRequest, v1.BgpWithdrawEvpnAdResponse]
	evpnPrefix   *rpc[v1.BgpAdvertiseEvpnPrefixRequest, v1.BgpAdvertiseEvpnPrefixResponse]
	evpnPrefixWd *rpc[v1.BgpWithdrawEvpnPrefixRequest, v1.BgpWithdrawEvpnPrefixResponse]
	mup          *rpc[v1.BgpAdvertiseMupRequest, v1.BgpAdvertiseMupResponse]
	mupWithdrawn *rpc[v1.BgpWithdrawMupRequest, v1.BgpWithdrawMupResponse]
}

func newBgpRPCs() *bgpRPCs {
	return &bgpRPCs{
		vpn:          &rpc[v1.BgpAdvertiseVpnRequest, v1.BgpAdvertiseVpnResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseVpnProcedure},
		unicast:      &rpc[v1.BgpAdvertiseUnicastRequest, v1.BgpAdvertiseUnicastResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseUnicastProcedure},
		withdraw:     &rpc[v1.BgpWithdrawRequest, v1.BgpWithdrawResponse]{procedure: vinberov1connect.BgpRouteServiceBgpWithdrawProcedure},
		srPolicy:     &rpc[v1.BgpAdvertiseSrPolicyRequest, v1.BgpAdvertiseSrPolicyResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseSrPolicyProcedure},
		srPolicyWd:   &rpc[v1.BgpWithdrawSrPolicyRequest, v1.BgpWithdrawSrPolicyResponse]{procedure: vinberov1connect.BgpRouteServiceBgpWithdrawSrPolicyProcedure},
		evpnMac:      &rpc[v1.BgpAdvertiseEvpnMacRequest, v1.BgpAdvertiseEvpnMacResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseEvpnMacProcedure},
		evpnMacWd:    &rpc[v1.BgpWithdrawEvpnMacRequest, v1.BgpWithdrawEvpnMacResponse]{procedure: vinberov1connect.BgpRouteServiceBgpWithdrawEvpnMacProcedure},
		evpnImet:     &rpc[v1.BgpAdvertiseEvpnImetRequest, v1.BgpAdvertiseEvpnImetResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseEvpnImetProcedure},
		evpnImetWd:   &rpc[v1.BgpWithdrawEvpnImetRequest, v1.BgpWithdrawEvpnImetResponse]{procedure: vinberov1connect.BgpRouteServiceBgpWithdrawEvpnImetProcedure},
		evpnEs:       &rpc[v1.BgpAdvertiseEvpnEsRequest, v1.BgpAdvertiseEvpnEsResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseEvpnEsProcedure},
		evpnEsWd:     &rpc[v1.BgpWithdrawEvpnEsRequest, v1.BgpWithdrawEvpnEsResponse]{procedure: vinberov1connect.BgpRouteServiceBgpWithdrawEvpnEsProcedure},
		evpnAd:       &rpc[v1.BgpAdvertiseEvpnAdRequest, v1.BgpAdvertiseEvpnAdResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseEvpnAdProcedure},
		evpnAdWd:     &rpc[v1.BgpWithdrawEvpnAdRequest, v1.BgpWithdrawEvpnAdResponse]{procedure: vinberov1connect.BgpRouteServiceBgpWithdrawEvpnAdProcedure},
		evpnPrefix:   &rpc[v1.BgpAdvertiseEvpnPrefixRequest, v1.BgpAdvertiseEvpnPrefixResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseEvpnPrefixProcedure},
		evpnPrefixWd: &rpc[v1.BgpWithdrawEvpnPrefixRequest, v1.BgpWithdrawEvpnPrefixResponse]{procedure: vinberov1connect.BgpRouteServiceBgpWithdrawEvpnPrefixProcedure},
		mup:          &rpc[v1.BgpAdvertiseMupRequest, v1.BgpAdvertiseMupResponse]{procedure: vinberov1connect.BgpRouteServiceBgpAdvertiseMupProcedure},
		mupWithdrawn: &rpc[v1.BgpWithdrawMupRequest, v1.BgpWithdrawMupResponse]{procedure: vinberov1connect.BgpRouteServiceBgpWithdrawMupProcedure},
	}
}

func (r *bgpRPCs) all() []fakeRPC {
	return []fakeRPC{r.vpn, r.unicast, r.withdraw, r.srPolicy, r.srPolicyWd, r.evpnMac, r.evpnMacWd,
		r.evpnImet, r.evpnImetWd, r.evpnEs, r.evpnEsWd, r.evpnAd, r.evpnAdWd, r.evpnPrefix, r.evpnPrefixWd, r.mup, r.mupWithdrawn}
}

func TestBgpRequests(t *testing.T) {
	r := newBgpRPCs()
	const esi = "01:aa:bb:cc:00:00:01:00:05:00"
	const maxET = 0xFFFFFFFF // RFC 7432 MAX-ET: the per-ES form of an RT1
	bgp := func(args ...string) []string { return append([]string{"bgp"}, args...) }
	checkRequests(t, r.all(), []requestCase{
		{name: "VPN route, vpnv4 by default", rpc: r.vpn,
			args: bgp("advertise-vpn", "--prefix", "10.1.0.0/24", "--rd", "65000:100", "--rts", "65000:200, 65000:201", "--sid", "fc00:3::3", "--next-hop", "fc00::1"),
			want: &v1.BgpAdvertiseVpnRequest{Routes: []*v1.BgpVpnRoute{{Family: "vpnv4", Prefix: "10.1.0.0/24", Rd: "65000:100", RouteTargets: []string{"65000:200", "65000:201"}, Srv6Sid: "fc00:3::3", NextHop: "fc00::1"}}}},
		{name: "VPN route, vpnv6 with a color", rpc: r.vpn,
			args: bgp("advertise-vpn", "--family", "vpnv6", "--prefix", "2001:db8::/48", "--rd", "65000:100", "--sid", "fc00:3::3", "--next-hop", "fc00::1", "--color", "10"),
			want: &v1.BgpAdvertiseVpnRequest{Routes: []*v1.BgpVpnRoute{{Family: "vpnv6", Prefix: "2001:db8::/48", Rd: "65000:100", Srv6Sid: "fc00:3::3", NextHop: "fc00::1", Color: 10}}}},
		{name: "IPv6 unicast route", rpc: r.unicast,
			args: bgp("advertise-unicast", "--prefix", "fc00:9::/48", "--next-hop", "fc00::1"),
			want: &v1.BgpAdvertiseUnicastRequest{Routes: []*v1.BgpUnicastRoute{{Prefix: "fc00:9::/48", NextHop: "fc00::1"}}}},
		{name: "withdraw", rpc: r.withdraw,
			args: bgp("withdraw", "--family", "vpnv4", "--prefix", "10.1.0.0/24", "--rd", "65000:100"),
			want: &v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{{Family: "vpnv4", Prefix: "10.1.0.0/24", Rd: "65000:100"}}}},
		{name: "SR Policy", rpc: r.srPolicy,
			args: bgp("advertise-sr-policy", "--color", "100", "--endpoint", "fc00:2::1", "--segments", "fd00:2::1,fd00:2::2", "--preference", "200", "--distinguisher", "3", "--next-hop", "fc00::1"),
			want: &v1.BgpAdvertiseSrPolicyRequest{Policies: []*v1.BgpSrPolicy{{Color: 100, Endpoint: "fc00:2::1", Segments: []string{"fd00:2::1", "fd00:2::2"}, Preference: 200, Distinguisher: 3, NextHop: "fc00::1"}}}},
		{name: "withdraw SR Policy", rpc: r.srPolicyWd,
			args: bgp("withdraw-sr-policy", "--color", "100", "--endpoint", "fc00:2::1", "--distinguisher", "3"),
			want: &v1.BgpWithdrawSrPolicyRequest{Keys: []*v1.BgpSrPolicyKey{{Color: 100, Endpoint: "fc00:2::1", Distinguisher: 3}}}},
		{name: "EVPN RT2", rpc: r.evpnMac,
			args: bgp("advertise-evpn-mac", "--rd", "65000:100", "--route-targets", "65000:100", "--mac", "02:00:00:00:00:01", "--ethernet-tag", "10", "--sid", "fc00:3::d2", "--next-hop", "fc00::1", "--esi", esi),
			want: &v1.BgpAdvertiseEvpnMacRequest{Macs: []*v1.BgpEvpnMac{{Rd: "65000:100", RouteTargets: []string{"65000:100"}, Mac: "02:00:00:00:00:01", EthernetTag: 10, Sid: "fc00:3::d2", NextHop: "fc00::1", Esi: esi}}}},
		{name: "EVPN RT2 Dual-TLV IRB", rpc: r.evpnMac,
			args: bgp("advertise-evpn-mac", "--rd", "65000:100", "--route-targets", "65000:100", "--mac", "02:00:00:00:00:01", "--sid", "fc00:3::d2", "--next-hop", "fc00::1", "--ip-addr", "10.10.0.10", "--l3-sid", "fc00:3::d4", "--l3-rt", "65000:200,65000:201", "--router-mac", "02:00:00:00:01:00", "--l3-endpoint-behavior", "20"),
			want: &v1.BgpAdvertiseEvpnMacRequest{Macs: []*v1.BgpEvpnMac{{Rd: "65000:100", RouteTargets: []string{"65000:100"}, Mac: "02:00:00:00:00:01", Sid: "fc00:3::d2", NextHop: "fc00::1", IpAddr: "10.10.0.10", L3Sid: "fc00:3::d4", L3RouteTargets: []string{"65000:200", "65000:201"}, RouterMac: "02:00:00:00:01:00", L3EndpointBehavior: 20}}}},
		{name: "withdraw EVPN RT2", rpc: r.evpnMacWd,
			args: bgp("withdraw-evpn-mac", "--rd", "65000:100", "--ethernet-tag", "10", "--mac", "02:00:00:00:00:01"),
			want: &v1.BgpWithdrawEvpnMacRequest{Keys: []*v1.BgpEvpnMacKey{{Rd: "65000:100", EthernetTag: 10, Mac: "02:00:00:00:00:01"}}}},
		{name: "withdraw EVPN RT2 MAC+IP", rpc: r.evpnMacWd,
			args: bgp("withdraw-evpn-mac", "--rd", "65000:100", "--mac", "02:00:00:00:00:01", "--ip-addr", "10.10.0.10"),
			want: &v1.BgpWithdrawEvpnMacRequest{Keys: []*v1.BgpEvpnMacKey{{Rd: "65000:100", Mac: "02:00:00:00:00:01", IpAddr: "10.10.0.10"}}}},
		{name: "EVPN RT3", rpc: r.evpnImet,
			args: bgp("advertise-evpn-imet", "--rd", "65000:100", "--route-targets", "65000:100,65000:101", "--ethernet-tag", "10", "--sid", "fc00:3::d3", "--next-hop", "fc00::1"),
			want: &v1.BgpAdvertiseEvpnImetRequest{Imets: []*v1.BgpEvpnImet{{Rd: "65000:100", RouteTargets: []string{"65000:100", "65000:101"}, EthernetTag: 10, Sid: "fc00:3::d3", NextHop: "fc00::1"}}}},
		{name: "withdraw EVPN RT3", rpc: r.evpnImetWd,
			args: bgp("withdraw-evpn-imet", "--rd", "65000:100", "--ethernet-tag", "10"),
			want: &v1.BgpWithdrawEvpnImetRequest{Keys: []*v1.BgpEvpnImetKey{{Rd: "65000:100", EthernetTag: 10}}}},
		{name: "EVPN RT4", rpc: r.evpnEs,
			args: bgp("advertise-evpn-es", "--rd", "65000:1", "--esi", esi, "--es-import-rt", "aa:bb:cc:00:00:01", "--next-hop", "fc00::1"),
			want: &v1.BgpAdvertiseEvpnEsRequest{Segments: []*v1.BgpEvpnEs{{Rd: "65000:1", Esi: esi, EsImportRt: "aa:bb:cc:00:00:01", NextHop: "fc00::1"}}}},
		{name: "withdraw EVPN RT4", rpc: r.evpnEsWd,
			args: bgp("withdraw-evpn-es", "--rd", "65000:1", "--esi", esi),
			want: &v1.BgpWithdrawEvpnEsRequest{Keys: []*v1.BgpEvpnEsKey{{Rd: "65000:1", Esi: esi}}}},
		{name: "EVPN RT1 per EVI", rpc: r.evpnAd,
			args: bgp("advertise-evpn-ad", "--rd", "65000:100", "--route-targets", "65000:100", "--esi", esi, "--ethernet-tag", "10", "--sid", "fc00:3::d2", "--next-hop", "fc00::1"),
			want: &v1.BgpAdvertiseEvpnAdRequest{Routes: []*v1.BgpEvpnAd{{Rd: "65000:100", RouteTargets: []string{"65000:100"}, Esi: esi, EthernetTag: 10, Sid: "fc00:3::d2", NextHop: "fc00::1"}}}},
		{name: "EVPN RT1 per ES carries MAX-ET", rpc: r.evpnAd,
			args: bgp("advertise-evpn-ad", "--rd", "65000:1", "--route-targets", "65000:100", "--esi", esi, "--per-es", "--single-active", "--next-hop", "fc00::1"),
			want: &v1.BgpAdvertiseEvpnAdRequest{Routes: []*v1.BgpEvpnAd{{Rd: "65000:1", RouteTargets: []string{"65000:100"}, Esi: esi, EthernetTag: maxET, NextHop: "fc00::1", SingleActive: true}}}},
		{name: "withdraw EVPN RT1 per EVI", rpc: r.evpnAdWd,
			args: bgp("withdraw-evpn-ad", "--rd", "65000:100", "--esi", esi, "--ethernet-tag", "10"),
			want: &v1.BgpWithdrawEvpnAdRequest{Keys: []*v1.BgpEvpnAdKey{{Rd: "65000:100", Esi: esi, EthernetTag: 10}}}},
		{name: "withdraw EVPN RT1 per ES", rpc: r.evpnAdWd,
			args: bgp("withdraw-evpn-ad", "--rd", "65000:1", "--esi", esi, "--per-es"),
			want: &v1.BgpWithdrawEvpnAdRequest{Keys: []*v1.BgpEvpnAdKey{{Rd: "65000:1", Esi: esi, EthernetTag: maxET}}}},
		{name: "EVPN RT5 prefix", rpc: r.evpnPrefix,
			args: bgp("advertise-evpn-prefix", "--rd", "65000:100", "--route-targets", "65000:200", "--ethernet-tag", "5", "--prefix", "10.50.0.0/24", "--sid", "fd00:1:1:40::", "--next-hop", "fc00::1", "--color", "100", "--router-mac", "02:aa:bb:cc:dd:ee"),
			want: &v1.BgpAdvertiseEvpnPrefixRequest{Prefixes: []*v1.BgpEvpnPrefix{{Rd: "65000:100", RouteTargets: []string{"65000:200"}, EthernetTag: 5, Prefix: "10.50.0.0/24", Sid: "fd00:1:1:40::", NextHop: "fc00::1", Color: 100, RouterMac: "02:aa:bb:cc:dd:ee"}}}},
		{name: "withdraw EVPN RT5 prefix", rpc: r.evpnPrefixWd,
			args: bgp("withdraw-evpn-prefix", "--rd", "65000:100", "--ethernet-tag", "5", "--prefix", "10.50.0.0/24"),
			want: &v1.BgpWithdrawEvpnPrefixRequest{Keys: []*v1.BgpEvpnPrefixKey{{Rd: "65000:100", EthernetTag: 5, Prefix: "10.50.0.0/24"}}}},
		{name: "MUP isd", rpc: r.mup,
			args: bgp("advertise-mup", "--route-type", "isd", "--rd", "65000:1", "--route-targets", "65000:10", "--prefix", "10.0.0.0/24", "--sid", "fd00::1", "--next-hop", "fc00::1"),
			want: &v1.BgpAdvertiseMupRequest{Routes: []*v1.BgpMupRoute{{RouteType: "isd", Rd: "65000:1", RouteTargets: []string{"65000:10"}, Prefix: "10.0.0.0/24", TeidLen: 32, Srv6Sid: "fd00::1", NextHop: "fc00::1"}}}},
		{name: "withdraw MUP dsd", rpc: r.mupWithdrawn,
			args: bgp("withdraw-mup", "--route-type", "dsd", "--rd", "65000:1", "--address", "192.0.2.5"),
			want: &v1.BgpWithdrawMupRequest{Routes: []*v1.BgpMupRoute{{RouteType: "dsd", Rd: "65000:1", Address: "192.0.2.5", TeidLen: 32}}}},
	})
	checkRejected(t, r.mup, []rejectCase{
		// Unlike mup create, the explicit advertise needs a next hop.
		{name: "MUP advertise without a next hop", args: bgp("advertise-mup", "--route-type", "isd", "--rd", "65000:1"), wantErr: `"next-hop"`},
	})
	checkRejected(t, r.evpnMac, []rejectCase{
		{name: "Ethernet Tag past 32 bits", args: bgp("advertise-evpn-mac", "--rd", "1:1", "--route-targets", "1:1", "--mac", "02:00:00:00:00:01", "--ethernet-tag", "4294967296", "--sid", "fc00::d2", "--next-hop", "fc00::1"), wantErr: "--ethernet-tag"},
	})
	checkRejected(t, r.srPolicy, []rejectCase{
		{name: "distinguisher past 32 bits", args: bgp("advertise-sr-policy", "--color", "1", "--endpoint", "fc00::2", "--segments", "fd00::1", "--next-hop", "fc00::1", "--distinguisher", "4294967296"), wantErr: "--distinguisher"},
	})
}

// Advertise and withdraw commands count what the server took and fail on a
// per-route error.
func TestBgpResult(t *testing.T) {
	r := newBgpRPCs()
	r.vpn.resp = &v1.BgpAdvertiseVpnResponse{Advertised: []*v1.BgpVpnRoute{{Prefix: "10.1.0.0/24"}}}
	r.withdraw.resp = &v1.BgpWithdrawResponse{Withdrawn: []*v1.BgpRouteKey{{Prefix: "10.1.0.0/24"}}}
	r.evpnEs.resp = &v1.BgpAdvertiseEvpnEsResponse{Errors: []*v1.OperationError{{TriggerPrefix: "65000:1", Reason: "invalid ESI"}}}
	run := vinberoCLI(t, r.all()...)

	out, _, err := run("bgp", "advertise-vpn", "--prefix", "10.1.0.0/24", "--rd", "65000:100", "--sid", "fc00:3::3", "--next-hop", "fc00::1")
	if err != nil || out != "BgpVpnRoute advertised: 1\n" {
		t.Errorf("advertise-vpn: out=%q err=%v", out, err)
	}
	out, _, err = run("bgp", "withdraw", "--family", "vpnv4", "--prefix", "10.1.0.0/24", "--rd", "65000:100")
	if err != nil || out != "BgpRouteKey withdrawn: 1\n" {
		t.Errorf("withdraw: out=%q err=%v", out, err)
	}
	out, errOut, err := run("bgp", "advertise-evpn-es", "--rd", "65000:1", "--esi", "00", "--es-import-rt", "aa:bb:cc:00:00:01", "--next-hop", "fc00::1")
	if err == nil || out != "" || errOut != "Error [65000:1]: invalid ESI\n" {
		t.Errorf("refused advertise: out=%q stderr=%q err=%v", out, errOut, err)
	}
}

func TestPerESWarnsAboutSID(t *testing.T) {
	r := newBgpRPCs()
	run := vinberoCLI(t, r.evpnAd)
	for _, perES := range []bool{true, false} {
		args := []string{"bgp", "advertise-evpn-ad", "--rd", "65000:1", "--route-targets", "65000:100",
			"--esi", "01:aa:bb:cc:00:00:01:00:05:00", "--next-hop", "fc00::1", "--sid", "fc00:3::d2"}
		if perES {
			args = append(args, "--per-es")
		}
		_, stderr, err := run(args...)
		if err != nil || strings.Contains(stderr, "--sid") != perES {
			t.Errorf("per-ES=%t: stderr=%q err=%v", perES, stderr, err)
		}
	}
}
