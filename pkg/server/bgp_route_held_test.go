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

// An operator's withdraw of a route the exporter advertises leaves the route
// advertised, so the RPC reports it as an error of that key, naming the
// producer that holds it, not as withdrawn. A key nobody advertised is still
// withdrawn: a withdraw stays idempotent.
func TestBgpRoute_WithdrawOfAnotherProducersRouteIsAnError(t *testing.T) {
	ctx := context.Background()
	session := gobgp.NewSession(zap.NewNop())
	if err := session.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = session.Stop(ctx) })
	s := NewBgpRouteServer(session.AsProducer(gobgp.ProducerOperator), nil,
		session.AsEVPNProducer(gobgp.ProducerOperator), nil, nil, nil)

	if err := session.AsProducer(gobgp.ProducerExport).Advertise(ctx, bgp.VPNRoute{
		Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:1",
		SRv6SID: "fd00::1", NextHop: "2001:db8::1",
	}); err != nil {
		t.Fatalf("exporter Advertise: %v", err)
	}
	if err := session.AsEVPNProducer(gobgp.ProducerExport).PushEVPNMac(ctx, bgp.EVPNRoute{
		Type: bgp.EVPNRouteTypeMACIP, RD: "65000:1", RTs: []string{"65000:1"},
		MAC: "02:00:00:00:00:10", SRv6SID: "fd00:2::10", NextHop: "2001:db8::2",
	}); err != nil {
		t.Fatalf("exporter PushEVPNMac: %v", err)
	}

	wd, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{
		{Family: "vpnv4", Prefix: "10.0.0.0/24", Rd: "65000:1"},
		{Family: "vpnv4", Prefix: "10.9.0.0/24", Rd: "65000:1"},
	}}))
	if err != nil {
		t.Fatalf("BgpWithdraw: %v", err)
	}
	if len(wd.Msg.Errors) != 1 || wd.Msg.Errors[0].TriggerPrefix != "10.0.0.0/24" ||
		!strings.Contains(wd.Msg.Errors[0].Reason, gobgp.ProducerExport) {
		t.Errorf("errors = %v, want one for 10.0.0.0/24 that names %s", wd.Msg.Errors, gobgp.ProducerExport)
	}
	if len(wd.Msg.Withdrawn) != 1 || wd.Msg.Withdrawn[0].GetPrefix() != "10.9.0.0/24" {
		t.Errorf("withdrawn = %v, want only the key nobody advertised", wd.Msg.Withdrawn)
	}

	mac, err := s.BgpWithdrawEvpnMac(ctx, connect.NewRequest(&v1.BgpWithdrawEvpnMacRequest{Keys: []*v1.BgpEvpnMacKey{
		{Rd: "65000:1", Mac: "02:00:00:00:00:10"},
	}}))
	if err != nil {
		t.Fatalf("BgpWithdrawEvpnMac: %v", err)
	}
	if len(mac.Msg.Errors) != 1 || len(mac.Msg.Withdrawn) != 0 {
		t.Errorf("EVPN MAC withdraw = %v, want one error and nothing withdrawn", mac.Msg)
	}

	// Both routes are still the exporter's to withdraw.
	if err := session.AsProducer(gobgp.ProducerExport).Withdraw(ctx, bgp.RouteKey{Family: bgp.FamilyVPNv4, Prefix: "10.0.0.0/24", RD: "65000:1"}); err != nil {
		t.Errorf("exporter Withdraw: %v", err)
	}
	if err := session.AsEVPNProducer(gobgp.ProducerExport).WithdrawEVPNMac(ctx, bgp.EVPNMACKey{RD: "65000:1", MAC: "02:00:00:00:00:10"}); err != nil {
		t.Errorf("exporter WithdrawEVPNMac: %v", err)
	}
}

// The operator's saved VPN route could not be restored because the exporter
// advertised the same route first, so it is kept as unrestored. Withdrawing
// it removes that record and succeeds, as before, although the route stays
// advertised by the exporter.
func TestBgpRoute_WithdrawOfAnUnrestoredRecordTheExporterHoldsSucceeds(t *testing.T) {
	ctx := context.Background()
	session := gobgp.NewSession(zap.NewNop())
	if err := session.Start(ctx, bgp.GlobalConfig{LocalASN: 65000, RouterID: "10.255.0.1", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = session.Stop(ctx) })
	res, err := netresource.NewResourceManager(filepath.Join(t.TempDir(), "state.json"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	rec := netresource.ManagedBgpVpnRoute{Family: "vpnv4", Prefix: "10.0.0.0/24", RD: "65000:1", SRv6SID: "fd00::1", NextHop: "2001:db8::1"}
	if err := res.SaveRuntimeBgpRoutes(&netresource.ManagedBgpRoutes{VPN: []netresource.ManagedBgpVpnRoute{rec}}); err != nil {
		t.Fatal(err)
	}
	exporter := session.AsProducer(gobgp.ProducerExport)
	if err := exporter.Advertise(ctx, bgp.VPNRoute{Family: bgp.FamilyVPNv4, Prefix: rec.Prefix, RD: rec.RD, SRv6SID: rec.SRv6SID, NextHop: rec.NextHop}); err != nil {
		t.Fatalf("exporter Advertise: %v", err)
	}
	s := NewBgpRouteServer(session.AsProducer(gobgp.ProducerOperator), nil, nil, nil, nil, nil)
	s.SetStore(res)
	if err := s.Restore(ctx, res.RuntimeBgpRoutes()); err == nil {
		t.Fatal("Restore of a route the exporter holds succeeded")
	}

	wd, err := s.BgpWithdraw(ctx, connect.NewRequest(&v1.BgpWithdrawRequest{Keys: []*v1.BgpRouteKey{
		{Family: "vpnv4", Prefix: rec.Prefix, Rd: rec.RD},
	}}))
	if err != nil || len(wd.Msg.Errors) != 0 || len(wd.Msg.Withdrawn) != 1 {
		t.Fatalf("BgpWithdraw: %v %v, want the key withdrawn", err, wd.Msg)
	}
	if saved := res.RuntimeBgpRoutes(); saved != nil && len(saved.VPN) != 0 {
		t.Errorf("saved VPN routes = %v, want none", saved.VPN)
	}
	if err := exporter.Withdraw(ctx, bgp.RouteKey{Family: bgp.FamilyVPNv4, Prefix: rec.Prefix, RD: rec.RD}); err != nil {
		t.Errorf("the exporter's route is no longer the exporter's: %v", err)
	}
}

// A withdraw that removed the operator's own record of a route succeeds
// even when another producer holds the route on the wire: the record was
// what the operator asked to remove. Without a record, it is the error.
func TestWithdrawnRecord(t *testing.T) {
	held := errors.Join(errors.New("withdraw 10.0.0.0/24"), bgp.ErrAdvertisedByAnotherProducer)
	other := errors.New("session down")
	for _, tc := range []struct {
		err     error
		removed bool
		want    error
	}{
		{held, true, nil},
		{held, false, held},
		{other, true, other},
		{nil, false, nil},
	} {
		if got := withdrawnRecord(tc.err, tc.removed); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
			t.Errorf("withdrawnRecord(%v, %v) = %v, want %v", tc.err, tc.removed, got, tc.want)
		}
	}
}
