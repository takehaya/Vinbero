package export

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// batchEVPNAdv is a fakeEVPNAdv that also withdraws RT2s in one call.
type batchEVPNAdv struct {
	fakeEVPNAdv
	batches [][]bgp.EVPNMACKey
}

func (f *batchEVPNAdv) WithdrawEVPNMacs(_ context.Context, keys []bgp.EVPNMACKey) []error {
	f.batches = append(f.batches, keys)
	return make([]error, len(keys))
}

// batchEVPNPrefixAdv is a fakeEVPNPrefixAdv that also withdraws RT5s in one
// call, failing those of failPrefix.
type batchEVPNPrefixAdv struct {
	fakeEVPNPrefixAdv
	batches    [][]bgp.EVPNIPPrefixKey
	failPrefix string
}

func (f *batchEVPNPrefixAdv) WithdrawEVPNIPPrefixes(_ context.Context, keys []bgp.EVPNIPPrefixKey) []error {
	f.batches = append(f.batches, keys)
	errs := make([]error, len(keys))
	for i, key := range keys {
		if key.Prefix == f.failPrefix {
			errs[i] = errors.New("withdraw failed")
		}
	}
	return errs
}

// Disabling a bridge domain withdraws all its RT2s in one call when the
// advertiser can, not one call per MAC.
func TestDisableBDWithdrawsRT2sInOneCall(t *testing.T) {
	e, _, _ := newTestEVPNExporter(t)
	adv := &batchEVPNAdv{}
	e.evpn = adv
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	for i := byte(1); i <= 3; i++ {
		e.OnLocalMAC(100, net.HardwareAddr{0xaa, 0, 0, 0, 0, i}, true)
	}

	e.DisableBD(100)

	if len(adv.batches) != 1 || len(adv.batches[0]) != 3 {
		t.Fatalf("RT2 batches %v, want one of the 3 MACs", adv.batches)
	}
	if len(adv.withdrawn) != 0 {
		t.Errorf("%d RT2s withdrawn one by one, want none", len(adv.withdrawn))
	}
	if len(adv.withdrawnMcast) != 1 {
		t.Errorf("want the RT3 withdrawn on disable, got %d", len(adv.withdrawnMcast))
	}
}

// Disabling a VRF withdraws its RT5s in one call when the advertiser can; a
// route whose withdrawal failed is retried, as with single withdrawals.
func TestDisableVRFWithdrawsRT5sInOneCall(t *testing.T) {
	locs := locator.NewManager()
	addClassicLocator(t, locs, "LOC1", "fd00:1:1::/48")
	rt5Adv := &batchEVPNPrefixAdv{failPrefix: "2001:db8:1::/48"}
	res := &multiVRFResolver{vrfs: map[string]resolvedVRF{"vrf-rt5": {ifindex: 10, table: 100}}}
	exp := New(&fakeAdvertiser{}, &fakeSidOps{}, locs, vrfbgp.NewManager(), res, "2001:db8::1", UnderlayConfig{}, zap.NewNop())
	exp.SetEVPNPrefixAdvertiser(rt5Adv)
	b := vrfbgp.Binding{
		VRFName: "vrf-rt5", VRFID: 1, VRFSaved: true, RD: "65000:10", DefaultLocator: "LOC1",
		Redistribute: []string{"connected"},
		Families: map[bgp.Family]vrfbgp.FamilyPolicy{
			bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}},
		},
		EVPNRT5: vrfbgp.EVPNRT5Config{Enabled: true, RouterMAC: "02:aa:bb:cc:dd:ee"},
	}
	if _, err := exp.EnableVRF(b); err != nil {
		t.Fatalf("EnableVRF: %v", err)
	}
	exp.OnRoute(100, netip.MustParsePrefix("10.1.0.0/24"), true)
	exp.OnRoute(100, netip.MustParsePrefix("2001:db8:1::/48"), true)
	if len(rt5Adv.pushed) != 2 {
		t.Fatalf("RT5 pushed = %d, want 2", len(rt5Adv.pushed))
	}

	exp.DisableVRF("vrf-rt5")

	if len(rt5Adv.batches) != 1 || len(rt5Adv.batches[0]) != 2 {
		t.Fatalf("RT5 batches %v, want one of the 2 prefixes", rt5Adv.batches)
	}
	if len(rt5Adv.withdrawn) != 0 {
		t.Errorf("%d RT5s withdrawn one by one, want none", len(rt5Adv.withdrawn))
	}
	exp.mu.Lock()
	defer exp.mu.Unlock()
	if len(exp.pendingEVPNRT5Withdraw) != 1 {
		t.Fatalf("pending RT5 withdrawals %v, want the failed one", exp.pendingEVPNRT5Withdraw)
	}
	for key := range exp.pendingEVPNRT5Withdraw {
		if key.Prefix != "2001:db8:1::/48" {
			t.Errorf("pending RT5 withdrawal of %s, want 2001:db8:1::/48", key.Prefix)
		}
	}
}
