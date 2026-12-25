package export

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// refusedExport is one kind of exported route under test: the table its
// prefixes come from, a call that makes the advertiser fail its
// advertisements with err (nil accepts them again), and the number of
// routes the advertiser accepted.
type refusedExport struct {
	e        *Exporter
	table    uint32
	prefix   func(i int) netip.Prefix
	fail     func(err error)
	accepted func() int
	// marks are the refusals logged and not yet ended.
	marks func() int
}

func v4Prefix(i int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i), 0}), 24)
}

func refusedExportCases() map[string]func(t *testing.T, logger *zap.Logger) refusedExport {
	return map[string]func(t *testing.T, logger *zap.Logger) refusedExport{
		"vpn": func(t *testing.T, logger *zap.Logger) refusedExport {
			e, adv, _ := newTestExporterLogger(t, logger)
			if _, err := e.EnableVRF(testBinding()); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			return refusedExport{e: e, table: testTable, prefix: v4Prefix, fail: adv.setAdvErr,
				accepted: func() int { return len(adv.advertisedRoutes()) },
				marks:    func() int { return len(e.vrfs["vrf1"].refused) }}
		},
		"evpn-rt5": func(t *testing.T, logger *zap.Logger) refusedExport {
			e, _, _ := newTestExporterLogger(t, logger)
			rt5 := &fakeEVPNPrefixAdv{}
			e.SetEVPNPrefixAdvertiser(rt5)
			b := testBinding()
			b.ExportRTs = nil
			b.Families = map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{{RT: "65000:100", Direction: vrfbgp.DirectionExport}}},
			}
			b.EVPNRT5 = vrfbgp.EVPNRT5Config{Enabled: true, RouterMAC: "02:aa:bb:cc:dd:ee"}
			if _, err := e.EnableVRF(b); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			return refusedExport{e: e, table: testTable, prefix: v4Prefix,
				fail:     func(err error) { rt5.pushErr = err },
				accepted: func() int { return len(rt5.pushed) },
				marks:    func() int { return len(e.vrfs["vrf1"].evpnRT5Refused) }}
		},
		"claimed": func(t *testing.T, logger *zap.Logger) refusedExport {
			e, adv, _ := newTestExporterLogger(t, logger)
			res := &fakeClaimedSIDs{sids: map[claimedKeyT]claimedPath{}}
			e.SetClaimedSIDResolver(res)
			t.Cleanup(e.Stop)
			b := claimedBinding()
			res.set(b.VRFName, netip.MustParseAddr("fd00:9:9:1::"))
			if _, err := e.EnableVRF(b); err != nil {
				t.Fatalf("EnableVRF: %v", err)
			}
			return refusedExport{e: e, table: testTable, prefix: v4Prefix, fail: adv.setAdvErr,
				accepted: func() int { return len(adv.advertisedRoutes()) },
				marks:    func() int { return len(e.vrfs["vrf1"].refused) }}
		},
		"underlay": func(t *testing.T, logger *zap.Logger) refusedExport {
			adv := &fakeAdvertiser{}
			e := New(adv, &fakeSidOps{}, locator.NewManager(), vrfbgp.NewManager(),
				fakeResolver{ifindex: 10, table: testTable}, "2001:db8:ff::1",
				UnderlayConfig{Redistribute: []string{"connected"}}, logger)
			e.underlay = newUnderlayState()
			return refusedExport{e: e, table: unix.RT_TABLE_MAIN,
				prefix: func(i int) netip.Prefix {
					return netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 0, byte(i)}), 64)
				},
				fail: adv.setAdvErr,
				accepted: func() int {
					adv.mu.Lock()
					defer adv.mu.Unlock()
					return len(adv.unicast)
				},
				marks: func() int { return len(e.underlay.refused) }}
		},
	}
}

func countLevel(logs *observer.ObservedLogs, level zapcore.Level) int {
	return logs.FilterLevelExact(level).Len()
}

// An advertisement refused because another producer holds the route is
// retried at every round, but logged once per prefix until it goes through
// or the prefix leaves the table; any other failure is logged at every
// attempt, and a refusal after it is logged again.
func TestRefusedAdvertisementIsLoggedOnce(t *testing.T) {
	for name, setup := range refusedExportCases() {
		t.Run(name, func(t *testing.T) {
			arms := captureClaimedRetryTimer(t)
			core, logs := observer.New(zapcore.DebugLevel)
			x := setup(t, zap.New(core))
			refused := fmt.Errorf("advertise: %w: vinbero:operator holds it", bgp.ErrAdvertisedByAnotherProducer)
			x.fail(refused)
			const prefixes, rounds = 5, 10
			for i := range prefixes {
				x.e.OnRoute(x.table, x.prefix(i), true)
			}
			for range rounds {
				arms.fire(t)
			}
			if got := countLevel(logs, zapcore.ErrorLevel); got != 0 {
				t.Errorf("%d error lines for refused advertisements, want none", got)
			}
			if got := countLevel(logs, zapcore.WarnLevel); got != prefixes {
				t.Errorf("%d warnings for %d prefixes refused for %d rounds, want one each", got, prefixes, rounds)
			}
			if got := countLevel(logs, zapcore.DebugLevel); got != prefixes*rounds {
				t.Errorf("%d debug lines, want one per prefix and round (%d)", got, prefixes*rounds)
			}

			// A prefix that leaves and comes back is refused anew.
			x.e.OnRoute(x.table, x.prefix(0), false)
			x.e.OnRoute(x.table, x.prefix(0), true)
			if got := countLevel(logs, zapcore.WarnLevel); got != prefixes+1 {
				t.Errorf("%d warnings after a refused prefix came back, want %d", got, prefixes+1)
			}

			// Another error is logged at every attempt, and ends the mark.
			x.fail(errors.New("session down"))
			arms.fire(t)
			arms.fire(t)
			if got := countLevel(logs, zapcore.ErrorLevel); got != 2*prefixes {
				t.Errorf("%d error lines for 2 failed rounds of %d prefixes, want %d", got, prefixes, 2*prefixes)
			}
			x.fail(refused)
			arms.fire(t)
			if got := countLevel(logs, zapcore.WarnLevel); got != 2*prefixes+1 {
				t.Errorf("%d warnings after the refusal came back, want %d", got, 2*prefixes+1)
			}

			// Once the other producer withdraws, the retry advertises them,
			// and that ends the marks: a later refusal is logged again.
			x.fail(nil)
			arms.fire(t)
			if got := x.accepted(); got != prefixes {
				t.Fatalf("%d routes advertised once accepted, want %d", got, prefixes)
			}
			if got := x.marks(); got != 0 {
				t.Errorf("%d refusals still marked after every route was advertised, want none", got)
			}
		})
	}
}
