package export

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

func TestEVPNExporter_ApplyBD_USIDFormats(t *testing.T) {
	cases := []struct {
		name          string
		loc           locator.Locator
		wantStructure bgp.SIDStructure
		wantRemoteSrc string
	}{
		{
			name: "F3216",
			loc: locator.Locator{
				Name: "LOC_F3216", Prefix: netip.MustParsePrefix("fd00:aaaa:b001::/48"),
				BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
			wantStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16},
			wantRemoteSrc: "fd00:aaaa:b001::",
		},
		{
			name: "F4816",
			loc: locator.Locator{
				Name: "LOC_F4816", Prefix: netip.MustParsePrefix("fd00:aaaa:bbbb:c001::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
			wantStructure: bgp.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16},
			wantRemoteSrc: "fd00:aaaa:bbbb:c001::",
		},
		{
			name: "F3232",
			loc: locator.Locator{
				Name: "LOC_F3232", Prefix: netip.MustParsePrefix("fd00:aaaa:b001:c001::/64"),
				BlockLen: 32, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10000, FunctionAutoEnd: 0x1ffff,
			},
			wantStructure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 32, FunctionLen: 32},
			wantRemoteSrc: "fd00:aaaa:b001:c001::",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			locs := locator.NewManager()
			locCopy := tc.loc
			if err := locs.Add(&locCopy); err != nil {
				t.Fatalf("add locator: %v", err)
			}
			adv := &fakeEVPNAdv{}
			sidOps := &fakeSidOps{}
			exp := NewEVPNExporter(adv, sidOps, locs, "2001:db8:ff::1", zap.NewNop())

			b := evpnTestBinding()
			b.DefaultLocator = tc.loc.Name
			enabled, err := exp.ApplyBD(b, 100, 10)
			if err != nil || !enabled {
				t.Fatalf("ApplyBD: enabled=%v err=%v", enabled, err)
			}
			if len(sidOps.created) != 2 {
				t.Fatalf("created %d SIDs, want 2", len(sidOps.created))
			}
			dt2uPrefix, ok := sidForAction(sidOps.created, endpointActionDT2U)
			if !ok {
				t.Fatal("End.DT2U SID not installed")
			}
			dt2mPrefix, ok := sidForAction(sidOps.created, endpointActionDT2M)
			if !ok {
				t.Fatal("End.DT2M SID not installed")
			}
			for _, pfxStr := range []string{dt2uPrefix, dt2mPrefix} {
				pfx := netip.MustParsePrefix(pfxStr)
				if pfx.Bits() != 128 {
					t.Errorf("installed SID %s is not /128", pfxStr)
				}
				if !tc.loc.Prefix.Contains(pfx.Addr()) {
					t.Errorf("SID %s outside locator prefix %s", pfxStr, tc.loc.Prefix)
				}
			}

			if len(adv.pushedMcast) != 1 {
				t.Fatalf("pushed %d RT3, want 1", len(adv.pushedMcast))
			}
			r3 := adv.pushedMcast[0]
			if r3.SIDStructure != tc.wantStructure {
				t.Errorf("RT3 SIDStructure = %+v, want %+v", r3.SIDStructure, tc.wantStructure)
			}
			if cls := r3.SIDStructure.Classification(r3.EndpointBehavior); cls != bgp.SIDClassNextCSID {
				t.Errorf("RT3 classification = %v, want %v", cls, bgp.SIDClassNextCSID)
			}
			if r3.RemoteSrc != tc.wantRemoteSrc {
				t.Errorf("RT3 RemoteSrc = %q, want %q", r3.RemoteSrc, tc.wantRemoteSrc)
			}
			if r3.SRv6SID+"/128" != dt2mPrefix {
				t.Errorf("RT3 SID = %q, want %q", r3.SRv6SID, dt2mPrefix)
			}

			mac := net.HardwareAddr{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01}
			exp.OnLocalMAC(100, mac, true)
			if len(adv.pushed) != 1 {
				t.Fatalf("pushed %d RT2, want 1", len(adv.pushed))
			}
			r2 := adv.pushed[0]
			if r2.SIDStructure != tc.wantStructure {
				t.Errorf("RT2 SIDStructure = %+v, want %+v", r2.SIDStructure, tc.wantStructure)
			}
			if cls := r2.SIDStructure.Classification(r2.EndpointBehavior); cls != bgp.SIDClassNextCSID {
				t.Errorf("RT2 classification = %v, want %v", cls, bgp.SIDClassNextCSID)
			}
			if r2.RemoteSrc != tc.wantRemoteSrc {
				t.Errorf("RT2 RemoteSrc = %q, want %q", r2.RemoteSrc, tc.wantRemoteSrc)
			}
			if r2.SRv6SID+"/128" != dt2uPrefix {
				t.Errorf("RT2 SID = %q, want %q", r2.SRv6SID, dt2uPrefix)
			}

			// Re-applying identical binding must be a no-op (no SID churn or RT3 flap).
			if reEnabled, err := exp.ApplyBD(b, 100, 10); err != nil || reEnabled {
				t.Fatalf("re-ApplyBD: enabled=%v err=%v, want false, nil", reEnabled, err)
			}
			if len(sidOps.created) != 2 || len(adv.pushedMcast) != 1 {
				t.Errorf("idempotent ApplyBD flapped: created=%d rt3=%d", len(sidOps.created), len(adv.pushedMcast))
			}

			exp.DisableBD(100)
			if len(sidOps.deleted) != 2 || len(adv.withdrawnMcast) != 1 || len(adv.withdrawn) != 1 {
				t.Errorf("DisableBD cleanup mismatch: deleted=%d rt3wd=%d rt2wd=%d",
					len(sidOps.deleted), len(adv.withdrawnMcast), len(adv.withdrawn))
			}
		})
	}
}

func BenchmarkEVPNApplyBD256(b *testing.B) {
	formats := []struct {
		name string
		loc  locator.Locator
	}{
		{
			name: "F3216",
			loc: locator.Locator{
				Name: "LOCU", Prefix: netip.MustParsePrefix("fd00:aaaa:b001::/48"),
				BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
		},
		{
			name: "F4816",
			loc: locator.Locator{
				Name: "LOCU", Prefix: netip.MustParsePrefix("fd00:aaaa:bbbb:c001::/64"),
				BlockLen: 48, NodeLen: 16, FunctionLen: 16, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
			},
		},
		{
			name: "F3232",
			loc: locator.Locator{
				Name: "LOCU", Prefix: netip.MustParsePrefix("fd00:aaaa:b001:c001::/64"),
				BlockLen: 32, NodeLen: 32, FunctionLen: 32, ArgumentLen: 0,
				Behavior: locator.BehaviorUSID, FunctionAutoStart: 0x10000, FunctionAutoEnd: 0x1ffff,
			},
		},
	}

	bindings := make([]vrfbgp.Binding, 256)
	for i := range bindings {
		bd := uint16(i + 1)
		bindings[i] = vrfbgp.Binding{
			VRFName:        fmt.Sprintf("evi-%d", bd),
			VRFID:          uint32(bd),
			VRFSaved:       true,
			RD:             fmt.Sprintf("65000:%d", bd),
			DefaultLocator: "LOCU",
			Families: map[bgp.Family]vrfbgp.FamilyPolicy{
				bgp.FamilyEVPN: {RouteTargets: []vrfbgp.RouteTarget{
					{RT: fmt.Sprintf("65000:%d", bd), Direction: vrfbgp.DirectionExport},
				}},
			},
		}
	}

	for _, f := range formats {
		b.Run(f.name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				b.StopTimer()
				locs := locator.NewManager()
				locCopy := f.loc
				if err := locs.Add(&locCopy); err != nil {
					b.Fatalf("add locator: %v", err)
				}
				exp := NewEVPNExporter(&fakeEVPNAdv{}, &fakeSidOps{}, locs, "2001:db8:ff::1", zap.NewNop())
				b.StartTimer()
				for i := range bindings {
					bd := uint16(i + 1)
					if _, err := exp.ApplyBD(bindings[i], bd, uint32(100+i)); err != nil {
						b.Fatalf("ApplyBD(%d): %v", bd, err)
					}
				}
			}
		})
	}
}
