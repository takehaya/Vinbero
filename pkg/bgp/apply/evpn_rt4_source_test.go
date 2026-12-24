package apply

import (
	"context"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/export"
	"github.com/takehaya/vinbero/pkg/locator"
)

// rt4Recorder is the EVPN advertiser of one PE's exporter: it keeps the RT4s
// the PE pushes so the test can deliver them to the other PE.
type rt4Recorder struct{ pushed []bgp.EVPNRoute }

func (r *rt4Recorder) PushEVPNMac(context.Context, bgp.EVPNRoute) error      { return nil }
func (r *rt4Recorder) WithdrawEVPNMac(context.Context, bgp.EVPNMACKey) error { return nil }
func (r *rt4Recorder) PushEVPNInclusiveMulticast(context.Context, bgp.EVPNRoute) error {
	return nil
}
func (r *rt4Recorder) WithdrawEVPNInclusiveMulticast(context.Context, bgp.EVPNMcastKey) error {
	return nil
}
func (r *rt4Recorder) PushEVPNEthernetSegment(_ context.Context, rt bgp.EVPNRoute) error {
	r.pushed = append(r.pushed, rt)
	return nil
}
func (r *rt4Recorder) WithdrawEVPNEthernetSegment(context.Context, bgp.EVPNESKey) error {
	return nil
}

// Two PEs attach the same Ethernet Segment. Each has a bgp.global.next_hop
// other than the segment's local_pe_src_addr, and each receives the other's
// auto-advertised RT4. Both must elect the same DF, and that DF must be one of
// them: had the RT4 carried the global next hop, PE1 would elect over
// {fd00:100::, 2001:db8:ff::2} and PE2 over {fd00:200::, 2001:db8:ff::1}, and
// neither would forward BUM to the segment.
func TestEVPNAutoRT4AgreesWithLocalDFElection(t *testing.T) {
	type pe struct {
		globalNH, localPE string
		adv               *rt4Recorder
		exp               *export.EVPNExporter
		a                 *Applier
		fh                *fakeHeadend
	}
	pes := []*pe{
		{globalNH: "2001:db8:ff::1", localPE: "fd00:100::"},
		{globalNH: "2001:db8:ff::2", localPE: "fd00:200::"},
	}
	for _, p := range pes {
		p.adv = &rt4Recorder{}
		p.exp = export.NewEVPNExporter(p.adv, nil, locator.NewManager(), p.globalNH, zap.NewNop())
		p.a, p.fh = evpnApplier(t)
		seedLocalEsi(p.fh, testESI, p.localPE)
		if err := p.exp.EnableES(testESI, "65000:1", netip.MustParseAddr(p.localPE).As16()); err != nil {
			t.Fatalf("EnableES on %s: %v", p.localPE, err)
		}
		if len(p.adv.pushed) != 1 {
			t.Fatalf("%s pushed %d RT4s, want 1", p.localPE, len(p.adv.pushed))
		}
	}
	// Each PE receives the other's RT4 (the RDs differ per PE on the wire;
	// the receiver keys membership by path, so one RD is enough here).
	for i, p := range pes {
		other := pes[1-i]
		rt := other.adv.pushed[0]
		p.a.Apply(bgp.RouteEvent{Family: bgp.FamilyEVPN, EVPN: &rt})
	}

	df0, df1 := dfAddr(pes[0].fh, testESI), dfAddr(pes[1].fh, testESI)
	if df0 != df1 {
		t.Fatalf("the PEs disagree on the DF: %s elects %s, %s elects %s", pes[0].localPE, df0, pes[1].localPE, df1)
	}
	if df0 != pes[0].localPE && df0 != pes[1].localPE {
		t.Fatalf("DF %s is neither PE's local_pe_src_addr: no PE forwards BUM to the segment", df0)
	}
	if df0 != "fd00:100::" {
		t.Errorf("DF = %s, want the lower local_pe_src_addr fd00:100::", df0)
	}
}
