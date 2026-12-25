package export

import (
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/locator"
)

// The RT3 and RT2 of a bridge domain carry the SID Structure of the default
// locator, so a receiver derives this PE's outer source from the locator's
// real length instead of assuming /48. The argument length is the
// behavior's, and End.DT2U and End.DT2M use none.
func TestEnableBDAdvertisesSIDStructure(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	e.OnLocalMAC(100, net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01}, true)
	want := bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16}
	if len(adv.pushedMcast) != 1 || adv.pushedMcast[0].SIDStructure != want {
		t.Errorf("RT3 = %+v, want SID Structure %+v", adv.pushedMcast, want)
	}
	if len(adv.pushed) != 1 || adv.pushed[0].SIDStructure != want {
		t.Errorf("RT2 = %+v, want SID Structure %+v", adv.pushed, want)
	}
}

// A receiver takes this PE's outer source from the SIDs' locator, while the
// data plane sends from bgp.global.source_locator. When those give different
// addresses, enabling the bridge domain says so.
func TestEnableBDWarnsWhenTheSourceLocatorDiffers(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	e, _, _ := newTestEVPNExporter(t)
	e.logger = zap.New(core)
	if err := e.locators.Add(&locator.Locator{
		Name: "SRC", Prefix: netip.MustParsePrefix("fd00:9:9::/48"),
		BlockLen: 32, NodeLen: 16, FunctionLen: 16, ArgumentLen: 64,
		Behavior: locator.BehaviorClassic, FunctionAutoStart: 0x10, FunctionAutoEnd: 0xfffe,
	}); err != nil {
		t.Fatalf("add locator: %v", err)
	}

	e.SetSourceLocator("LOC1")
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if n := logs.Len(); n != 0 {
		t.Fatalf("same locator: %d warnings, want none: %v", n, logs.All())
	}

	e.SetSourceLocator("SRC")
	b := evpnTestBinding()
	b.RD = "65000:101" // force a re-enable
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if n := logs.FilterField(zap.String("source_locator", "SRC")).Len(); n != 1 {
		t.Errorf("different locator: %d warnings, want 1: %v", n, logs.All())
	}
}

// Two bridge domains with one RD replace each other's RT3, whose key is the RD
// and Ethernet Tag 0, so enabling the second says so and names the first, also
// for another spelling of the RD. Both stay enabled. A bridge domain with an
// RD of its own, or one enabled after the other has gone, draws no warning.
func TestEnableBDWarnsWhenAnotherBridgeDomainHasItsRD(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	e, _, _ := newTestEVPNExporter(t)
	e.logger = zap.New(core)
	shared := func() []observer.LoggedEntry {
		var out []observer.LoggedEntry
		for _, l := range logs.TakeAll() {
			if strings.Contains(l.Message, "share an RD") {
				out = append(out, l)
			}
		}
		return out
	}

	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD 100: %v", err)
	}
	other := evpnTestBinding()
	other.VRFName = "evi200"
	other.VRFID = 4
	other.RD = "65000:0100"
	if err := e.EnableBD(other, 200, 20); err != nil {
		t.Fatalf("EnableBD 200 with the same RD: %v", err)
	}
	got := shared()
	if len(got) != 1 {
		t.Fatalf("shared-RD warnings = %d, want 1", len(got))
	}
	f := got[0].ContextMap()
	if f["bd_id"] != uint16(200) || f["other_bd_id"] != uint16(100) || f["other_vrf"] != "evi100" {
		t.Errorf("warning fields = %v, want bd 200 naming bd 100 of evi100", f)
	}
	if len(e.SIDsForBD(100)) == 0 || len(e.SIDsForBD(200)) == 0 {
		t.Errorf("a bridge domain was disabled: bd 100 %v, bd 200 %v", e.SIDsForBD(100), e.SIDsForBD(200))
	}

	other.RD = "65000:200"
	if err := e.EnableBD(other, 200, 20); err != nil {
		t.Fatalf("EnableBD 200 with an RD of its own: %v", err)
	}
	if got := shared(); len(got) != 0 {
		t.Errorf("an RD of its own warned: %v", got)
	}
	// The RD bd 200 left names only bd 100 now.
	third := evpnTestBinding()
	third.VRFName = "evi300"
	third.VRFID = 5
	if err := e.EnableBD(third, 300, 30); err != nil {
		t.Fatalf("EnableBD 300: %v", err)
	}
	if got := shared(); len(got) != 1 || got[0].ContextMap()["other_bd_id"] != uint16(100) {
		t.Errorf("shared-RD warnings after bd 200 left the RD = %v, want one naming bd 100", got)
	}
	e.DisableBD(300)
	e.DisableBD(100)
	other.RD = "65000:100"
	if err := e.EnableBD(other, 200, 20); err != nil {
		t.Fatalf("EnableBD 200 with the RD of a disabled bridge domain: %v", err)
	}
	if got := shared(); len(got) != 0 {
		t.Errorf("the RD of a disabled bridge domain warned: %v", got)
	}

	// A detach forgets the bridge domains it leaves running.
	e.Detach()
	if err := e.EnableBD(third, 300, 30); err != nil {
		t.Fatalf("EnableBD 300 after a detach: %v", err)
	}
	if got := shared(); len(got) != 0 {
		t.Errorf("the RD of a detached bridge domain warned: %v", got)
	}
}

// The withdrawal of one of two RT3s with one RD takes the other's too, as they
// have one key, so the other bridge domain's RT3 is advertised again: when
// one moves to an RD of its own, as the warning advises, and when one is
// disabled.
func TestWithdrawingAnRT3AdvertisesTheOneOfItsRDAgain(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD 100: %v", err)
	}
	first := adv.pushedMcast[len(adv.pushedMcast)-1]
	other := evpnTestBinding()
	other.VRFName = "evi200"
	other.VRFID = 4
	if err := e.EnableBD(other, 200, 20); err != nil {
		t.Fatalf("EnableBD 200: %v", err)
	}
	pushedSince := func(n int) []bgp.EVPNRoute { return adv.pushedMcast[n:] }
	readvertised := func(rts []bgp.EVPNRoute) bool {
		return slices.ContainsFunc(rts, func(r bgp.EVPNRoute) bool {
			return r.RD == first.RD && r.SRv6SID == first.SRv6SID
		})
	}

	n := len(adv.pushedMcast)
	other.RD = "65000:200"
	if err := e.EnableBD(other, 200, 20); err != nil {
		t.Fatalf("EnableBD 200 with an RD of its own: %v", err)
	}
	if !readvertised(pushedSince(n)) {
		t.Errorf("RT3s pushed after the RD change = %+v, want bd 100's %s again", pushedSince(n), first.SRv6SID)
	}

	other.RD = first.RD
	if err := e.EnableBD(other, 200, 20); err != nil {
		t.Fatalf("EnableBD 200 back on the shared RD: %v", err)
	}
	n = len(adv.pushedMcast)
	e.DisableBD(200)
	if got := pushedSince(n); len(got) != 1 || !readvertised(got) {
		t.Errorf("RT3s pushed after disabling bd 200 = %+v, want bd 100's %s only", got, first.SRv6SID)
	}
}
