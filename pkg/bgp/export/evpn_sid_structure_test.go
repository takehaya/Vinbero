package export

import (
	"net"
	"net/netip"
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
