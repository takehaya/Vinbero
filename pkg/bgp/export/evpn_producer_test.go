package export

import (
	"errors"
	"fmt"
	"net"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// An RT2 push refused because another producer (an operator's RPC)
// advertises the same route is pushed again at every pass that re-announces
// the MAC, so the refusal is logged once, and the push goes through once the
// other route is gone.
func TestEVPNExporterLogsARefusedRT2PushOnce(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	core, logs := observer.New(zapcore.DebugLevel)
	e.logger = zap.New(core)
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	adv.pushErr = fmt.Errorf("advertise evpn-rt2:0:%s: %w", mac, bgp.ErrAdvertisedByAnotherProducer)
	for range 3 {
		e.OnLocalMAC(100, mac, true)
	}
	if n := logs.FilterLevelExact(zapcore.ErrorLevel).Len(); n != 0 {
		t.Errorf("%d errors logged for a push another producer refused, want none", n)
	}
	if n := logs.FilterLevelExact(zapcore.WarnLevel).FilterField(zap.String("mac", mac.String())).Len(); n != 1 {
		t.Errorf("%d warnings logged for three refused pushes, want 1", n)
	}

	adv.pushErr = nil
	e.OnLocalMAC(100, mac, true)
	if len(adv.pushed) != 1 || adv.pushed[0].MAC != mac.String() {
		t.Fatalf("pushed = %+v, want the RT2 once the other producer's route is gone", adv.pushed)
	}

	// Any other failure is still an error each time.
	adv.pushErr = errors.New("session down")
	other := net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}
	e.OnLocalMAC(100, other, true)
	e.OnLocalMAC(100, other, true)
	if n := logs.FilterLevelExact(zapcore.ErrorLevel).Len(); n != 2 {
		t.Errorf("%d errors logged for two failed pushes, want 2", n)
	}
}
