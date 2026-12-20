package export

import (
	"errors"
	"net"
	"testing"
)

// ApplyBD reports a (re-)enable, after which the caller replays the
// bridge's FDB, and nothing for a binding that changes no advertisement.
func TestApplyBDReportsAnEnable(t *testing.T) {
	e, _, _ := newTestEVPNExporter(t)
	b := evpnTestBinding()
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
		t.Fatalf("first ApplyBD = %v, %v; want an enable", enabled, err)
	}
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || enabled {
		t.Fatalf("ApplyBD of the same binding = %v, %v; want no enable", enabled, err)
	}
	b.RD = "65000:101"
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || !enabled {
		t.Fatalf("ApplyBD of another RD = %v, %v; want a re-enable", enabled, err)
	}
}

// An RT3 whose push failed is pushed by the next ApplyBD of the same
// binding, without a SID re-mint or a withdrawal.
func TestApplyBDPushesAgainAnRT3ThatFailed(t *testing.T) {
	e, adv, sid := newTestEVPNExporter(t)
	b := evpnTestBinding()
	adv.mcastErr = errors.New("session not established")
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	if len(adv.pushedMcast) != 0 {
		t.Fatalf("a failed RT3 push was recorded: %v", adv.pushedMcast)
	}
	adv.mcastErr = nil
	if enabled, err := e.ApplyBD(b, 100, 10); err != nil || enabled {
		t.Fatalf("ApplyBD of the same binding = %v, %v; want no re-enable", enabled, err)
	}
	if len(adv.pushedMcast) != 1 {
		t.Fatalf("RT3 pushes %d after binding again, want 1", len(adv.pushedMcast))
	}
	if len(sid.created) != 2 || len(sid.deleted) != 0 || len(adv.withdrawnMcast) != 0 {
		t.Errorf("the retry re-enabled the BD: created %d deleted %d withdrawn RT3 %d",
			len(sid.created), len(sid.deleted), len(adv.withdrawnMcast))
	}
	// Pushed once: a further bind does not push it again.
	if _, err := e.ApplyBD(b, 100, 10); err != nil {
		t.Fatalf("ApplyBD: %v", err)
	}
	if len(adv.pushedMcast) != 1 {
		t.Errorf("RT3 pushes %d after a further bind, want 1", len(adv.pushedMcast))
	}
}

// The RT2 of a MAC whose push failed is pushed by the next ApplyBD of the
// same binding.
func TestApplyBDPushesAgainAnRT2ThatFailed(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	b := evpnTestBinding()
	if err := e.EnableBD(b, 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	adv.pushErr = errors.New("session not established")
	e.OnLocalMAC(100, mac, true)
	adv.pushErr = nil
	if _, err := e.ApplyBD(b, 100, 10); err != nil {
		t.Fatalf("ApplyBD: %v", err)
	}
	if len(adv.pushed) != 1 || adv.pushed[0].MAC != mac.String() {
		t.Fatalf("RT2 pushed %v after binding again, want the MAC whose push failed", adv.pushed)
	}
	// A MAC that left the bridge before the retry is not pushed.
	other := net.HardwareAddr{0xaa, 0, 0, 0, 0, 2}
	adv.pushErr = errors.New("session not established")
	e.OnLocalMAC(100, other, true)
	e.OnLocalMAC(100, other, false)
	adv.pushErr = nil
	if _, err := e.ApplyBD(b, 100, 10); err != nil {
		t.Fatalf("ApplyBD: %v", err)
	}
	if len(adv.pushed) != 1 {
		t.Errorf("RT2 pushed %v, want nothing for a MAC that left the bridge", adv.pushed)
	}
}
