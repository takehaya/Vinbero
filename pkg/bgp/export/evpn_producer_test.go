package export

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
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

// fdbEntrySidOps is fakeSidOps with the entries of fdb_map.
type fdbEntrySidOps struct {
	*fakeSidOps
	entries map[string]*bpf.FdbEntry
}

func (f *fdbEntrySidOps) LocalFdbSeen(_ uint16, mac net.HardwareAddr, _ uint64) bool {
	e, ok := f.entries[mac.String()]
	return ok && e.IsRemote == 0
}

func (f *fdbEntrySidOps) GetFdb(_ uint16, mac net.HardwareAddr) (*bpf.FdbEntry, error) {
	if e, ok := f.entries[mac.String()]; ok {
		return e, nil
	}
	return nil, errors.New("not found")
}

// The MAC+IP RT2 of an IRB host whose MAC fdb_map holds as remote (the host
// moved to another PE) is withdrawn by the pass that withdraws gone MACs,
// though the neighbour is still there, and advertised again once the MAC is
// local again. A MAC with no entry at all (aged, or flushed) keeps it.
func TestEVPNExporterWithdrawsMACIPOfAHostOnAnotherPE(t *testing.T) {
	e, adv, sid := newTestEVPNExporter(t)
	fdb := &fdbEntrySidOps{fakeSidOps: sid, entries: map[string]*bpf.FdbEntry{}}
	e.sidOps = fdb
	e.SetBDIRB(100, &BDIRBExportConfig{Asymmetric: true})
	if err := e.EnableBD(evpnTestBinding(), 100, 10); err != nil {
		t.Fatalf("EnableBD: %v", err)
	}
	mac := net.HardwareAddr{0xaa, 0, 0, 0, 0, 1}
	ip := netip.MustParseAddr("10.10.0.10")
	fdb.entries[mac.String()] = &bpf.FdbEntry{Oif: 7}
	e.OnLocalMAC(100, mac, true)
	e.OnLocalNeigh(100, mac, ip, true)
	if len(adv.pushed) != 2 {
		t.Fatalf("pushed = %+v, want the MAC-only and the MAC+IP RT2", adv.pushed)
	}
	host := bgp.EVPNMACKey{RD: evpnTestBinding().RD, MAC: mac.String(), IPAddr: ip.String()}

	// Aged out of fdb_map: the MAC-only RT2 goes, the MAC+IP RT2 stays with
	// its neighbour.
	delete(fdb.entries, mac.String())
	e.WithdrawGoneMACs()
	if len(adv.withdrawn) != 1 || adv.withdrawn[0].IPAddr != "" {
		t.Fatalf("withdrawn = %+v, want only the MAC-only RT2", adv.withdrawn)
	}

	// Learned again, and then the host moves: a remote entry.
	fdb.entries[mac.String()] = &bpf.FdbEntry{Oif: 7}
	e.OnLocalMAC(100, mac, true)
	fdb.entries[mac.String()] = &bpf.FdbEntry{IsRemote: 1}
	e.WithdrawGoneMACs()
	macOnly := bgp.EVPNMACKey{RD: host.RD, MAC: host.MAC}
	if len(adv.withdrawn) != 3 || !slices.Contains(adv.withdrawn[1:], host) || !slices.Contains(adv.withdrawn[1:], macOnly) {
		t.Fatalf("withdrawn = %+v, want the MAC-only and the MAC+IP RT2 of the moved host", adv.withdrawn)
	}
	// While the MAC stays remote, neither the neighbour nor the pass brings
	// the MAC+IP RT2 back.
	before := len(adv.pushed)
	e.OnLocalNeigh(100, mac, ip, true)
	e.WithdrawGoneMACs()
	if len(adv.pushed) != before {
		t.Fatalf("pushed %+v while the MAC is remote", adv.pushed[before:])
	}

	// The host is back.
	fdb.entries[mac.String()] = &bpf.FdbEntry{Oif: 7}
	e.OnLocalMAC(100, mac, true)
	pushedHost := false
	for _, r := range adv.pushed[before:] {
		pushedHost = pushedHost || r.IPAddr == ip.String()
	}
	if !pushedHost {
		t.Fatalf("pushed %+v after the MAC is local again, want its MAC+IP RT2", adv.pushed[before:])
	}
}
