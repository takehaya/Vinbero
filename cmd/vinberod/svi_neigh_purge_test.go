package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/vrf"
)

// sviNeighOps holds permanent extern_learn neighbours per ifindex; those of
// a bridge in delErr cannot be removed.
type sviNeighOps struct {
	entries map[int]map[netip.Addr]net.HardwareAddr
	delErr  map[int]error
}

func (f *sviNeighOps) add(idx int, ip netip.Addr, mac net.HardwareAddr) {
	if f.entries[idx] == nil {
		f.entries[idx] = make(map[netip.Addr]net.HardwareAddr)
	}
	f.entries[idx][ip] = mac
}

func (f *sviNeighOps) DelPermanentNeigh(idx int, ip netip.Addr) error {
	if err := f.delErr[idx]; err != nil {
		return err
	}
	delete(f.entries[idx], ip)
	return nil
}

func (f *sviNeighOps) ListAllPermanentLearnedNeigh() (map[int]map[netip.Addr]net.HardwareAddr, error) {
	out := make(map[int]map[netip.Addr]net.HardwareAddr)
	for idx, entries := range f.entries {
		out[idx] = make(map[netip.Addr]net.HardwareAddr)
		for ip, mac := range entries {
			out[idx][ip] = mac
		}
	}
	return out, nil
}

// A start removes the SVI neighbours an earlier run wrote on every VRF
// bridge: with BGP disabled, without graceful restart, and from a bridge
// that has no IRB any more. Only a start with graceful restart keeps them on
// a bridge with an IRB, for the applier to inventory and sweep. A neighbour
// that cannot be removed does not stop the others.
func TestPurgeEarlierSVINeighbors(t *testing.T) {
	const irbBr, plainBr, failBr = 10, 11, 12
	vrfs := []vrf.VRF{
		{Name: "irb", Bridge: &vrf.Bridge{Name: "br-irb", Ifindex: irbBr}, IRB: &vrf.IRB{L3VRF: "l3"}},
		{Name: "plain", Bridge: &vrf.Bridge{Name: "br-plain", Ifindex: plainBr}},
		{Name: "fail", Bridge: &vrf.Bridge{Name: "br-fail", Ifindex: failBr}},
		{Name: "l3only", Device: &vrf.Device{TableID: 100}},
	}
	ip := netip.MustParseAddr("10.0.0.1")
	mac := net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	for _, tc := range []struct {
		name            string
		bgp, gracefulRS bool
		left            []int
	}{
		{"bgp disabled", false, false, nil},
		{"bgp disabled, graceful restart set", false, true, nil},
		{"no graceful restart", true, false, nil},
		{"graceful restart", true, true, []int{irbBr}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ops := &sviNeighOps{entries: map[int]map[netip.Addr]net.HardwareAddr{}, delErr: map[int]error{failBr: errors.New("operation not permitted")}}
			for _, idx := range []int{irbBr, plainBr, failBr} {
				ops.add(idx, ip, mac)
			}
			purgeEarlierSVINeighbors(ops, vrfs, tc.bgp, tc.gracefulRS, zap.NewNop())
			want := map[int]bool{failBr: true}
			for _, idx := range tc.left {
				want[idx] = true
			}
			for _, idx := range []int{irbBr, plainBr, failBr} {
				if got := len(ops.entries[idx]) == 1; got != want[idx] {
					t.Errorf("bridge %d keeps its neighbour: %v, want %v", idx, got, want[idx])
				}
			}
		})
	}
}

// The start removes them after the VRFs and their bridges are restored and
// before the BGP control plane, whose applier writes this run's, is made.
func TestStartRemovesEarlierSVINeighborsBeforeBGP(t *testing.T) {
	body, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	_, bringUp, ok := strings.Cut(string(body), "\nfunc bringUpDaemonDataPlane(")
	if !ok {
		t.Fatal("bringUpDaemonDataPlane not found in main.go")
	}
	bringUp, _, _ = strings.Cut(bringUp, "\n}\n")
	restore := strings.Index(bringUp, "restoreVRFs(")
	purge := strings.Index(bringUp, "purgeEarlierSVINeighbors(apply.NewNetlinkSVINeighPurgeOps(), vrfBgpMgr.VRF().List(), bgpEnabled, cfg.Setting.GracefulRestart.Enabled, lg)")
	if restore < 0 || purge < restore {
		t.Errorf("bringUpDaemonDataPlane does not call purgeEarlierSVINeighbors after restoreVRFs (at %d, %d)", restore, purge)
	}
	_, run, _ := strings.Cut(string(body), "\nfunc run(")
	bringUpAt := strings.Index(run, "bringUpDaemonDataPlane(")
	bgpAt := strings.Index(run, "initBGPControlPlane(")
	if bringUpAt < 0 || bgpAt < bringUpAt {
		t.Errorf("run does not bring the data plane up before initBGPControlPlane (at %d, %d)", bringUpAt, bgpAt)
	}
}
