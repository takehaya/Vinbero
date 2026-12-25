package apply

import (
	"errors"
	"fmt"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// listCountingHeadend counts the walks of bd_peer_map and can fail them.
type listCountingHeadend struct {
	*fakeHeadend
	peerWalks int
	listErr   error
}

func (c *listCountingHeadend) ListBdPeers() (map[bpf.BdPeerKey]*bpf.HeadendEntry, error) {
	c.peerWalks++
	if c.listErr != nil {
		return nil, c.listErr
	}
	return c.fakeHeadend.ListBdPeers()
}

// starvedESLab is evpnApplier over a headend that counts bd_peer_map walks,
// with a logger the test reads.
func starvedESLab(t *testing.T) (*Applier, *listCountingHeadend, *observer.ObservedLogs) {
	t.Helper()
	a, fh := evpnApplier(t)
	dp := &listCountingHeadend{fakeHeadend: fh}
	a.fdbBd = dp
	core, logs := observer.New(zapcore.WarnLevel)
	a.logger = zap.New(core)
	return a, dp, logs
}

func starvedESI(i int) [10]byte { return [10]byte{0, 1, 2, 3, 4, 5, 6, 7, byte(i >> 8), byte(i)} }

// starvedSegment is the four A-D routes of an all-active segment over two PEs
// in bd 100.
func starvedSegment(i int) []bgp.RouteEvent {
	esi := starvedESI(i)
	return []bgp.RouteEvent{
		perESAD("fd00::2", esi, false), perESAD("fd00::3", esi, false),
		perEVIAD(fmt.Sprintf("65000:%d:2", i), "fd00::2", "fd00:2:2:ad::", esi),
		perEVIAD(fmt.Sprintf("65000:%d:3", i), "fd00::3", "fd00:3:3:ad::", esi),
	}
}

func applyAll(a *Applier, evs []bgp.RouteEvent) {
	for _, ev := range evs {
		a.Apply(ev)
	}
}

// A segment whose index could not be looked for, because bd_peer_map could
// not be read, is a failure the tracked pass retries, not a segment done.
func TestESIndexListFailureRetried(t *testing.T) {
	a, dp, _ := starvedESLab(t)
	dp.listErr = errors.New("injected")
	applyAll(a, starvedSegment(1))
	dk := esDestKey{bdID: 100, esi: starvedESI(1)}
	if _, aliased := a.evpn.esDests[dk]; aliased {
		t.Fatal("aliased without a listing")
	}
	if _, pending := a.evpn.esPending[dk]; !pending {
		t.Fatal("the segment is not pending after the listing failed")
	}
	dp.listErr = nil
	if err := a.ReconcileTracked(); err != nil {
		t.Fatalf("ReconcileTracked: %v", err)
	}
	if d := a.evpn.esDests[dk]; d == nil || !d.active {
		t.Fatal("the segment is not aliased after the tracked pass")
	}
}
