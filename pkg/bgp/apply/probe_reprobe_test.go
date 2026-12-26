package apply

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/prober"
	"github.com/takehaya/vinbero/pkg/vrfbgp"
)

// recordingProber records every Register and Unregister call in order.
type recordingProber struct {
	calls []string
	last  map[uint32][]prober.Target
}

func (p *recordingProber) Register(groupID uint32, targets []prober.Target) {
	p.calls = append(p.calls, fmt.Sprintf("register %d", groupID))
	if p.last == nil {
		p.last = map[uint32][]prober.Target{}
	}
	p.last[groupID] = targets
}

func (p *recordingProber) Unregister(groupID uint32) {
	p.calls = append(p.calls, fmt.Sprintf("unregister %d", groupID))
}

func TestPolicyChangeUpdatesSharedProbesWithoutRegisteringGroups(t *testing.T) {
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.NewNop())
	p := &recordingProber{}
	a.SetProber(p)
	ep := netip.MustParseAddr("fd00::2")
	for i := range 10 {
		a.Apply(coloredVPNEvent(fmt.Sprintf("10.0.%d.0/24", i), "65000:1", "fd00:1:1:a::", ep.String(), 100))
	}
	if len(p.last) != 10 {
		t.Fatalf("registered %d groups", len(p.last))
	}
	p.calls = nil
	meta := []bgp.SRPolicySegmentMeta{
		{EndpointBehavior: 0x2b, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}},
		{EndpointBehavior: 0x2b, Structure: bgp.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16}},
	}
	for _, last := range []string{"2", "3"} {
		policy := LocalSRPolicyWithMeta(100, ep, segs("fc00:0:1::", "fc00:0:"+last+"::"), meta, 100)
		a.ApplyLocalSRPolicy(policy, false)
		for _, ts := range p.last {
			if len(ts) != 1 || ts[0].Dst != ep || !slices.Equal(ts[0].Transport(), segs("fc00:0:1:"+last+"::")) {
				t.Fatalf("probe targets %v, want one packed container to PE", ts)
			}
		}
		a.ApplyLocalSRPolicy(policy, true)
		for _, ts := range p.last {
			if len(ts[0].Transport()) != 0 {
				t.Fatal("probe still steered after withdrawal")
			}
		}
	}
	if len(p.calls) != 0 {
		t.Fatalf("policy update touched groups: %v", p.calls)
	}
}
