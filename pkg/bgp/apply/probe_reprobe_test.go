package apply

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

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

func newReprobeApplier(t *testing.T) (*Applier, *recordingProber, *observer.ObservedLogs) {
	t.Helper()
	core, logs := observer.New(zapcore.DebugLevel)
	a := NewApplier(newFakeHeadend(), testLocatorManager(t), vrfbgp.NewManager(), &fakeFib{}, "LOC1", 65000, zap.New(core))
	p := &recordingProber{}
	a.SetProber(p)
	logs.TakeAll()
	return a, p, logs
}

// addReprobeGroup tracks a probed group holding paths. Its group layout is
// the group's fingerprint under the current source locator unless drifted.
func addReprobeGroup(t *testing.T, a *Applier, id uint32, probed, drifted bool, paths ...*vpnPath) *vpnDest {
	t.Helper()
	d := &vpnDest{groupID: id, paths: map[vpnPathKey]*vpnPath{}, probed: probed}
	for i, p := range paths {
		d.paths[vpnPathKey{rd: fmt.Sprintf("65000:%d", i)}] = p
	}
	src, err := a.encapSource()
	if err == nil {
		d.groupLayout = groupFingerprint(d.members(), src)
	}
	if drifted {
		d.groupLayout = append(slices.Clone(d.groupLayout), "drifted")
	}
	a.vpnGroups.dests[vpnDestKey{vrf: id, family: bgp.FamilyVPNv4, prefix: fmt.Sprintf("10.0.%d.0/24", id)}] = d
	return d
}

// TestReprobeSRPolicyOutcomePerGroup pins what one transport change does to
// each kind of group: groups not probed or not steered onto the policy are
// left alone, a group whose members drifted from the data plane or whose
// entries cannot be rebuilt is unregistered and marked unprobed, and the
// rest are registered again with the policy's transport.
func TestReprobeSRPolicyOutcomePerGroup(t *testing.T) {
	a, p, logs := newReprobeApplier(t)
	key := policyKey{color: 100, endpoint: netip.MustParseAddr("fd00::2")}
	other := policyKey{color: 200, endpoint: netip.MustParseAddr("fd00::2")}
	transport := []netip.Addr{netip.MustParseAddr("fd00:ee::1"), netip.MustParseAddr("fd00:ee::2")}
	a.srPolicy.byKey[key] = &policyState{id: 7, installed: transport, probeTransport: transport[:1]}
	a.srPolicy.byKey[other] = &policyState{id: 8}

	steered := func(sid, nh string) *vpnPath { k := key; return &vpnPath{sid: sid, steer: &k, nh: nh} }
	unprobed := addReprobeGroup(t, a, 1, false, false, steered("fd00:9:1::", "fd00::2"))
	elsewhere := addReprobeGroup(t, a, 2, true, false,
		&vpnPath{sid: "fd00:9:2::", nh: "fd00::2"}, &vpnPath{sid: "fd00:9:3::", steer: &other, nh: "fd00::2"})
	drifted := addReprobeGroup(t, a, 3, true, true, steered("fd00:9:4::", "fd00::2"))
	broken := addReprobeGroup(t, a, 4, true, false,
		steered("fd00:9:5::", "fd00::2"), steered("zz-bad-1", "fd00::3"), &vpnPath{sid: "zz-bad-2", nh: "fd00::4"})
	healthy := addReprobeGroup(t, a, 5, true, false,
		steered("fd00:9:6::", "fd00::2"), &vpnPath{sid: "fd00:9:7::", nh: "fd00::5", reduced: true})

	a.reprobeSRPolicy(key)

	calls := slices.Sorted(slices.Values(p.calls))
	if want := []string{"register 5", "unregister 3", "unregister 4"}; !slices.Equal(calls, want) {
		t.Fatalf("prober calls = %v, want %v (in any group order)", calls, want)
	}
	if unprobed.probed || !elsewhere.probed || drifted.probed || broken.probed || !healthy.probed {
		t.Fatalf("probed = %v %v %v %v %v, want false true false false true",
			unprobed.probed, elsewhere.probed, drifted.probed, broken.probed, healthy.probed)
	}
	wantTargets := []prober.Target{
		{PathIndex: 0, Dst: netip.MustParseAddr("fd00::2"), Segments: transport[:1]},
		{PathIndex: 1, Dst: netip.MustParseAddr("fd00::5")},
	}
	if got := p.last[5]; fmt.Sprint(got) != fmt.Sprint(wantTargets) {
		t.Fatalf("targets = %+v, want %+v", got, wantTargets)
	}

	entries := logs.TakeAll()
	if len(entries) != 1 {
		t.Fatalf("logged %d entries, want 1: %+v", len(entries), entries)
	}
	e := entries[0]
	fields := e.ContextMap()
	if e.Level != zapcore.ErrorLevel || e.Message != "rebuild probe targets after SR Policy transport change" ||
		fields["prefix"] != "10.0.4.0/24" || fields["sid"] != "zz-bad-1" || fields["error"] == nil {
		t.Fatalf("log entry = %v %q %v", e.Level, e.Message, fields)
	}
}

// TestReprobeSRPolicyWithoutSourceLocator pins that every probed group
// steered onto the policy is unregistered and marked unprobed when the
// source locator is gone, and that nothing is logged.
func TestReprobeSRPolicyWithoutSourceLocator(t *testing.T) {
	a, p, logs := newReprobeApplier(t)
	key := policyKey{color: 100, endpoint: netip.MustParseAddr("fd00::2")}
	k := key
	steeredGroup := addReprobeGroup(t, a, 1, true, false, &vpnPath{sid: "fd00:9:1::", steer: &k, nh: "fd00::2"})
	bareGroup := addReprobeGroup(t, a, 2, true, false, &vpnPath{sid: "fd00:9:2::", nh: "fd00::2"})
	a.srcLocator = "MISSING"

	a.reprobeSRPolicy(key)

	if want := []string{"unregister 1"}; !slices.Equal(p.calls, want) {
		t.Fatalf("prober calls = %v, want %v", p.calls, want)
	}
	if steeredGroup.probed || !bareGroup.probed {
		t.Fatalf("probed = %v %v, want false true", steeredGroup.probed, bareGroup.probed)
	}
	if n := logs.Len(); n != 0 {
		t.Fatalf("logged %d entries, want none", n)
	}
}
