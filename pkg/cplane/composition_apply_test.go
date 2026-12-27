package cplane

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func TestCompositionWriteRetriesLeaveALaterAdvertisementAlone(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t)
	f := p.services.maps.(*serviceFake)
	f.failOn = "10.0.0.1/32"
	c := desiredComposition(2)
	c.MupUplinks, c.EvpnForwards = nil, nil
	if err := putComposition(p, c); err == nil {
		t.Fatal("missing write failure")
	}
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); err != nil {
		t.Fatal(err)
	}
	a, w := adv.counts()
	for range 3 {
		p.RetryPending()
	}
	if after, withdrawn := adv.counts(); after != a || withdrawn != w || p.advertise.LiveCount(p.owner) != 1 {
		t.Fatalf("later advertisement changed: %d adds, %d withdrawals", after-a, withdrawn-w)
	}
	f.failOn = ""
	p.RetryPending()
	if _, applied, _ := p.OutputState(); applied != 2 {
		t.Fatalf("forwarding stopped at revision %d", applied)
	}
}

func TestCompositionRejectsDuplicateBeforeWithdrawal(t *testing.T) {
	p, adv, _, _ := compositionVPNFixture(t, "10.7.0.0/24")
	c := desiredComposition(2)
	c.MupUplinks, c.EvpnForwards = nil, nil
	c.ForwardingHeadends = append(c.ForwardingHeadends, c.ForwardingHeadends[0])
	a, w := adv.counts()
	if err := putComposition(p, c); err == nil || acceptedWaiting(err) {
		t.Fatalf("duplicate accepted: %v", err)
	}
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if after, withdrawn := adv.counts(); after != a || withdrawn != w {
		t.Fatal("refusal changed the previous revision")
	}
}

func TestCompositionCountsServicesAgainstGroupsAndHeadends(t *testing.T) {
	p, _ := compositionOps(t)
	p.quotas.MaxHeadendEntries = 4
	if err := putComposition(p, desiredComposition(1)); err != nil {
		t.Fatal(err)
	}
	if putGroupsKept(t, p, grp("another", [2]byte{2, 1})) == "" {
		t.Fatal("group spent the quota already used by services")
	}
	// A plugin with a context policy cannot open HEADEND transactions.
	// Check the family set path against the same service inventory.
	kind := v1.PluginApplyKind_PLUGIN_APPLY_KIND_HEADEND_V4
	entries, err := p.decodeChunkHeadends(kind, []*v1.PluginHeadendEntry{headendIn("", "10.0.0.2/32", "fd00:a::1"), headendIn("", "10.0.0.3/32", "fd00:a::1")})
	if err != nil {
		t.Fatal(err)
	}
	p.applyMu.Lock()
	err = p.applyHeadendTxnLocked(&applyTxn{kind: kind, entries: entries})
	p.applyMu.Unlock()
	var quota *QuotaError
	if !errors.As(err, &quota) {
		t.Fatalf("expected a headend quota refusal, got %v", err)
	}
}

func TestCompositionWithdrawalHoldsAllForwarding(t *testing.T) {
	p, adv, m, _ := compositionVPNFixture(t, "10.7.0.0/24", "10.8.0.0/24")
	f := p.services.maps.(*serviceFake)
	routes := m.BgpAdvertisements
	m.DesiredRevision = 2
	m.BgpAdvertisements = routes[:1]
	m.ForwardingHeadends = desiredComposition(2).ForwardingHeadends
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	adv.failWithdraw = "10.7.0.0/24"
	m.DesiredRevision = 3
	m.BgpAdvertisements = routes[1:]
	m.ForwardingHeadends[0].Entry.TriggerPrefix = "10.0.0.2/32"
	if err := putComposition(p, m); !acceptedWaiting(err) {
		t.Fatalf("withdrawal: %v", err)
	}
	if len(f.v4) != 1 || f.v4["10.0.0.2/32"] != nil || p.advertise.LiveCount(p.owner) != 1 {
		t.Fatalf("while waiting: %d headends, %d advertisements", len(f.v4), p.advertise.LiveCount(p.owner))
	}
	adv.failWithdraw = ""
	p.RetryPending()
	if len(f.v4) != 1 || p.advertise.LiveCount(p.owner) != 1 {
		t.Fatal("failed to finish pruning")
	}
}

func TestCompositionKeepsTheOldMACWhileWithdrawalFails(t *testing.T) {
	p, adv, m, _ := compositionVPNFixture(t, "10.7.0.0/24", "10.8.0.0/24")
	p.quotas.MaxHeadendEntries = 3
	f := p.services.maps.(*serviceFake)
	routes := m.BgpAdvertisements
	m.DesiredRevision = 2
	m.BgpAdvertisements = routes[:1]
	m.EvpnForwards = desiredComposition(2).EvpnForwards
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	adv.failWithdraw = "10.7.0.0/24"
	m.DesiredRevision = 3
	m.BgpAdvertisements = routes[1:]
	m.EvpnForwards[0].Mac = "02:00:00:00:00:02"
	if err := putComposition(p, m); !acceptedWaiting(err) {
		t.Fatalf("withdrawal: %v", err)
	}
	if len(f.fdb) != 1 || len(f.peers) != 1 {
		t.Fatalf("got %d MACs and %d peers, want the original MAC and peer", len(f.fdb), len(f.peers))
	}
	if err := putGroups(p, grp("another", [2]byte{2, 1})); err != nil || f.v4["10.0.0.2/32"] == nil {
		t.Fatal("group could not use the free quota", err, p.groupFailure)
	}
	adv.failWithdraw = ""
	p.RetryPending()
	if len(f.fdb) != 1 || len(f.v4) != 1 {
		t.Fatal("lost the group during MAC replacement")
	}
}

func TestCompositionRetryResolvesTheCurrentMUPInstance(t *testing.T) {
	p, f := compositionOps(t)
	id := uint32(7)
	p.resolveMUPInstance = func(string) (uint32, error) { return id, nil }
	f.failOn = "10.0.0.1/32"
	if err := putComposition(p, desiredComposition(1)); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	id = 8
	f.failOn = ""
	p.RetryPending()
	if _, ok := f.uplinks[serviceKey(8, "192.0.2.1", 256, 32)]; !ok {
		t.Fatal("retry used a stale instance")
	}
}

func TestCompositionChecksTheNextHopBeforeAcceptance(t *testing.T) {
	for _, hop := range []string{"ff02::1", "2001:db8::2"} {
		t.Run(hop, func(t *testing.T) {
			p, adv, m, _ := compositionVPNFixture(t, "10.7.0.0/24")
			f := p.services.maps.(*serviceFake)
			m.DesiredRevision++
			for i, attr := range m.BgpAdvertisements[0].Path.Attributes {
				m.BgpAdvertisements[0].Path.Attributes[i] = bytes.ReplaceAll(attr, netip.MustParseAddr("2001:db8::1").AsSlice(), netip.MustParseAddr(hop).AsSlice())
			}
			if hop == "2001:db8::2" {
				f.failOn = "10.0.0.1/32"
				m.ForwardingHeadends = desiredComposition(2).ForwardingHeadends
			}
			a, w := adv.counts()
			err := putComposition(p, m)
			if err == nil || acceptedWaiting(err) != (hop == "2001:db8::2") {
				t.Fatalf("unexpected acceptance: %v", err)
			}
			if adds, withdrawals := adv.counts(); a != adds || w != withdrawals || p.advertise.LiveCount(p.owner) != 1 {
				t.Fatal("working route changed before forwarding")
			}
		})
	}
}

func TestCompositionRetryClearsForwardingFailureWhileARouteWaits(t *testing.T) {
	p, _, m, _ := compositionVPNFixture(t, "10.7.0.0/24")
	bindings := p.guard.bindings.(*fakeBindingSource)
	blue, _ := bindings.Get(testVRF)
	bindings.remove(testVRF)
	f := p.services.maps.(*serviceFake)
	f.failOn = "10.0.0.1/32"
	m.DesiredRevision++
	m.ForwardingHeadends = desiredComposition(2).ForwardingHeadends
	if err := putComposition(p, m); !acceptedWaiting(err) {
		t.Fatal(err)
	}
	f.failOn = ""
	p.RetryPending()
	bindings.set(testVRF, blue)
	if _, err := p.ReconcileAdvertised(t.Context()); err != nil {
		t.Fatal(err)
	}
	if desired, applied, failure := p.OutputState(); desired != applied || failure != "" || p.PendingDeclarations() != 0 {
		t.Fatalf("after recovery: desired %d, applied %d, failure %q", desired, applied, failure)
	}
}

func TestCompositionPruneWaitsAcrossAPartialSIDWithdrawal(t *testing.T) {
	p, adv, m, _ := compositionVPNFixture(t, "10.7.0.0/24")
	f := p.services.maps.(*serviceFake)
	m.DesiredRevision = 2
	m.ForwardingHeadends = desiredComposition(2).ForwardingHeadends
	if err := putComposition(p, m); err != nil {
		t.Fatal(err)
	}
	adv.failWithdraw = "10.7.0.0/24"
	if err := putComposition(p, &v1.PluginApplyChunk{DesiredRevision: 3}); !acceptedWaiting(err) {
		t.Fatalf("composition: %v", err)
	}
	if err := declareAdvertise(t, p, strictRoute("10.9.0.0/24")); !acceptedWaiting(err) {
		t.Fatalf("advertise: %v", err)
	}
	if err := commitLocalSIDs(t, p); err == nil {
		t.Fatal("expected a partial SID withdrawal")
	}
	if p.advertise.LiveCount(p.owner) != 1 {
		t.Fatal("expected one stale route after a partial withdrawal")
	}
	p.RetryPending()
	if len(f.v4) != 1 {
		t.Fatal("forwarding pruned before the old route was withdrawn")
	}
	adv.failWithdraw = ""
	p.RetryPending()
	if len(f.v4) != 0 {
		t.Fatal("forwarding not pruned after withdrawal")
	}
}

func TestCompositionExemptsOnlyEVPNKeptForRestart(t *testing.T) {
	f := earlierEVPNComposition(t)
	p := restartedEVPNOps(t, f, true)
	p.quotas.MaxHeadendEntries = 1
	if failure := putGroupsKept(t, p, grp("first", [2]byte{2, 1})); failure != "" {
		t.Fatalf("restored entries spent the new declaration quota: %s", failure)
	}
	if failure := putGroupsKept(t, p, grp("extra", [2]byte{3, 1})); failure == "" {
		t.Fatal("new entries exceeded quota during restart")
	}
}

func TestCompositionRetriesOnlyTheRefusedRoute(t *testing.T) {
	for _, reason := range []string{"lease", "producer"} {
		t.Run(reason, func(t *testing.T) {
			const blocked = "10.7.0.0/24"
			p, adv, m, _ := compositionVPNFixture(t, blocked, "10.8.0.0/24", "10.9.0.0/24")
			key := vpnRoute(blocked, "").key()
			if err := putComposition(p, &v1.PluginApplyChunk{DesiredRevision: 2}); err != nil {
				t.Fatal(err)
			}
			if reason == "lease" {
				if err := p.advertise.leases.Acquire(LeaseAdvertise, key, ownerB); err != nil {
					t.Fatal(err)
				}
			} else {
				adv.failOn = blocked
			}
			a, w := adv.counts()
			m.DesiredRevision = 3
			if err := putComposition(p, m); !acceptedWaiting(err) {
				t.Fatalf("commit: %v", err)
			}
			for range 3 {
				p.RetryPending()
				if adds, drops := adv.counts(); adds-a != 2 || drops != w || p.advertise.LiveCount(p.owner) != 2 {
					t.Fatalf("adds %d, withdrawals %d", adds-a, drops-w)
				}
			}
			adv.failOn = ""
			p.advertise.leases.ReleaseOwner(ownerB)
			p.RetryPending()
			if adds, drops := adv.counts(); adds-a != 3 || drops != w || p.PendingDeclarations() != 0 {
				t.Fatalf("after release: adds %d, withdrawals %d, pending %d", adds-a, drops-w, p.PendingDeclarations())
			}
		})
	}
}

func TestForwardingRetryKeepsTheOldRouteUntilWithdrawalSucceeds(t *testing.T) {
	p, adv, m, _ := compositionVPNFixture(t, "10.7.0.0/24", "10.8.0.0/24")
	m.DesiredRevision++
	m.BgpAdvertisements = m.BgpAdvertisements[:1]
	m.ForwardingHeadends = desiredComposition(2).ForwardingHeadends
	adv.failWithdraw = "10.8.0.0/24"
	if err := putComposition(p, m); !acceptedWaiting(err) {
		t.Fatal(err)
	}

	for range 3 {
		p.RetryPending()
		if p.advertise.LiveCount(p.owner) != 2 {
			t.Fatal("lost a route after a failed withdrawal")
		}
	}
	adv.failWithdraw = ""
	p.RetryPending()
	if p.advertise.LiveCount(p.owner) != 1 || p.PendingDeclarations() != 0 {
		t.Fatal("did not finish the withdrawal")
	}
}

func TestCompositionServiceAdditionKeepsTheOldPath(t *testing.T) {
	for _, add := range []string{"uplink", "peer", "MAC"} {
		t.Run(add, func(t *testing.T) {
			w := newModelWorld(t, true)
			w.p.guard.scope.HeadendPrefixes = append(w.p.guard.scope.HeadendPrefixes, netip.MustParsePrefix("192.0.2.0/24"))
			for rev, sid := range []string{"s1", "s2", "s1"} {
				c := desiredComposition(uint64(rev + 1))
				c.ForwardingHeadends = nil
				switch add {
				case "uplink":
					if rev != 1 {
						c.MupUplinks = nil
					}
				case "peer":
					if rev != 1 {
						c.EvpnForwards = nil
					}
				case "MAC":
					if rev == 1 {
						extra := desiredComposition(1).EvpnForwards[0]
						extra.Mac = "02:00:00:00:00:02"
						c.EvpnForwards = append(c.EvpnForwards, extra)
					}
				}
				c.BgpAdvertisements = append(c.BgpAdvertisements, w.rawRoute(mRoute{mP1, mVRFA, sid}), w.rawRoute(mRoute{mP2, mVRFA, "s1"}))
				if err := putComposition(w.p, c); err != nil {
					t.Fatal(err)
				}
				var withdrawn []string
				for _, call := range w.log.take() {
					if call.op == "withdraw" {
						withdrawn = append(withdrawn, call.key)
					}
				}
				if rev < 2 && len(withdrawn) != 0 {
					t.Fatalf("addition withdrew %v", withdrawn)
				}
				if rev == 2 && (len(withdrawn) != 1 || withdrawn[0] != wireKey(mRDA, mP1)) {
					t.Fatalf("removal withdrew %v, want only the changed path", withdrawn)
				}
			}
		})
	}
}

func TestCompositionFailedRefreshWithdrawsOnlyOmissions(t *testing.T) {
	w := newModelWorld(t, true)
	w.p.guard.scope.HeadendPrefixes = append(w.p.guard.scope.HeadendPrefixes, netip.MustParsePrefix("192.0.2.0/24"))
	if err := w.commit(compositionDecl([]string{mP1}, mRoute{mP1, mVRFA, "s1"}, mRoute{mP2, mVRFA, "s1"})); err != nil {
		t.Fatal(err)
	}
	w.wire.failWd[mP1], w.wire.failWd[mP2] = true, true
	c := desiredComposition(2)
	c.EvpnForwards = nil
	c.BgpAdvertisements = append(c.BgpAdvertisements, w.rawRoute(mRoute{mP1, mVRFA, "s2"}))
	if err := putComposition(w.p, c); !acceptedWaiting(err) {
		t.Fatalf("expected blocked withdrawals: %v", err)
	}
	w.heal()
	w.log.take()
	resolve := w.p.resolveMUPInstance
	missing := errors.New("missing MUP instance")
	w.p.resolveMUPInstance = func(string) (uint32, error) { return 0, missing }
	if _, err := w.p.ReconcileAdvertised(t.Context()); !errors.Is(err, missing) {
		t.Fatalf("expected refresh failure, got %v", err)
	}
	if got := w.wireOf(); len(got) != 1 || got[wireKey(mRDA, mP1)] != w.addr["s1"].String() || w.fwd.v4[mP1] == nil {
		t.Fatalf("expected only the omitted route withdrawn: %v, calls %+v", got, w.log.take())
	}
	w.p.resolveMUPInstance = resolve
	w.p.RetryPending()
	if got := w.wireOf()[wireKey(mRDA, mP1)]; got != w.addr["s2"].String() || w.fwd.v4[mP1] != nil {
		t.Fatalf("replacement did not finish: %+v", w.log.take())
	}
}
