package demux

import (
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// countingLister records the families a snapshot asks the loc-rib for.
type countingLister struct {
	*fakeSource
	mu       sync.Mutex
	families []bgp.Family
}

func (l *countingLister) ListRoutes(fam bgp.Family, h bgp.RouteHandler) error {
	l.mu.Lock()
	l.families = append(l.families, fam)
	l.mu.Unlock()
	return l.fakeSource.ListRoutes(fam, h)
}

func (l *countingLister) asked() []bgp.Family {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]bgp.Family(nil), l.families...)
}

// SnapshotTo applies the same local-origin rule as live delivery, covers
// every family the lister knows when none are named, and reports a listing
// failure rather than returning a partial snapshot.
func TestSnapshotTo(t *testing.T) {
	sentinel := errors.New("loc-rib unavailable")
	peer := peerEvent(bgp.FamilyEVPN, "2001:db8::1")
	cases := []struct {
		name    string
		setup   func(t *testing.T) (d *Demux, lister *countingLister, families []bgp.Family)
		handler bool
		want    []bgp.Family
		wantErr error
	}{
		{
			name: "nil receiver",
			setup: func(t *testing.T) (*Demux, *countingLister, []bgp.Family) {
				return nil, nil, []bgp.Family{bgp.FamilyEVPN}
			},
			handler: true,
		},
		{
			name: "nil handler does not read the loc-rib",
			setup: func(t *testing.T) (*Demux, *countingLister, []bgp.Family) {
				src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyEVPN: {peer}}}
				lister := &countingLister{fakeSource: src}
				return New(src, lister, nil), lister, []bgp.Family{bgp.FamilyEVPN}
			},
		},
		{
			name: "no lister",
			setup: func(t *testing.T) (*Demux, *countingLister, []bgp.Family) {
				return New(&fakeSource{}, nil, nil), nil, []bgp.Family{bgp.FamilyEVPN}
			},
			handler: true,
		},
		{
			name: "defaults to every known family and drops local origin",
			setup: func(t *testing.T) (*Demux, *countingLister, []bgp.Family) {
				src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{
					bgp.FamilyEVPN: {peer, localEvent(bgp.FamilyEVPN)},
				}}
				lister := &countingLister{fakeSource: src}
				return New(src, lister, nil), lister, nil
			},
			handler: true,
			want:    []bgp.Family{bgp.FamilyEVPN},
		},
		{
			name: "declared family only",
			setup: func(t *testing.T) (*Demux, *countingLister, []bgp.Family) {
				src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{
					bgp.FamilyVPNv4: {vpnEvent("65000:1", "10.0.0.0/24", 0x0013)},
					bgp.FamilyEVPN:  {peer},
				}}
				lister := &countingLister{fakeSource: src}
				return New(src, lister, nil), lister, []bgp.Family{bgp.FamilyEVPN}
			},
			handler: true,
			want:    []bgp.Family{bgp.FamilyEVPN},
		},
		{
			name: "lister failure is returned",
			setup: func(t *testing.T) (*Demux, *countingLister, []bgp.Family) {
				src := &fakeSource{listErr: sentinel}
				lister := &countingLister{fakeSource: src}
				return New(src, lister, nil), lister, []bgp.Family{bgp.FamilyEVPN}
			},
			handler: true,
			wantErr: sentinel,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, lister, families := tc.setup(t)
			var got collector
			h := got.handle
			if !tc.handler {
				h = nil
			}
			err := d.SnapshotTo(families, h)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("SnapshotTo error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("SnapshotTo: %v", err)
			}
			if !tc.handler && lister != nil {
				if asked := lister.asked(); len(asked) != 0 {
					t.Fatalf("a nil handler still read the loc-rib for %v", asked)
				}
			}
			got.mu.Lock()
			delivered := make([]bgp.Family, 0, len(got.got))
			for _, ev := range got.got {
				delivered = append(delivered, ev.Family)
			}
			got.mu.Unlock()
			if !slices.Equal(delivered, tc.want) {
				t.Fatalf("snapshot delivered %v, want %v", delivered, tc.want)
			}
		})
	}
}

// A consumer that declared no family is replayed for every family the
// process knows, including the operator-registered opaque ones.
func TestSnapshotToCoversRegisteredOpaqueFamilies(t *testing.T) {
	spec := bgp.OpaqueFamilySpec{Name: bgp.Family("opaque-coverage"), AFI: 1, SAFI: 99, FixedLen: 8, KeyBytes: 8}
	if err := bgp.RegisterOpaqueFamily(spec); err != nil {
		t.Fatalf("register opaque family: %v", err)
	}
	t.Cleanup(func() { bgp.UnregisterOpaqueFamily(spec.Name) })

	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{
		spec.Name: {peerEvent(spec.Name, "192.0.2.1")},
	}}
	lister := &countingLister{fakeSource: src}
	d := New(src, lister, nil)
	var got collector
	if err := d.SnapshotTo(nil, got.handle); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if !slices.Contains(lister.asked(), spec.Name) {
		t.Fatalf("snapshot did not ask for opaque family %q: %v", spec.Name, lister.asked())
	}
	if got.len() != 1 {
		t.Fatalf("snapshot delivered %d opaque routes, want 1", got.len())
	}
}

// ReplayBuiltinScoped runs the delivery inside the scope an applier supplies
// so it can tell replay failures from live ones, and returns the scope's
// error unchanged.
func TestReplayBuiltinRunsInsideScope(t *testing.T) {
	route := vpnEvent("65000:1", "10.0.0.0/24", 0x0013)
	sentinel := errors.New("replay delivery failed")
	for _, tc := range []struct {
		name     string
		scopeErr error
	}{
		{"delivers inside scope", nil},
		{"returns the scope's error", sentinel},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {route}}}
			d := claimedDemux(t, src)
			var got collector
			if _, err := d.RegisterBuiltin("applier", []bgp.Family{bgp.FamilyVPNv4}, got.handle); err != nil {
				t.Fatal(err)
			}
			called := false
			scope := func(deliver func() error) error {
				called = true
				if err := deliver(); err != nil {
					t.Fatalf("deliver: %v", err)
				}
				return tc.scopeErr
			}
			err := d.ReplayBuiltinScoped("applier", []bgp.Family{bgp.FamilyVPNv4}, scope)
			if !called {
				t.Fatal("the scope was never invoked")
			}
			if tc.scopeErr != nil {
				if !errors.Is(err, tc.scopeErr) {
					t.Fatalf("ReplayBuiltinScoped error = %v, want %v", err, tc.scopeErr)
				}
			} else if err != nil {
				t.Fatalf("ReplayBuiltinScoped: %v", err)
			}
			if got.len() != 1 || got.got[0].IsWithdraw {
				t.Fatalf("replay delivered %+v, want the one route", got.got)
			}
		})
	}
}

// Two built-in consumers with the same name make the replay target
// ambiguous; the demux must refuse rather than pick one.
func TestReplayBuiltinRejectsDuplicateNames(t *testing.T) {
	src := &fakeSource{}
	d := New(src, src, nil)
	for i := 0; i < 2; i++ {
		if _, err := d.RegisterBuiltin("applier", nil, func(bgp.RouteEvent) {}); err != nil {
			t.Fatal(err)
		}
	}
	if err := d.ReplayBuiltin("applier", nil); err == nil {
		t.Fatal("duplicate built-in consumer names were not reported")
	}
}

// The replay reaches a consumer only for the families it declared, as the
// live stream does.
func TestReplayBuiltinHonoursDeclaredFamilies(t *testing.T) {
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{
		bgp.FamilyVPNv4: {vpnEvent("65000:1", "10.0.0.0/24", 0x0013)},
		bgp.FamilyEVPN:  {peerEvent(bgp.FamilyEVPN, "2001:db8::1")},
	}}
	for _, tc := range []struct {
		name     string
		declared bgp.Family
		replayed bgp.Family
		want     int
	}{
		{"undeclared family is not delivered", bgp.FamilyVPNv6, bgp.FamilyVPNv4, 0},
		{"declared family is delivered", bgp.FamilyVPNv4, bgp.FamilyVPNv4, 1},
		{"another declared family", bgp.FamilyEVPN, bgp.FamilyEVPN, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := claimedDemux(t, src)
			var got collector
			if _, err := d.RegisterBuiltin("applier", []bgp.Family{tc.declared}, got.handle); err != nil {
				t.Fatal(err)
			}
			if err := d.ReplayBuiltinScoped("applier", []bgp.Family{tc.replayed}, nil); err != nil {
				t.Fatal(err)
			}
			if got.len() != tc.want {
				t.Fatalf("replay delivered %d events, want %d", got.len(), tc.want)
			}
		})
	}
}
