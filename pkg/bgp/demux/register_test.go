package demux

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A consumer with no handler would be called with nowhere to send the event,
// so every registration entry point refuses it and keeps no consumer.
func TestRegisterRejectsNilHandler(t *testing.T) {
	for _, tc := range registerEntryPoints {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{}
			d := New(src, src, nil)
			if _, err := tc.register(d, "consumer", nil, nil); err == nil {
				t.Fatal("nil handler accepted")
			}
			d.mu.RLock()
			registered := len(d.consumers)
			d.mu.RUnlock()
			if registered != 0 {
				t.Fatalf("failed registration left %d consumers", registered)
			}
		})
	}
}

// Register replays the loc-rib to a consumer that arrives after Start.
// RegisterQuiet exists for one that takes its own snapshot, so it must not
// receive that replay; both still see live updates.
func TestRegisterQuietSkipsTheLateReplay(t *testing.T) {
	rib := []bgp.RouteEvent{
		peerEvent(bgp.FamilyEVPN, "2001:db8::1"),
		peerEvent(bgp.FamilyEVPN, "2001:db8::2"),
	}
	for _, tc := range []struct {
		name     string
		register func(*Demux, string, []bgp.Family, bgp.RouteHandler) (func(), error)
		want     int
	}{
		{"Register", (*Demux).Register, len(rib)},
		{"RegisterQuiet", (*Demux).RegisterQuiet, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyEVPN: rib}}
			d := New(src, src, nil)
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()

			var c collector
			if _, err := tc.register(d, "late", []bgp.Family{bgp.FamilyEVPN}, c.handle); err != nil {
				t.Fatal(err)
			}
			if got := c.len(); got != tc.want {
				t.Fatalf("late registration delivered %d events, want %d", got, tc.want)
			}
			src.emit(peerEvent(bgp.FamilyEVPN, "2001:db8::3"))
			if got := c.len(); got != tc.want+1 {
				t.Fatalf("live delivery after registration: got %d events, want %d", got, tc.want+1)
			}
		})
	}
}

// A demux built without a lister still serves live updates; a consumer that
// arrives after Start simply has no snapshot to replay.
func TestRegisterAfterStartWithoutLister(t *testing.T) {
	src := &fakeSource{}
	d := New(src, nil, nil)
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	var c collector
	if _, err := d.Register("late", []bgp.Family{bgp.FamilyEVPN}, c.handle); err != nil {
		t.Fatal(err)
	}
	if got := c.len(); got != 0 {
		t.Fatalf("registration without a lister delivered %d events, want 0", got)
	}
	src.emit(peerEvent(bgp.FamilyEVPN, "2001:db8::1"))
	if got := c.len(); got != 1 {
		t.Fatalf("live delivery: got %d events, want 1", got)
	}
}

// registerEntryPoints are the ways a consumer's family list enters the demux.
// Each test below holds all of them to the same rule.
var registerEntryPoints = []struct {
	name     string
	register func(*Demux, string, []bgp.Family, bgp.RouteHandler) (func(), error)
	replays  bool
}{
	{"Register", (*Demux).Register, true},
	{"RegisterQuiet", (*Demux).RegisterQuiet, false},
	{"RegisterBuiltin", (*Demux).RegisterBuiltin, true},
}

// registeredNames lists the consumers d holds, failing if its consumer and
// id lists have come apart.
func registeredNames(t *testing.T, d *Demux) []string {
	t.Helper()
	d.mu.RLock()
	defer d.mu.RUnlock()
	if len(d.ids) != len(d.consumers) {
		t.Fatalf("demux holds %d consumers but %d ids", len(d.consumers), len(d.ids))
	}
	names := make([]string, 0, len(d.consumers))
	for _, c := range d.consumers {
		names = append(names, c.name)
	}
	return names
}

// registerOpaque registers spec for the length of the test.
func registerOpaque(t *testing.T, spec bgp.OpaqueFamilySpec) {
	t.Helper()
	if err := bgp.RegisterOpaqueFamily(spec); err != nil {
		t.Fatalf("register opaque family %q: %v", spec.Name, err)
	}
	t.Cleanup(func() { bgp.UnregisterOpaqueFamily(spec.Name) })
}

// ipv4_unicast is a built-in underlay family: plugin entry points (Register,
// RegisterQuiet) refuse it with ErrFamilyNotDelivered, before and after Start,
// leaving nothing behind and reading nothing from the loc-rib.
func TestRegisterRefusesUndeliverableFamily(t *testing.T) {
	for _, ep := range registerEntryPoints[:2] {
		for _, started := range []bool{false, true} {
			for _, families := range [][]bgp.Family{
				{bgp.FamilyIPv4Unicast},
				{bgp.FamilyEVPN, bgp.FamilyIPv4Unicast},
			} {
				t.Run(fmt.Sprintf("%s/started=%v/%v", ep.name, started, families), func(t *testing.T) {
					src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{
						bgp.FamilyEVPN:        {peerEvent(bgp.FamilyEVPN, "2001:db8::1")},
						bgp.FamilyIPv4Unicast: {peerEvent(bgp.FamilyIPv4Unicast, "2001:db8::1")},
					}}
					lister := &countingLister{fakeSource: src}
					d := New(src, lister, nil)
					if started {
						if err := d.Start(); err != nil {
							t.Fatal(err)
						}
					}
					defer d.Stop()
					var kept collector
					if _, err := d.Register("kept", []bgp.Family{bgp.FamilyEVPN}, kept.handle); err != nil {
						t.Fatal(err)
					}
					readBefore := len(lister.asked())

					var refused collector
					cancel, err := ep.register(d, "refused", families, refused.handle)
					if !errors.Is(err, bgp.ErrFamilyNotDelivered) {
						t.Fatalf("register(%v) = %v, want bgp.ErrFamilyNotDelivered", families, err)
					}
					if !errors.Is(err, ErrFamilyNotDelivered) {
						t.Fatalf("register(%v) = %v does not match demux.ErrFamilyNotDelivered", families, err)
					}
					if cancel != nil {
						t.Error("a refused registration returned a cancel func")
					}
					for _, want := range []string{`"refused"`, `"ipv4_unicast"`, "not delivered to route consumers", "negotiated with BGP peers only"} {
						if !strings.Contains(err.Error(), want) {
							t.Errorf("error %q does not mention %s", err, want)
						}
					}
					if asked := lister.asked(); len(asked) != readBefore {
						t.Errorf("a refused registration read the loc-rib for %v", asked[readBefore:])
					}
					if got := registeredNames(t, d); !slices.Equal(got, []string{"kept"}) {
						t.Fatalf("after the refusal the demux holds %v, want [kept]", got)
					}

					if !started {
						if err := d.Start(); err != nil {
							t.Fatal(err)
						}
					}
					keptBefore := kept.len()
					src.emit(peerEvent(bgp.FamilyEVPN, "2001:db8::2"))
					src.emit(peerEvent(bgp.FamilyIPv4Unicast, "2001:db8::2"))
					if got := refused.len(); got != 0 {
						t.Errorf("the refused consumer received %d events", got)
					}
					if got := kept.len() - keptBefore; got != 1 {
						t.Errorf("the consumer registered before the refusal received %d live events, want 1", got)
					}
				})
			}
		}
	}
}

// Pin of unchanged behaviour: a family that is neither built in nor a
// registered opaque family is refused as unknown, by every entry point, and
// leaves no consumer behind. It is not reported as undelivered: the name
// itself is wrong.
func TestRegisterRefusesUnknownFamily(t *testing.T) {
	for _, ep := range registerEntryPoints {
		for _, f := range []bgp.Family{"nonsense", "", "ipv6-unicast"} {
			t.Run(fmt.Sprintf("%s/%q", ep.name, f), func(t *testing.T) {
				src := &fakeSource{}
				d := New(src, src, nil)
				_, err := ep.register(d, "bad", []bgp.Family{bgp.FamilyEVPN, f}, func(bgp.RouteEvent) {})
				if err == nil {
					t.Fatalf("register accepted family %q", f)
				}
				if want := fmt.Sprintf("unknown family %q", f); !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not say %s", err, want)
				}
				if errors.Is(err, bgp.ErrFamilyNotDelivered) {
					t.Errorf("an unknown family was reported as undelivered: %v", err)
				}
				if got := registeredNames(t, d); len(got) != 0 {
					t.Fatalf("failed registration left consumers %v", got)
				}
			})
		}
	}
}

// Pin of unchanged behaviour: every deliverable family, alone or together, a
// registered opaque family, and an empty list still register through every
// entry point, and a late registration replays exactly what it subscribed
// to (the default families when it named none).
func TestRegisterAcceptsDeliverableFamilies(t *testing.T) {
	spec := bgp.OpaqueFamilySpec{Name: "opaque-register", AFI: 1, SAFI: 98, FixedLen: 8, KeyBytes: 8}
	registerOpaque(t, spec)
	all := bgp.DeliverableFamilies()
	cases := []struct {
		name     string
		families []bgp.Family
		replayed []bgp.Family
	}{
		{"nil", nil, bgp.WildcardFamilies()},
		{"empty", []bgp.Family{}, bgp.WildcardFamilies()},
		{"every deliverable family", all, all},
	}
	for _, f := range all {
		cases = append(cases, struct {
			name     string
			families []bgp.Family
			replayed []bgp.Family
		}{string(f), []bgp.Family{f}, []bgp.Family{f}})
	}
	for _, ep := range registerEntryPoints {
		for _, tc := range cases {
			t.Run(ep.name+"/"+tc.name, func(t *testing.T) {
				src := &fakeSource{}
				lister := &countingLister{fakeSource: src}
				d := New(src, lister, nil)
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
				defer d.Stop()
				cancel, err := ep.register(d, "consumer", tc.families, func(bgp.RouteEvent) {})
				if err != nil {
					t.Fatalf("register(%v): %v", tc.families, err)
				}
				defer cancel()
				want := tc.replayed
				if ep.name == "RegisterBuiltin" && len(tc.families) == 0 {
					want = append(bgp.WildcardFamilies(), bgp.FamilyIPv4Unicast)
				}
				if !ep.replays {
					want = nil
				}
				if got := lister.asked(); !slices.Equal(got, want) {
					t.Errorf("late registration replayed %v, want %v", got, want)
				}
				if got := registeredNames(t, d); !slices.Equal(got, []string{"consumer"}) {
					t.Errorf("demux holds %v, want [consumer]", got)
				}
			})
		}
	}
}

// Pin of unchanged behaviour: the demux reads the opaque family registry when a
// snapshot needs it, not when a consumer registers. This is a property of the
// registry and the demux only: a real BGP session has no table for a family
// registered after it started, which is why the daemon registers them first. A
// consumer that named no family receives an opaque family registered after
// it, live and in a snapshot. A consumer cannot name an opaque family before
// it is registered: until then the name is unknown.
func TestOpaqueFamilyRegisteredAfterConsumer(t *testing.T) {
	name := bgp.Family("opaque-late")
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{name: {peerEvent(name, "192.0.2.1")}}}
	lister := &countingLister{fakeSource: src}
	d := New(src, lister, nil)
	var every collector
	if _, err := d.Register("every", nil, every.handle); err != nil {
		t.Fatal(err)
	}
	_, err := d.Register("named", []bgp.Family{name}, func(bgp.RouteEvent) {})
	if err == nil || !strings.Contains(err.Error(), "unknown family") || errors.Is(err, bgp.ErrFamilyNotDelivered) {
		t.Fatalf("naming an unregistered opaque family: err = %v, want unknown family", err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()

	registerOpaque(t, bgp.OpaqueFamilySpec{Name: name, AFI: 2, SAFI: 98, FixedLen: 8, KeyBytes: 8})
	src.emit(peerEvent(name, "192.0.2.2"))
	if got := every.len(); got != 1 {
		t.Fatalf("live delivery of the opaque family registered later: got %d events, want 1", got)
	}
	var snap collector
	if err := d.SnapshotTo(nil, snap.handle); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	if got := snap.len(); got != 1 {
		t.Fatalf("snapshot delivered %d routes of the opaque family registered later, want 1", got)
	}
	if _, err := d.Register("named", []bgp.Family{name}, func(bgp.RouteEvent) {}); err != nil {
		t.Fatalf("naming the opaque family once registered: %v", err)
	}
}

// A snapshot for a consumer that named no family lists the loc-rib once for
// each default family, including an opaque family registered since the last
// one, and never for ipv4_unicast, which the session cannot list.
func TestFullSnapshotListsTheDeliverableFamilies(t *testing.T) {
	src := &fakeSource{}
	lister := &countingLister{fakeSource: src}
	d := New(src, lister, nil)
	listed := func() []bgp.Family {
		t.Helper()
		before := len(lister.asked())
		if err := d.SnapshotTo(nil, func(bgp.RouteEvent) {}); err != nil {
			t.Fatal(err)
		}
		return lister.asked()[before:]
	}
	builtin := []bgp.Family{
		bgp.FamilyVPNv4, bgp.FamilyVPNv6, bgp.FamilyIPv6Unicast, bgp.FamilySRPolicyIPv6,
		bgp.FamilyEVPN, bgp.FamilyMUPIPv4, bgp.FamilyMUPIPv6,
	}
	if got := listed(); !slices.Equal(got, builtin) {
		t.Fatalf("full snapshot listed %v, want %v", got, builtin)
	}
	spec := bgp.OpaqueFamilySpec{Name: "opaque-all", AFI: 1, SAFI: 97, FixedLen: 8, KeyBytes: 8}
	registerOpaque(t, spec)
	if got, want := listed(), append(builtin, spec.Name); !slices.Equal(got, want) {
		t.Fatalf("full snapshot listed %v, want %v", got, want)
	}
}

// TestIPv4UnicastBuiltinOnlyDelivery proves that ipv4_unicast reaches built-in
// consumers (both live and replayed) while plugin consumers with families==nil
// never receive ipv4_unicast events.
func TestIPv4UnicastBuiltinOnlyDelivery(t *testing.T) {
	v4Ev := bgp.RouteEvent{
		Family:  bgp.FamilyIPv4Unicast,
		Source:  bgp.PathSource{Peer: netip.MustParseAddr("fe80::2%veth0")},
		Unicast: &bgp.UnicastRoute{Prefix: "10.10.0.0/24", NextHop: "fe80::2%veth0"},
	}
	v6Ev := bgp.RouteEvent{
		Family:  bgp.FamilyIPv6Unicast,
		Source:  bgp.PathSource{Peer: netip.MustParseAddr("fe80::2%veth0")},
		Unicast: &bgp.UnicastRoute{Prefix: "2001:db8:10::/64", NextHop: "fe80::2%veth0"},
	}
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{
		bgp.FamilyIPv4Unicast: {v4Ev},
		bgp.FamilyIPv6Unicast: {v6Ev},
	}}
	d := New(src, src, nil)

	var pluginAll, builtinAll, builtinExplicit collector
	if _, err := d.Register("plugin-all", nil, pluginAll.handle); err != nil {
		t.Fatalf("Register plugin-all: %v", err)
	}
	if _, err := d.RegisterBuiltin("builtin-all", nil, builtinAll.handle); err != nil {
		t.Fatalf("RegisterBuiltin builtin-all: %v", err)
	}
	if _, err := d.RegisterBuiltin("builtin-v4", []bgp.Family{bgp.FamilyIPv4Unicast}, builtinExplicit.handle); err != nil {
		t.Fatalf("RegisterBuiltin builtin-v4: %v", err)
	}
	if err := d.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	// Live events: plugin must see v6 only, never v4; builtins see v4.
	src.emit(v4Ev)
	src.emit(v6Ev)

	for _, ev := range pluginAll.got {
		if ev.Family == bgp.FamilyIPv4Unicast {
			t.Fatalf("plugin consumer received ipv4_unicast live event: %+v", ev)
		}
	}
	if got := pluginAll.len(); got != 1 {
		t.Fatalf("plugin-all got %d live events, want 1 (ipv6_unicast only)", got)
	}
	if got := builtinAll.len(); got != 2 {
		t.Fatalf("builtin-all got %d live events, want 2", got)
	}
	if got := builtinExplicit.len(); got != 1 || builtinExplicit.got[0].Family != bgp.FamilyIPv4Unicast {
		t.Fatalf("builtin-v4 got %+v, want 1 ipv4_unicast", builtinExplicit.got)
	}

	// Late registration replay after Start: plugin replays WildcardFamilies only;
	// builtin replays WildcardFamilies + ipv4_unicast.
	var latePlugin, lateBuiltin collector
	if _, err := d.Register("late-plugin", nil, latePlugin.handle); err != nil {
		t.Fatalf("Register late-plugin: %v", err)
	}
	if _, err := d.RegisterBuiltin("late-builtin", nil, lateBuiltin.handle); err != nil {
		t.Fatalf("RegisterBuiltin late-builtin: %v", err)
	}
	for _, ev := range latePlugin.got {
		if ev.Family == bgp.FamilyIPv4Unicast {
			t.Fatalf("late plugin consumer received replayed ipv4_unicast: %+v", ev)
		}
	}
	if latePlugin.len() != 1 {
		t.Fatalf("late-plugin replayed %d events, want 1 (ipv6_unicast)", latePlugin.len())
	}
	if lateBuiltin.len() != 2 {
		t.Fatalf("late-builtin replayed %d events, want 2 (ipv6_unicast + ipv4_unicast)", lateBuiltin.len())
	}

	// ReplayBuiltinScoped with nil families includes ipv4_unicast.
	before := builtinAll.len()
	if err := d.ReplayBuiltinScoped("builtin-all", nil, nil); err != nil {
		t.Fatalf("ReplayBuiltinScoped: %v", err)
	}
	if got := builtinAll.len() - before; got != 2 {
		t.Fatalf("ReplayBuiltinScoped delivered %d events, want 2", got)
	}
}
