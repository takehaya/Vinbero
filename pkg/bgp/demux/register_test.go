package demux

import (
	"testing"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A consumer with no handler would be called with nowhere to send the event,
// so every registration entry point refuses it and keeps no consumer.
func TestRegisterRejectsNilHandler(t *testing.T) {
	for _, tc := range []struct {
		name     string
		register func(*Demux, string, []bgp.Family, bgp.RouteHandler) (func(), error)
	}{
		{"Register", (*Demux).Register},
		{"RegisterQuiet", (*Demux).RegisterQuiet},
		{"RegisterBuiltin", (*Demux).RegisterBuiltin},
	} {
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
