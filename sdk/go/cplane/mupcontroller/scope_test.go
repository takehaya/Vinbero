package mupcontroller

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// session is an ST1 for the UE prefix towards the fixtures' gNB.
func session(t *testing.T, prefix string) cplane.Event {
	t.Helper()
	return route(t, bgp.NewMUPType1SessionTransformedRoute(bgp.NewRouteDistinguisherTwoOctetAS(65000, 7),
		netip.MustParsePrefix(prefix), netip.AddrFrom4([4]byte{0, 0, 1, 0}), 9, netip.MustParseAddr("172.16.0.1"), nil))
}

func triggers(set cplane.Composition) []string {
	var out []string
	for _, h := range set.Headends {
		out = append(out, h.Entry.TriggerPrefix)
	}
	return out
}

type logBook struct{ warnings, infos []string }

func (b *logBook) log(level cplane.LogLevel, message string) {
	if level == cplane.LogWarn {
		b.warnings = append(b.warnings, message)
	} else {
		b.infos = append(b.infos, message)
	}
}

func (b *logBook) count(substr string) int {
	n := 0
	for _, w := range b.warnings {
		if strings.Contains(w, substr) {
			n++
		}
	}
	return n
}

// One session outside the headend scope is left out of the composition, so
// the host still takes the rest: the in-scope session's withdrawal and a new
// session both reach it. The session left out is logged once, not at every
// revision that still leaves it out, and the revision log counts it.
func TestSessionOutsideTheHeadendScopeLeavesTheRestApplied(t *testing.T) {
	r := &recorder{}
	var book logBook
	grants := testGrants
	grants.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24")}
	c, err := New(inputConfig(`,"observe_only":false`), grants, r, book.log)
	if err != nil {
		t.Fatal(err)
	}
	events := fixtures(t, 256)
	outside := session(t, "203.0.113.9/32")
	c.Update(replay(append(slices.Clone(events), outside)))
	if len(r.sets) != 1 || !slices.Equal(triggers(r.sets[0]), []string{"10.0.0.1/32"}) || len(r.sets[0].Uplinks) != 1 {
		t.Fatalf("first set %+v, want the in-scope downlink and the uplink only", r.sets)
	}
	withdrawn := events[0]
	withdrawn.Route.Withdraw = true
	c.Update([]cplane.Event{withdrawn})
	c.Update([]cplane.Event{session(t, "10.0.0.3/32")})
	if len(r.sets) != 3 || len(r.sets[1].Headends) != 0 || !slices.Equal(triggers(r.sets[2]), []string{"10.0.0.3/32"}) {
		t.Fatalf("sets %+v, want the withdrawal and then the new session applied", r.sets)
	}
	if n := book.count("downlink 203.0.113.9/32 left out: outside the headend scope"); n != 1 || len(book.warnings) != 1 {
		t.Fatalf("warnings %q, want the session left out logged once", book.warnings)
	}
	if last := book.infos[len(book.infos)-1]; !strings.Contains(last, "out_of_scope=1") {
		t.Fatalf("revision log %q, want out_of_scope=1", last)
	}
	// Gone and back again: it is logged again.
	gone := outside
	gone.Route.Withdraw = true
	c.Update([]cplane.Event{gone})
	c.Update([]cplane.Event{outside})
	if n := book.count("downlink 203.0.113.9/32"); n != 2 {
		t.Fatalf("warnings %q, want the session logged again when it comes back", book.warnings)
	}
}

// Grants are fixed for an instance; a registration with other grants starts
// a new one, whose replay brings the session left out in.
func TestSessionLeftOutComesInWithWiderGrants(t *testing.T) {
	events := replay(append(fixtures(t, 256), session(t, "203.0.113.9/32")))
	narrow := testGrants
	narrow.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24")}
	wide := testGrants
	wide.HeadendPrefixes = append(slices.Clone(narrow.HeadendPrefixes), netip.MustParsePrefix("203.0.113.0/24"))
	for _, tc := range []struct {
		grants cplane.Grants
		want   []string
	}{
		{narrow, []string{"10.0.0.1/32"}},
		{wide, []string{"10.0.0.1/32", "203.0.113.9/32"}},
	} {
		r := &recorder{}
		c, err := New(inputConfig(`,"observe_only":false`), tc.grants, r, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Update(events)
		got := triggers(r.sets[0])
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("triggers %v, want %v", got, tc.want)
		}
	}
}

// Each check the host makes of an uplink the controller builds leaves the
// uplink out, and only it: the downlink of the same revision is applied.
func TestUplinkOutsideTheScopeIsLeftOut(t *testing.T) {
	st2 := &cplane.MUPOutputScope{
		DelegatedTypes: []uint32{cplane.MUPTypeST1, cplane.MUPTypeST2},
		Endpoints:      []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		TEIDs:          []cplane.TEIDPrefix{{Value: 0, Bits: 0}},
	}
	with := func(edit func(*cplane.MUPOutputScope)) *cplane.MUPOutputScope {
		s := *st2
		edit(&s)
		return &s
	}
	noMUP := testGrants
	noMUP.Capabilities = []string{cplane.CapabilityHeadend}
	noGate := testGrants
	noGate.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, tc := range []struct {
		name   string
		grants cplane.Grants
		scope  *cplane.MUPOutputScope
		reason string // "" keeps the uplink
	}{
		{"in scope", testGrants, st2, ""},
		{"host does not state the scope", testGrants, nil, ""},
		{"no mup capability", noMUP, st2, "no mup capability"},
		{"gate outside the headend scope", noGate, st2, "gate outside the headend scope"},
		{"ST2 not delegated", testGrants, with(func(s *cplane.MUPOutputScope) { s.DelegatedTypes = []uint32{cplane.MUPTypeST1} }), "ST2 is not delegated"},
		{"endpoint outside", testGrants, with(func(s *cplane.MUPOutputScope) { s.Endpoints = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")} }), "endpoint outside"},
		{"TEID outside", testGrants, with(func(s *cplane.MUPOutputScope) { s.TEIDs = []cplane.TEIDPrefix{{Value: 0x10000000, Bits: 4}} }), "TEID outside"},
		{"TEID scope as long as the uplink's", testGrants, with(func(s *cplane.MUPOutputScope) { s.TEIDs = []cplane.TEIDPrefix{{Value: 256, Bits: 32}} }), ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := inputConfig(`,"observe_only":false`)
			input.Contexts[0].MUPOutput = tc.scope
			r := &recorder{}
			var book logBook
			c, err := New(input, tc.grants, r, book.log)
			if err != nil {
				t.Fatal(err)
			}
			c.Update(replay(fixtures(t, 256)))
			set := r.sets[0]
			if !slices.Equal(triggers(set), []string{"10.0.0.1/32"}) {
				t.Fatalf("downlinks %v, want 10.0.0.1/32 whatever happens to the uplink", triggers(set))
			}
			if tc.reason == "" {
				if len(set.Uplinks) != 1 || len(book.warnings) != 0 {
					t.Fatalf("uplinks %+v warnings %q, want the uplink kept", set.Uplinks, book.warnings)
				}
				return
			}
			if len(set.Uplinks) != 0 || book.count("uplink 192.0.2.1/256/32 left out: "+tc.reason) != 1 {
				t.Fatalf("uplinks %+v warnings %q, want it left out for %q", set.Uplinks, book.warnings, tc.reason)
			}
		})
	}
}

// A controller without a client writes nothing and reads no grants: the
// observing build is registered without a headend scope and still counts
// every buildable entry.
func TestObserverCountsEntriesWithoutGrants(t *testing.T) {
	var book logBook
	c, err := New(inputConfig(""), cplane.Grants{}, nil, book.log)
	if err != nil {
		t.Fatal(err)
	}
	c.Update(replay(append(fixtures(t, 256), session(t, "203.0.113.9/32"))))
	if len(book.warnings) != 0 || len(book.infos) != 1 || !strings.Contains(book.infos[0], "headends=2 uplinks=1 out_of_scope=0") {
		t.Fatalf("logs %q %q, want every entry counted", book.warnings, book.infos)
	}
}

// The host passes a plugin a bounded number of log lines a second, so one
// revision logs at most maxLeftOutLogs entries one by one and counts the
// rest in one line; none of them is logged again while it stays left out.
func TestManySessionsLeftOutAreCountedInOneLine(t *testing.T) {
	r := &recorder{}
	var book logBook
	c, err := New(inputConfig(`,"observe_only":false`), testGrants, r, book.log)
	if err != nil {
		t.Fatal(err)
	}
	events := fixtures(t, 256)
	for i := 0; i < maxLeftOutLogs+12; i++ {
		events = append(events, session(t, netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String()+"/32"))
	}
	c.Update(replay(events))
	if book.count(" left out: ") != maxLeftOutLogs || book.count("12 more entries left out of the granted scope") != 1 || len(book.warnings) != maxLeftOutLogs+1 {
		t.Fatalf("warnings %q, want %d entries and one line counting 12 more", book.warnings, maxLeftOutLogs)
	}
	c.Update([]cplane.Event{session(t, "10.0.0.3/32")})
	if len(book.warnings) != maxLeftOutLogs+1 || !strings.Contains(book.infos[len(book.infos)-1], "out_of_scope=20") {
		t.Fatalf("warnings %q infos %q, want nothing logged again and 20 counted", book.warnings, book.infos)
	}
}

// A downlink outside the global VRF also needs its VRF granted, as the host
// checks it; the global VRF needs none under either name.
func TestDownlinkVRFScope(t *testing.T) {
	grants := testGrants
	grants.VRFs = []string{"n6"}
	s := newOutputScope(inputConfig(""), "mobile", grants)
	for vrf, want := range map[string]string{"": "", "global": "", "n6": "", "other": "VRF other outside the granted VRFs"} {
		h := cplane.ForwardingHeadend{Entry: cplane.HeadendEntry{TriggerPrefix: "10.0.0.1/32", VRF: vrf}}
		if got := s.downlink(h); got != want {
			t.Errorf("VRF %q: %q, want %q", vrf, got, want)
		}
	}
}

// downlink_vrf places the downlinks in that VRF, as the built-in applier
// places the downlinks of ST1s delegated from a non-empty mup_vrf. Without
// it the downlinks stay in the global VRF. Uplinks carry no VRF: the host
// puts them in the context's MUP instance.
func TestDownlinkVRFPlacesTheDownlinks(t *testing.T) {
	grants := testGrants
	grants.VRFs = []string{"vrf-mobile"}
	for _, tc := range []struct{ extra, want string }{
		{``, ""},
		{`,"downlink_vrf":"global"`, "global"},
		{`,"downlink_vrf":"vrf-mobile"`, "vrf-mobile"},
	} {
		r := &recorder{}
		c, err := New(inputConfig(`,"observe_only":false`+tc.extra), grants, r, nil)
		if err != nil {
			t.Fatalf("%q: %v", tc.extra, err)
		}
		c.Update(replay(fixtures(t, 256)))
		if len(r.sets) != 1 || len(r.sets[0].Headends) != 1 || len(r.sets[0].Uplinks) != 1 {
			t.Fatalf("%q: sets %+v, want one downlink and one uplink", tc.extra, r.sets)
		}
		if got := r.sets[0].Headends[0].Entry.VRF; got != tc.want {
			t.Errorf("%q: downlink VRF %q, want %q", tc.extra, got, tc.want)
		}
	}
}

// A downlink_vrf that can never be written is refused when the instance is
// configured: an empty name, which is not read as the global VRF, and, for a
// controller with a client, a VRF the grants do not hold, whose downlinks
// the host would refuse. The observing build reads no grants and takes any
// name.
func TestDownlinkVRFRefusedWhenItCannotBeWritten(t *testing.T) {
	grants := testGrants
	grants.VRFs = []string{"vrf-mobile"}
	for name, tc := range map[string]struct {
		extra  string
		grants cplane.Grants
		want   string
	}{
		"empty":        {`,"downlink_vrf":""`, grants, "must not be empty"},
		"not-granted":  {`,"downlink_vrf":"vrf-other"`, grants, "downlink_vrf vrf-other is outside the registration's VRFs (vrf-mobile)"},
		"none-granted": {`,"downlink_vrf":"vrf-mobile"`, testGrants, "outside the registration's VRFs (none)"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(inputConfig(tc.extra), tc.grants, &recorder{}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := New(inputConfig(`,"downlink_vrf":"vrf-other"`), cplane.Grants{}, nil, nil); err != nil {
		t.Fatalf("observer refused a VRF name: %v", err)
	}
	if _, err := New(inputConfig(`,"downlink_vrf":""`), cplane.Grants{}, nil, nil); err == nil {
		t.Fatal("observer took an empty downlink_vrf")
	}
}
