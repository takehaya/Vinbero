package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

type fakeHost struct {
	nextGen uint64
	active  map[uint64]cplane.Kind
	staged  map[uint64][][]byte
	commits map[cplane.Kind]int
	// fail is how many more commits of each kind the host refuses, and
	// refused how many it did refuse.
	fail    map[cplane.Kind]int
	refused map[cplane.Kind]int
	// applied lists the kinds of the commits the host accepted, in order,
	// and last holds the chunks of the newest accepted commit of each kind.
	applied []cplane.Kind
	last    map[cplane.Kind][]byte
}

// testGrants is what test.sh registers: the advertised behavior, the
// tenant VRF and the headend prefixes the tests receive from.
var testGrants = cplane.Grants{Behaviors: []uint32{0x8002}, VRFs: []string{"vrf-cust"},
	HeadendPrefixes: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/16")}}

func grantsOf(g cplane.Grants) func() (cplane.Grants, error) {
	return func() (cplane.Grants, error) { return g, nil }
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		active:  make(map[uint64]cplane.Kind),
		staged:  make(map[uint64][][]byte),
		commits: make(map[cplane.Kind]int),
		fail:    make(map[cplane.Kind]int),
		refused: make(map[cplane.Kind]int),
		last:    make(map[cplane.Kind][]byte),
	}
}

func (h *fakeHost) Begin(kind cplane.Kind) uint64 {
	h.nextGen++
	h.active[h.nextGen] = kind
	return h.nextGen
}

func (h *fakeHost) Features() uint64 {
	return cplane.FeatureHeadendVRF | cplane.FeatureLocalSIDArgument | cplane.FeatureOpaqueFamilies
}

func (h *fakeHost) Put(gen uint64, chunk []byte) cplane.Status {
	cp := append([]byte(nil), chunk...)
	h.staged[gen] = append(h.staged[gen], cp)
	return cplane.StatusOK
}

func (h *fakeHost) Commit(gen uint64) cplane.Status {
	kind := h.active[gen]
	data := bytes.Join(h.staged[gen], nil)
	delete(h.active, gen)
	delete(h.staged, gen)
	if h.fail[kind] > 0 {
		h.fail[kind]--
		h.refused[kind]++
		return cplane.StatusInvalid
	}
	h.commits[kind]++
	h.applied = append(h.applied, kind)
	h.last[kind] = data
	return cplane.StatusOK
}

func (h *fakeHost) Abort(gen uint64) {
	delete(h.active, gen)
	delete(h.staged, gen)
}

func TestOpaqueSessionNLRI_RoundTrip(t *testing.T) {
	in := OpaqueSessionNLRI{
		Prefix:     netip.MustParsePrefix("10.2.0.0/24"),
		MinVer:     1,
		MaxVer:     2,
		SessionArg: 0x00001002,
		Flags:      0,
	}
	raw, err := EncodeOpaqueSessionNLRI(in)
	if err != nil {
		t.Fatalf("EncodeOpaqueSessionNLRI: %v", err)
	}
	if len(raw) != opaqueNLRILen {
		t.Fatalf("len(raw) = %d, want %d", len(raw), opaqueNLRILen)
	}
	got, err := DecodeOpaqueSessionNLRI(raw)
	if err != nil {
		t.Fatalf("DecodeOpaqueSessionNLRI: %v", err)
	}
	if got != in {
		t.Fatalf("got %+v, want %+v", got, in)
	}
}

func TestNegotiateVersion(t *testing.T) {
	cases := []struct {
		lMin, lMax, pMin, pMax uint8
		wantVer                uint8
		wantOK                 bool
	}{
		{1, 2, 1, 2, 2, true},
		{1, 3, 2, 2, 2, true},
		{2, 3, 1, 2, 2, true},
		{1, 2, 3, 4, 0, false},
		{3, 3, 1, 2, 0, false},
	}
	for _, tc := range cases {
		ver, ok := NegotiateVersion(tc.lMin, tc.lMax, tc.pMin, tc.pMax)
		if ver != tc.wantVer || ok != tc.wantOK {
			t.Errorf("NegotiateVersion(%d,%d,%d,%d) = (%d,%v), want (%d,%v)",
				tc.lMin, tc.lMax, tc.pMin, tc.pMax, ver, ok, tc.wantVer, tc.wantOK)
		}
	}
}

func TestController_BidirectionalAgreementAndMismatch(t *testing.T) {
	host := newFakeHost()
	client := &cplane.Client{Host: host}
	cfgJSON := []byte(`{
		"schema_version": 1,
		"family": "slice_session",
		"behavior": 32770,
		"locator": "LOC1",
		"slot": 32,
		"decap_vrf": "vrf-cust",
		"headend_vrf": "vrf-cust",
		"headend_src": "fd00:100::",
		"next_hop": "2001:db8:ff::1",
		"min_ver": 1,
		"max_ver": 2,
		"local_sessions": [{"prefix": "10.1.0.0/24", "session_arg": 4097}],
		"receive_prefixes": ["10.2.0.0/24"]
	}`)
	ctrl, err := NewController(cfgJSON, testGrants, client, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	if ctrl.agreedVer != 0 {
		t.Fatalf("initial agreedVer = %d, want 0", ctrl.agreedVer)
	}

	// Local SID allocated -> triggers advertisement.
	ctrl.Update([]cplane.Event{{
		Kind: cplane.EventLocalSID,
		LocalSID: cplane.LocalSIDAllocated{
			Name:         "opaque-session",
			SID:          "fd00:100:0:10::",
			SIDStructure: sidStructure,
		},
	}})
	if host.commits[cplane.Kind(3)] != 1 {
		t.Fatalf("advertise commits = %d, want 1", host.commits[cplane.Kind(3)])
	}

	// Peer advertises compatible version range [1, 2].
	peerNLRI, err := EncodeOpaqueSessionNLRI(OpaqueSessionNLRI{
		Prefix:     netip.MustParsePrefix("10.2.0.0/24"),
		MinVer:     1,
		MaxVer:     2,
		SessionArg: 0x00002002,
	})
	if err != nil {
		t.Fatalf("EncodeOpaqueSessionNLRI: %v", err)
	}
	ctrl.Update([]cplane.Event{
		{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource},
		{
			Kind: cplane.EventRoute,
			Route: cplane.Route{
				Family:           "slice_session",
				OpaqueNLRI:       peerNLRI,
				OpaqueRouteKey:   []byte{10, 2, 0, 0, 24},
				SRv6SID:          "fd00:200:0:10::",
				EndpointBehavior: 32770,
				SIDStructure: cplane.SIDStructure{
					LocatorBlockLen: 32,
					LocatorNodeLen:  16,
					FunctionLen:     16,
					ArgumentLen:     32,
				},
			},
		},
		{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource},
	})
	if ctrl.agreedVer != 2 {
		t.Fatalf("agreedVer = %d, want 2", ctrl.agreedVer)
	}
	// The end of the replay advertises again under the known SID.
	if host.commits[cplane.Kind(3)] != 2 {
		t.Fatalf("advertise commits after the replay = %d, want 2", host.commits[cplane.Kind(3)])
	}
	if host.commits[cplane.Kind(1)] != 1 {
		t.Fatalf("headend_v4 commits = %d, want 1", host.commits[cplane.Kind(1)])
	}

	// Peer switches to incompatible version range [3, 3] -> fail-closed (agreedVer=0).
	mismatchNLRI, _ := EncodeOpaqueSessionNLRI(OpaqueSessionNLRI{
		Prefix:     netip.MustParsePrefix("10.2.0.0/24"),
		MinVer:     3,
		MaxVer:     3,
		SessionArg: 0x00002002,
	})
	ctrl.Update([]cplane.Event{{
		Kind: cplane.EventRoute,
		Route: cplane.Route{
			Family:           "slice_session",
			OpaqueNLRI:       mismatchNLRI,
			OpaqueRouteKey:   []byte{10, 2, 0, 0, 24},
			SRv6SID:          "fd00:200:0:10::",
			EndpointBehavior: 32770,
			SIDStructure: cplane.SIDStructure{
				LocatorBlockLen: 32,
				LocatorNodeLen:  16,
				FunctionLen:     16,
				ArgumentLen:     32,
			},
		},
	}})
	if ctrl.agreedVer != 0 {
		t.Fatalf("agreedVer after mismatch = %d, want 0", ctrl.agreedVer)
	}

	// Local SID revoked -> withdraws previous advertisements.
	ctrl.Update([]cplane.Event{{
		Kind:     cplane.EventLocalSID,
		LocalSID: cplane.LocalSIDAllocated{Name: "opaque-session", SID: ""},
	}})
	// The aux update on the mismatch advertised again, then the revocation withdrew.
	if host.commits[cplane.Kind(3)] != 4 {
		t.Fatalf("advertise commits after revocation = %d, want 4", host.commits[cplane.Kind(3)])
	}
}

func TestController_GroupsModeIncrementalAndGracefulStartup(t *testing.T) {
	host := newFakeHost()
	client := &cplane.Client{Host: host}
	cfgJSON := []byte(`{
		"schema_version": 1,
		"family": "slice_session",
		"behavior": 32770,
		"locator": "LOC1",
		"slot": 32,
		"decap_vrf": "vrf-cust",
		"headend_vrf": "vrf-cust",
		"headend_src": "fd00:100::",
		"next_hop": "2001:db8:ff::1",
		"min_ver": 1,
		"max_ver": 2,
		"initial_agreed_ver": 2,
		"prev_session_arg": 4097,
		"input_context": "peer-sessions",
		"local_sessions": [{"prefix": "10.1.0.0/24", "session_arg": 8194}],
		"receive_prefixes": ["10.2.0.0/24"]
	}`)
	ctrl, err := NewController(cfgJSON, testGrants, client, nil)
	if err != nil {
		t.Fatalf("NewController: %v", err)
	}
	if ctrl.agreedVer != 2 {
		t.Fatalf("initial agreedVer = %d, want 2", ctrl.agreedVer)
	}

	// Empty startup replay keeps InitialAgreedVer intact and commits CompleteGroups.
	ctrl.Update([]cplane.Event{
		{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource},
		{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource},
	})
	if ctrl.agreedVer != 2 {
		t.Fatalf("agreedVer after empty replay = %d, want 2", ctrl.agreedVer)
	}
	if host.commits[cplane.Groups] != 1 {
		t.Fatalf("group commits after replay = %d, want 1", host.commits[cplane.Groups])
	}
	if host.commits[cplane.HeadendV4] != 0 {
		t.Fatalf("full-set headend_v4 commits = %d, want 0", host.commits[cplane.HeadendV4])
	}

	// Incremental peer route add -> commits via ApplyGroups.
	peerNLRI, _ := EncodeOpaqueSessionNLRI(OpaqueSessionNLRI{
		Prefix:     netip.MustParsePrefix("10.2.0.0/24"),
		MinVer:     1,
		MaxVer:     2,
		SessionArg: 0x00002002,
	})
	ctrl.Update([]cplane.Event{{
		Kind: cplane.EventRoute,
		Route: cplane.Route{
			Family:           "slice_session",
			SourceHandle:     7,
			OpaqueNLRI:       peerNLRI,
			OpaqueRouteKey:   []byte{10, 2, 0, 0, 24},
			SRv6SID:          "fd00:200:0:10::",
			EndpointBehavior: 32770,
			SIDStructure: cplane.SIDStructure{
				LocatorBlockLen: 32,
				LocatorNodeLen:  16,
				FunctionLen:     16,
				ArgumentLen:     32,
			},
		},
	}})
	if host.commits[cplane.Groups] != 2 {
		t.Fatalf("group commits after add = %d, want 2", host.commits[cplane.Groups])
	}

	// Incompatible version -> fail-closed (agreedVer=0) and removes group.
	badNLRI, _ := EncodeOpaqueSessionNLRI(OpaqueSessionNLRI{
		Prefix:     netip.MustParsePrefix("10.2.0.0/24"),
		MinVer:     3,
		MaxVer:     3,
		SessionArg: 0x00002002,
	})
	ctrl.Update([]cplane.Event{{
		Kind: cplane.EventRoute,
		Route: cplane.Route{
			Family:           "slice_session",
			SourceHandle:     7,
			OpaqueNLRI:       badNLRI,
			OpaqueRouteKey:   []byte{10, 2, 0, 0, 24},
			SRv6SID:          "fd00:200:0:10::",
			EndpointBehavior: 32770,
			SIDStructure: cplane.SIDStructure{
				LocatorBlockLen: 32,
				LocatorNodeLen:  16,
				FunctionLen:     16,
				ArgumentLen:     32,
			},
		},
	}})
	if ctrl.agreedVer != 0 {
		t.Fatalf("agreedVer after mismatch = %d, want 0", ctrl.agreedVer)
	}
	if host.commits[cplane.Groups] != 3 {
		t.Fatalf("group commits after mismatch = %d, want 3", host.commits[cplane.Groups])
	}

	// Incremental withdraw directly from a compatible session -> fail-closed (agreedVer=0).
	ctrl.Update([]cplane.Event{{
		Kind: cplane.EventRoute,
		Route: cplane.Route{
			Family:           "slice_session",
			SourceHandle:     7,
			OpaqueNLRI:       peerNLRI,
			OpaqueRouteKey:   []byte{10, 2, 0, 0, 24},
			SRv6SID:          "fd00:200:0:10::",
			EndpointBehavior: 32770,
			SIDStructure: cplane.SIDStructure{
				LocatorBlockLen: 32,
				LocatorNodeLen:  16,
				FunctionLen:     16,
				ArgumentLen:     32,
			},
		},
	}})
	if ctrl.agreedVer != 2 {
		t.Fatalf("agreedVer after re-add = %d, want 2", ctrl.agreedVer)
	}
	ctrl.Update([]cplane.Event{{
		Kind: cplane.EventRoute,
		Route: cplane.Route{
			Family:         "slice_session",
			Withdraw:       true,
			OpaqueRouteKey: []byte{10, 2, 0, 0, 24},
		},
	}})
	if ctrl.agreedVer != 0 {
		t.Fatalf("agreedVer after direct withdraw = %d, want 0 (fail-closed)", ctrl.agreedVer)
	}
	if host.commits[cplane.Groups] != 5 {
		t.Fatalf("group commits after direct withdraw = %d, want 5", host.commits[cplane.Groups])
	}

	// Recovery replay re-declares Local SID even when agreedVer is unchanged, and
	// re-emits advertisements when the same SID is allocated again.
	sidBefore := host.commits[cplane.LocalSIDs]
	ctrl.Update([]cplane.Event{
		{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource},
		{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource},
	})
	if host.commits[cplane.LocalSIDs] != sidBefore+1 {
		t.Fatalf("local SID commits after recovery replay = %d, want %d", host.commits[cplane.LocalSIDs], sidBefore+1)
	}
	ctrl.localSID = "fd00:100:0:10::"
	advBefore := host.commits[cplane.Advertise]
	ctrl.Update([]cplane.Event{{
		Kind: cplane.EventLocalSID,
		LocalSID: cplane.LocalSIDAllocated{
			Name:         "opaque-session",
			SID:          "fd00:100:0:10::",
			SIDStructure: sidStructure,
		},
	}})
	if host.commits[cplane.Advertise] != advBefore+1 {
		t.Fatalf("advertise commits after same-SID recovery = %d, want %d", host.commits[cplane.Advertise], advBefore+1)
	}
}

func TestNewFromConfigure_UnwrapsInputEnvelope(t *testing.T) {
	host := newFakeHost()
	client := &cplane.Client{Host: host}
	payload := []byte(`{
		"schema_version": 1,
		"family": "slice_session",
		"behavior": 32770,
		"locator": "LOC1",
		"slot": 32,
		"decap_vrf": "vrf-cust",
		"headend_vrf": "vrf-cust",
		"headend_src": "fd00:100::",
		"next_hop": "2001:db8:ff::1",
		"min_ver": 1,
		"max_ver": 2,
		"input_context": "peer-sessions",
		"local_sessions": [{"prefix": "10.1.0.0/24", "session_arg": 4097}]
	}`)
	var ctx, enc wire.Encoder
	ctx.String(1, "peer-sessions")
	ctx.String(2, "slice_session")
	enc.Uint(1, 1)
	enc.Bytes(2, payload)
	enc.String(3, cplane.BGPPathCodec)
	enc.Message(4, ctx)
	enc.Uint(5, 4096)
	ctrl, err := NewFromConfigure(enc, func() uint64 { return cplane.FeatureBGPPath | cplane.FeatureInputContexts }, grantsOf(testGrants), client, nil)
	if err != nil {
		t.Fatalf("NewFromConfigure(envelope): %v", err)
	}
	if ctrl.cfg.InputContext != "peer-sessions" {
		t.Fatalf("InputContext = %q, want peer-sessions", ctrl.cfg.InputContext)
	}
}

const retryConfig = `{
	"schema_version": 1,
	"family": "slice_session",
	"behavior": 32770,
	"locator": "LOC1",
	"slot": 32,
	"decap_vrf": "vrf-cust",
	"headend_vrf": "vrf-cust",
	"headend_src": "fd00:100::",
	"next_hop": "2001:db8:ff::1",
	"min_ver": 1,
	"max_ver": 2,
	"local_sessions": [{"prefix": "10.1.0.0/24", "session_arg": 4097}],
	"receive_prefixes": ["10.2.0.0/24"]
}`

func peerSession(t *testing.T, prefix string, minVer, maxVer uint8) cplane.Event {
	t.Helper()
	p := netip.MustParsePrefix(prefix)
	nlri, err := EncodeOpaqueSessionNLRI(OpaqueSessionNLRI{Prefix: p, MinVer: minVer, MaxVer: maxVer, SessionArg: 0x2002})
	if err != nil {
		t.Fatal(err)
	}
	a := p.Addr().As4()
	return cplane.Event{Kind: cplane.EventRoute, Route: cplane.Route{
		Family:           "slice_session",
		OpaqueNLRI:       nlri,
		OpaqueRouteKey:   []byte{a[0], a[1], a[2], a[3], byte(p.Bits())},
		SRv6SID:          "fd00:200:0:10::",
		EndpointBehavior: 32770,
		SIDStructure:     cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32},
	}}
}

// sidStructure is the structure the host gives the local SID on the 32/16/16
// locator of the example, with the controller's 32-bit argument.
var sidStructure = cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}

func sidEvent(sid string) cplane.Event {
	return cplane.Event{Kind: cplane.EventLocalSID, LocalSID: cplane.LocalSIDAllocated{Name: "opaque-session", SID: sid, SIDStructure: sidStructure}}
}

func bgpReplay(events ...cplane.Event) []cplane.Event {
	out := []cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}}
	out = append(out, events...)
	return append(out, cplane.Event{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource})
}

// Without an input context, a refused headend set is declared again at the
// next Tick rather than waiting for the next route change.
func TestController_RetriesRefusedHeadends(t *testing.T) {
	host := newFakeHost()
	ctrl, err := NewController([]byte(retryConfig), testGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.Update([]cplane.Event{sidEvent("fd00:100:0:10::")})
	host.fail[cplane.HeadendV4] = 1
	ctrl.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
	if host.refused[cplane.HeadendV4] != 1 || host.commits[cplane.HeadendV4] != 0 {
		t.Fatalf("headend sets refused %d, applied %d, want one refused", host.refused[cplane.HeadendV4], host.commits[cplane.HeadendV4])
	}
	ctrl.Tick(1)
	if host.commits[cplane.HeadendV4] != 1 {
		t.Fatalf("headend sets applied after a tick = %d, want 1", host.commits[cplane.HeadendV4])
	}
	ctrl.Tick(2)
	if host.commits[cplane.HeadendV4] != 1 {
		t.Fatalf("declared the applied headend set again (%d)", host.commits[cplane.HeadendV4])
	}
}

// A refused aux update keeps the agreed version owed: the next Tick declares
// the local SID again with it, so the endpoint stops accepting traffic
// under a version range that no longer overlaps.
func TestController_RetriesRefusedAgreedVersion(t *testing.T) {
	host := newFakeHost()
	ctrl, err := NewController([]byte(retryConfig), testGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.Update([]cplane.Event{sidEvent("fd00:100:0:10::")})
	ctrl.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
	if ctrl.agreedVer != 2 {
		t.Fatalf("agreedVer = %d, want 2", ctrl.agreedVer)
	}
	host.fail[cplane.LocalSIDs] = 1
	ctrl.Update([]cplane.Event{peerSession(t, "10.2.0.0/24", 3, 3)})
	if host.refused[cplane.LocalSIDs] != 1 || ctrl.agreedVer != 2 {
		t.Fatalf("aux refused %d times, agreedVer %d, want one refusal and 2 kept", host.refused[cplane.LocalSIDs], ctrl.agreedVer)
	}
	before := host.commits[cplane.LocalSIDs]
	ctrl.Tick(1)
	if ctrl.agreedVer != 0 || host.commits[cplane.LocalSIDs] != before+1 {
		t.Fatalf("after a tick agreedVer = %d with %d local SID commits, want 0 and %d", ctrl.agreedVer, host.commits[cplane.LocalSIDs], before+1)
	}
	ctrl.Tick(2)
	if host.commits[cplane.LocalSIDs] != before+1 {
		t.Fatalf("declared the applied aux again (%d local SID commits)", host.commits[cplane.LocalSIDs])
	}
}

// An aux update that is still owed when the negotiation moves back to the
// version last applied is replaced by that version, not applied later over it.
func TestController_OwedAgreedVersionFollowsNegotiation(t *testing.T) {
	host := newFakeHost()
	ctrl, err := NewController([]byte(retryConfig), testGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.Update([]cplane.Event{sidEvent("fd00:100:0:10::")})
	host.fail[cplane.LocalSIDs] = 1
	ctrl.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
	if ctrl.agreedVer != 0 || !ctrl.sidOwed {
		t.Fatalf("agreedVer = %d (owed %v), want 0 with version 2 owed", ctrl.agreedVer, ctrl.sidOwed)
	}
	ctrl.Update([]cplane.Event{peerSession(t, "10.2.0.0/24", 3, 3)})
	ctrl.Tick(1)
	if ctrl.agreedVer != 0 || ctrl.sidOwed {
		t.Fatalf("after the peer moved to an incompatible range, agreedVer = %d (owed %v), want 0 applied", ctrl.agreedVer, ctrl.sidOwed)
	}
}

// A registration without the headend capability has its headend set refused
// at begin, which no retry changes, so Tick does not repeat it.
func TestController_RefusedHeadendBeginIsNotRetried(t *testing.T) {
	host := &refusingKindHost{fakeHost: newFakeHost(), refuse: cplane.HeadendV4}
	ctrl, err := NewController([]byte(retryConfig), testGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
	ctrl.Tick(1)
	ctrl.Tick(2)
	if host.begins != 1 {
		t.Fatalf("opened %d headend declarations, want the one refused", host.begins)
	}
}

// A registration without the advertise capability, or a daemon that cannot
// originate routes, has its advertisements refused at begin, which no retry
// changes, so Tick does not repeat them.
func TestController_RefusedAdvertiseBeginIsNotRetried(t *testing.T) {
	host := &refusingKindHost{fakeHost: newFakeHost(), refuse: cplane.Advertise}
	ctrl, err := NewController([]byte(retryConfig), testGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.Update([]cplane.Event{sidEvent("fd00:100:0:10::")})
	ctrl.Tick(1)
	ctrl.Tick(2)
	if host.begins != 1 {
		t.Fatalf("opened %d advertise declarations, want the one refused", host.begins)
	}
}

// refusingKindHost refuses to open declarations of one kind, as the host does
// for a capability the registration did not grant.
type refusingKindHost struct {
	*fakeHost
	refuse cplane.Kind
	begins int
}

func (h *refusingKindHost) Begin(kind cplane.Kind) uint64 {
	if kind == h.refuse {
		h.begins++
		return 0
	}
	return h.fakeHost.Begin(kind)
}

// The local SID is declared again at each Tick until its allocation event
// arrives, so a declaration refused after configure, or an event the host
// could not queue, is repeated.
func TestController_RedeclaresLocalSIDUntilAllocated(t *testing.T) {
	host := newFakeHost()
	ctrl, err := NewController([]byte(retryConfig), testGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	host.fail[cplane.LocalSIDs] = 1
	ctrl.Tick(1)
	ctrl.Tick(2)
	if host.refused[cplane.LocalSIDs] != 1 || host.commits[cplane.LocalSIDs] != 2 {
		t.Fatalf("local SID sets refused %d, applied %d, want 1 and 2", host.refused[cplane.LocalSIDs], host.commits[cplane.LocalSIDs])
	}
	ctrl.Update([]cplane.Event{sidEvent("fd00:100:0:10::")})
	ctrl.Tick(3)
	if host.commits[cplane.LocalSIDs] != 2 {
		t.Fatalf("declared the local SID again after its event (%d)", host.commits[cplane.LocalSIDs])
	}
}

// With an input context, the end of each BGP replay advertises again once the
// SID is known, after declaring the local SID again. The host withdraws the
// advertisements when the input is lost and discards one held for a replay
// that a new replay replaces, and a SID allocated again at the same address
// brings no new event.
func TestController_AdvertisesAgainAtReplayEnd(t *testing.T) {
	host := newFakeHost()
	cfg := strings.Replace(retryConfig, `"max_ver": 2,`, `"max_ver": 2, "input_context": "peer-sessions",`, 1)
	ctrl, err := NewController([]byte(cfg), testGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.Update(bgpReplay())
	if host.commits[cplane.Advertise] != 0 {
		t.Fatalf("advertised %d times before the SID was known", host.commits[cplane.Advertise])
	}
	ctrl.Update([]cplane.Event{sidEvent("fd00:100:0:10::")})
	if host.commits[cplane.Advertise] != 1 {
		t.Fatalf("advertise commits after the SID event = %d, want 1", host.commits[cplane.Advertise])
	}
	for i := 0; i < 2; i++ {
		host.applied = nil
		ctrl.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
		sid := slices.Index(host.applied, cplane.LocalSIDs)
		adv := slices.Index(host.applied, cplane.Advertise)
		if sid < 0 || adv < sid {
			t.Fatalf("replay %d declared %v, want the local SID and then the advertisements", i+1, host.applied)
		}
	}
}

// The receive prefixes default to the granted IPv4 headend prefixes and a
// configured one is clipped to them: the host refuses the whole headend set
// when one entry falls outside them, so a single peer session outside them
// would otherwise stop every headend update.
func TestController_ReceivePrefixesFollowGrantedScope(t *testing.T) {
	tests := []struct {
		name    string
		receive string
		want    int
		wantLog string
	}{
		{"default to the grant", "", 1, ""},
		{"wider than the grant", `, "receive_prefixes": ["10.0.0.0/8"]`, 1,
			"opaque-session receive prefixes outside the granted headend prefixes: 10.0.0.0/8 narrowed to 1 granted prefixes"},
		{"outside the grant", `, "receive_prefixes": ["10.9.0.0/16"]`, 0,
			"opaque-session receive prefixes outside the granted headend prefixes: 10.9.0.0/16 dropped"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeHost()
			cfg := strings.Replace(retryConfig, `,
	"receive_prefixes": ["10.2.0.0/24"]`, tc.receive, 1)
			var logs []string
			ctrl, err := NewController([]byte(cfg), testGrants, &cplane.Client{Host: host},
				func(level cplane.LogLevel, msg string) {
					if level == cplane.LogWarn {
						logs = append(logs, msg)
					}
				})
			if err != nil {
				t.Fatal(err)
			}
			ctrl.Update(bgpReplay(peerSession(t, "10.2.2.0/24", 1, 2), peerSession(t, "10.9.0.0/24", 1, 2)))
			byPrefix, _ := ctrl.collectEvaluated()
			if len(byPrefix) != tc.want {
				t.Fatalf("headend entries %v, want %d", byPrefix, tc.want)
			}
			if _, ok := byPrefix["10.9.0.0/24"]; ok {
				t.Fatalf("headend entries %v hold a prefix outside the grant", byPrefix)
			}
			if tc.wantLog == "" && len(logs) != 0 || tc.wantLog != "" && !slices.Contains(logs, tc.wantLog) {
				t.Errorf("warnings %q, want %q", logs, tc.wantLog)
			}
		})
	}
}

func TestEncodeAux(t *testing.T) {
	aux := EncodeAux(1, 2, []uint32{0x1001, 0x2002})
	want := []byte{auxSchemaVer, 1, 2, 2, 0, 0, 0x10, 0x01, 0, 0, 0x20, 0x02}
	if !bytes.Equal(aux, want) {
		t.Fatalf("EncodeAux = %x, want %x", aux, want)
	}
	if aux := EncodeAux(1, 0, nil); !bytes.Equal(aux, []byte{auxSchemaVer, 1, 0, 0}) {
		t.Fatalf("EncodeAux without arguments = %x", aux)
	}
	many := make([]uint32, maxSessionArgs+1)
	for i := range many {
		many[i] = uint32(i + 1)
	}
	aux = EncodeAux(1, 2, many)
	if len(aux) != auxHeaderLen+4*maxSessionArgs || aux[3] != maxSessionArgs ||
		binary.BigEndian.Uint32(aux[len(aux)-4:]) != maxSessionArgs {
		t.Fatalf("EncodeAux of %d arguments = %x, want the first %d", len(many), aux, maxSessionArgs)
	}
}

// One SID serves every local session, so the endpoint's aux lists the
// argument of each: a session whose argument differs from the first one's
// must not have its traffic dropped in XDP.
func TestController_AuxAcceptsEverySessionArgument(t *testing.T) {
	tests := []struct {
		name       string
		sessions   string
		prev       string
		wantArgs   []uint32
		wantLogged bool
	}{
		{"two sessions with their own arguments",
			`[{"prefix": "10.1.0.0/24", "session_arg": 4097}, {"prefix": "10.3.0.0/24", "session_arg": 4098}]`, "",
			[]uint32{4097, 4098}, false},
		{"a shared argument is listed once",
			`[{"prefix": "10.1.0.0/24", "session_arg": 4097}, {"prefix": "10.3.0.0/24", "session_arg": 4097}]`, "",
			[]uint32{4097}, false},
		{"the previous argument after the sessions'",
			`[{"prefix": "10.1.0.0/24", "session_arg": 8194}]`, `"prev_session_arg": 4097,`,
			[]uint32{8194, 4097}, false},
		{"no sessions accept nothing", `[]`, "", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := newFakeHost()
			cfg := strings.Replace(retryConfig, `"local_sessions": [{"prefix": "10.1.0.0/24", "session_arg": 4097}]`,
				tc.prev+`"local_sessions": `+tc.sessions, 1)
			if _, err := NewController([]byte(cfg), testGrants, &cplane.Client{Host: host}, nil); err != nil {
				t.Fatal(err)
			}
			want := EncodeAux(1, 0, tc.wantArgs)
			if !bytes.Contains(host.last[cplane.LocalSIDs], want) {
				t.Fatalf("local SID declaration %x does not carry the aux %x", host.last[cplane.LocalSIDs], want)
			}
		})
	}
}

// More distinct arguments than the aux holds still load: the endpoint
// accepts the first maxSessionArgs and the rest are named in a warning.
func TestController_TooManySessionArguments(t *testing.T) {
	const extra = 500
	var sessions []string
	for i := 0; i < maxSessionArgs+extra; i++ {
		sessions = append(sessions, fmt.Sprintf(`{"prefix": "10.%d.%d.0/24", "session_arg": %d}`, 1+i/256, i%256, i+1))
	}
	cfg := strings.Replace(retryConfig, `"local_sessions": [{"prefix": "10.1.0.0/24", "session_arg": 4097}]`,
		`"local_sessions": [`+strings.Join(sessions, ",")+`]`, 1)
	host := newFakeHost()
	var warnings []string
	ctrl, err := NewController([]byte(cfg), testGrants, &cplane.Client{Host: host}, func(level cplane.LogLevel, msg string) {
		if level == cplane.LogWarn {
			warnings = append(warnings, msg)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(ctrl.cfg.args) != maxSessionArgs || len(ctrl.cfg.unaccepted) != extra || ctrl.cfg.unaccepted[0] != maxSessionArgs+1 {
		t.Fatalf("accepted %d arguments, left out %d starting %v", len(ctrl.cfg.args), len(ctrl.cfg.unaccepted), ctrl.cfg.unaccepted[:1])
	}
	// The warning names a few and counts the rest: the host refuses a log
	// line longer than 4096 bytes.
	want := fmt.Sprintf("opaque-session the endpoint accepts at most %d session arguments; aux omits 64, 65, 66, 67, 68, 69, 70, 71 and %d more",
		maxSessionArgs, extra-maxLogged)
	if !slices.Contains(warnings, want) {
		t.Errorf("warnings %q, want %q", warnings, want)
	}
}

// Every local SID declaration made once the SID is known is followed by the
// advertisements. The host keeps only the newest held declaration of a kind
// and moves it to the end, so a version change handled after a replay end but
// before publication would otherwise put the advertisement before the SID.
func TestController_AdvertisesAfterEveryLocalSIDDeclaration(t *testing.T) {
	host := newFakeHost()
	cfg := strings.Replace(retryConfig, `"max_ver": 2,`, `"max_ver": 2, "input_context": "peer-sessions",`, 1)
	ctrl, err := NewController([]byte(cfg), testGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctrl.Update([]cplane.Event{sidEvent("fd00:100:0:10::")})
	ctrl.Update(bgpReplay(peerSession(t, "10.2.0.0/24", 1, 2)))
	host.applied = nil
	ctrl.Update([]cplane.Event{peerSession(t, "10.2.0.0/24", 3, 3)})
	if n := len(host.applied); n == 0 || host.applied[n-1] != cplane.Advertise || !slices.Contains(host.applied, cplane.LocalSIDs) {
		t.Fatalf("a version change declared %v, want the local SID and then the advertisements", host.applied)
	}
	host.applied = nil
	host.fail[cplane.LocalSIDs] = 1
	ctrl.Update([]cplane.Event{peerSession(t, "10.2.0.0/24", 1, 2)})
	ctrl.Tick(1)
	if !slices.Equal(host.applied, []cplane.Kind{cplane.Groups, cplane.LocalSIDs, cplane.Advertise}) {
		t.Fatalf("a retried aux declared %v, want the groups, then the local SID and the advertisements", host.applied)
	}
}

// The /80 layout puts zero in the endpoint word for this session.
// The next SID event restores the normal /64 layout at the same address.
func TestController_DoesNotAdvertiseASIDTheEndpointCannotRead(t *testing.T) {
	host := newFakeHost()
	var warnings []string
	log := func(level cplane.LogLevel, msg string) {
		if level == cplane.LogWarn {
			warnings = append(warnings, msg)
		}
	}
	ctrl, err := NewController([]byte(retryConfig), testGrants, &cplane.Client{Host: host}, log)
	if err != nil {
		t.Fatal(err)
	}
	wide := sidEvent("fd00:100:0:10::")
	wide.LocalSID.SIDStructure = cplane.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}
	ctrl.Update([]cplane.Event{wide})
	if host.commits[cplane.Advertise] != 1 || len(host.last[cplane.Advertise]) != 0 {
		t.Fatalf("advertise commits = %d with %d bytes, want one withdrawal", host.commits[cplane.Advertise], len(host.last[cplane.Advertise]))
	}
	ctrl.Update(bgpReplay())
	if len(host.last[cplane.Advertise]) != 0 {
		t.Fatal("advertised the SID at the end of a replay")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "48/16/16/32") || !strings.Contains(warnings[0], "bit 64") {
		t.Fatalf("warnings = %q, want one naming the structure and bit 64", warnings)
	}
	ctrl.Update([]cplane.Event{sidEvent("fd00:100:0:10::")})
	if len(host.last[cplane.Advertise]) == 0 {
		t.Fatal("did not advertise a SID with a 64-bit LOC:FUNC")
	}
}

// After a /56, argument 1 puts 256 in the endpoint word, which is
// accepted during rotation. Argument 2 puts 512 there, which is not.
func TestController_EndpointWord(t *testing.T) {
	h := newFakeHost()
	cfg := withKeys(t, map[string]string{"local_sessions": `[
		{"prefix":"10.1.0.0/24","session_arg":0},
		{"prefix":"10.1.1.0/24","session_arg":1},
		{"prefix":"10.1.2.0/24","session_arg":2}]`}, `"initial_agreed_ver":1,"prev_session_arg":256,`)
	var warnings []string
	c, err := NewController([]byte(cfg), testGrants, &cplane.Client{Host: h}, func(level cplane.LogLevel, msg string) {
		if level == cplane.LogWarn {
			warnings = append(warnings, msg)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	ev := sidEvent("fd00:100:0:100::")
	ev.LocalSID.SIDStructure.FunctionLen = 8
	c.Update([]cplane.Event{ev})
	c.Update(bgpReplay())
	for i := range 3 {
		if bytes.Contains(h.last[cplane.Advertise], []byte{10, 1, byte(i), 0, 24}) != (i < 2) {
			t.Errorf("session %d in %x", i, h.last[cplane.Advertise])
		}
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "10.1.2.0/24") {
		t.Fatalf("warnings %v", warnings)
	}
}

// A received SID that no node can have would make the host refuse the whole
// headend set; the route builds no headend entry, but its version still
// counts for the agreed version.
func TestController_LeavesOutSIDsNoNodeHas(t *testing.T) {
	ctrl, err := NewController([]byte(retryConfig), testGrants, &cplane.Client{Host: newFakeHost()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sid := range []string{"fe80:1:1:1::", "ff0e:1:1:1::"} {
		ev := peerSession(t, "10.2.0.0/24", 1, 2)
		ev.Route.SRv6SID = sid
		ctrl.view.Apply([]cplane.Event{ev})
		byPrefix, agreed := ctrl.collectEvaluated()
		if len(byPrefix) != 0 || agreed != 2 {
			t.Errorf("SID %s: entries %+v, agreed version %d; want none and 2", sid, byPrefix, agreed)
		}
	}
	ctrl.view.Apply([]cplane.Event{peerSession(t, "10.2.0.0/24", 1, 2)})
	if byPrefix, _ := ctrl.collectEvaluated(); len(byPrefix) != 1 {
		t.Fatalf("a SID a node can have built %+v", byPrefix)
	}
}
