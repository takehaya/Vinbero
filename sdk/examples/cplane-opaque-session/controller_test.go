package main

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

type fakeHost struct {
	nextGen uint64
	active  map[uint64]cplane.Kind
	staged  map[uint64][][]byte
	commits map[cplane.Kind]int
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		active:  make(map[uint64]cplane.Kind),
		staged:  make(map[uint64][][]byte),
		commits: make(map[cplane.Kind]int),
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
	h.commits[kind]++
	delete(h.active, gen)
	delete(h.staged, gen)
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
	ctrl, err := NewController(cfgJSON, client, nil)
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
			Name: "opaque-session",
			SID:  "fd00:100:0:10::",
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
	if host.commits[cplane.Kind(3)] != 2 {
		t.Fatalf("advertise commits after revocation = %d, want 2", host.commits[cplane.Kind(3)])
	}

	aux := EncodeAux(1, 2, 0x00001001, 0)
	if len(aux) != auxLen || aux[0] != 1 || aux[1] != 1 || aux[2] != 2 || aux[3] != 0 ||
		binary.BigEndian.Uint32(aux[4:8]) != 0x00001001 || binary.BigEndian.Uint32(aux[8:12]) != 0 {
		t.Fatalf("unexpected EncodeAux bytes without prev: %x", aux)
	}
	auxPrev := EncodeAux(1, 2, 0x00002002, 0x00001001)
	if len(auxPrev) != auxLen || auxPrev[3] != auxFlagHasPrevArg ||
		binary.BigEndian.Uint32(auxPrev[4:8]) != 0x00002002 || binary.BigEndian.Uint32(auxPrev[8:12]) != 0x00001001 {
		t.Fatalf("unexpected EncodeAux bytes with prev: %x", auxPrev)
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
	ctrl, err := NewController(cfgJSON, client, nil)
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
			Name: "opaque-session",
			SID:  "fd00:100:0:10::",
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
	ctrl, err := NewFromConfigure(enc, func() uint64 { return cplane.FeatureBGPPath | cplane.FeatureInputContexts }, client, nil)
	if err != nil {
		t.Fatalf("NewFromConfigure(envelope): %v", err)
	}
	if ctrl.cfg.InputContext != "peer-sessions" {
		t.Fatalf("InputContext = %q, want peer-sessions", ctrl.cfg.InputContext)
	}
}
