package cplaneharness

import (
	"strconv"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
)

// With a scope, the recorder refuses an advertised behavior the
// registration does not claim, as the daemon does; the family default and
// a claimed codepoint pass. Without a scope it skips the registration's
// checks, this one included.
func TestRecorderChecksTheAdvertisedBehaviorAgainstTheClaims(t *testing.T) {
	caps, err := wasm.ParseCapabilities([]string{"advertise"})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := cplane.ParseScope(cplane.ScopeSpec{Locators: []string{"main"}, VRFs: []string{"vpn-a"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name     string
		scope    cplane.Scope
		behavior uint32
		ok       bool
	}{
		{"claimed", scope, 0x8001, true},
		{"family default", scope, 0x0013, true},
		{"unclaimed", scope, 0x8002, false},
		{"unclaimed without a scope", cplane.Scope{}, 0x8002, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := &recorder{caps: caps, scope: tt.scope, behaviors: []uint16{0x8001}}
			gen, err := r.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE))
			if err != nil {
				t.Fatal(err)
			}
			chunk, err := proto.Marshal(&v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
				Family: "vpnv4", Vrf: "vpn-a", Prefix: "10.7.0.0/24", Srv6Sid: "fd00:1::1",
				EndpointBehavior: tt.behavior, NextHop: "2001:db8::1",
			}}})
			if err != nil {
				t.Fatal(err)
			}
			err = r.ApplyPut(gen, chunk)
			if tt.ok && err != nil {
				t.Fatalf("refused: %v", err)
			}
			if !tt.ok && (err == nil || !strings.Contains(err.Error(), "does not claim")) {
				t.Fatalf("err = %v, want the claim refusal", err)
			}
		})
	}
}

func TestRecorderNextLocalSIDBehavior(t *testing.T) {
	caps, err := wasm.ParseCapabilities([]string{"advertise"})
	if err != nil {
		t.Fatal(err)
	}
	scope, err := cplane.ParseScope(cplane.ScopeSpec{Locators: []string{"usid"}, VRFs: []string{"vpn-a"}})
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{caps: caps, scope: scope, behaviors: []uint16{0x8001, 0x002b}}
	declare := func(flavor v1.PluginCSIDFlavor) string {
		r.recordLocalSIDCommit([]*v1.PluginLocalSid{{Name: "svc", Locator: "usid", Slot: 33, CsidFlavor: flavor}})
		return r.sidByName["svc"]
	}
	advertise := func(sid string, behavior uint32) error {
		t.Helper()
		gen, err := r.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_ADVERTISE))
		if err != nil {
			t.Fatal(err)
		}
		defer r.ApplyAbort(gen)
		data, err := proto.Marshal(&v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{{
			Family: "vpnv4", Vrf: "vpn-a", Prefix: "10.7.0.0/24", Srv6Sid: sid, EndpointBehavior: behavior, NextHop: "2001:db8::1",
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return r.ApplyPut(gen, data)
	}
	sid := declare(cplane.CSIDFlavorNext)
	if err := advertise(sid, 0x8001); err != nil {
		t.Fatal(err)
	}
	for _, code := range []uint32{0, 0x13, 0x2b} {
		if err := advertise(sid, code); err == nil {
			t.Errorf("accepted behavior %#x for NEXT SID", code)
		}
	}
	if err := advertise(declare(0), 0x13); err != nil {
		t.Fatal(err)
	}
}

func TestSRPolicyRecorder(t *testing.T) {
	r := &recorder{scope: cplane.Scope{SRPolicyColors: []string{"128"}, SRPolicyEndpoints: []string{"2001:db8::/64"}}}
	kind := uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_SR_POLICY)
	if _, err := r.ApplyBegin(kind); err == nil {
		t.Fatal("missing sr_policy accepted")
	}
	r.caps = wasm.Capabilities{wasm.CapSRPolicy: {}}
	put := func(g uint64, color uint32) error {
		chunk, err := proto.Marshal(&v1.PluginApplyChunk{SrPolicies: []*v1.PluginSrPolicyCandidate{{
			Color: color, Endpoint: "2001:db8::1", Lists: []*v1.PluginSegmentList{{Segments: []string{"fd00::1"}}},
		}}})
		if err != nil {
			t.Fatal(err)
		}
		return r.ApplyPut(g, chunk)
	}
	for _, action := range []string{"valid", "scope", "duplicate", "oversized"} {
		g, err := r.ApplyBegin(kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := put(g, 128); err != nil {
			t.Fatal(err)
		}
		switch action {
		case "scope":
			if err := put(g, 129); err == nil {
				t.Fatal("out-of-scope color accepted")
			}
		case "duplicate":
			if err := put(g, 128); err != nil {
				t.Fatal(err)
			}
		case "oversized":
			r.RefusePut(g, "over buffer limit")
		}
		if err := r.ApplyCommit(g); (err == nil) != (action == "valid") {
			t.Fatalf("commit %s: %v", action, err)
		}
	}
	if len(r.committed) != 1 || r.committed[0].SRPolicies[0].Color != 128 {
		t.Fatalf("recorded %v", r.committed)
	}
}

func TestMapRecorder(t *testing.T) {
	const table = "headend_v4:16/backends"
	r := &recorder{scope: cplane.Scope{Maps: []string{table}, HeadendV4Slots: []uint32{16}}}
	kind := uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_MAP)
	if _, err := r.ApplyBegin(kind); err == nil {
		t.Fatal("missing map capability accepted")
	}
	r.caps = wasm.Capabilities{wasm.CapMap: {}}
	put := func(g uint64, id string) error {
		b, err := proto.Marshal(&v1.PluginApplyChunk{MapEntries: []*v1.PluginMapEntry{{Map: id, Key: []byte{1}, Value: []byte{2}}}})
		if err != nil {
			t.Fatal(err)
		}
		return r.ApplyPut(g, b)
	}
	for _, action := range []string{"valid", "scope", "duplicate", "oversized"} {
		g, err := r.ApplyBegin(kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := put(g, table); err != nil {
			t.Fatal(err)
		}
		switch action {
		case "scope":
			if err := put(g, "headend_v4:16/buckets"); err == nil {
				t.Fatal("ungranted map accepted")
			}
		case "duplicate":
			if err := put(g, table); err != nil {
				t.Fatal(err)
			}
		case "oversized":
			r.RefusePut(g, "over buffer limit")
		}
		if err := r.ApplyCommit(g); (err == nil) != (action == "valid") {
			t.Fatalf("commit %s: %v", action, err)
		}
	}
	if len(r.committed) != 1 || r.committed[0].MapEntries[0].Map != table {
		t.Fatalf("recorded %v", r.committed)
	}
}

func TestPublishRecorder(t *testing.T) {
	r := &recorder{}
	kind := uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_PUBLISH)
	if _, err := r.ApplyBegin(kind); err == nil {
		t.Fatal("no grant")
	}
	r.caps = wasm.Capabilities{wasm.CapPublish: {}}
	data, err := proto.Marshal(&v1.PluginApplyChunk{Publications: []*v1.PluginPublication{{Key: []byte("a")}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"valid", "refused", "duplicate"} {
		g, err := r.ApplyBegin(kind)
		if err != nil {
			t.Fatal(err)
		}
		if err := r.ApplyPut(g, data); err != nil {
			t.Fatal(err)
		}
		switch mode {
		case "refused":
			r.RefusePut(g, "too long")
		case "duplicate":
			if err := r.ApplyPut(g, data); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.ApplyCommit(g); (err == nil) != (mode == "valid") {
			t.Fatalf("%s commit: %v", mode, err)
		}
	}
	if len(r.committed) != 1 || len(r.committed[0].Publications) != 1 {
		t.Fatal(r.committed)
	}
}

func TestPublishRecorderQuotaAcrossChunks(t *testing.T) {
	r := &recorder{caps: wasm.Capabilities{wasm.CapPublish: {}}}
	g, err := r.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_PUBLISH))
	if err != nil {
		t.Fatal(err)
	}
	items := make([]*v1.PluginPublication, cplane.DefaultQuotas().MaxPublications+1)
	for i := range items {
		items[i] = &v1.PluginPublication{Key: []byte(strconv.Itoa(i))}
	}
	for _, part := range [][]*v1.PluginPublication{items[:1], items[1:]} {
		raw, err := proto.Marshal(&v1.PluginApplyChunk{Publications: part})
		if err != nil {
			t.Fatal(err)
		}
		if err := r.ApplyPut(g, raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.ApplyCommit(g); err == nil || !strings.Contains(err.Error(), "publication quota") || len(r.committed) != 0 {
		t.Fatalf("over-quota commit: %v, recorded %d", err, len(r.committed))
	}
}
