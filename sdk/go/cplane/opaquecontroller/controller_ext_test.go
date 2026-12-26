package opaquecontroller_test

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/opaquecontroller"
)

// recordingHost stands in for the daemon: it accepts every declaration and
// keeps what was sent, per Begin, in the order the client sent it.
type recordingHost struct {
	features uint64
	decls    []declaration
	// fail is how many more commits of each kind the host refuses, as it
	// does a set naming a VRF with no BGP binding yet.
	fail map[cplane.Kind]int
	// waiting is how many more commits of each kind the host accepts with
	// part of them waiting (StatusWaiting), as it does a route whose VRF
	// has no binding yet.
	waiting map[cplane.Kind]int
}

type declaration struct {
	kind    cplane.Kind
	data    []byte
	refused bool
}

func (h *recordingHost) Begin(kind cplane.Kind) uint64 {
	h.decls = append(h.decls, declaration{kind: kind})
	return uint64(len(h.decls))
}

func (h *recordingHost) Put(id uint64, data []byte) cplane.Status {
	h.decls[id-1].data = append(h.decls[id-1].data, data...)
	return cplane.StatusOK
}
func (h *recordingHost) Commit(id uint64) cplane.Status {
	kind := h.decls[id-1].kind
	if h.fail[kind] > 0 {
		h.fail[kind]--
		h.decls[id-1].refused = true
		return cplane.StatusInvalid
	}
	if h.waiting[kind] > 0 {
		h.waiting[kind]--
		return cplane.StatusWaiting
	}
	return cplane.StatusOK
}
func (*recordingHost) Abort(uint64)       {}
func (h *recordingHost) Features() uint64 { return h.features }

// declared decodes every declaration of kind, in order, as the daemon would.
func (h *recordingHost) declared(t *testing.T, kind cplane.Kind) []*v1.PluginApplyChunk {
	t.Helper()
	var out []*v1.PluginApplyChunk
	for _, d := range h.decls {
		if d.kind != kind {
			continue
		}
		var chunk v1.PluginApplyChunk
		if err := proto.Unmarshal(d.data, &chunk); err != nil {
			t.Fatalf("declaration of kind %d is not a PluginApplyChunk: %v", kind, err)
		}
		out = append(out, &chunk)
	}
	return out
}

type logLine struct {
	level cplane.LogLevel
	msg   string
}

type logRecorder struct{ lines []logLine }

func (l *logRecorder) log(level cplane.LogLevel, msg string) {
	l.lines = append(l.lines, logLine{level, msg})
}

func (l *logRecorder) has(level cplane.LogLevel, prefix string) bool {
	for _, line := range l.lines {
		if line.level == level && strings.HasPrefix(line.msg, prefix) {
			return true
		}
	}
	return false
}

const allFeatures = cplane.FeatureHeadendVRF | cplane.FeatureLocalSIDArgument | cplane.FeatureOpaqueFamilies

var senderGrants = cplane.Grants{
	Capabilities:   []string{cplane.CapabilityLocalSID, cplane.CapabilityAdvertise},
	OpaqueFamilies: []string{"slice_session_v4"},
	Behaviors:      []uint32{0xff50},
}

const senderConfig = `{"behavior":65360,"locator":"main","vrf":"vpn-a","endpoint_slot":40,"argument_len":32,
	"next_hop":"2001:db8::1","sessions":[
	{"prefix":"10.200.1.0/24","qfi":5,"session_arg":286335522},
	{"prefix":"10.200.2.9/24","qfi":9,"session_arg":1}]}`

func newController(t *testing.T, config string, grants cplane.Grants, host *recordingHost) (*opaquecontroller.Controller, *logRecorder) {
	t.Helper()
	logs := &logRecorder{}
	c, err := opaquecontroller.New([]byte(config), grants, &cplane.Client{Host: host}, logs.log)
	if err != nil {
		t.Fatalf("New(%s): %v", config, err)
	}
	return c, logs
}

func localSIDEvent(name, sid string) cplane.Event {
	return cplane.Event{Kind: cplane.EventLocalSID, LocalSID: cplane.LocalSIDAllocated{Name: name, SID: sid, Locator: "main"}}
}

func TestNewDeclaresParameterizedLocalSID(t *testing.T) {
	tests := []struct {
		name   string
		config string
		grants cplane.Grants
		want   []*v1.PluginLocalSid
	}{
		{"sender", senderConfig, senderGrants,
			[]*v1.PluginLocalSid{{Name: "slice-session", Locator: "main", Slot: 40, ArgumentLen: 32}}},
		{"named SID", `{"locator":"main","endpoint_slot":40,"local_sid_name":"gold","next_hop":"2001:db8::1","sessions":[{"prefix":"10.0.0.0/8"}]}`, senderGrants,
			[]*v1.PluginLocalSid{{Name: "gold", Locator: "main", Slot: 40}}},
		{"locator and slot from single grants", `{"next_hop":"2001:db8::1","sessions":[{"prefix":"10.0.0.0/8"}]}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Locators = []string{"main"}; g.EndpointSlots = []uint32{41} }),
			[]*v1.PluginLocalSid{{Name: "slice-session", Locator: "main", Slot: 41}}},
		{"no sessions to originate", `{"locator":"main","endpoint_slot":40}`, senderGrants, nil},
		{"no locator and several granted", `{"endpoint_slot":40,"sessions":[{"prefix":"10.0.0.0/8"}]}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Locators = []string{"main", "backup"} }), nil},
		{"no endpoint slot and several granted", `{"locator":"main","sessions":[{"prefix":"10.0.0.0/8"}]}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.EndpointSlots = []uint32{40, 41} }), nil},
		{"local_sid not granted", senderConfig,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Capabilities = []string{cplane.CapabilityAdvertise} }), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := &recordingHost{features: allFeatures}
			newController(t, tc.config, tc.grants, host)
			decls := host.declared(t, cplane.LocalSIDs)
			if tc.want == nil {
				for _, d := range decls {
					if len(d.LocalSids) != 0 {
						t.Fatalf("New declared local SIDs %v, want none", d.LocalSids)
					}
				}
				return
			}
			if len(host.decls) != 1 || len(decls) != 1 {
				t.Fatalf("New made %d declarations (%d local SID sets), want one local SID set", len(host.decls), len(decls))
			}
			if !protoSliceEqual(decls[0].LocalSids, tc.want) {
				t.Errorf("declared local SIDs %v, want %v", decls[0].LocalSids, tc.want)
			}
		})
	}
}

// A kind the registration grants but the configuration leaves unused is
// declared empty, advertisements first, so re-registering under the same name
// with fewer sessions withdraws what the earlier instance declared.
func TestNewClearsUnusedKinds(t *testing.T) {
	headendOnly := withGrants(senderGrants, func(g *cplane.Grants) { g.Capabilities = []string{cplane.CapabilityHeadend} })
	tests := []struct {
		name   string
		config string
		grants cplane.Grants
		want   []cplane.Kind
	}{
		{"no sessions", `{"locator":"main","endpoint_slot":40}`, senderGrants, []cplane.Kind{cplane.Advertise, cplane.LocalSIDs}},
		{"no locator to allocate from", `{"endpoint_slot":40,"sessions":[{"prefix":"10.0.0.0/8"}]}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Locators = []string{"main", "backup"} }),
			[]cplane.Kind{cplane.Advertise, cplane.LocalSIDs}},
		{"local_sid not granted", senderConfig,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Capabilities = []string{cplane.CapabilityAdvertise} }),
			[]cplane.Kind{cplane.Advertise}},
		{"advertise not granted", `{"locator":"main","endpoint_slot":40}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Capabilities = []string{cplane.CapabilityLocalSID} }),
			[]cplane.Kind{cplane.LocalSIDs}},
		{"neither granted", `{}`, headendOnly, nil},
		{"sessions to originate", senderConfig, senderGrants, []cplane.Kind{cplane.LocalSIDs}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := &recordingHost{features: allFeatures}
			newController(t, tc.config, tc.grants, host)
			var kinds []cplane.Kind
			for _, d := range host.decls {
				kinds = append(kinds, d.kind)
			}
			if !slices.Equal(kinds, tc.want) {
				t.Fatalf("New declared kinds %v, want %v", kinds, tc.want)
			}
			for _, chunk := range host.declared(t, cplane.Advertise) {
				if len(chunk.AdvertisedRoutes) != 0 {
					t.Errorf("advertised %v, want an empty set", chunk.AdvertisedRoutes)
				}
			}
		})
	}
}

// A host that refuses to open a kind the plugin does not hold has nothing of
// that kind to clear, so the refusal does not fail the configuration.
func TestNewClearingRefusedIsNotAnError(t *testing.T) {
	host := &refusingHost{recordingHost: recordingHost{features: allFeatures}}
	c, err := opaquecontroller.New([]byte(`{}`), cplane.Grants{OpaqueFamilies: []string{"slice_session_v4"}}, &cplane.Client{Host: host}, nil)
	if err != nil || c == nil {
		t.Fatalf("New = (%v, %v), want a controller", c, err)
	}
	if host.begins != 2 {
		t.Fatalf("New opened %d declarations, want the advertisement and local SID clears", host.begins)
	}
}

// A clear the host accepted with a withdrawal it retries on its own
// (StatusWaiting) stands, so it does not fail the configuration.
func TestNewClearingAcceptedWithAWithdrawalOwedIsNotAnError(t *testing.T) {
	host := &recordingHost{features: allFeatures, waiting: map[cplane.Kind]int{cplane.Advertise: 1}}
	c, err := opaquecontroller.New([]byte(`{"locator":"main","endpoint_slot":40}`), senderGrants, &cplane.Client{Host: host}, nil)
	if err != nil || c == nil {
		t.Fatalf("New = (%v, %v), want a controller", c, err)
	}
}

// refusingHost refuses to open every declaration.
type refusingHost struct {
	recordingHost
	begins int
}

func (h *refusingHost) Begin(cplane.Kind) uint64 {
	h.begins++
	return 0
}

func withGrants(g cplane.Grants, f func(*cplane.Grants)) cplane.Grants {
	f(&g)
	return g
}

func protoSliceEqual[M proto.Message](got, want []M) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if !proto.Equal(got[i], want[i]) {
			return false
		}
	}
	return true
}

func TestNewRejects(t *testing.T) {
	tests := []struct {
		name     string
		config   string
		grants   cplane.Grants
		features uint64
		wantErr  string
		wantIs   error
	}{
		{"malformed JSON", `{"family":`, senderGrants, allFeatures, "opaquecontroller: parse config: ", nil},
		{"wrong JSON type", `{"endpoint_slot":"forty"}`, senderGrants, allFeatures, "opaquecontroller: parse config: ", nil},
		{"no family configured or granted", `{}`, cplane.Grants{}, allFeatures, "opaquecontroller: family is required", nil},
		{"several opaque families granted", `{}`, cplane.Grants{OpaqueFamilies: []string{"a_safi", "b_safi"}}, allFeatures,
			"opaquecontroller: family is required", nil},
		{"IPv6 session prefix", `{"sessions":[{"prefix":"2001:db8::/64"}]}`, senderGrants, allFeatures,
			`opaquecontroller: session prefix "2001:db8::/64": invalid IPv4 CIDR`, nil},
		{"session prefix without length", `{"sessions":[{"prefix":"10.0.0.1"}]}`, senderGrants, allFeatures,
			`opaquecontroller: session prefix "10.0.0.1": invalid IPv4 CIDR`, nil},
		{"IPv6 receive prefix", `{"receive_prefixes":["10.0.0.0/8","2001:db8::/32"]}`, senderGrants, allFeatures,
			`opaquecontroller: receive prefix "2001:db8::/32": invalid IPv4 CIDR`, nil},
		{"host without parameterized local SIDs", senderConfig, senderGrants, cplane.FeatureOpaqueFamilies,
			"opaquecontroller: declare local sid: ", cplane.ErrNoLocalSIDArgument},
		// What the host, or a receiver, refuses every time.
		{"link-local headend source", `{"headend_src_addr":"fe80::1"}`, receiverGrants, allFeatures,
			`opaquecontroller: headend_src_addr "fe80::1" must be a global unicast IPv6 address`, nil},
		{"IPv4 headend source", `{"headend_src_addr":"192.0.2.1"}`, receiverGrants, allFeatures,
			`opaquecontroller: headend_src_addr "192.0.2.1" must be`, nil},
		{"sender without next hop", strings.Replace(senderConfig, `"next_hop":"2001:db8::1",`, ``, 1), senderGrants, allFeatures,
			"opaquecontroller: next_hop is required to advertise sessions", nil},
		{"sender with a bad next hop", strings.Replace(senderConfig, `"2001:db8::1"`, `"pe2"`, 1), senderGrants, allFeatures,
			`opaquecontroller: next_hop "pe2" is not an IP address`, nil},
		{"unclaimed behavior", strings.Replace(senderConfig, `"behavior":65360`, `"behavior":65361`, 1), senderGrants, allFeatures,
			"opaquecontroller: behavior 0xFF51 is advertised but not claimed by the registration", nil},
		{"receive VRF outside the grant", `{"receive_vrf":"vpn-z"}`, withGrants(receiverGrants, func(g *cplane.Grants) { g.VRFs = []string{"vpn-b"} }), allFeatures,
			"opaquecontroller: receive_vrf vpn-z is outside the registration's VRFs (vpn-b)", nil},
		{"receive VRF where none is granted", `{"receive_vrf":"vpn-b"}`, withGrants(receiverGrants, func(g *cplane.Grants) { g.VRFs = nil }), allFeatures,
			"opaquecontroller: receive_vrf vpn-b is set, but the registration grants no VRFs", nil},
		{"input policy", "\x08\x01\x12\x02{}", senderGrants, allFeatures,
			"opaquecontroller: this controller does not support input policies", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := &recordingHost{features: tc.features}
			c, err := opaquecontroller.New([]byte(tc.config), tc.grants, &cplane.Client{Host: host}, nil)
			if err == nil || !strings.HasPrefix(err.Error(), tc.wantErr) {
				t.Fatalf("New(%s) = (%v, %v), want error starting %q", tc.config, c, err, tc.wantErr)
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Errorf("error %v does not wrap %v", err, tc.wantIs)
			}
			if c != nil {
				t.Error("New returned a controller alongside the error")
			}
			if len(host.decls) != 0 {
				t.Errorf("a rejected configuration declared %d sets", len(host.decls))
			}
		})
	}
}

// A setting is refused only where the configuration uses it: without the
// advertise grant the sessions are not advertised, so neither next_hop,
// argument_len nor a repeated prefix is refused; argument_len 0 advertises
// the SID without an argument; and a key the controller does not know is
// ignored as before, with a warning that names it.
func TestNewAcceptsWhatItDoesNotUse(t *testing.T) {
	noAdvertise := withGrants(senderGrants, func(g *cplane.Grants) {
		g.Capabilities = []string{cplane.CapabilityLocalSID, cplane.CapabilityHeadend}
	})
	unadvertised := strings.Replace(senderConfig, `"next_hop":"2001:db8::1",`, ``, 1)
	unadvertised = strings.Replace(unadvertised, `"argument_len":32`, `"argument_len":8`, 1)
	newController(t, unadvertised, noAdvertise, &recordingHost{features: allFeatures})
	// Without the headend grant nothing is received, so the headend source
	// is not used either.
	noHeadend := withGrants(senderGrants, func(g *cplane.Grants) {
		g.Capabilities = []string{cplane.CapabilityLocalSID, cplane.CapabilityAdvertise}
	})
	newController(t, `{"headend_src_addr":"fe80::1"}`, noHeadend, &recordingHost{features: allFeatures})
	// A repeated prefix is refused only where it is advertised: without the
	// advertise grant the sessions produce no route to collide.
	newController(t, strings.Replace(senderConfig, `10.200.2.9/24`, `10.200.1.9/24`, 1), noAdvertise, &recordingHost{features: allFeatures})
	newController(t, strings.Replace(senderConfig, `"argument_len":32`, `"argument_len":0`, 1), senderGrants, &recordingHost{features: allFeatures})

	_, logs := newController(t, strings.Replace(senderConfig, `"vrf":"vpn-a"`, `"vrf":"vpn-a","receive_vfr":"vpn-b","Next_Hop":"2001:db8::1"`, 1),
		senderGrants, &recordingHost{features: allFeatures})
	if !logs.has(cplane.LogWarn, "opaquecontroller: ignoring unknown configuration keys: receive_vfr") {
		t.Fatalf("logs = %v, want a warning naming receive_vfr", logs.lines)
	}
	for _, line := range logs.lines {
		if strings.Contains(line.msg, "Next_Hop") {
			t.Fatalf("warned about Next_Hop, which encoding/json reads as next_hop: %q", line.msg)
		}
	}
}

// The plugin advertises one opaque route per configured session once the host
// has allocated its SID, and again only when that SID changes.
func TestAdvertiseFollowsLocalSID(t *testing.T) {
	host := &recordingHost{features: allFeatures}
	c, logs := newController(t, senderConfig, senderGrants, host)

	c.Update([]cplane.Event{localSIDEvent("another-plugin-sid", "fd00:1:1:99::")})
	if got := host.declared(t, cplane.Advertise); len(got) != 0 {
		t.Fatalf("advertised on another SID's allocation: %v", got)
	}

	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::")})
	want := func(sid string) []*v1.PluginAdvertisedRoute {
		return []*v1.PluginAdvertisedRoute{
			{Family: "slice_session_v4", Vrf: "vpn-a", Srv6Sid: sid, EndpointBehavior: 0xff50, NextHop: "2001:db8::1",
				OpaqueNlri: []byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 24, 10, 200, 1, 0, 5, 0x11, 0x11, 0x22, 0x22}},
			{Family: "slice_session_v4", Vrf: "vpn-a", Srv6Sid: sid, EndpointBehavior: 0xff50, NextHop: "2001:db8::1",
				OpaqueNlri: []byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 24, 10, 200, 2, 0, 9, 0, 0, 0, 1}},
		}
	}
	adv := host.declared(t, cplane.Advertise)
	if len(adv) != 1 || !protoSliceEqual(adv[0].AdvertisedRoutes, want("fd00:1:1:40::")) {
		t.Fatalf("advertised %v, want %v", adv, want("fd00:1:1:40::"))
	}

	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::")})
	c.Tick(1)
	if got := host.declared(t, cplane.Advertise); len(got) != 1 {
		t.Fatalf("re-advertised %d times for an unchanged SID", len(got)-1)
	}

	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:41::")})
	adv = host.declared(t, cplane.Advertise)
	if len(adv) != 2 || !protoSliceEqual(adv[1].AdvertisedRoutes, want("fd00:1:1:41::")) {
		t.Fatalf("after the SID moved, advertised %v, want %v", adv, want("fd00:1:1:41::"))
	}
	if len(logs.lines) != 0 {
		t.Errorf("unexpected logs: %v", logs.lines)
	}
}

// An advertisement set the host accepted with routes waiting stands: the
// host advertises them once they can go out, so the plugin does not declare
// it again on every tick.
func TestAnAcceptedAdvertisementWithRoutesWaitingIsNotRepeated(t *testing.T) {
	host := &recordingHost{features: allFeatures, waiting: map[cplane.Kind]int{cplane.Advertise: 1}}
	c, _ := newController(t, senderConfig, senderGrants, host)
	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::")})
	c.Tick(1)
	c.Tick(2)
	if got := host.declared(t, cplane.Advertise); len(got) != 1 {
		t.Fatalf("declared the accepted set %d times, want once", len(got))
	}
}

func TestAdvertiseDefaultsAndGating(t *testing.T) {
	sessions := `"locator":"main","endpoint_slot":40,"next_hop":"2001:db8::1","sessions":[{"prefix":"10.9.0.0/16","qfi":1,"session_arg":2}]`
	tests := []struct {
		name       string
		config     string
		grants     cplane.Grants
		features   uint64
		wantRoutes []*v1.PluginAdvertisedRoute
		wantLog    string
	}{
		{"family, behavior and VRF from single grants", `{` + sessions + `}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Behaviors = []uint32{0xff51}; g.VRFs = []string{"vpn-z"} }), allFeatures,
			[]*v1.PluginAdvertisedRoute{{Family: "slice_session_v4", Vrf: "vpn-z", Srv6Sid: "fd00::40", NextHop: "2001:db8::1", EndpointBehavior: 0xff51,
				OpaqueNlri: []byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 16, 10, 9, 0, 0, 1, 0, 0, 0, 2}}}, ""},
		{"family from the delivered families when no opaque family is granted", `{` + sessions + `}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.OpaqueFamilies = nil; g.Families = []string{"other_safi"} }), allFeatures,
			[]*v1.PluginAdvertisedRoute{{Family: "other_safi", Srv6Sid: "fd00::40", NextHop: "2001:db8::1", EndpointBehavior: 0xff50,
				OpaqueNlri: []byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 16, 10, 9, 0, 0, 1, 0, 0, 0, 2}}}, ""},
		{"opaque family grant wins over the delivered families", `{` + sessions + `}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Families = []string{"other_safi"} }), allFeatures,
			[]*v1.PluginAdvertisedRoute{{Family: "slice_session_v4", Srv6Sid: "fd00::40", NextHop: "2001:db8::1", EndpointBehavior: 0xff50,
				OpaqueNlri: []byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 16, 10, 9, 0, 0, 1, 0, 0, 0, 2}}}, ""},
		// The host advertises only a claimed behavior, so the configured
		// one is among the claims; with two claims none is the default.
		{"configured values win over grants", `{"family":"mine","behavior":7,"vrf":"vpn-c",` + sessions + `}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Behaviors = []uint32{0xff51, 7}; g.VRFs = []string{"vpn-z"} }), allFeatures,
			[]*v1.PluginAdvertisedRoute{{Family: "mine", Vrf: "vpn-c", Srv6Sid: "fd00::40", NextHop: "2001:db8::1", EndpointBehavior: 7,
				OpaqueNlri: []byte{1, 18, 0, 0, 0, 0, 0, 0, 0, 0, 16, 10, 9, 0, 0, 1, 0, 0, 0, 2}}}, ""},
		{"advertise not granted", `{` + sessions + `}`,
			withGrants(senderGrants, func(g *cplane.Grants) { g.Capabilities = []string{cplane.CapabilityHeadend} }), allFeatures, nil, ""},
		{"host without opaque families", `{` + sessions + `}`, senderGrants, 0, nil,
			"opaquecontroller advertise: " + cplane.ErrNoOpaqueFamilies.Error()},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := &recordingHost{features: tc.features}
			c, logs := newController(t, tc.config, tc.grants, host)
			c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00::40")})
			adv := host.declared(t, cplane.Advertise)
			if tc.wantRoutes == nil {
				if len(adv) != 0 {
					t.Fatalf("advertised %v, want nothing", adv)
				}
			} else if len(adv) != 1 || !protoSliceEqual(adv[0].AdvertisedRoutes, tc.wantRoutes) {
				t.Fatalf("advertised %v, want %v", adv, tc.wantRoutes)
			}
			if tc.wantLog != "" && !logs.has(cplane.LogWarn, tc.wantLog) {
				t.Errorf("logs %v, want a warning %q", logs.lines, tc.wantLog)
			}
		})
	}
}

var receiverGrants = cplane.Grants{
	Capabilities:    []string{cplane.CapabilityHeadend},
	OpaqueFamilies:  []string{"slice_session_v4"},
	VRFs:            []string{"vpn-b"},
	HeadendPrefixes: []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")},
}

const receiverConfig = `{"behavior":65360,"receive_prefixes":["10.200.0.0/16"],"receive_vrf":"vpn-b","headend_src_addr":"2001:db8::10"}`

// uSIDArg is a 32/16/16 locator and function with a 32-bit argument field.
var uSIDArg = cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 32}

// sessionRoute is a received slice_session_v4 path as the host delivers it:
// the peer's RD stamped into the NLRI and the RouteKey framed by the daemon.
func sessionRoute(t *testing.T, prefix string, arg uint32, peer, sid string, st cplane.SIDStructure) cplane.Route {
	t.Helper()
	nlri, err := opaquecontroller.EncodeSliceSessionNLRI(opaquecontroller.SliceSessionNLRI{
		Prefix: netip.MustParsePrefix(prefix), QFI: 5, SessionArg: arg})
	if err != nil {
		t.Fatal(err)
	}
	copy(nlri[2:10], []byte{0, 0, 0xfd, 0xe8, 0, 0, 0, 1})
	key, err := bgp.FrameOpaqueBytes(sliceSessionSpec, nlri)
	if err != nil {
		t.Fatal(err)
	}
	return cplane.Route{
		Family: "slice_session_v4", Peer: peer, EndpointBehavior: 0xff50,
		SRv6SID: sid, SIDStructure: st, OpaqueNLRI: nlri, OpaqueRouteKey: key,
	}
}

func routeEvent(r cplane.Route) cplane.Event { return cplane.Event{Kind: cplane.EventRoute, Route: r} }

func replayEvent(kind cplane.EventKind) cplane.Event {
	return cplane.Event{Kind: kind, ReplaySource: cplane.BGPSource}
}

func headendSets(t *testing.T, host *recordingHost) [][]*v1.PluginHeadendEntry {
	t.Helper()
	var out [][]*v1.PluginHeadendEntry
	for _, chunk := range host.declared(t, cplane.HeadendV4) {
		out = append(out, chunk.HeadendEntries)
	}
	return out
}

func entry(prefix, segment string) *v1.PluginHeadendEntry {
	return &v1.PluginHeadendEntry{TriggerPrefix: prefix, Segments: []string{segment}, SrcAddr: "2001:db8::10", Vrf: "vpn-b"}
}

// Received sessions become headend_v4 entries steering the session prefix
// onto the advertised SID with the session argument written after LOC:FUNC
// (RFC 8986 §3.1), but only once the BGP replay has finished.
func TestHeadendFromReceivedSessions(t *testing.T) {
	host := &recordingHost{features: allFeatures}
	c, logs := newController(t, receiverConfig, receiverGrants, host)
	if len(host.decls) != 0 {
		t.Fatalf("a receiver declared %d sets at start", len(host.decls))
	}

	c.Update([]cplane.Event{
		replayEvent(cplane.EventStartOfReplay),
		routeEvent(sessionRoute(t, "10.200.2.0/24", 0xaaaabbbb, "fd00::2", "fd00:2:2:2::", uSIDArg)),
		routeEvent(sessionRoute(t, "10.200.1.0/24", 0x11112222, "fd00::1", "fd00:1:1:1::", uSIDArg)),
	})
	if got := headendSets(t, host); len(got) != 0 {
		t.Fatalf("declared headends before the replay finished: %v", got)
	}

	c.Update([]cplane.Event{replayEvent(cplane.EventEndOfReplay)})
	want := []*v1.PluginHeadendEntry{
		entry("10.200.1.0/24", "fd00:1:1:1:1111:2222::"),
		entry("10.200.2.0/24", "fd00:2:2:2:aaaa:bbbb::"),
	}
	sets := headendSets(t, host)
	if len(sets) != 1 || !protoSliceEqual(sets[0], want) {
		t.Fatalf("headend sets %v, want one set %v", sets, want)
	}

	// A new session argument for the same session key replaces the entry.
	c.Update([]cplane.Event{routeEvent(sessionRoute(t, "10.200.1.0/24", 0x0000cafe, "fd00::1", "fd00:1:1:1::", uSIDArg))})
	want[0] = entry("10.200.1.0/24", "fd00:1:1:1:0:cafe::")
	if sets = headendSets(t, host); len(sets) != 2 || !protoSliceEqual(sets[1], want) {
		t.Fatalf("after the argument changed, last set %v, want %v", sets[len(sets)-1], want)
	}

	// A withdrawal removes the entry; withdrawing an unknown path changes nothing.
	gone := sessionRoute(t, "10.200.2.0/24", 0, "fd00::2", "", cplane.SIDStructure{})
	gone.Withdraw = true
	c.Update([]cplane.Event{routeEvent(gone)})
	if sets = headendSets(t, host); len(sets) != 3 || !protoSliceEqual(sets[2], want[:1]) {
		t.Fatalf("after the withdrawal, last set %v, want %v", sets[len(sets)-1], want[:1])
	}
	c.Update([]cplane.Event{routeEvent(gone)})
	if sets = headendSets(t, host); len(sets) != 3 {
		t.Fatalf("withdrawing an unknown path re-declared the headends (%d sets)", len(sets))
	}

	// A new replay starts from nothing and declares only when it ends.
	c.Update([]cplane.Event{
		replayEvent(cplane.EventStartOfReplay),
		routeEvent(sessionRoute(t, "10.200.3.0/24", 1, "fd00::3", "fd00:3:3:3::", uSIDArg)),
	})
	if sets = headendSets(t, host); len(sets) != 3 {
		t.Fatalf("declared during a replay (%d sets)", len(sets))
	}
	c.Update([]cplane.Event{replayEvent(cplane.EventEndOfReplay)})
	want = []*v1.PluginHeadendEntry{entry("10.200.3.0/24", "fd00:3:3:3:0:1::")}
	if sets = headendSets(t, host); len(sets) != 4 || !protoSliceEqual(sets[3], want) {
		t.Fatalf("after the second replay, sets %v, want last %v", sets, want)
	}
	if len(logs.lines) != 0 {
		t.Errorf("unexpected logs: %v", logs.lines)
	}
}

func TestHeadendSelection(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		grants  cplane.Grants
		route   func(*testing.T) cplane.Route
		want    []*v1.PluginHeadendEntry
		wantLog string
	}{
		{"argument written into a 48-bit argument field", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.200.1.0/24", 0xaaaabbbb, "fd00::1", "fc00:0:0:1:2::",
					cplane.SIDStructure{LocatorBlockLen: 48, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 48})
			}, []*v1.PluginHeadendEntry{entry("10.200.1.0/24", "fc00::1:2:aaaa:bbbb:0")}, ""},
		{"SID without an argument field is used as is", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.200.1.0/24", 0xaaaabbbb, "fd00::1", "fd00:1:1:1::",
					cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16})
			}, []*v1.PluginHeadendEntry{entry("10.200.1.0/24", "fd00:1:1:1::")}, ""},
		{"argument field too narrow for the session argument", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::",
					cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 16})
			}, nil, "opaquecontroller WithSIDArgument: "},
		{"another opaque family", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				r := sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
				r.Family = "other_safi"
				return r
			}, nil, ""},
		{"another endpoint behavior", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				r := sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
				r.EndpointBehavior = 0xff51
				return r
			}, nil, ""},
		{"any behavior when none is configured or granted",
			`{"receive_prefixes":["10.200.0.0/16"],"receive_vrf":"vpn-b","headend_src_addr":"2001:db8::10"}`, receiverGrants,
			func(t *testing.T) cplane.Route {
				r := sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
				r.EndpointBehavior = 0xff51
				return r
			}, []*v1.PluginHeadendEntry{entry("10.200.1.0/24", "fd00:1:1:1:0:1::")}, ""},
		{"session outside the receive prefixes", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.201.0.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
			}, nil, ""},
		{"session wider than the receive prefix", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.200.0.0/15", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
			}, nil, ""},
		{"session equal to the receive prefix", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.200.0.0/16", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
			}, []*v1.PluginHeadendEntry{entry("10.200.0.0/16", "fd00:1:1:1:0:1::")}, ""},
		{"receive prefixes default to the granted IPv4 headend prefixes",
			`{"behavior":65360,"receive_vrf":"vpn-b","headend_src_addr":"2001:db8::10"}`,
			withGrants(receiverGrants, func(g *cplane.Grants) {
				g.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("10.200.1.0/24")}
			}),
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.200.1.128/25", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
			}, []*v1.PluginHeadendEntry{entry("10.200.1.128/25", "fd00:1:1:1:0:1::")}, ""},
		{"malformed NLRI", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				r := sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
				r.OpaqueNLRI = r.OpaqueNLRI[:19]
				return r
			}, nil, ""},
		{"SID that is not IPv6", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "192.0.2.1",
					cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16})
			}, nil, ""},
		{"SID that does not parse", receiverConfig, receiverGrants,
			func(t *testing.T) cplane.Route {
				return sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00::1::2", uSIDArg)
			}, nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := &recordingHost{features: allFeatures}
			c, logs := newController(t, tc.config, tc.grants, host)
			c.Update([]cplane.Event{routeEvent(tc.route(t)), replayEvent(cplane.EventEndOfReplay)})
			sets := headendSets(t, host)
			if len(sets) != 1 {
				t.Fatalf("declared %d headend sets, want 1", len(sets))
			}
			if !protoSliceEqual(sets[0], tc.want) {
				t.Errorf("headends %v, want %v", sets[0], tc.want)
			}
			if tc.wantLog != "" && !logs.has(cplane.LogWarn, tc.wantLog) {
				t.Errorf("logs %v, want a warning %q", logs.lines, tc.wantLog)
			}
		})
	}
}

// Two peers announcing the same session yield one entry per trigger prefix.
func TestHeadendOneEntryPerTriggerPrefix(t *testing.T) {
	host := &recordingHost{features: allFeatures}
	c, _ := newController(t, receiverConfig, receiverGrants, host)
	c.Update([]cplane.Event{
		routeEvent(sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)),
		routeEvent(sessionRoute(t, "10.200.1.0/24", 1, "fd00::2", "fd00:2:2:2::", uSIDArg)),
		replayEvent(cplane.EventEndOfReplay),
	})
	sets := headendSets(t, host)
	if len(sets) != 1 || len(sets[0]) != 1 || sets[0][0].TriggerPrefix != "10.200.1.0/24" {
		t.Fatalf("headend sets %v, want one entry for 10.200.1.0/24", sets)
	}
	if seg := sets[0][0].Segments; len(seg) != 1 || (seg[0] != "fd00:1:1:1:0:1::" && seg[0] != "fd00:2:2:2:0:1::") {
		t.Errorf("segments %v, want one peer's SID with the argument", seg)
	}
}

func TestHeadendGating(t *testing.T) {
	route := func(t *testing.T) cplane.Event {
		return routeEvent(sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg))
	}
	t.Run("headend not granted", func(t *testing.T) {
		host := &recordingHost{features: allFeatures}
		c, _ := newController(t, receiverConfig,
			withGrants(receiverGrants, func(g *cplane.Grants) { g.Capabilities = []string{cplane.CapabilityAdvertise} }), host)
		c.Update([]cplane.Event{route(t), replayEvent(cplane.EventEndOfReplay)})
		if sets := headendSets(t, host); len(sets) != 0 {
			t.Fatalf("declared %d headend sets without the headend capability", len(sets))
		}
	})
	t.Run("no IPv4 receive scope", func(t *testing.T) {
		host := &recordingHost{features: allFeatures}
		c, _ := newController(t, `{"behavior":65360}`,
			withGrants(receiverGrants, func(g *cplane.Grants) { g.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")} }), host)
		c.Update([]cplane.Event{route(t), replayEvent(cplane.EventEndOfReplay)})
		if sets := headendSets(t, host); len(sets) != 1 || len(sets[0]) != 0 {
			t.Fatalf("headend sets %v with no IPv4 prefix to receive, want one empty set", sets)
		}
	})
	t.Run("no receive prefix inside the grants", func(t *testing.T) {
		// Re-registered with receive prefixes the grants do not hold: the
		// earlier instance's headends are removed with an empty set.
		host := &recordingHost{features: allFeatures}
		c, _ := newController(t, `{"behavior":65360,"receive_prefixes":["10.9.0.0/16"]}`, receiverGrants, host)
		c.Update([]cplane.Event{route(t), replayEvent(cplane.EventEndOfReplay)})
		if sets := headendSets(t, host); len(sets) != 1 || len(sets[0]) != 0 {
			t.Fatalf("headend sets %v, want one empty set", sets)
		}
	})
	t.Run("end of a non-BGP replay", func(t *testing.T) {
		host := &recordingHost{features: allFeatures}
		c, _ := newController(t, receiverConfig, receiverGrants, host)
		c.Update([]cplane.Event{route(t), {Kind: cplane.EventEndOfReplay, ReplaySource: "fdb"}})
		if len(host.decls) != 0 {
			t.Fatalf("declared %d sets before the BGP replay finished", len(host.decls))
		}
	})
	t.Run("host without headend VRFs", func(t *testing.T) {
		host := &recordingHost{features: cplane.FeatureOpaqueFamilies}
		c, logs := newController(t, receiverConfig, receiverGrants, host)
		c.Update([]cplane.Event{route(t), replayEvent(cplane.EventEndOfReplay)})
		if len(host.decls) != 0 {
			t.Fatalf("declared %d sets into the global VRF", len(host.decls))
		}
		if !logs.has(cplane.LogWarn, "opaquecontroller headend_v4: "+cplane.ErrNoHeadendVRF.Error()) {
			t.Errorf("logs %v, want the headend VRF warning", logs.lines)
		}
	})
}

// AdvertisedRoute requires a SID the host allocated, so an allocation event
// that clears the SID must not produce an advertisement without one.
func TestAdvertiseNeverWithoutSID(t *testing.T) {
	host := &recordingHost{features: allFeatures}
	c, _ := newController(t, senderConfig, senderGrants, host)
	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::")})
	c.Update([]cplane.Event{localSIDEvent("slice-session", "")})
	adv := host.declared(t, cplane.Advertise)
	if len(adv) != 1 {
		t.Fatalf("declared %d advertisement sets, want only the one for the allocated SID", len(adv))
	}
	for _, r := range adv[0].AdvertisedRoutes {
		if r.Srv6Sid == "" {
			t.Errorf("advertised %v without a SID", r)
		}
	}
}

// A nil log function is allowed: warnings are then dropped.
func TestNilLogFunction(t *testing.T) {
	host := &recordingHost{features: cplane.FeatureOpaqueFamilies}
	c, err := opaquecontroller.New([]byte(receiverConfig), receiverGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Update([]cplane.Event{
		routeEvent(sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)),
		replayEvent(cplane.EventEndOfReplay),
	})
	if len(host.decls) != 0 {
		t.Fatalf("declared %d sets into the global VRF", len(host.decls))
	}
}

// count is how many declarations of kind were sent and how many of them the
// host applied.
func (h *recordingHost) count(kind cplane.Kind) (sent, applied int) {
	for _, d := range h.decls {
		if d.kind == kind {
			sent++
			if !d.refused {
				applied++
			}
		}
	}
	return sent, applied
}

// A refused advertisement stays owed: Tick declares it again, saying the
// failure once at warning level, until the host applies it, and then stops.
func TestAdvertiseRetriedUntilApplied(t *testing.T) {
	host := &recordingHost{features: allFeatures, fail: map[cplane.Kind]int{cplane.Advertise: 2}}
	c, logs := newController(t, senderConfig, senderGrants, host)
	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::")})
	if sent, applied := host.count(cplane.Advertise); sent != 1 || applied != 0 {
		t.Fatalf("advertisements sent %d, applied %d, want one refused", sent, applied)
	}
	c.Tick(1)
	c.Tick(2)
	if sent, applied := host.count(cplane.Advertise); sent != 3 || applied != 1 {
		t.Fatalf("after two ticks, advertisements sent %d, applied %d, want 3 and 1", sent, applied)
	}
	c.Tick(3)
	c.Update(nil)
	if sent, _ := host.count(cplane.Advertise); sent != 3 {
		t.Fatalf("declared the applied advertisement again (%d sets)", sent)
	}
	if adv := host.declared(t, cplane.Advertise); len(adv[2].AdvertisedRoutes) != 2 {
		t.Fatalf("retried advertisement %v, want both sessions", adv[2].AdvertisedRoutes)
	}
	var warns, debugs int
	for _, line := range logs.lines {
		if strings.HasPrefix(line.msg, "opaquecontroller advertise: ") {
			switch line.level {
			case cplane.LogWarn:
				warns++
			case cplane.LogDebug:
				debugs++
			}
		}
	}
	if warns != 1 || debugs != 1 {
		t.Errorf("logged %d warnings and %d debug lines for two failures, want one of each: %v", warns, debugs, logs.lines)
	}
}

// A refused headend set is declared again at the next Tick, but not while a
// new BGP replay is still running.
func TestHeadendRetriedUntilApplied(t *testing.T) {
	host := &recordingHost{features: allFeatures, fail: map[cplane.Kind]int{cplane.HeadendV4: 1}}
	c, _ := newController(t, receiverConfig, receiverGrants, host)
	route := routeEvent(sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg))
	c.Update([]cplane.Event{route, replayEvent(cplane.EventEndOfReplay)})
	if sent, applied := host.count(cplane.HeadendV4); sent != 1 || applied != 0 {
		t.Fatalf("headend sets sent %d, applied %d, want one refused", sent, applied)
	}
	c.Tick(1)
	sets := headendSets(t, host)
	if sent, applied := host.count(cplane.HeadendV4); sent != 2 || applied != 1 ||
		!protoSliceEqual(sets[1], []*v1.PluginHeadendEntry{entry("10.200.1.0/24", "fd00:1:1:1:0:1::")}) {
		t.Fatalf("after a tick, headend sets sent %d, applied %d (%v), want the entry applied", sent, applied, sets)
	}
	c.Tick(2)
	if sent, _ := host.count(cplane.HeadendV4); sent != 2 {
		t.Fatalf("declared the applied headend set again (%d sets)", sent)
	}

	host.fail[cplane.HeadendV4] = 1
	c.Update([]cplane.Event{routeEvent(sessionRoute(t, "10.200.2.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg))})
	c.Update([]cplane.Event{replayEvent(cplane.EventStartOfReplay), route})
	c.Tick(3)
	if sent, applied := host.count(cplane.HeadendV4); sent != 3 || applied != 1 {
		t.Fatalf("during a replay, headend sets sent %d, applied %d, want the refused one only", sent, applied)
	}
	c.Update([]cplane.Event{replayEvent(cplane.EventEndOfReplay)})
	if sent, applied := host.count(cplane.HeadendV4); sent != 4 || applied != 2 {
		t.Fatalf("at the replay end, headend sets sent %d, applied %d, want 4 and 2", sent, applied)
	}
}

// The local SID is declared again at each Tick until its allocation event
// arrives, so an allocation refused after configure, or an event the host
// could not queue, is repeated.
func TestLocalSIDRedeclaredUntilAllocated(t *testing.T) {
	host := &recordingHost{features: allFeatures}
	c, logs := newController(t, senderConfig, senderGrants, host)
	if sent, _ := host.count(cplane.LocalSIDs); sent != 1 {
		t.Fatalf("New declared %d local SID sets, want 1", sent)
	}
	host.fail = map[cplane.Kind]int{cplane.LocalSIDs: 1}
	c.Tick(1)
	c.Tick(2)
	if sent, applied := host.count(cplane.LocalSIDs); sent != 3 || applied != 2 {
		t.Fatalf("local SID sets sent %d, applied %d, want 3 and 2", sent, applied)
	}
	if !logs.has(cplane.LogWarn, "opaquecontroller local sid: ") {
		t.Errorf("logs %v, want the local SID warning", logs.lines)
	}
	c.Update([]cplane.Event{localSIDEvent("another-plugin-sid", "fd00:1:1:99::")})
	c.Tick(3)
	if sent, _ := host.count(cplane.LocalSIDs); sent != 4 {
		t.Fatalf("another SID's event stopped the redeclaration (%d sets)", sent)
	}
	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::")})
	c.Tick(4)
	if sent, _ := host.count(cplane.LocalSIDs); sent != 4 {
		t.Fatalf("declared the local SID again after its event (%d sets)", sent)
	}
	for _, d := range host.declared(t, cplane.LocalSIDs) {
		if !protoSliceEqual(d.LocalSids, []*v1.PluginLocalSid{{Name: "slice-session", Locator: "main", Slot: 40, ArgumentLen: 32}}) {
			t.Errorf("declared local SIDs %v, want the configured one", d.LocalSids)
		}
	}
}

// Configured receive prefixes are clipped to the granted headend prefixes:
// the host refuses a whole headend set when one entry falls outside them, so
// one session outside them would otherwise stop every headend update.
func TestReceivePrefixesClippedToGrantedScope(t *testing.T) {
	tests := []struct {
		name    string
		receive string
		want    []*v1.PluginHeadendEntry
		wantLog string
	}{
		{"wider than the grant", `["10.0.0.0/8"]`,
			[]*v1.PluginHeadendEntry{entry("10.200.1.0/24", "fd00:1:1:1:0:1::")},
			"opaquecontroller: receive prefixes outside the granted headend prefixes: 10.0.0.0/8 narrowed to 1 granted prefixes"},
		{"partly outside the grant", `["10.200.1.0/24","10.9.0.0/16"]`,
			[]*v1.PluginHeadendEntry{entry("10.200.1.0/24", "fd00:1:1:1:0:1::")},
			"opaquecontroller: receive prefixes outside the granted headend prefixes: 10.9.0.0/16 dropped"},
		{"inside the grant", `["10.200.0.0/16"]`,
			[]*v1.PluginHeadendEntry{entry("10.200.1.0/24", "fd00:1:1:1:0:1::")}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := &recordingHost{features: allFeatures}
			c, logs := newController(t, `{"behavior":65360,"receive_vrf":"vpn-b","headend_src_addr":"2001:db8::10","receive_prefixes":`+tc.receive+`}`,
				receiverGrants, host)
			c.Update([]cplane.Event{
				routeEvent(sessionRoute(t, "10.200.1.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)),
				routeEvent(sessionRoute(t, "10.9.0.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)),
				replayEvent(cplane.EventEndOfReplay),
			})
			sets := headendSets(t, host)
			if len(sets) != 1 || !protoSliceEqual(sets[0], tc.want) {
				t.Fatalf("headend sets %v, want one set %v", sets, tc.want)
			}
			if tc.wantLog == "" && len(logs.lines) != 0 {
				t.Errorf("unexpected logs: %v", logs.lines)
			}
			if tc.wantLog != "" && !logs.has(cplane.LogWarn, tc.wantLog) {
				t.Errorf("logs %v, want a warning %q", logs.lines, tc.wantLog)
			}
		})
	}
}

// A declaration the host refuses to open is for a kind the registration does
// not grant, which no retry changes, so Tick does not repeat it.
func TestRefusedBeginIsNotRetried(t *testing.T) {
	host := &kindRefusingHost{recordingHost: recordingHost{features: allFeatures}, refuse: map[cplane.Kind]bool{}}
	grants := withGrants(senderGrants, func(g *cplane.Grants) {
		g.Capabilities = nil // unknown: every kind is tried
		g.HeadendPrefixes = []netip.Prefix{netip.MustParsePrefix("10.200.0.0/16")}
		g.VRFs = []string{"vpn-b"}
	})
	config := `{"behavior":65360,"locator":"main","vrf":"vpn-a","endpoint_slot":40,"argument_len":32,"next_hop":"2001:db8::1",
		"sessions":[{"prefix":"10.200.1.0/24","qfi":5,"session_arg":1}],"receive_vrf":"vpn-b"}`
	c := mustNew(t, config, grants, host)
	host.refuse = map[cplane.Kind]bool{cplane.Advertise: true, cplane.HeadendV4: true, cplane.LocalSIDs: true}
	c.Tick(1)
	c.Update([]cplane.Event{
		localSIDEvent("slice-session", "fd00:1:1:40::"),
		routeEvent(sessionRoute(t, "10.200.2.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)),
		replayEvent(cplane.EventEndOfReplay),
	})
	refusedOnce := host.refusals
	c.Tick(2)
	c.Tick(3)
	c.Update(nil)
	if host.refusals != refusedOnce {
		t.Fatalf("opened %d more refused declarations after the first refusal of each kind", host.refusals-refusedOnce)
	}
	if refusedOnce != 3 {
		t.Fatalf("refused %d declarations, want one of each kind", refusedOnce)
	}
}

func mustNew(t *testing.T, config string, grants cplane.Grants, host cplane.Host) *opaquecontroller.Controller {
	t.Helper()
	c, err := opaquecontroller.New([]byte(config), grants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// kindRefusingHost refuses to open declarations of the kinds in refuse.
type kindRefusingHost struct {
	recordingHost
	refuse   map[cplane.Kind]bool
	refusals int
}

func (h *kindRefusingHost) Begin(kind cplane.Kind) uint64 {
	if h.refuse[kind] {
		h.refusals++
		return 0
	}
	return h.recordingHost.Begin(kind)
}

// The clipping warning names a few prefixes and counts the rest: the host
// refuses a log line longer than 4096 bytes, which would hide it.
func TestClippingWarningStaysShort(t *testing.T) {
	var receive []string
	for i := range 300 {
		receive = append(receive, fmt.Sprintf(`"10.%d.%d.0/24"`, 1+i/256, i%256))
	}
	host := &recordingHost{features: allFeatures}
	_, logs := newController(t, `{"receive_prefixes":[`+strings.Join(receive, ",")+`]}`, receiverGrants, host)
	want := "opaquecontroller: receive prefixes outside the granted headend prefixes: " +
		"10.1.0.0/24 dropped, 10.1.1.0/24 dropped, 10.1.2.0/24 dropped, 10.1.3.0/24 dropped, " +
		"10.1.4.0/24 dropped, 10.1.5.0/24 dropped, 10.1.6.0/24 dropped, 10.1.7.0/24 dropped and 292 more"
	if len(logs.lines) != 1 || logs.lines[0].msg != want {
		t.Fatalf("logs %v, want %q", logs.lines, want)
	}
}

func TestValidPrefixesSurviveBadCIDRs(t *testing.T) {
	h := &recordingHost{features: allFeatures}
	g := senderGrants
	g.Capabilities = []string{"headend", "local_sid", "advertise"}
	g.HeadendPrefixes = receiverGrants.HeadendPrefixes
	cfg := strings.Replace(senderConfig, "10.200.1.0/24", "bad-session", 1)
	cfg = strings.Replace(cfg, "{", `{"receive_prefixes":["bad-scope","10.200.0.0/16"],`, 1)
	c, logs := newController(t, cfg, g, h)
	r := sessionRoute(t, "10.200.3.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::"), replayEvent(cplane.EventStartOfReplay), routeEvent(r), replayEvent(cplane.EventEndOfReplay)})
	adv, heads := h.declared(t, cplane.Advertise), headendSets(t, h)
	if len(adv) != 1 || len(adv[0].AdvertisedRoutes) != 1 || len(heads) != 1 || len(heads[0]) != 1 || len(logs.lines) != 1 || !strings.Contains(logs.lines[0].msg, "bad-session") || !strings.Contains(logs.lines[0].msg, "bad-scope") {
		t.Fatalf("advertisements %v, headends %v, logs %v", adv, heads, logs.lines)
	}
}

func TestIndependentDirections(t *testing.T) {
	g := senderGrants
	g.Capabilities = []string{"headend", "local_sid", "advertise"}
	g.HeadendPrefixes = receiverGrants.HeadendPrefixes
	for _, tc := range []struct {
		key, config string
		send        bool
	}{
		{"receive_vrf", strings.Replace(senderConfig, "{", `{"receive_vrf":"blue",`, 1), true},
		{"headend_src_addr", strings.Replace(senderConfig, "{", `{"headend_src_addr":"fe80::1",`, 1), true},
		{"next_hop", strings.Replace(senderConfig, "2001:db8::1", "", 1), false},
		{"behavior", strings.Replace(senderConfig, "65360", "65361", 1), false},
	} {
		t.Run(tc.key, func(t *testing.T) {
			h := &recordingHost{features: allFeatures}
			c, logs := newController(t, tc.config, g, h)
			r := sessionRoute(t, "10.200.3.0/24", 1, "fd00::1", "fd00:1:1:1::", uSIDArg)
			if tc.key == "behavior" {
				r.EndpointBehavior++
			}
			c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::"), replayEvent(cplane.EventStartOfReplay), routeEvent(r), replayEvent(cplane.EventEndOfReplay)})
			c.Tick(1)
			adv, heads := h.declared(t, cplane.Advertise), headendSets(t, h)
			if len(adv) != 1 || len(heads) != 1 || (len(adv[0].AdvertisedRoutes) > 0) != tc.send || (len(heads[0]) > 0) == tc.send {
				t.Fatalf("advertisements %v, headends %v", adv, heads)
			}
			if len(logs.lines) != 1 || logs.lines[0].level != cplane.LogWarn || !strings.Contains(logs.lines[0].msg, tc.key) {
				t.Fatalf("warnings %v", logs.lines)
			}
		})
	}
}

func TestRepeatedPrefix(t *testing.T) {
	h := &recordingHost{features: allFeatures}
	cfg := strings.Replace(senderConfig, "10.200.2.9", "10.200.1.9", 1)
	c, logs := newController(t, cfg, senderGrants, h)
	c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::")})
	a := h.declared(t, cplane.Advertise)
	if len(a) != 1 || len(a[0].AdvertisedRoutes) != 2 || len(logs.lines) != 1 || !logs.has(cplane.LogWarn, "opaquecontroller: sessions for 10.200.1.0/24") {
		t.Fatalf("advertisements %v, warnings %v", a, logs.lines)
	}
}

func TestNarrowArgument(t *testing.T) {
	for _, width := range []int{1, 16, 31} {
		host := &recordingHost{features: allFeatures}
		cfg := strings.Replace(senderConfig, `"argument_len":32`, fmt.Sprintf(`"argument_len":%d`, width), 1)
		c, logs := newController(t, cfg, senderGrants, host)
		c.Update([]cplane.Event{localSIDEvent("slice-session", "fd00:1:1:40::")})
		adv := host.declared(t, cplane.Advertise)
		if len(adv) != 1 || len(adv[0].AdvertisedRoutes) != 2 || len(logs.lines) != 1 || !logs.has(cplane.LogWarn, fmt.Sprintf("opaquecontroller: argument_len %d", width)) || !strings.Contains(logs.lines[0].msg, "32 bits") {
			t.Fatalf("width %d: advertisements %v, warnings %v", width, adv, logs.lines)
		}
	}
}
