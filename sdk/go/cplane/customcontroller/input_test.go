package customcontroller

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
	"google.golang.org/protobuf/proto"
)

const hostFeatures = cplane.FeatureBGPPath | cplane.FeatureInputContexts

var policyGrants = cplane.Grants{Capabilities: []string{"headend", "local_sid"}, Behaviors: []uint32{0x8001}}

const policyConfig = `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1"}}`

// envelope encodes the input envelope as the host does: version first, then
// the payload, codec, contexts and max_paths.
func envelope(payload []byte, codec string) []byte {
	var context, out wire.Encoder
	context.String(1, "vpn")
	context.String(2, "vpnv4")
	out.Uint(1, 1)
	out.Bytes(2, payload)
	out.String(3, codec)
	out.Message(4, context)
	out.Uint(5, 4096)
	return out
}

func countingFeatures(calls *int) func() uint64 {
	return func() uint64 {
		*calls++
		return hostFeatures
	}
}

// compositionHost records declarations and refuses them on request.
type compositionHost struct {
	recordingHost
	refuseBegin  bool // as the host does while the input is incomplete
	commitStatus cplane.Status
	refused      int // composition begins refused
	refusedSIDs  int
}

func (h *compositionHost) Begin(kind cplane.Kind) uint64 {
	if h.refuseBegin && kind == cplane.CompositionSet {
		h.refused++
		return 0
	}
	if h.refuseBegin && kind == cplane.LocalSIDs {
		h.refusedSIDs++
		return 0
	}
	return h.recordingHost.Begin(kind)
}
func (h *compositionHost) Commit(id uint64) cplane.Status {
	if h.calls[id-1].kind == cplane.CompositionSet {
		return h.commitStatus
	}
	return cplane.StatusOK
}

func (h *compositionHost) compositions(t *testing.T) []*v1.PluginApplyChunk {
	t.Helper()
	var out []*v1.PluginApplyChunk
	for _, call := range h.calls {
		if call.kind != cplane.CompositionSet {
			continue
		}
		var msg v1.PluginApplyChunk
		if err := proto.Unmarshal(call.data, &msg); err != nil {
			t.Fatal(err)
		}
		out = append(out, &msg)
	}
	return out
}

func (h *compositionHost) last(t *testing.T) *v1.PluginApplyChunk {
	t.Helper()
	all := h.compositions(t)
	if len(all) == 0 {
		t.Fatal("no composition declared")
	}
	return all[len(all)-1]
}

type logLines []string

func (l *logLines) log(_ cplane.LogLevel, line string) { *l = append(*l, line) }
func (l logLines) count(part string) int {
	n := 0
	for _, line := range l {
		if strings.Contains(line, part) {
			n++
		}
	}
	return n
}

func policyController(t *testing.T, host cplane.Host, grants cplane.Grants, log *logLines) *Controller {
	t.Helper()
	var calls int
	c, err := NewFromConfigure(envelope([]byte(policyConfig), cplane.BGPPathCodec), countingFeatures(&calls), grants, &cplane.Client{Host: host}, log.log)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func vpnRoute(prefix, sid string, key string, contexts ...string) cplane.Route {
	return cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: prefix, Peer: "192.0.2.1", SRv6SID: sid, EndpointBehavior: 0x8001, Contexts: contexts,
		BGPPath: &cplane.BGPPath{Codec: cplane.BGPPathCodec, AFI: 1, SAFI: 128, RouteKey: []byte(key)}}
}

func withdrawal(route cplane.Route, keyOnly bool) cplane.Route {
	if keyOnly {
		return cplane.Route{Family: route.Family, Peer: route.Peer, Withdraw: true, BGPPath: route.BGPPath}
	}
	route.Withdraw, route.SRv6SID, route.EndpointBehavior, route.Contexts = true, "", 0, nil
	return route
}

func routes(rs ...cplane.Route) []cplane.Event {
	out := make([]cplane.Event, len(rs))
	for i, r := range rs {
		out[i] = cplane.Event{Kind: cplane.EventRoute, Route: r}
	}
	return out
}

func replay(rs ...cplane.Route) []cplane.Event {
	out := []cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}}
	out = append(out, routes(rs...)...)
	return append(out, cplane.Event{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource})
}

func declared(msg *v1.PluginApplyChunk) map[string]string {
	out := map[string]string{}
	for _, h := range msg.ForwardingHeadends {
		out[h.Entry.TriggerPrefix] = h.Context + " " + strings.Join(h.Entry.Segments, ",") + " " + h.Entry.SrcAddr
	}
	return out
}

// A registration with an input policy passes the envelope; its payload is the
// same configuration a registration without a policy passes directly.
func TestNewFromConfigureReadsTheEnvelopePayload(t *testing.T) {
	payload := []byte(`{"schema_version":1,"routing":{"behavior":32769,"headend_prefixes":["10.0.0.0/8"],"headend_source":"fd00:feed::1"}}`)
	direct, err := New(payload, policyGrants, &cplane.Client{Host: &recordingHost{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	wrapped, err := NewFromConfigure(envelope(payload, cplane.BGPPathCodec), countingFeatures(&calls), policyGrants, &cplane.Client{Host: &recordingHost{}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(wrapped.config, direct.config) || calls != 1 || !wrapped.composition || direct.composition {
		t.Fatalf("envelope gave %+v (features read %d times, composition %v), want %+v", wrapped.config, calls, wrapped.composition, direct.config)
	}
}

// Without an envelope the bytes decode, and fail, exactly as in New, and the
// host's input features are not consulted.
func TestNewFromConfigureWithoutAnEnvelopeIsNew(t *testing.T) {
	grants := cplane.Grants{Behaviors: []uint32{0x8001}}
	for _, data := range [][]byte{nil, []byte(`{"schema_version":1}`), []byte(" \n{\"schema_version\":1}"), []byte(`not json`), []byte(`{"schema_version":1,"routing":{"typo":1}}`)} {
		_, wantErr := New(data, grants, &cplane.Client{Host: &recordingHost{}}, nil)
		var calls int
		c, err := NewFromConfigure(data, countingFeatures(&calls), grants, &cplane.Client{Host: &recordingHost{}}, nil)
		if (err == nil) != (wantErr == nil) || (err != nil && err.Error() != wantErr.Error()) {
			t.Fatalf("%q: got %v, want %v", data, err, wantErr)
		}
		if calls != 0 || (c != nil && c.composition) {
			t.Fatalf("%q: read as an envelope", data)
		}
	}
}

// What a policy cannot carry is refused at configure, with the reason.
func TestNewFromConfigureRefusesWhatAPolicyCannotCarry(t *testing.T) {
	advertise := `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","locator":"main","slot":33,"prefix":"10.7.0.0/24","vrf":"blue","next_hop":"2001:db8::1"}}`
	grants := cplane.Grants{Capabilities: []string{"headend", "advertise", "local_sid"}, Behaviors: []uint32{0x8001}}
	for _, tc := range []struct {
		data []byte
		want string
	}{
		{envelope(nil, "other-codec"), "codec"},
		{envelope([]byte(`{"schema_version":2}`), cplane.BGPPathCodec), "schema_version"},
		{envelope([]byte(advertise), cplane.BGPPathCodec), "register without an input policy to advertise"},
		{envelope(nil, cplane.BGPPathCodec), "routing.headend_source is required"},
		{envelope([]byte(`{"schema_version":1,"routing":{"headend_source":"10.0.0.1"}}`), cplane.BGPPathCodec), "routing.headend_source"},
	} {
		var calls int
		_, err := NewFromConfigure(tc.data, countingFeatures(&calls), grants, &cplane.Client{Host: &recordingHost{}}, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("got %v, want an error naming %q", err, tc.want)
		}
	}
	// Without a policy the same advertising configuration is accepted.
	if _, err := New([]byte(advertise), grants, &cplane.Client{Host: &recordingHost{}}, nil); err != nil {
		t.Fatal(err)
	}
}

func lastHeadendDeclaration(t *testing.T, h *recordingHost) []byte {
	t.Helper()
	for i := len(h.calls) - 1; i >= 0; i-- {
		if h.calls[i].kind == cplane.HeadendV4 {
			return h.calls[i].data
		}
	}
	t.Fatal("no headend declaration")
	return nil
}

// With max_batch_events above 1 the host hands the controller several route
// events in one call. The final declaration is the one the same events give
// one at a time, including an update and a withdrawal of the same prefix in
// one group, and withdrawals that name a path only by its BGP identity.
func TestGroupedEventsDeclareLikeSingleEvents(t *testing.T) {
	a, b, c := vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "vpn"), vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "vpn"), vpnRoute("10.1.2.0/24", "fd00:2::3", "c", "vpn")
	aMoved := a
	aMoved.SRv6SID = "fd00:3::1"
	for _, keyOnly := range []bool{false, true} {
		events := routes(a, b, c, aMoved, withdrawal(c, keyOnly), withdrawal(b, keyOnly), b)
		t.Run("without a policy", func(t *testing.T) {
			grants := cplane.Grants{Capabilities: []string{"headend"}, Behaviors: []uint32{0x8001}}
			hosts := []*recordingHost{{}, {}}
			grouped, _ := New(nil, grants, &cplane.Client{Host: hosts[0]}, nil)
			single, _ := New(nil, grants, &cplane.Client{Host: hosts[1]}, nil)
			grouped.Update(events)
			for _, ev := range events {
				single.Update([]cplane.Event{ev})
			}
			if got, want := lastHeadendDeclaration(t, hosts[0]), lastHeadendDeclaration(t, hosts[1]); !reflect.DeepEqual(got, want) {
				t.Fatalf("key-only %v: grouped declaration %x differs from one at a time %x", keyOnly, got, want)
			}
		})
		t.Run("under a policy", func(t *testing.T) {
			hosts := []*compositionHost{{}, {}}
			var logs logLines
			grouped, single := policyController(t, hosts[0], policyGrants, &logs), policyController(t, hosts[1], policyGrants, &logs)
			grouped.Update(events)
			for _, ev := range events {
				single.Update([]cplane.Event{ev})
			}
			got, want := hosts[0].last(t), hosts[1].last(t)
			if len(hosts[0].compositions(t)) != 1 || !reflect.DeepEqual(got.ForwardingHeadends, want.ForwardingHeadends) {
				t.Fatalf("key-only %v: grouped %v differs from one at a time %v", keyOnly, got, want)
			}
			if d := declared(got); len(d) != 2 || d["10.1.0.0/24"] != "vpn fd00:3::1 fd00:feed::1" || d["10.1.1.0/24"] != "vpn fd00:2::2 fd00:feed::1" {
				t.Fatalf("key-only %v: declared %v, want the moved A and the restored B", keyOnly, d)
			}
		})
	}
}

// A path granted in several contexts is declared in the first, in the host's
// order. When the path's contexts change, or another path is chosen for the
// prefix, the next declaration carries the new first context.
func TestHeadendContextFollowsTheChosenPath(t *testing.T) {
	host := &compositionHost{}
	var logs logLines
	c := policyController(t, host, policyGrants, &logs)
	both := vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue", "red")
	c.Update(routes(both))
	if d := declared(host.last(t)); d["10.1.0.0/24"] != "blue fd00:2::1 fd00:feed::1" {
		t.Fatalf("declared %v, want the first context", d)
	}
	moved := both
	moved.Contexts = []string{"red"}
	c.Update(routes(moved))
	if d := declared(host.last(t)); d["10.1.0.0/24"] != "red fd00:2::1 fd00:feed::1" {
		t.Fatalf("declared %v, want the path's new context", d)
	}
	// A second path for the prefix, from a peer that sorts later, is not
	// chosen until the first is withdrawn.
	other := vpnRoute("10.1.0.0/24", "fd00:9::1", "a", "green")
	other.Peer = "192.0.2.9"
	c.Update(routes(other))
	if d := declared(host.last(t)); d["10.1.0.0/24"] != "red fd00:2::1 fd00:feed::1" {
		t.Fatalf("declared %v, want the chosen path unchanged", d)
	}
	c.Update(routes(withdrawal(moved, true)))
	if d := declared(host.last(t)); d["10.1.0.0/24"] != "green fd00:9::1 fd00:feed::1" {
		t.Fatalf("declared %v, want the remaining path and its context", d)
	}
}

// The revision grows with every declaration of an instance, across replays,
// because the host refuses a revision below the last one it was given.
func TestCompositionRevisionGrowsAcrossReplays(t *testing.T) {
	host := &compositionHost{}
	var logs logLines
	c := policyController(t, host, policyGrants, &logs)
	route := vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "vpn")
	c.Update(replay(route))
	c.Update(routes(vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "vpn")))
	c.Update(replay(route))
	var revisions []uint64
	for _, msg := range host.compositions(t) {
		revisions = append(revisions, msg.DesiredRevision)
	}
	if !reflect.DeepEqual(revisions, []uint64{1, 2, 3}) || len(declared(host.last(t))) != 1 {
		t.Fatalf("revisions %v, last %v; want one increasing revision per declaration and the replayed set", revisions, declared(host.last(t)))
	}
}

// Under a policy the host refuses to open a declaration while the input is
// incomplete, which only a replay clears. The controller says so once,
// does not retry on events or ticks, and declares the whole set when the next
// replay ends.
func TestRefusedCompositionWaitsForTheNextReplay(t *testing.T) {
	host := &compositionHost{refuseBegin: true}
	var logs logLines
	c := policyController(t, host, policyGrants, &logs)
	c.Update(routes(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "vpn")))
	c.Tick(1)
	c.Update(routes(vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "vpn")))
	c.Tick(2)
	if host.refused != 1 || logs.count("input not ready") != 1 {
		t.Fatalf("%d refused declarations, %d log lines; want one of each", host.refused, logs.count("input not ready"))
	}
	host.refuseBegin = false
	c.Update(replay(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "vpn"), vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "vpn")))
	if d := declared(host.last(t)); len(d) != 2 || len(host.compositions(t)) != 1 {
		t.Fatalf("declared %v in %d compositions, want both prefixes once after the replay", d, len(host.compositions(t)))
	}
}

// A refusal of another kind is reported once and not retried on ticks: a
// composition the host rejected is declared again on the next route change,
// and a registration without the headend capability never declares one.
func TestOtherCompositionRefusalsAreNotRetriedForever(t *testing.T) {
	host := &compositionHost{commitStatus: cplane.StatusInvalid}
	var logs logLines
	c := policyController(t, host, policyGrants, &logs)
	c.Update(routes(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "vpn")))
	for i := int64(0); i < 5; i++ {
		c.Tick(i)
	}
	if n := len(host.compositions(t)); n != 1 || logs.count("commit") != 1 {
		t.Fatalf("%d compositions and %d failures logged after ticks, want one", n, logs.count("commit"))
	}
	c.Update(routes(vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "vpn")))
	if n := len(host.compositions(t)); n != 2 {
		t.Fatalf("%d compositions after a route change, want it declared again", n)
	}

	noHeadend := &compositionHost{}
	logs = nil
	c = policyController(t, noHeadend, cplane.Grants{Capabilities: []string{"local_sid"}, Behaviors: []uint32{0x8001}}, &logs)
	c.Update(replay(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "vpn")))
	c.Tick(1)
	if len(noHeadend.compositions(t)) != 0 || logs.count("headend unavailable") != 1 {
		t.Fatalf("%d compositions, %d log lines; want none and one", len(noHeadend.compositions(t)), logs.count("headend unavailable"))
	}
}

// Under a policy a route the host delivered without a context, which the
// host does not do, is not steered: it could not be declared.
func TestPolicyRouteWithoutContextIsNotSteered(t *testing.T) {
	host := &compositionHost{}
	var logs logLines
	c := policyController(t, host, policyGrants, &logs)
	c.Update(routes(vpnRoute("10.1.0.0/24", "fd00:2::1", "a")))
	for _, msg := range host.compositions(t) {
		if len(msg.ForwardingHeadends) != 0 {
			t.Fatalf("declared %v for a route without a context", declared(msg))
		}
	}
}

// The host refuses a whole composition with one segment that is not an
// SRv6 node address. A peer's route with such a SID is skipped, so the other
// routes are still declared and a later withdrawal still reaches the host.
func TestRouteWithAnUnusableSIDLeavesTheRestDeclared(t *testing.T) {
	host := &compositionHost{}
	var logs logLines
	c := policyController(t, host, policyGrants, &logs)
	good := vpnRoute("10.2.0.0/24", "fd00:2::1", "b", "vpn")
	c.Update(replay(vpnRoute("10.1.0.0/24", "fe80::1", "a", "vpn"), vpnRoute("10.3.0.0/24", "::ffff:192.0.2.1", "c", "vpn"), good))
	if d := declared(host.last(t)); len(d) != 1 || d["10.2.0.0/24"] != "vpn fd00:2::1 fd00:feed::1" {
		t.Fatalf("declared %v, want only 10.2.0.0/24", d)
	}
	if logs.count("not an SRv6 node address") != 2 {
		t.Fatalf("logs = %v", logs)
	}
	c.Update(routes(withdrawal(good, false)))
	if d := declared(host.last(t)); len(d) != 0 {
		t.Fatalf("declared %v after the withdrawal, want nothing", d)
	}
}

// The path chosen for a prefix is the preferred one among the paths whose
// segment can be declared. A path with a lower RD but a SID the host refuses
// neither hides the usable path nor makes the host refuse the composition;
// when it becomes usable it is chosen, and when it turns unusable again the
// other path comes back.
func TestUnusablePreferredPathLeavesTheUsableOneChosen(t *testing.T) {
	host := &compositionHost{}
	var logs logLines
	c := policyController(t, host, policyGrants, &logs)
	usable := vpnRoute("10.2.0.0/24", "fd00:2::1", "pe2", "vpn")
	usable.RD = "65000:2"
	preferred := vpnRoute("10.2.0.0/24", "fe80::1", "pe1", "vpn")
	c.Update(routes(usable, preferred))
	if d := declared(host.last(t)); len(d) != 1 || d["10.2.0.0/24"] != "vpn fd00:2::1 fd00:feed::1" {
		t.Fatalf("declared %v, want the usable path of 10.2.0.0/24", d)
	}
	if logs.count("not an SRv6 node address") != 1 {
		t.Fatalf("logs = %v", logs)
	}
	fixed := preferred
	fixed.SRv6SID = "fd00:1::1"
	c.Update(routes(fixed))
	if d := declared(host.last(t)); d["10.2.0.0/24"] != "vpn fd00:1::1 fd00:feed::1" {
		t.Fatalf("declared %v, want the preferred path once usable", d)
	}
	c.Update(routes(preferred))
	if d := declared(host.last(t)); d["10.2.0.0/24"] != "vpn fd00:2::1 fd00:feed::1" {
		t.Fatalf("declared %v, want the usable path back", d)
	}
}

// With headend_argument_len a path whose SID Structure has no room for the
// argument cannot be declared. A preferred path without one does not remove
// the entry another path gives the prefix, in a composition and in groups.
func TestPathWithoutRoomForTheArgumentLeavesTheOtherChosen(t *testing.T) {
	const argConfig = `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_argument_len":8,"headend_argument":1%s}}`
	structure := cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 8}
	pe2 := sourced(vpnRoute("10.2.0.0/24", "fd00:2::", "pe2", "vpn"), 2)
	pe2.RD, pe2.SIDStructure = "65000:2", structure
	pe1 := sourced(vpnRoute("10.2.0.0/24", "fd00:1::", "pe1", "vpn"), 1)
	for _, groups := range []bool{false, true} {
		extra := ""
		if groups {
			extra = `,"headend_groups":true`
		}
		host := &compositionHost{}
		var logs logLines
		var calls int
		c, err := NewFromConfigure(envelope([]byte(fmt.Sprintf(argConfig, extra)), cplane.BGPPathCodec), countingFeatures(&calls), policyGrants, &cplane.Client{Host: host}, logs.log)
		if err != nil {
			t.Fatal(err)
		}
		c.Update(routes(pe2))
		c.Update(routes(pe1))
		if groups {
			got := groupDeclarations(t, &host.recordingHost)
			want := "10.2.0.0/24 vpn fd00:2:0:0:100:: 2"
			if len(got) != 1 || !slices.Equal(got[0].groups, []string{want}) {
				t.Fatalf("groups: declarations %v, want only %q", got, want)
			}
		} else if d := declared(host.last(t)); d["10.2.0.0/24"] != "vpn fd00:2:0:0:100:: fd00:feed::1" {
			t.Fatalf("composition: declared %v, want PE2's path with the argument", d)
		}
		if logs.count("skipping a path for 10.2.0.0/24") != 1 {
			t.Fatalf("groups=%t: logs = %v", groups, logs)
		}
	}
}

func localSIDDeclarations(h *compositionHost) int {
	n := 0
	for _, call := range h.calls {
		if call.kind == cplane.LocalSIDs {
			n++
		}
	}
	return n
}

// Under a policy an incomplete input releases the plugin's local SIDs without
// telling it, so each BGP replay declares the local SID again, once. Ticks do
// not, and without a policy a replay does not either.
func TestPolicyReplayDeclaresTheLocalSIDAgain(t *testing.T) {
	allocating := []byte(`{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","locator":"main","slot":33}}`)
	allocated := cplane.Event{Kind: cplane.EventLocalSID, LocalSID: cplane.LocalSIDAllocated{Name: localSIDName, SID: "fd00:1::33"}}
	for _, policy := range []bool{true, false} {
		host := &compositionHost{}
		data := allocating
		if policy {
			data = envelope(allocating, cplane.BGPPathCodec)
		}
		var calls int
		c, err := NewFromConfigure(data, countingFeatures(&calls), policyGrants, &cplane.Client{Host: host}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c.Update([]cplane.Event{allocated})
		c.Tick(1)
		c.Update(replay(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "vpn")))
		c.Tick(2)
		c.Update(replay())
		want := 1
		if policy {
			want = 3
		}
		if got := localSIDDeclarations(host); got != want {
			t.Fatalf("policy %v: %d local SID declarations, want %d", policy, got, want)
		}
	}
}

// A local SID declaration refused while the input is incomplete is made again
// when the next replay ends, and the allocation it reports is used.
func TestPolicyLocalSIDRefusedWhileIncompleteComesBack(t *testing.T) {
	host := &compositionHost{refuseBegin: true}
	var calls int
	data := envelope([]byte(`{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","locator":"main","slot":33}}`), cplane.BGPPathCodec)
	c, err := NewFromConfigure(data, countingFeatures(&calls), policyGrants, &cplane.Client{Host: host}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Tick(1)
	if localSIDDeclarations(host) != 0 || host.refusedSIDs != 1 {
		t.Fatalf("%d declarations, %d refusals before the replay; want one refusal and no retry on ticks", localSIDDeclarations(host), host.refusedSIDs)
	}
	host.refuseBegin = false
	c.Update(replay())
	c.Update([]cplane.Event{{Kind: cplane.EventLocalSID, LocalSID: cplane.LocalSIDAllocated{Name: localSIDName, SID: "fd00:1::33"}}})
	if localSIDDeclarations(host) != 1 || c.allocatedSID != "fd00:1::33" {
		t.Fatalf("%d declarations, allocated %q after the replay", localSIDDeclarations(host), c.allocatedSID)
	}
}
