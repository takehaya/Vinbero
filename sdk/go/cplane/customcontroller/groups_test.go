package customcontroller

import (
	"fmt"
	"runtime"
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

const groupsConfig = `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_groups":true}}`

func groupsController(t *testing.T, host cplane.Host, log *logLines) *Controller {
	t.Helper()
	var calls int
	logf := func(cplane.LogLevel, string) {}
	if log != nil {
		logf = log.log
	}
	c, err := NewFromConfigure(envelope([]byte(groupsConfig), cplane.BGPPathCodec), countingFeatures(&calls), policyGrants, &cplane.Client{Host: host}, logf)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// declaration is one groups transaction the host saw: each group as "key
// context segment sources", sorted, and whether it stated the declaration
// complete.
type declaration struct {
	groups   []string
	complete bool
}

func (d declaration) String() string {
	if d.complete {
		return fmt.Sprintf("%q+complete", d.groups)
	}
	return fmt.Sprintf("%q", d.groups)
}

func groupDeclarations(t *testing.T, h *recordingHost) []declaration {
	t.Helper()
	var out []declaration
	for _, call := range h.calls {
		if call.kind != cplane.Groups {
			continue
		}
		var msg v1.PluginApplyChunk
		if err := proto.Unmarshal(call.data, &msg); err != nil {
			t.Fatal(err)
		}
		d := declaration{complete: msg.GroupsComplete}
		for _, g := range msg.GroupReplaces {
			line := g.Key + " " + g.Context
			for _, h := range g.Headends {
				line += " " + strings.Join(h.Segments, ",")
			}
			for _, s := range g.Sources {
				line += " " + string(rune('0'+s))
			}
			d.groups = append(d.groups, line)
		}
		slices.Sort(d.groups)
		out = append(out, d)
	}
	return out
}

func wantDeclarations(t *testing.T, h *recordingHost, want ...declaration) {
	t.Helper()
	got := groupDeclarations(t, h)
	if !slices.EqualFunc(got, want, func(a, b declaration) bool {
		return a.complete == b.complete && slices.Equal(a.groups, b.groups)
	}) {
		t.Fatalf("declarations\n got %v\nwant %v", got, want)
	}
}

func decl(complete bool, groups ...string) declaration {
	return declaration{groups: groups, complete: complete}
}

func sourced(r cplane.Route, handle uint64) cplane.Route {
	r.SourceHandle = handle
	return r
}

// With headend_groups each route change declares only the prefix it
// touches, built from the chosen path, named as the group's source; a
// prefix left with no path is declared empty. A replay declares every
// prefix that has an entry and states the declaration complete.
func TestGroupsDeclareOnlyTheChangedPrefixes(t *testing.T) {
	host := &recordingHost{}
	c := groupsController(t, host, nil)
	a := sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1)
	b := sourced(vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "blue"), 2)
	c.Update(routes(a, b))
	moved := a
	moved.SRv6SID = "fd00:3::1"
	c.Update(routes(moved))
	c.Update(routes(withdrawal(b, true)))
	c.Update(replay(moved))
	wantDeclarations(t, host,
		decl(false, "10.1.0.0/24 blue fd00:2::1 1", "10.1.1.0/24 blue fd00:2::2 2"),
		decl(false, "10.1.0.0/24 blue fd00:3::1 1"),
		decl(false, "10.1.1.0/24 "),
		decl(true, "10.1.0.0/24 blue fd00:3::1 1"),
	)
	for _, call := range host.calls {
		if call.kind == cplane.CompositionSet {
			t.Fatal("a groups controller declared a composition")
		}
	}
}

// The second path of a prefix does not change its group until it is the
// one chosen; then the group names it as its source.
func TestGroupFollowsTheChosenPath(t *testing.T) {
	host := &recordingHost{}
	c := groupsController(t, host, nil)
	first := sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1)
	other := sourced(vpnRoute("10.1.0.0/24", "fd00:9::1", "b", "green"), 2)
	other.Peer = "192.0.2.9"
	c.Update(routes(first))
	c.Update(routes(other))
	c.Update(routes(withdrawal(first, true)))
	wantDeclarations(t, host,
		decl(false, "10.1.0.0/24 blue fd00:2::1 1"),
		decl(false, "10.1.0.0/24 blue fd00:2::1 1"),
		decl(false, "10.1.0.0/24 green fd00:9::1 2"),
	)
}

// headend_groups is for a registration with an input policy.
func TestGroupsNeedAnInputPolicy(t *testing.T) {
	_, err := New([]byte(groupsConfig), policyGrants, &cplane.Client{Host: &recordingHost{}}, nil)
	if err == nil || !strings.Contains(err.Error(), "headend_groups") {
		t.Fatalf("err = %v, want headend_groups refused without a policy", err)
	}
}

// failingHost refuses groups begins while refuseBegin is set, fails every
// put of a groups transaction while failPut is set, and answers a groups
// commit with commit.
type failingHost struct {
	recordingHost
	refuseBegin, failPut bool
	commit               cplane.Status
}

func (h *failingHost) Begin(kind cplane.Kind) uint64 {
	if h.refuseBegin && kind == cplane.Groups {
		return 0
	}
	return h.recordingHost.Begin(kind)
}
func (h *failingHost) Put(id uint64, data []byte) cplane.Status {
	if h.failPut && h.calls[id-1].kind == cplane.Groups {
		return cplane.StatusInvalid
	}
	return h.recordingHost.Put(id, data)
}
func (h *failingHost) Commit(id uint64) cplane.Status {
	if h.calls[id-1].kind == cplane.Groups {
		return h.commit
	}
	return cplane.StatusOK
}

func (h *failingHost) recover() { h.commit, h.failPut = cplane.StatusOK, false }

// groupFailures are the ways the host takes nothing of a groups commit.
var groupFailures = map[string]func(*failingHost){
	"refused, nothing kept": func(h *failingHost) { h.commit = cplane.StatusDenied },
	"host failure":          func(h *failingHost) { h.commit = cplane.StatusInternal },
	"failed put":            func(h *failingHost) { h.failPut = true },
}

// A commit the host does not take is logged once and never declared again
// by the plugin: not on ticks, not with the next route change, which
// declares only its own prefix. The host's replay is the repair: its end
// declares every prefix and states the declaration complete. The rule needs
// no tick (earlier: a registration without ticks never declared again).
func TestGroupsFailedCommitIsNotDeclaredAgain(t *testing.T) {
	for name, fail := range groupFailures {
		t.Run(name, func(t *testing.T) {
			var log logLines
			host := &failingHost{}
			c := groupsController(t, host, &log)
			a := sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1)
			b := sourced(vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "blue"), 2)
			fail(host)
			c.Update(routes(a, b))
			if n := log.count("the host replays the input"); n != 1 {
				t.Fatalf("%d warnings, want one: %q", n, log)
			}
			host.recover()
			host.calls = nil
			for tick := range 100 {
				c.Tick(int64(tick))
			}
			if got := groupDeclarations(t, &host.recordingHost); len(got) != 0 {
				t.Fatalf("ticks declared %v", got)
			}
			other := sourced(vpnRoute("10.1.2.0/24", "fd00:2::3", "c", "blue"), 3)
			c.Update(routes(other))
			c.Update(replay(a, b, other))
			wantDeclarations(t, &host.recordingHost,
				decl(false, "10.1.2.0/24 blue fd00:2::3 3"),
				decl(true, "10.1.0.0/24 blue fd00:2::1 1", "10.1.1.0/24 blue fd00:2::2 2", "10.1.2.0/24 blue fd00:2::3 3"),
			)
		})
	}
}

// A commit not taken at a replay's end ends the declaration: the batches
// after it are not sent and nothing states it complete, so the host
// removes nothing. The host's next replay declares all of it again.
func TestGroupsRefusalAtTheEndOfAReplayStatesNothing(t *testing.T) {
	for name, fail := range groupFailures {
		t.Run(name, func(t *testing.T) {
			host := &failingHost{}
			c := groupsController(t, host, nil)
			rs := prefixRoutes(maxGroupsPerDeclaration + 5)
			fail(host)
			c.Update(replay(rs...))
			if got := groupDeclarations(t, &host.recordingHost); len(got) != 1 || got[0].complete {
				t.Fatalf("after a refused first batch: %d declarations", len(got))
			}
			host.recover()
			host.calls = nil
			c.Update(replay(rs...))
			got := groupDeclarations(t, &host.recordingHost)
			if len(got) != 2 || len(got[0].groups)+len(got[1].groups) != len(rs) || got[0].complete || !got[1].complete {
				t.Fatalf("the repair replay declared %d transactions", len(got))
			}
		})
	}
}

func prefixRoutes(n int) []cplane.Route {
	rs := make([]cplane.Route, n)
	for i := range rs {
		rs[i] = sourced(vpnRoute(fmt.Sprintf("10.%d.%d.0/24", i/256, i%256), "fd00:2::1", fmt.Sprint(i), "blue"), 1)
	}
	return rs
}

// A refused begin (input incomplete) declares nothing until the next
// replay, which declares every prefix.
func TestRefusedGroupsWaitForTheNextReplay(t *testing.T) {
	host := &failingHost{refuseBegin: true}
	c := groupsController(t, host, nil)
	a := sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1)
	c.Update(routes(a))
	host.refuseBegin = false
	c.Tick(1)
	c.Update(routes(sourced(vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "blue"), 2)))
	if got := groupDeclarations(t, &host.recordingHost); len(got) != 0 {
		t.Fatalf("declared %v before the replay", got)
	}
	c.Update(replay(a))
	wantDeclarations(t, &host.recordingHost, decl(true, "10.1.0.0/24 blue fd00:2::1 1"))
}

// A prefix whose path stops being accepted, or whose segment cannot be
// resolved, is declared empty, which removes its entry. At a replay's end
// such a prefix is not declared: the statement removes its group.
func TestUnusablePathDeclaresAnEmptyGroup(t *testing.T) {
	host := &recordingHost{}
	c := groupsController(t, host, nil)
	a := sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1)
	c.Update(routes(a))
	unaccepted := a
	unaccepted.EndpointBehavior = 0x9999
	c.Update(routes(unaccepted))
	got := groupDeclarations(t, host)
	if len(got) != 2 || !slices.Equal(got[1].groups, []string{"10.1.0.0/24 "}) {
		t.Fatalf("declarations %v, want the prefix declared empty", got)
	}

	argHost := &recordingHost{}
	var calls int
	config := `{"schema_version":1,"routing":{"headend_source":"fd00:feed::1","headend_groups":true,"headend_argument_len":8,"headend_argument":1}}`
	arg, err := NewFromConfigure(envelope([]byte(config), cplane.BGPPathCodec), countingFeatures(&calls), policyGrants, &cplane.Client{Host: argHost}, nil)
	if err != nil {
		t.Fatal(err)
	}
	good := sourced(vpnRoute("10.1.0.0/24", "fd00:2::", "a", "blue"), 1)
	good.SIDStructure = cplane.SIDStructure{LocatorBlockLen: 32, LocatorNodeLen: 16, FunctionLen: 16, ArgumentLen: 8}
	arg.Update(routes(good))
	bad := good
	bad.SRv6SID = "not-an-address"
	arg.Update(routes(bad))
	if got := groupDeclarations(t, argHost); len(got) != 2 || !slices.Equal(got[1].groups, []string{"10.1.0.0/24 "}) {
		t.Fatalf("unresolvable segment: %v, want the prefix declared empty", got)
	}
	argHost.calls = nil
	arg.Update(replay(bad))
	wantDeclarations(t, argHost, decl(true))
}

// A replay of many prefixes is declared in commits of at most
// maxGroupsPerDeclaration groups, the last of them stating the declaration
// complete; ticks after it declare nothing.
func TestGroupsAreDeclaredInBoundedBatches(t *testing.T) {
	host := &recordingHost{}
	c := groupsController(t, host, nil)
	c.Update(replay(prefixRoutes(2*maxGroupsPerDeclaration + 452)...))
	var sizes []int
	var complete []bool
	for _, d := range groupDeclarations(t, host) {
		sizes = append(sizes, len(d.groups))
		complete = append(complete, d.complete)
	}
	if !slices.Equal(sizes, []int{maxGroupsPerDeclaration, maxGroupsPerDeclaration, 452}) || !slices.Equal(complete, []bool{false, false, true}) {
		t.Fatalf("declaration sizes %v, complete %v", sizes, complete)
	}
	c.Tick(1)
	if n := len(groupDeclarations(t, host)); n != 3 {
		t.Fatalf("%d declarations after a tick, want no more", n)
	}
}

// A replay with no routes states an empty declaration complete, which
// removes every group; nothing is pending afterwards and ticks stay quiet.
func TestGroupsEmptyReplayStatesAnEmptyDeclaration(t *testing.T) {
	host := &recordingHost{}
	c := groupsController(t, host, nil)
	c.Update(routes(sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1)))
	host.calls = nil
	c.Update(replay())
	c.Tick(1)
	c.Tick(2)
	wantDeclarations(t, host, decl(true))
	if c.routes.Pending() {
		t.Fatal("pending after an empty replay")
	}
}

// Nothing is declared while a replay is running, by its batches or by
// ticks between them; its end declares once.
func TestGroupsAreNotDeclaredDuringAReplay(t *testing.T) {
	host := &recordingHost{}
	c := groupsController(t, host, nil)
	a := sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1)
	c.Update([]cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}})
	c.Tick(1)
	c.Update(routes(a))
	c.Tick(2)
	if got := groupDeclarations(t, host); len(got) != 0 {
		t.Fatalf("declared %v during a replay", got)
	}
	c.Update([]cplane.Event{{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}})
	wantDeclarations(t, host, decl(true, "10.1.0.0/24 blue fd00:2::1 1"))
}

// A new instance starts with nothing; its replay declares every prefix.
func TestGroupsNewInstanceDeclaresItsReplay(t *testing.T) {
	host := &recordingHost{}
	c := groupsController(t, host, nil)
	if c.routes.Pending() || len(groupDeclarations(t, host)) != 0 {
		t.Fatal("a new instance declared before its replay")
	}
	c.Update(replay(sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1), sourced(vpnRoute("10.1.1.0/24", "fd00:2::2", "b", "blue"), 2)))
	if got := groupDeclarations(t, host); len(got) != 1 || len(got[0].groups) != 2 || !got[0].complete {
		t.Fatalf("replay declared %v", got)
	}
}

// [A, malformed B, C]: the client refuses B before sending anything; the
// controller reports B once, declares A and C, and at a replay's end does
// not state the declaration complete, so the host keeps B's old group.
func TestGroupsMalformedGroupIsLeftOut(t *testing.T) {
	const longSID = "fd00:2222:3333:4444:5555:6666:7777:8888"
	a := sourced(vpnRoute("10.1.0.0/24", "fd00:2::1", "a", "blue"), 1)
	b := sourced(vpnRoute("10.1.1.0/24", longSID, "b", "blue"), 2)
	cr := sourced(vpnRoute("10.1.2.0/24", "fd00:2::3", "c", "blue"), 3)
	limit := chunkLimitBetween(t, a, b)
	for _, tc := range []struct {
		name   string
		events []cplane.Event
	}{
		{"route change", routes(a, b, cr)},
		{"replay", replay(a, b, cr)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log logLines
			host := &recordingHost{}
			c := groupsController(t, host, &log)
			c.client.MaxChunkBytes = limit
			c.Update(tc.events)
			wantDeclarations(t, host, decl(false, "10.1.0.0/24 blue fd00:2::1 1", "10.1.2.0/24 blue fd00:2::3 3"))
			if n := log.count(`"10.1.1.0/24"`); n != 1 {
				t.Fatalf("log %q: want one error naming B", log)
			}
		})
	}
	// The malformed group in the first batch of a longer replay: the rest of
	// that batch is declared, and the last batch without the statement.
	host := &recordingHost{}
	c := groupsController(t, host, nil)
	c.client.MaxChunkBytes = limit
	rs := prefixRoutes(maxGroupsPerDeclaration)
	c.Update(replay(append(rs, sourced(vpnRoute("10.200.0.0/24", longSID, "z", "blue"), 2))...))
	got := groupDeclarations(t, host)
	if len(got) != 2 || got[0].complete || got[1].complete || len(got[0].groups)+len(got[1].groups) != len(rs) {
		t.Fatalf("%d declarations: %v", len(got), got)
	}
}

// chunkLimitBetween is the largest chunk limit the group of b does not fit
// in, which the group of a, and those of prefixRoutes, do.
func chunkLimitBetween(t *testing.T, a, b cplane.Route) int {
	t.Helper()
	fits := func(r cplane.Route, limit int) bool {
		host := &recordingHost{}
		c := groupsController(t, host, nil)
		c.client.MaxChunkBytes = limit
		c.Update(routes(r))
		return len(groupDeclarations(t, host)) == 1
	}
	for limit := 512; limit > 16; limit-- {
		if !fits(b, limit) {
			if !fits(a, limit) {
				break
			}
			return limit
		}
	}
	t.Fatal("no chunk limit separates the two groups")
	return 0
}

// Trimming retained routes keeps heap usage bounded across 2,048 VPNv4 paths
// carrying full BGPPath attributes while preserving BGPKey-only withdrawals.
func TestControllerTrimBoundsRetainedRouteHeap(t *testing.T) {
	const total = 2048
	host := &recordingHost{}
	c := groupsController(t, host, nil)

	runtime.GC()
	runtime.GC()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)

	func() {
		batch := make([]cplane.Event, 0, total+2)
		batch = append(batch, cplane.Event{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource})
		for i := range total {
			prefix := fmt.Sprintf("10.%d.%d.0/24", i/256, i%256)
			best := true
			attrs := make([][]byte, 6)
			for j := range attrs {
				attrs[j] = make([]byte, 128)
				attrs[j][0] = byte(j + 1)
			}
			r := cplane.Route{
				Family:           "vpnv4",
				Peer:             "192.0.2.1",
				RD:               "65000:1",
				Prefix:           prefix,
				SRv6SID:          fmt.Sprintf("fd00:2::%x", i+1),
				EndpointBehavior: DefaultBehavior,
				Contexts:         []string{"blue", "extra"},
				RouteTargets:     []string{"65000:100", "65000:200"},
				SourceHandle:     uint64(i + 1),
				BGPPath: &cplane.BGPPath{
					Codec:      cplane.BGPPathCodec,
					AFI:        1,
					SAFI:       128,
					NLRI:       make([]byte, 64),
					RouteKey:   []byte(fmt.Sprintf("rk-%04d", i)),
					Attributes: attrs,
					Metadata: cplane.BGPPathMetadata{
						PeerRouterID: "192.0.2.1",
						Best:         &best,
					},
				},
			}
			batch = append(batch, cplane.Event{Kind: cplane.EventRoute, Route: r})
		}
		batch = append(batch, cplane.Event{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource})
		c.Update(batch)
	}()
	host.calls = nil

	runtime.GC()
	runtime.GC()
	var after runtime.MemStats
	runtime.ReadMemStats(&after)

	var retained uint64
	if after.HeapAlloc > before.HeapAlloc {
		retained = after.HeapAlloc - before.HeapAlloc
	}
	const maxRetained = 3 << 20
	if retained > maxRetained {
		t.Fatalf("retained heap for %d routes = %d bytes, want <= %d", total, retained, maxRetained)
	}

	// Verify stored routes dropped BGPPath and BGPKey-only withdrawal still works.
	c.routes.Range(func(_ cplane.PathKey, r cplane.Route) {
		if r.BGPPath != nil {
			t.Fatalf("retained route kept BGPPath for %s", r.Prefix)
		}
	})
	c.Update([]cplane.Event{{
		Kind: cplane.EventRoute,
		Route: cplane.Route{
			Family:   "vpnv4",
			Peer:     "192.0.2.1",
			Withdraw: true,
			BGPPath: &cplane.BGPPath{
				Codec:    cplane.BGPPathCodec,
				AFI:      1,
				SAFI:     128,
				RouteKey: []byte("rk-0000"),
			},
		},
	}})
	decls := groupDeclarations(t, host)
	if len(decls) != 1 || len(decls[0].groups) != 1 || decls[0].groups[0] != "10.0.0.0/24 " {
		t.Fatalf("BGPKey-only withdrawal after trim got %v, want single delete of 10.0.0.0/24", decls)
	}
}
