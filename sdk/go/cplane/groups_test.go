package cplane_test

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

type chunkHost struct {
	kinds  []cplane.Kind
	chunks [][]byte
}

func (h *chunkHost) Begin(kind cplane.Kind) uint64 {
	h.kinds = append(h.kinds, kind)
	return uint64(len(h.kinds))
}
func (h *chunkHost) Put(_ uint64, data []byte) cplane.Status {
	h.chunks = append(h.chunks, append([]byte(nil), data...))
	return cplane.StatusOK
}
func (*chunkHost) Commit(uint64) cplane.Status { return cplane.StatusOK }
func (*chunkHost) Abort(uint64)                {}

// ApplyGroups writes the GROUPS kind, one group_replaces record per group,
// which the host's protobuf decodes field for field, the sources packed.
// A chunk boundary never splits a group.
func TestApplyGroupsEncodesGroupReplaces(t *testing.T) {
	host := &chunkHost{}
	client := &cplane.Client{Host: host, MaxChunkBytes: 100}
	groups := []cplane.GroupReplace{
		{Key: "10.1.0.0/24", Context: "blue", Sources: []uint64{7, 1 << 40}, Headends: []cplane.HeadendEntry{{TriggerPrefix: "10.1.0.0/24", Segments: []string{"fd00:2::1"}, SrcAddr: "fd00:feed::1"}}},
		{Key: "10.1.1.0/24"},
		{Key: "10.1.2.0/24", Context: "red", Headends: []cplane.HeadendEntry{{TriggerPrefix: "10.1.2.0/24", Segments: []string{"fd00:2::3", "fd00:2::4"}}}},
	}
	if err := client.ApplyGroups(groups); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(host.kinds, []cplane.Kind{cplane.Groups}) || len(host.chunks) < 2 {
		t.Fatalf("kinds %v, %d chunks: want one GROUPS transaction over several chunks", host.kinds, len(host.chunks))
	}
	var got []*v1.PluginGroupReplace
	for _, chunk := range host.chunks {
		var msg v1.PluginApplyChunk
		if err := proto.Unmarshal(chunk, &msg); err != nil {
			t.Fatal(err)
		}
		got = append(got, msg.GroupReplaces...)
	}
	want := []*v1.PluginGroupReplace{
		{Key: "10.1.0.0/24", Context: "blue", Sources: []uint64{7, 1 << 40}, Headends: []*v1.PluginHeadendEntry{{TriggerPrefix: "10.1.0.0/24", Segments: []string{"fd00:2::1"}, SrcAddr: "fd00:feed::1"}}},
		{Key: "10.1.1.0/24"},
		{Key: "10.1.2.0/24", Context: "red", Headends: []*v1.PluginHeadendEntry{{TriggerPrefix: "10.1.2.0/24", Segments: []string{"fd00:2::3", "fd00:2::4"}}}},
	}
	if !slices.EqualFunc(got, want, func(a, b *v1.PluginGroupReplace) bool { return proto.Equal(a, b) }) {
		t.Fatalf("decoded %v\nwant %v", got, want)
	}
	for name, bad := range map[string][]cplane.GroupReplace{
		"empty key":    {{}},
		"long key":     {{Key: strings.Repeat("k", cplane.MaxGroupKeyBytes+1)}},
		"many sources": {{Key: "a", Sources: make([]uint64, cplane.MaxGroupSources+1)}},
		"twice":        {{Key: "a"}, {Key: "a"}},
	} {
		var refused *cplane.GroupError
		before := len(host.kinds)
		if err := client.ApplyGroups(bad); !errors.As(err, &refused) || len(host.kinds) != before {
			t.Errorf("%s: %v, %d begins", name, err, len(host.kinds)-before)
		}
	}
}

// A route event's source handle reaches the plugin.
func TestRouteCarriesItsSourceHandle(t *testing.T) {
	raw, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE, Route: &v1.PluginRoute{Family: "vpnv4", Prefix: "10.1.0.0/24", SourceHandle: 1<<63 | 5}}}})
	if err != nil {
		t.Fatal(err)
	}
	events, err := cplane.DecodeEvents(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Route.SourceHandle != 1<<63|5 {
		t.Fatalf("events %+v", events)
	}
}

func viewRoute(prefix, peer, sid string) cplane.Route {
	return cplane.Route{Family: "vpnv4", RD: "65000:1", Prefix: prefix, Peer: peer, SRv6SID: sid}
}

// With TrackPrefixes the view keeps the prefixes whose paths changed since
// the last Applied: a change or a withdrawal adds its prefix, Applied
// clears the set, and the paths of one prefix can be read.
func TestRouteViewTracksChangedPrefixes(t *testing.T) {
	v := cplane.RouteView{TrackPrefixes: true}
	ev := func(rs ...cplane.Route) []cplane.Event {
		out := make([]cplane.Event, len(rs))
		for i, r := range rs {
			out[i] = cplane.Event{Kind: cplane.EventRoute, Route: r}
		}
		return out
	}
	v.Update(ev(viewRoute("10.1.0.0/24", "192.0.2.1", "fd00::1"), viewRoute("10.1.0.0/24", "192.0.2.2", "fd00::2"), viewRoute("10.1.1.0/24", "192.0.2.1", "fd00::3")))
	if got := v.ChangedPrefixes(); !slices.Equal(got, []string{"10.1.0.0/24", "10.1.1.0/24"}) || !v.Pending() {
		t.Fatalf("changed %v pending %t", got, v.Pending())
	}
	v.Applied()
	if got := v.ChangedPrefixes(); len(got) != 0 || v.Pending() {
		t.Fatalf("after Applied: %v pending %t", got, v.Pending())
	}
	gone := viewRoute("10.1.0.0/24", "192.0.2.1", "")
	gone.Withdraw = true
	v.Update(ev(gone))
	if got := v.ChangedPrefixes(); !slices.Equal(got, []string{"10.1.0.0/24"}) {
		t.Fatalf("after a withdrawal: %v", got)
	}
	var peers []string
	v.RangePrefix("10.1.0.0/24", func(_ cplane.PathKey, r cplane.Route) { peers = append(peers, r.Peer) })
	if !slices.Equal(peers, []string{"192.0.2.2"}) {
		t.Fatalf("paths of the prefix %v", peers)
	}
}

// A replay starts the set empty and Applied does nothing during it; at its
// end the set names every prefix the replay delivered, and a replay with no
// routes leaves it empty.
func TestRouteViewReplayRestartsTheSet(t *testing.T) {
	v := cplane.RouteView{TrackPrefixes: true}
	v.Update([]cplane.Event{{Kind: cplane.EventRoute, Route: viewRoute("10.1.0.0/24", "192.0.2.1", "fd00::1")}})
	v.Update([]cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}, {Kind: cplane.EventRoute, Route: viewRoute("10.1.2.0/24", "192.0.2.1", "fd00::4")}})
	v.Applied()
	if v.Pending() {
		t.Fatal("pending during a replay")
	}
	v.Update([]cplane.Event{{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}})
	if got := v.ChangedPrefixes(); !slices.Equal(got, []string{"10.1.2.0/24"}) || !v.Pending() {
		t.Fatalf("after the replay: %v pending %t", got, v.Pending())
	}
	v.Update([]cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}, {Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}})
	if got := v.ChangedPrefixes(); len(got) != 0 || v.Pending() {
		t.Fatalf("after an empty replay: %v pending %t", got, v.Pending())
	}
}

// Without TrackPrefixes the view keeps no set and Pending follows Applied,
// across replays too.
func TestRouteViewWithoutTracking(t *testing.T) {
	var v cplane.RouteView
	v.Update([]cplane.Event{{Kind: cplane.EventRoute, Route: viewRoute("10.1.0.0/24", "192.0.2.1", "fd00::1")}})
	if got := v.ChangedPrefixes(); len(got) != 0 || !v.Pending() {
		t.Fatalf("untracked view: changed %v pending %t", got, v.Pending())
	}
	v.Applied()
	v.Update([]cplane.Event{{Kind: cplane.EventStartOfReplay, ReplaySource: cplane.BGPSource}, {Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource}})
	if got := v.ChangedPrefixes(); len(got) != 0 || !v.Pending() {
		t.Fatalf("untracked view after a replay: changed %v pending %t", got, v.Pending())
	}
}

// CompleteGroups sends the groups and, in the same transaction, the
// statement that the declaration is complete; with no groups the statement
// alone. ApplyGroups never sends it.
func TestCompleteGroupsStatesTheDeclarationComplete(t *testing.T) {
	decode := func(t *testing.T, chunks [][]byte) (keys []string, complete bool) {
		t.Helper()
		for _, chunk := range chunks {
			var msg v1.PluginApplyChunk
			if err := proto.Unmarshal(chunk, &msg); err != nil {
				t.Fatal(err)
			}
			for _, g := range msg.GroupReplaces {
				keys = append(keys, g.Key)
			}
			complete = complete || msg.GroupsComplete
		}
		return keys, complete
	}
	for name, tc := range map[string]struct {
		groups   []cplane.GroupReplace
		complete bool
		want     []string
	}{
		"apply":          {groups: []cplane.GroupReplace{{Key: "a"}, {Key: "b"}}, want: []string{"a", "b"}},
		"complete":       {groups: []cplane.GroupReplace{{Key: "a"}, {Key: "b"}}, complete: true, want: []string{"a", "b"}},
		"complete, none": {complete: true},
	} {
		t.Run(name, func(t *testing.T) {
			host := &chunkHost{}
			client := &cplane.Client{Host: host, MaxChunkBytes: 16}
			call := client.ApplyGroups
			if tc.complete {
				call = client.CompleteGroups
			}
			if err := call(tc.groups); err != nil {
				t.Fatal(err)
			}
			keys, complete := decode(t, host.chunks)
			if len(host.kinds) != 1 || !slices.Equal(keys, tc.want) || complete != tc.complete {
				t.Fatalf("%d transactions, keys %v, complete %t", len(host.kinds), keys, complete)
			}
		})
	}
}

// A group the host could not take as it is fails before anything is sent,
// with a GroupError naming it: one larger than a chunk, or one with a VRF
// the host does not support.
func TestApplyGroupsRefusesUnsendableGroups(t *testing.T) {
	host := &chunkHost{}
	client := &cplane.Client{Host: host, MaxChunkBytes: 64}
	big := cplane.GroupReplace{Key: "big", Headends: []cplane.HeadendEntry{{TriggerPrefix: "10.1.0.0/24", Segments: []string{"fd00:2::1", "fd00:2::2", "fd00:2::3", "fd00:2::4"}}}}
	vrf := cplane.GroupReplace{Key: "vrf", Headends: []cplane.HeadendEntry{{TriggerPrefix: "10.1.0.0/24", Segments: []string{"fd00:2::1"}, VRF: "blue"}}}
	for _, g := range []cplane.GroupReplace{big, vrf} {
		var refused *cplane.GroupError
		if err := client.CompleteGroups([]cplane.GroupReplace{{Key: "ok"}, g}); !errors.As(err, &refused) || refused.Key != g.Key {
			t.Errorf("%s: %v", g.Key, err)
		}
	}
	if len(host.kinds) != 0 {
		t.Fatalf("%d transactions begun", len(host.kinds))
	}
}

// A source handle sent with another wire type is malformed input.
func TestSourceHandleMustBeAVarint(t *testing.T) {
	var route, event, batch []byte
	route = protowireAppendBytes(route, 24, []byte{1})
	event = protowireAppendVarint(event, 1, uint64(v1.PluginEventKind_PLUGIN_EVENT_KIND_ROUTE))
	event = protowireAppendBytes(event, 3, route)
	batch = protowireAppendBytes(batch, 1, event)
	if _, err := cplane.DecodeEvents(batch); err == nil {
		t.Fatal("a length-delimited source handle was accepted")
	}
}

func protowireAppendVarint(b []byte, field int, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, protowire.Number(field), protowire.VarintType), v)
}

func protowireAppendBytes(b []byte, field int, v []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(b, protowire.Number(field), protowire.BytesType), v)
}

// A group the host cannot decode or would refuse as a whole declaration
// fails before anything is sent: a key starting with NUL, such as a vpnv4
// route key used as is (its RD comes first, and every RD type starts with
// a zero byte), or any of the group's text that is not valid UTF-8, such
// as an ipv6_unicast route key (fd00::/64 starts with 0xfd). The host's
// protobuf decoding of such a group fails.
func TestApplyGroupsRefusesTextTheHostCannotRead(t *testing.T) {
	vpnv4Key := string([]byte{0, 0, 0xfd, 0xe8, 0, 0, 0, 1, 10, 1, 0, 0, 24})
	// RD 100:1: valid UTF-8, refused only for its leading NUL.
	nulKey := string([]byte{0, 0, 0, 100, 0, 0, 0, 1, 10, 1, 0, 0, 24})
	ipv6Key := string(append(netip.MustParseAddr("fd00::").AsSlice(), 64))
	entry := cplane.HeadendEntry{TriggerPrefix: "10.1.0.0/24", Segments: []string{"fd00:2::1"}}
	bad := func(edit func(*cplane.HeadendEntry)) []cplane.HeadendEntry {
		e := entry
		e.Segments = slices.Clone(entry.Segments)
		edit(&e)
		return []cplane.HeadendEntry{e}
	}
	for name, g := range map[string]cplane.GroupReplace{
		"vpnv4 route key":        {Key: vpnv4Key, Headends: []cplane.HeadendEntry{entry}},
		"rd 100:1 route key":     {Key: nulKey, Headends: []cplane.HeadendEntry{entry}},
		"ipv6_unicast route key": {Key: ipv6Key, Headends: []cplane.HeadendEntry{entry}},
		"context":                {Key: "c", Context: "\xff", Headends: []cplane.HeadendEntry{entry}},
		"trigger prefix":         {Key: "t", Headends: bad(func(e *cplane.HeadendEntry) { e.TriggerPrefix = "10.1.0.0/2\xc0" })},
		"segment":                {Key: "s", Headends: bad(func(e *cplane.HeadendEntry) { e.Segments[0] = "fd00:\xfe::1" })},
		"source address":         {Key: "a", Headends: bad(func(e *cplane.HeadendEntry) { e.SrcAddr = "\x80" })},
		"vrf":                    {Key: "v", Headends: bad(func(e *cplane.HeadendEntry) { e.VRF = "bl\xffue" })},
	} {
		// The host refuses a NUL key, and cannot unmarshal the others.
		var decoded v1.PluginGroupReplace
		if !strings.HasPrefix(g.Key, "\x00") {
			raw := protowire.AppendTag(nil, 1, protowire.BytesType)
			raw = protowire.AppendString(raw, g.Key)
			raw = protowire.AppendTag(raw, 2, protowire.BytesType)
			raw = protowire.AppendString(raw, g.Context)
			for _, h := range g.Headends {
				body := protowire.AppendTag(nil, 1, protowire.BytesType)
				body = protowire.AppendString(body, h.TriggerPrefix)
				for _, s := range h.Segments {
					body = protowire.AppendTag(body, 2, protowire.BytesType)
					body = protowire.AppendString(body, s)
				}
				body = protowire.AppendTag(body, 3, protowire.BytesType)
				body = protowire.AppendString(body, h.SrcAddr)
				body = protowire.AppendTag(body, 5, protowire.BytesType)
				body = protowire.AppendString(body, h.VRF)
				raw = protowire.AppendTag(raw, 4, protowire.BytesType)
				raw = protowire.AppendBytes(raw, body)
			}
			if proto.Unmarshal(raw, &decoded) == nil {
				t.Fatalf("%s: the host would decode the group", name)
			}
		}
		host := &chunkHost{}
		client := &cplane.Client{Host: host}
		var refused *cplane.GroupError
		// The reason tells these checks from a later one, such as the VRF
		// support this host lacks.
		want := "not valid UTF-8"
		if strings.HasPrefix(g.Key, "\x00") {
			want = "NUL"
		}
		if err := client.CompleteGroups([]cplane.GroupReplace{{Key: "ok"}, g}); !errors.As(err, &refused) || refused.Key != g.Key || !strings.Contains(refused.Reason, want) {
			t.Errorf("%s: %v", name, err)
		}
		if len(host.kinds) != 0 {
			t.Errorf("%s: %d transactions begun", name, len(host.kinds))
		}
	}
}
