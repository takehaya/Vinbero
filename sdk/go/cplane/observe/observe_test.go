package observe

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

func TestObservationView(t *testing.T) {
	v := View{}
	if v.Replaying {
		t.Fatal("waiting on an old host")
	}
	value, err := proto.Marshal(&v1.PluginItemStatus{State: v1.PluginItemStatus_STATE_FAILED, Reason: v1.PluginItemStatus_REASON_APPLY, Text: "pending retry"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(&v1.PluginEventBatch{Events: []*v1.PluginEvent{{Kind: v1.PluginEventKind_PLUGIN_EVENT_KIND_OBSERVATION, Observation: &v1.PluginObservation{Topic: Self, Key: "groups", Value: value}}}})
	if err != nil {
		t.Fatal(err)
	}
	events, err := cplane.DecodeEvents(raw)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw)
	update := func(events ...cplane.Event) {
		t.Helper()
		if err := v.Update(events); err != nil {
			t.Fatal(err)
		}
	}
	update(events...)
	update(cplane.Event{Kind: cplane.EventStartOfReplay, ReplaySource: "bgp"})
	if v.Items["groups"] != (ItemStatus{Failed, Apply, "pending retry"}) || v.Replaying {
		t.Fatalf("view %+v", v)
	}
	update(cplane.Event{Kind: cplane.EventStartOfReplay, ReplaySource: Self, Observation: cplane.Observation{Topic: Self}}, cplane.Event{Kind: cplane.EventEndOfReplay, ReplaySource: "bgp"})
	if len(v.Items) != 0 || !v.Replaying {
		t.Fatal("did not isolate self replay")
	}
	update(events[0], cplane.Event{Kind: cplane.EventEndOfReplay, ReplaySource: Self, Observation: cplane.Observation{Topic: Self}})
	if len(v.Items) != 1 || v.Replaying {
		t.Fatal("missing self entry")
	}
	update(cplane.Event{Kind: cplane.EventObservation, Observation: cplane.Observation{Topic: Self, Key: "groups", Removed: true}})
	if len(v.Items) != 0 {
		t.Fatal("removed item still visible")
	}
	for _, bad := range [][]byte{nil, {8, 1, 16}, {10, 0, 16, 3}, {8, 1, 16, 3, 24, 2}} {
		if _, err := Decode(bad); err == nil {
			t.Fatalf("accepted %x", bad)
		}
	}
}
