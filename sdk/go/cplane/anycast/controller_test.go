package anycast

import (
	"reflect"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

// A link that exists but is not up gets one log line per state, again after it was
// removed, so an operator sees why a dummy link, which stays "unknown", has no route.
func TestObserveLogsALinkThatIsNotUp(t *testing.T) {
	var logs []string
	grants := cplane.Grants{Capabilities: []string{cplane.CapabilityAdvertise}, AdvertisePrefixes: []string{"2001:db8:10::1/128"}, Observe: []string{"link:svc0"}}
	c, err := New([]byte("2001:db8::1"), grants, nil, func(_ cplane.LogLevel, msg string) { logs = append(logs, msg) })
	if err != nil {
		t.Fatal(err)
	}
	// Without an end of replay the controller declares nothing, so it needs no client.
	for _, sample := range []struct {
		oper  string
		index uint64
	}{
		{"unknown", 5}, {"unknown", 5},
		{"unknown", 6},          // a replacement between two host snapshots
		{"", 0}, {"unknown", 6}, // explicit removal and recreation
		{"up", 6}, {"down", 6},
	} {
		oper := sample.oper
		var e wire.Encoder
		e.String(1, oper)
		e.Uint(2, sample.index)
		c.Observe([]cplane.Event{{Kind: cplane.EventObservation, Observation: cplane.Observation{Topic: "link", Key: "svc0", Value: e, Removed: oper == ""}}})
		if c.up != (oper == "up") {
			t.Errorf("state %q: up = %t", oper, c.up)
		}
	}
	want := []string{
		"link svc0 is unknown. Advertising 2001:db8:10::1/128 requires an up link",
		"link svc0 is unknown. Advertising 2001:db8:10::1/128 requires an up link",
		"link svc0 is unknown. Advertising 2001:db8:10::1/128 requires an up link",
		"link svc0 is down. Advertising 2001:db8:10::1/128 requires an up link",
	}
	if !reflect.DeepEqual(logs, want) {
		t.Errorf("logs = %q, want %q", logs, want)
	}
}
