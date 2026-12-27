package cplane

import (
	"context"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	sdk "github.com/takehaya/vinbero/sdk/go/cplane"
	hostview "github.com/takehaya/vinbero/sdk/go/cplane/observe"
	"github.com/vishvananda/netlink"
)

func TestMixedObservationGrants(t *testing.T) {
	for _, tc := range []struct {
		topics            []string
		minBytes, version int
	}{
		{[]string{"link:svc0"}, 1024, 7},
		{[]string{"plugin:w"}, 4608, 9},
		{[]string{"link:svc0", "plugin:w"}, 4608, 9},
	} {
		scope := Scope{Observe: tc.topics}
		for _, n := range []int{tc.minBytes - 1, tc.minBytes} {
			limits := wasm.Limits{MaxBufferBytes: n}
			if err := scope.CheckObservationGuest(limits, wasm.FeatureObservation); (err == nil) != (n == tc.minBytes) {
				t.Fatalf("%v buffer %d: %v", tc.topics, n, err)
			}
			if scope.CheckObservationGuest(limits, 0) == nil {
				t.Fatal("accepted missing observation support")
			}
		}
		if got := manifestForSave(Registration{Scope: scope}, "").Version; got != tc.version {
			t.Fatalf("%v version %d", tc.topics, got)
		}
		scope.Maps = []string{"headend_v4:16/backends"}
		scope.HeadendV4Slots = []uint32{16}
		reg := Registration{Scope: scope, Capabilities: wasm.Capabilities{wasm.CapMap: {}}}
		if got := manifestForSave(reg, "").Version; got != max(tc.version, 8) || !knownManifestVersion(got) {
			t.Fatalf("%v with map version %d", tc.topics, got)
		}
	}
	if manifestForSave(publicationReg("w"), "").Version != 9 {
		t.Fatal("publisher needs version 9")
	}
}

func TestMixedObservationFeeds(t *testing.T) {
	synctest.Test(t, testMixedObservationFeeds)
}

func testMixedObservationFeeds(t *testing.T) {
	ctx := t.Context()
	src := newFakeSource()
	feed := NewHostFeed(nil)
	link := netlink.LinkAttrs{Name: "svc0", Index: 5, OperState: netlink.OperUp}
	feed.link = func(string) (netlink.Link, error) { return &netlink.Dummy{LinkAttrs: link}, nil }
	m, err := NewManager(ManagerConfig{Source: src, HostFeed: feed, AllowNative: true, Claims: newFakeClaims(), Headend: newFakeHeadendOps(), Quotas: Quotas{MaxObservedKeys: 1}})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close(ctx)
	writer := policyRegister(t, m, publicationReg("w"))
	publish := func(value string) {
		if err := publishValues(writer, &v1.PluginPublication{Key: []byte("health"), Value: []byte(value)}); err != nil {
			t.Fatal(err)
		}
	}
	publish("up")
	for generation := range 2 {
		gate := make(chan struct{})
		src.mu.Lock()
		src.snapshotGate = gate
		src.mu.Unlock()
		r := Registration{Name: "reader", Backend: BackendNative, NativeID: "custom-behavior", Capabilities: wasm.Capabilities{wasm.CapPublish: {}}, Scope: Scope{Observe: []string{"link:svc0", "plugin:w"}}}
		if err := m.Register(ctx, r); err != nil {
			t.Fatal(err)
		}
		m.mu.Lock()
		p := m.plugins[r.Name]
		m.mu.Unlock()
		got := map[string][]string{}
		publicationBarrier(p, func() {
			orig := p.worker.handler
			p.worker.handler = func(ctx context.Context, data []byte) ([]byte, error) {
				events, err := sdk.DecodeEvents(data)
				if err != nil {
					return nil, err
				}
				for _, e := range events {
					o := e.Observation
					if !e.IsObservation() || o.Topic == "self" {
						continue
					}
					value := string(o.Value)
					switch e.Kind {
					case sdk.EventStartOfReplay:
						value = "start"
					case sdk.EventEndOfReplay:
						value = "end"
					case sdk.EventObservation:
						if o.Topic == "link" {
							state, err := hostview.DecodeLink(o.Value)
							if err != nil {
								return nil, err
							}
							value = state.Oper
						}
					}
					got[o.Topic] = append(got[o.Topic], value)
				}
				return orig(ctx, data)
			}
		})
		close(gate)
		waitPublicationIdle(t, m, p)
		check := func(want ...string) {
			t.Helper()
			if len(got) != 2 || !slices.Equal(got["link"], want) || !slices.Equal(got["plugin:w"], want) {
				t.Fatalf("generation %d: got %v, want %v per topic", generation, got, want)
			}
		}
		if generation == 0 {
			check("start", "up", "end")
			link.OperState = netlink.OperDown
			feed.Link(link, false)
			publish("down")
			time.Sleep(300 * time.Millisecond)
			waitPublicationIdle(t, m, p)
			check("start", "up", "end", "down")
		} else {
			check("start", "down", "end")
		}
		if len(m.publications.readers) != 1 || len(m.publications.readers["w"]) != 1 || len(feed.entries) != 1 || len(feed.entries[hostKey{"link", "svc0"}].observers) != 1 {
			t.Fatal("wrong subscriptions")
		}
	}
	if err := m.Unregister(ctx, "reader"); err != nil {
		t.Fatal(err)
	}
	synctest.Wait()
	if len(m.publications.readers) != 0 || len(feed.entries) != 0 {
		t.Fatal("reader subscriptions survived unregister")
	}
}
