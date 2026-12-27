package cplane

import (
	"context"
	"sync"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"google.golang.org/protobuf/proto"
)

// recordLocalSIDEvents wraps the worker's handler so the test sees the
// LOCAL_SID events the plugin is handed. It runs on the worker.
func recordLocalSIDEvents(t *testing.T, p *plugin) func() []string {
	t.Helper()
	var (
		mu   sync.Mutex
		seen []string
	)
	onWorker(t, p, func() {
		handler := p.worker.handler
		p.worker.handler = func(ctx context.Context, raw []byte) ([]byte, error) {
			var batch v1.PluginEventBatch
			if err := proto.Unmarshal(raw, &batch); err == nil {
				for _, ev := range batch.Events {
					if ev.GetKind() == v1.PluginEventKind_PLUGIN_EVENT_KIND_LOCAL_SID {
						mu.Lock()
						seen = append(seen, ev.GetLocalSid().GetName())
						mu.Unlock()
					}
				}
			}
			return handler(ctx, raw)
		}
	})
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// declareSelf applies the custom behavior's own local SID declaration
// through its ops, as its guest does, without a guest call.
func declareSelf(t *testing.T, p *plugin) {
	t.Helper()
	gen, err := p.ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID))
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	chunk, err := proto.Marshal(&v1.PluginApplyChunk{
		LocalSids: []*v1.PluginLocalSid{{Name: "self", Locator: "main", Slot: 33}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.ops.ApplyPut(gen, chunk); err != nil {
		t.Fatalf("put: %v", err)
	}
	if err := p.ops.ApplyCommit(gen); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// A LOCAL_SID notice the full queue refused is sent again before the next
// batch, although the plugin does not declare again: it holds its SID and
// waits to be told the address. The refusal owes no replay either, since a
// replay of the rib would not carry the notice: delivery becomes idle.
func TestLocalSIDNoticeRefusedByAFullQueueIsSentAgain(t *testing.T) {
	forEachCustomBackend(t, func(t *testing.T, backend string) {
		m, _, _, _, p := deadSetup(t, backend)
		seen := recordLocalSIDEvents(t, p)
		route := resyncRoutes(t, 3)[2]
		onWorker(t, p, func() {
			// The instance is as one that was never told its address.
			p.ops.mu.Lock()
			p.ops.notifiedSIDs = make(map[string]notifiedSID)
			p.ops.mu.Unlock()
			for len(p.worker.queue) < cap(p.worker.queue) {
				if !p.worker.submitLiveRoute(m.routeBatch(route)) {
					t.Error("a route was refused before the queue was full")
					return
				}
			}
			declareSelf(t, p)
		})
		deadline := time.Now().Add(10 * time.Second)
		for len(seen()) == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the plugin was never told the address of its local SID")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := seen(); got[0] != "self" {
			t.Fatalf("told %v, want self", got)
		}
		if !m.WaitIdle(p.name, 10*time.Second) {
			t.Fatal("delivery did not become idle after the refused notice")
		}
	})
}

// An address is told once the plugin was handed its notice: a notice lost
// on the way (dropped from the hold of a replay, refused by preparation)
// is sent again without a new declaration, one on its way is not sent
// twice, and a notice an earlier instance queued records nothing for the
// instance that replaced it.
func TestLocalSIDNoticeIsToldOnceHanded(t *testing.T) {
	type notice struct {
		names        []string
		handed, lost func()
	}
	var sent []notice
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner:        ownerA,
		Headend:      newFakeHeadendOps(),
		Leases:       NewLeases(),
		Capabilities: testCaps(), Guard: testGuard(),
		LocalSIDs: NewLocalSIDSet(&fakeAllocator{}, newFakeSIDOps(), nil, nil),
		OnLocalSIDNotice: func(sids []AllocatedSID, handed, lost func()) bool {
			n := notice{handed: handed, lost: lost}
			for _, s := range sids {
				n.names = append(n.names, s.Name)
			}
			sent = append(sent, n)
			return true
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ops.Publish(); err != nil {
		t.Fatal(err)
	}
	declare := func() {
		t.Helper()
		gen, err := ops.ApplyBegin(uint32(v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID))
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		chunk, err := proto.Marshal(&v1.PluginApplyChunk{
			LocalSids: []*v1.PluginLocalSid{{Name: "svc", Locator: "main", Slot: 33}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := ops.ApplyPut(gen, chunk); err != nil {
			t.Fatalf("put: %v", err)
		}
		if err := ops.ApplyCommit(gen); err != nil {
			t.Fatalf("commit: %v", err)
		}
	}

	declare()
	if len(sent) != 1 {
		t.Fatalf("the declaration sent %d notices, want 1", len(sent))
	}
	declare()
	ops.RetryLocalSIDNotices()
	if len(sent) != 1 {
		t.Fatal("a notice on its way was sent again")
	}
	sent[0].lost()
	ops.RetryLocalSIDNotices()
	if len(sent) != 2 || len(sent[1].names) != 1 || sent[1].names[0] != "svc" {
		t.Fatalf("after the notice was lost, sent %d notices (%v), want it sent again", len(sent), sent[len(sent)-1].names)
	}
	sent[1].handed()
	declare()
	ops.RetryLocalSIDNotices()
	if len(sent) != 2 {
		t.Fatal("an address the plugin was handed was sent again")
	}

	// A notice the previous instance queued reaches the plugin after the
	// replacement started: the replacement is told at its own publication.
	declare()
	ops.BeginInstance()
	sent[1].handed()
	if err := ops.Publish(); err != nil {
		t.Fatal(err)
	}
	declare()
	if len(sent) != 3 {
		t.Fatalf("the replacement was sent %d notices, want one of its own", len(sent)-2)
	}
}

func TestLocalSIDNoticeAfterPartialMove(t *testing.T) {
	f := newHandoverFixture(t)
	p, _ := handoverOps(t, f)
	var seen []AllocatedSID
	p.onLocalSIDs = func(sids []AllocatedSID) bool {
		seen = append(seen, sids...)
		return true
	}
	sameAddress := LocalSID{Name: "zz", Locator: "main", Slot: 35}
	applySIDs(t, p, 1, selfDecl("main", 33, 0), sameAddress)
	sameAddress.Slot = 36 // still serving at its old slot until the retry
	moved := selfDecl("second", 33, 0)
	last := LocalSID{Name: "z", Locator: "second", Slot: 34}
	f.maps.failOn = "fd00:1:2:2::/128"
	err := p.applyTransaction(&applyTxn{kind: v1.PluginApplyKind_PLUGIN_APPLY_KIND_LOCAL_SID, seq: 2, sids: []LocalSID{moved, last, sameAddress}})
	if err == nil || len(seen) == 0 || !f.set.HoldsDraining(ownerA) {
		t.Fatalf("expected a move followed by an install failure, got %v and %v", seen, err)
	}
	if len(seen) != 3 || seen[2].Name != moved.Name || seen[2].SID == seen[0].SID || !f.set.OwnsSID(ownerA, seen[2].SID) {
		t.Fatalf("expected the moved address despite the later error, got %v", seen)
	}
	f.maps.failOn = ""
	applySIDs(t, p, 3, moved, last, sameAddress)
	if len(seen) != 4 || seen[3].Name != last.Name {
		t.Fatalf("retry should only report the last name, got %v", seen)
	}
}
