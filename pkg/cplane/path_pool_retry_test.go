package cplane

import (
	"errors"
	"testing"

	"github.com/takehaya/vinbero/pkg/bpf"
)

func TestHeadendPathsIDWrap(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	pool := &pathPool{maps: f, prober: f}
	p := f.plugin(pool, "chain")
	if err := pool.seed(); err != nil {
		t.Fatal(err)
	}
	// One ID reserved at startup, one live ID and one awaiting deletion.
	const base = bpf.PluginGroupBase
	pool.reserved[base] = true
	a := pathDeclaration("10.0.0.0/24", "fd00:2::1")
	b := pathDeclaration("10.0.1.0/24", "fd00:3::1")
	c := pathDeclaration("10.0.2.0/24", "fd00:5::1")
	if err := commitPaths(p, AFv4, a, b); err != nil {
		t.Fatal(err)
	}
	f.failRemove = true
	if err := commitPaths(p, AFv4, a); err != nil || p.PendingDeclarations() != 1 {
		t.Fatal("retirement should be pending", err)
	}
	pool.next = bpf.PluginGroupEnd - 1
	if err := commitPaths(p, AFv4, a, c); err != nil || f.v4[c.TriggerPrefix].GroupId != bpf.PluginGroupEnd-1 {
		t.Fatal("last ID was unavailable", err)
	}
	f.failRemove = false
	if err := commitPaths(p, AFv4, a, b, c); err != nil || f.v4[b.TriggerPrefix].GroupId != base+3 {
		t.Fatal("wrap must skip all three occupied IDs", err)
	}
	p.pathRetry.Store(1)
	p.RetryPending()
	pool.next = bpf.PluginGroupEnd
	if err := commitPaths(p, AFv4, a, b, c, pathDeclaration("10.0.3.0/24", "fd00:6::1")); err != nil || f.v4["10.0.3.0/24"].GroupId != base+2 {
		t.Fatal("retired ID was not reusable", err)
	}
}

func TestHeadendPathsWorkerCleanup(t *testing.T) {
	f := newPathFixture(t, newFakeHeadendOps())
	pool := &pathPool{maps: f, prober: f, used: pluginGroupLimit - 1}
	p := f.plugin(pool, "chain")
	q := f.plugin(pool, "second")
	a := pathDeclaration("10.0.0.0/24", "fd00:2::1")
	b := pathDeclaration("10.0.1.0/24", "fd00:3::1")
	if err := commitPaths(p, AFv4, a); err != nil {
		t.Fatal(err)
	}
	f.failRemove = true
	if err := commitPaths(p, AFv4); err != nil || len(f.v4) != 0 || p.PendingDeclarations() != 1 {
		t.Fatal("missing debt for the last group", err, p.PendingDeclarations())
	}
	if err := commitPaths(q, AFv4, b); !errors.Is(err, errPathCapacity) {
		t.Fatal("expected capacity", err)
	}
	p.routeWake = make(chan struct{}, 1)
	p.RetryPending()
	if f.deletes != 1 {
		t.Fatal("retried before the deadline")
	}
	p.pathRetry.Store(1)
	p.RetryPending()
	if f.deletes != 2 || p.PendingDeclarations() != 1 {
		t.Fatal("lost failed retry")
	}
	f.failRemove = false
	p.pathRetry.Store(1)
	p.RetryPending()
	q.RetryPending()
	if f.v4[b.TriggerPrefix] == nil || p.PendingDeclarations()+q.PendingDeclarations() != 0 || f.deletes != 3 || len(f.probes) != 1 {
		t.Fatalf("slot not released, deletes=%d pending=%d/%d", f.deletes, p.PendingDeclarations(), q.PendingDeclarations())
	}
}
