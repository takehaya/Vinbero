package cplane

import (
	"context"
	"fmt"
	"maps"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"go.uber.org/zap"
)

// A failed batch may commit a prefix.
type mapModelRegistry struct {
	*testMaps
	fault  error
	mode   int
	bad    string
	active bool
	onRead func()
}
type mapModelMap struct {
	*testMap
	r *mapModelRegistry
}

func (r *mapModelRegistry) BindMap(owner, id string) (PluginMap, bool, error) {
	if !r.active {
		return nil, false, syscall.ENOENT
	}
	_, fresh, err := r.testMaps.BindMap(owner, id)
	return &mapModelMap{r.tables[id], r}, fresh, err
}
func (h *mapModelMap) Snapshot() (rows, error) {
	if h.r.onRead != nil {
		h.r.onRead()
	}
	return h.testMap.Snapshot()
}

func (h *mapModelMap) Write(put rows, remove []string) error {
	r := h.r
	if r.bad == h.name && r.fault != nil && ((put != nil) == (r.mode&1 == 0)) {
		if r.mode&2 != 0 {
			if len(remove) > 0 {
				delete(h.live, remove[0])
			}
			for _, k := range slices.Sorted(maps.Keys(put)) {
				h.live[k] = put[k]
				break
			}
		}
		return r.fault
	}
	maps.Copy(h.live, put)
	for _, k := range remove {
		delete(h.live, k)
	}
	return nil
}

// Same-layout program replacement retains bound FDs. Program removal
// and incompatible replacement are refused while either map is bound.
func (r *mapModelRegistry) program(remove, changed bool) bool {
	if (changed || remove) && len(r.OwnerMaps("lb")) != 0 {
		return false
	}
	for _, h := range r.tables {
		if h.owner == "" {
			h.live = rows{}
		}
	}
	r.active = !remove
	return true
}

type mapModelOp struct{ Code, Arg int }

func mapModelRun(seq []mapModelOp, quota int) string {
	ids := []string{backends, buckets}
	r := &mapModelRegistry{testMaps: &testMaps{tables: map[string]*testMap{}}, active: true}
	for _, id := range ids {
		r.tables[id] = &testMap{testMaps: r.testMaps, name: id, live: rows{}}
	}
	var m *Manager
	var p *PluginOps
	var scope []string
	var want map[string]rows
	var lost bool
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	build := func(restart bool, grant []string) *plugin {
		if m == nil || restart {
			m = &Manager{
				logger: zap.NewNop(), detachedCleanup: map[string]cleanupDebt{}, ownerFlushes: map[string]uint64{},
				unrestored: map[string]UnrestoredPlugin{}, mapBook: mapBook{registry: r},
				advertise: NewAdvertiseSet(nil, nil), restartDecided: !restart,
			}
		}
		if !r.active {
			r.program(false, false)
		}
		reg := Registration{Name: "lb", Scope: mapScope(grant)}
		_, err := m.bindMaps(&reg)
		check(err)
		p, err = NewPluginOps(PluginOpsConfig{
			Owner: "lb", Guard: NewGuard(reg.Scope, nil, nil), Headend: newFakeHeadendOps(),
			ApplyMutex: &m.applyMu, Advertise: m.advertise, StrictInputs: true, takingOver: true,
			Quotas: Quotas{MaxMapEntries: quota}, Capabilities: wasm.Capabilities{wasm.CapMap: {}},
		})
		check(err)
		m.headend = p.headend
		p.policyName, p.mapBook, p.mapHandles = "lb", &m.mapBook, reg.mapHandles
		return &plugin{name: "lb", reg: reg, ops: p, inst: fakeInstance{}}
	}
	install := func(restart bool, grant []string) {
		pl := build(restart, grant)
		pl.worker = &worker{}
		check(m.takeMaps(pl))
		// Drive deadlines synchronously so no sleeping or asynchronous test writes.
		p.mapSweeper.close()
		p.gen = genHolds
		if err := m.pruneMaps(pl); err != nil {
			r.fault = nil
			check(m.pruneMaps(pl))
		}
		check(p.finishInputReplay())
		check(p.Publish())
		want = map[string]rows{}
		scope = grant
		lost = false
	}
	settle := func() {
		r.fault = nil
		if p.cleanup != cleanupNone {
			check(p.cleanupInput())
		}
		m.restartDecided = true
		p.decideRestored(time.Now())
		past := time.Now().Add(-48 * time.Hour)
		p.restoredState.at = past
		s := p.mapOwner()
		for _, h := range s.tables {
			if !h.inherited.IsZero() {
				h.inherited = past
			}
		}
		if !s.retry.IsZero() {
			s.retry = past
		}
		p.sweepMaps()
	}
	verify := func() string {
		for id, h := range r.tables {
			if !maps.Equal(h.live, want[id]) {
				return fmt.Sprintf("live %s=%v want %v", id, h.live, want[id])
			}
			if (h.owner != "") == !slices.Contains(scope, id) {
				return "binding " + id
			}
			if p.mapCounts[id] != len(want[id]) {
				return fmt.Sprintf("quota %s=%d want %d", id, p.mapCounts[id], len(want[id]))
			}
		}
		if s := p.mapOwner(); s != nil && (s.hasHold() || !s.retry.IsZero() || len(s.problems) != 0 || p.mapPending || p.PendingDeclarations() != 0 || p.cleanup != cleanupNone) {
			return "pending"
		}
		return ""
	}
	install(false, ids)
	for _, op := range seq {
		a := op.Arg
		switch op.Code {
		case 0, 1, 2, 3, 4, 5, 6, 7, 8, 9:
			if lost {
				continue
			}
			names := scope
			if len(scope) == 2 && op.Code < 6 {
				names = []string{scope[op.Code%2]}
			}
			if len(names) == 2 && a%2 != 0 {
				names = []string{names[1], names[0]}
			}
			next := maps.Clone(want)
			var items []*v1.PluginMapEntry
			for i, id := range names {
				set := rows{}
				mask := (a >> (i*3 + 1)) & 7
				if op.Code < 2 {
					mask = 0
				}
				for j := range 3 {
					if mask&(1<<j) != 0 {
						k, v := string(rune('a'+j)), string(rune('1'+a%8))
						set[k] = v
						items = append(items, entry(id, k, v))
					}
				}
				if len(set) == 0 {
					items = append(items, entry(id, "", ""))
				}
				next[id] = set
			}
			err := declareMaps(p, items...)
			if err == nil || acceptedWaiting(err) {
				if len(next[backends])+len(next[buckets]) > quota {
					return "over quota"
				}
				want = next
			} else if len(next[backends])+len(next[buckets]) <= quota {
				return "unexpected refusal " + err.Error()
			}
		case 10, 11, 12:
			r.bad = ids[a%2]
			r.fault = []error{syscall.ENOSPC, syscall.E2BIG, syscall.EPERM}[op.Code-10]
			r.mode = (a >> 1) % 4
		case 13:
			r.fault = nil
			if s := p.mapOwner(); !s.retry.IsZero() {
				s.retry = time.Now().Add(-time.Hour)
			}
			p.sweepMaps()
		case 14:
			install(true, scope)
		case 15:
			settle()
			if msg := verify(); msg != "" {
				return msg
			}
		case 16, 17:
			if p.cleanup != cleanupNone {
				settle()
			}
			grant := scope
			if op.Code == 17 {
				grant = ids
				if len(scope) == 2 {
					grant = []string{ids[a%2]}
				}
			}
			install(false, grant)
		case 18, 19:
			if lost {
				continue
			}
			if op.Code == 19 {
				check(p.failInputSparing("trap"))
			}
			p.BeginInstance()
			check(p.finishInputReplay())
			check(p.Publish())
		case 20:
			_ = p.failInput("lost")
			want = map[string]rows{}
			lost = true
		case 21:
			if lost {
				r.fault = nil
				check(p.cleanupInput())
				p.beginInputReplay()
				check(p.finishInputReplay())
				check(p.Publish())
				lost = false
			}
		case 22:
			_ = p.Flush()
			want = map[string]rows{}
		case 23:
			if !r.program(false, false) {
				return "replace"
			}
		case 24:
			if r.program(true, false) || r.program(false, true) {
				return "bound program removed"
			}
		case 26, 27:
			// Fail adoption of a new grant. Lose input either just before
			// retirement or while reading the new map, then retry with no
			// predecessor. Check immediately, before any deadline can hide it.
			if len(scope) != 1 {
				continue
			}
			old := &plugin{name: "lb", ops: p}
			if op.Code == 26 {
				p.markInputLost(true)
			}
			p.retire()
			next := build(false, ids)
			if op.Code == 27 {
				r.onRead = func() { p.markInputLost(true) }
			}
			r.failRead = ids[0]
			if scope[0] == ids[0] {
				r.failRead = ids[1]
			}
			if m.handOver(context.Background(), next.reg, next, old, false) == nil {
				return "adoption succeeded"
			}
			r.failRead, r.onRead, r.fault = "", nil, nil
			next = build(false, ids)
			next.worker = &worker{}
			check(m.handOver(context.Background(), next.reg, next, nil, false))
			p.mapSweeper.close()
			check(p.finishInputReplay())
			check(p.Publish())
			want, scope, lost = map[string]rows{}, ids, false
			if msg := verify(); msg != "" {
				return msg
			}
		case 25:
			if err := p.Flush(); err != nil {
				r.fault = nil
				check(p.Flush())
			}
			check(m.releaseMaps("lb"))
			scope = nil
			want = map[string]rows{}
			if msg := verify(); msg != "" {
				return msg
			}
			if !r.program(true, false) {
				return "unregister"
			}
			install(false, ids)
		}
	}
	settle()
	return verify()
}

// TestMapModel compares the installed and charged keys after forced deadlines
// with the last accepted declarations. Set VINBERO_MAP_SEQUENCES for a longer run.
func TestMapModel(t *testing.T) {
	rng := rand.New(rand.NewSource(737))
	failures := map[string]int{}
	count := 750
	if value := os.Getenv("VINBERO_MAP_SEQUENCES"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 {
			t.Fatal("invalid sequence count", value)
		}
		count = n
	}
	for n := range count {
		seq := make([]mapModelOp, 30)
		for j := range seq {
			seq[j] = mapModelOp{rng.Intn(28), rng.Intn(256)}
		}
		q := 1 + n%6
		if msg := mapModelRun(seq, q); msg != "" {
			key := msg[:min(5, len(msg))]
			failures[key]++
			if failures[key] == 1 {
				for i := 0; i < len(seq); {
					reduced := slices.Delete(slices.Clone(seq), i, i+1)
					if s := mapModelRun(reduced, q); len(s) >= len(key) && s[:len(key)] == key {
						seq = reduced
						i = 0
					} else {
						i++
					}
				}
				t.Logf("n=%d quota=%d reduced=%v: %s", n, q, seq, mapModelRun(seq, q))
			}
		}
	}
	t.Logf("%d sequences x 30, seed 737, failures %v", count, failures)
	if len(failures) > 0 {
		t.Fail()
	}
}
