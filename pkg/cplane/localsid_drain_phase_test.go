package cplane

import (
	"fmt"
	"testing"
	"time"
)

// tri is a table condition on one boolean input: any, true or false.
type tri int8

const (
	any_ tri = iota
	yes
	no
)

func (c tri) holds(v bool) bool { return c == any_ || (c == yes) == v }

// drainRow is one row of the drain lifecycle table: in phase, on kind, when
// the inputs match, the next phase and the action.
type drainRow struct {
	phase                                     drainPhase
	kind                                      drainEventKind
	named, replayed, decap, past, grace, forc tri
	back                                      drainPhase // hiding's back; 0 for any
	want                                      drainPhase
	act                                       drainAction
}

var allPhases = []drainPhase{drainHeld, drainDraining, drainHiding, drainQuiet, drainExpired, drainRemoving}

// drainTable is the drain lifecycle, written out. Every combination of
// phase, event and inputs must match exactly one row.
func drainTable() []drainRow {
	var rows []drainRow
	same := func(kind drainEventKind, phases ...drainPhase) {
		for _, p := range phases {
			rows = append(rows, drainRow{phase: p, kind: kind, want: p, act: actNone})
		}
	}
	// A held SID leaves held only when its name settles, or by force.
	rows = append(rows, drainRow{phase: drainHeld, kind: evSettled, want: drainDraining})
	same(evSettled, drainDraining, drainHiding, drainQuiet, drainExpired, drainRemoving)

	same(evTick, drainHeld, drainHiding)
	rows = append(rows,
		drainRow{phase: drainDraining, kind: evTick, named: yes, past: yes, want: drainExpired, act: actReresolve},
		drainRow{phase: drainDraining, kind: evTick, named: yes, past: no, want: drainDraining},
		drainRow{phase: drainDraining, kind: evTick, named: no, replayed: no, past: no, want: drainDraining},
		drainRow{phase: drainDraining, kind: evTick, named: no, replayed: yes, decap: yes, want: drainHiding, act: actHook},
		drainRow{phase: drainDraining, kind: evTick, named: no, replayed: yes, decap: no, want: drainQuiet},
		drainRow{phase: drainDraining, kind: evTick, named: no, replayed: no, past: yes, want: drainExpired, act: actReresolve},
		drainRow{phase: drainQuiet, kind: evTick, named: yes, want: drainExpired, act: actReresolve},
		drainRow{phase: drainQuiet, kind: evTick, named: no, grace: yes, want: drainRemoving, act: actRemove},
		drainRow{phase: drainQuiet, kind: evTick, named: no, grace: no, want: drainQuiet},
		drainRow{phase: drainExpired, kind: evTick, named: yes, want: drainExpired, act: actReresolve},
		drainRow{phase: drainExpired, kind: evTick, named: no, decap: yes, want: drainHiding, act: actHook},
		drainRow{phase: drainExpired, kind: evTick, named: no, decap: no, want: drainQuiet},
		drainRow{phase: drainRemoving, kind: evTick, want: drainRemoving, act: actRemove},
	)

	for _, p := range []drainPhase{drainHeld, drainDraining, drainExpired} {
		rows = append(rows,
			drainRow{phase: p, kind: evForce, decap: yes, want: drainHiding, act: actHook},
			drainRow{phase: p, kind: evForce, decap: no, want: drainRemoving, act: actRemove})
	}
	rows = append(rows,
		drainRow{phase: drainQuiet, kind: evForce, want: drainRemoving, act: actRemove},
		drainRow{phase: drainRemoving, kind: evForce, want: drainRemoving, act: actRemove})
	same(evForce, drainHiding)

	rows = append(rows,
		drainRow{phase: drainHiding, kind: evHookOK, forc: yes, want: drainRemoving, act: actRemove},
		drainRow{phase: drainHiding, kind: evHookOK, forc: no, back: drainHeld, want: drainRemoving, act: actRemove},
		drainRow{phase: drainHiding, kind: evHookOK, forc: no, back: drainDraining, want: drainQuiet},
		drainRow{phase: drainHiding, kind: evHookOK, forc: no, back: drainExpired, want: drainQuiet},
		drainRow{phase: drainHiding, kind: evHookFailed, back: drainHeld, want: drainHeld, act: actRehook},
		drainRow{phase: drainHiding, kind: evHookFailed, back: drainDraining, want: drainDraining},
		drainRow{phase: drainHiding, kind: evHookFailed, back: drainExpired, want: drainExpired},
	)
	same(evHookOK, drainHeld, drainDraining, drainQuiet, drainExpired, drainRemoving)
	same(evHookFailed, drainHeld, drainDraining, drainQuiet, drainExpired, drainRemoving)

	// A failed (settle) write leaves every state as it was.
	same(evWriteFailed, allPhases...)
	return rows
}

// TestDrainLifecycleTable runs next over every phase, event and input
// combination and checks it against drainTable, and the data each
// transition carries: a settled SID's fresh deadline, a quiet SID's start,
// a hiding SID's way back, and an unchanged deadline otherwise.
func TestDrainLifecycleTable(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	rows := drainTable()
	hit := make([]int, len(rows))
	kinds := []drainEventKind{evSettled, evTick, evForce, evHookOK, evHookFailed, evWriteFailed}
	for _, phase := range allPhases {
		for _, kind := range kinds {
			for bits := 0; bits < 1<<6; bits++ {
				named, replayed, decap := bits&1 != 0, bits&2 != 0, bits&4 != 0
				past, grace, forced := bits&8 != 0, bits&16 != 0, bits&32 != 0
				for _, back := range []drainPhase{drainHeld, drainDraining, drainExpired} {
					d := drainState{phase: phase, deadline: now.Add(time.Second), since: now.Add(-drainGrace + 1)}
					if past {
						d.deadline = now
					}
					if grace {
						d.since = now.Add(-drainGrace)
					}
					d.back, d.forced = back, forced
					ev := drainEvent{kind: kind, now: now, named: named, replayed: replayed, decap: decap}
					name := fmt.Sprintf("%s/%d/named=%v,replayed=%v,decap=%v,past=%v,grace=%v,forced=%v,back=%s",
						phase, kind, named, replayed, decap, past, grace, forced, back)
					matched := -1
					for i, r := range rows {
						if r.phase != phase || r.kind != kind || !r.named.holds(named) || !r.replayed.holds(replayed) ||
							!r.decap.holds(decap) || !r.past.holds(past) || !r.grace.holds(grace) || !r.forc.holds(forced) ||
							(r.back != 0 && r.back != back) {
							continue
						}
						if matched >= 0 {
							t.Fatalf("%s: rows %d and %d both match", name, matched, i)
						}
						matched = i
					}
					if matched < 0 {
						t.Fatalf("%s: no row", name)
					}
					hit[matched]++
					got, act := d.next(ev)
					r := rows[matched]
					if got.phase != r.want || act != r.act {
						t.Fatalf("%s: got %s/%d, want %s/%d", name, got.phase, act, r.want, r.act)
					}
					checkDrainData(t, name, d, ev, got)
				}
			}
		}
	}
	for i, n := range hit {
		if n == 0 {
			t.Errorf("row %d (%+v) matches nothing", i, rows[i])
		}
	}
}

func checkDrainData(t *testing.T, name string, d drainState, ev drainEvent, got drainState) {
	t.Helper()
	switch {
	case got.phase == d.phase && got != d:
		t.Fatalf("%s: phase kept but state changed: %+v -> %+v", name, d, got)
	case d.phase == drainHeld && got.phase == drainDraining:
		if !got.deadline.Equal(ev.now.Add(drainDeadline)) {
			t.Fatalf("%s: settled deadline %v, want now+drainDeadline", name, got.deadline)
		}
	case got.phase != d.phase && !got.deadline.Equal(d.deadline):
		t.Fatalf("%s: deadline changed %v -> %v", name, d.deadline, got.deadline)
	}
	if got.phase == drainQuiet && d.phase != drainQuiet && !got.since.Equal(ev.now) {
		t.Fatalf("%s: quiet since %v, want now", name, got.since)
	}
	if got.phase == drainHiding && d.phase != drainHiding &&
		(got.back != d.phase || got.forced != (ev.kind == evForce)) {
		t.Fatalf("%s: hiding back %s forced %v from %s on %d", name, got.back, got.forced, d.phase, ev.kind)
	}
	// A removing SID remembers only that it came from held, directly or
	// through hiding.
	if got.phase == drainRemoving && d.phase != drainRemoving {
		from := d.phase
		if d.phase == drainHiding {
			from = d.back
		}
		if want := removedFrom(from); got.back != want {
			t.Fatalf("%s: removing back %s, want %s", name, got.back, want)
		}
	}
}

// The readers' view of each phase: DecapSID answers only a held SID; only
// a held or draining SID is owned; only held, and hiding or removing on its
// way out of held, survive a restart as held.
func TestDrainPhaseReaders(t *testing.T) {
	for _, p := range allPhases {
		if p.answers() != (p == drainHeld) {
			t.Errorf("%s answers %v", p, p.answers())
		}
		if p.owned() != (p == drainHeld || p == drainDraining) {
			t.Errorf("%s owned %v", p, p.owned())
		}
		for _, back := range []drainPhase{drainHeld, drainDraining, drainExpired} {
			d := drainState{phase: p, back: back}
			held := p == drainHeld || ((p == drainHiding || p == drainRemoving) && back == drainHeld)
			if want := map[bool]drainPhase{true: drainHeld, false: drainDraining}[held]; d.stored() != want {
				t.Errorf("%s (back %s) stored as %s", p, back, d.stored())
			}
		}
	}
}

// What is stored changes only on a settle (held to draining), whose
// trigger is durable; a forced removal, a hook result or a tick never
// changes it, and a failed write leaves it where it was.
func TestDrainOnlySettlingIsStored(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	kinds := []drainEventKind{evSettled, evTick, evForce, evHookOK, evHookFailed, evWriteFailed}
	for _, phase := range allPhases {
		for _, back := range []drainPhase{0, drainHeld, drainDraining, drainExpired} {
			for _, forced := range []bool{false, true} {
				d := drainState{phase: phase, back: back, forced: forced, deadline: now}
				for _, kind := range kinds {
					for bits := 0; bits < 1<<3; bits++ {
						ev := drainEvent{kind: kind, now: now, named: bits&1 != 0, replayed: bits&2 != 0, decap: bits&4 != 0}
						next, _ := d.next(ev)
						if next.stored() == d.stored() {
							continue
						}
						if kind != evSettled || d.phase != drainHeld || next.stored() != drainDraining {
							t.Fatalf("%+v on %+v: stored %s -> %s", d, ev, d.stored(), next.stored())
						}
					}
				}
			}
		}
	}
}
