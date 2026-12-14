package cplane

import "time"

// drainPhase is where a draining SID is in its lifecycle. It is the only
// thing the readers of a draining SID look at: whether DecapSID answers it
// (answers) and whether its owner still owns it (owned). Every change of
// phase goes through drainState.next.
//
// Memory never moves past what is on disk. Of a state, the inventory keeps
// only stored(): held or draining. The one transition that changes it is
// a settle (evSettled: held to draining), whose trigger is durable -- the
// name's SID is installed, or the plugin committed a set without the name
// -- and which is written before memory takes it (localsid_drain.go). A
// failed write is an event of its own (evWriteFailed), which leaves every
// state as it was. A forced removal never changes what is stored: a held
// SID stays stored held while hiding and removing, until its record goes
// after its entry.
//
//	held      its name has no installed SID yet (the replacement's install
//	          failed or has not run): it still serves the name -- DecapSID
//	          answers it, it is owned -- and nothing ends it but a forced
//	          removal. It leaves held when its name has an installed SID or
//	          is no longer declared, with a fresh deadline.
//	draining  owned, not answered; routes of its owner may still name it.
//	hiding    the change hook is running with it no longer answered; it
//	          lasts one hook call, under opMu.
//	quiet     no route names it and the hook ran without it; removed
//	          drainGrace after it went quiet.
//	expired   past its deadline while routes still named it or the owner's
//	          routes were not known, or named again once quiet: no longer
//	          owned, so re-resolving the owner's routes drops them.
//	removing  its removal started; retried until done.
type drainPhase uint8

const (
	drainHeld drainPhase = iota + 1
	drainDraining
	drainHiding
	drainQuiet
	drainExpired
	drainRemoving
)

func (p drainPhase) String() string {
	switch p {
	case drainHeld:
		return "held"
	case drainDraining:
		return "draining"
	case drainHiding:
		return "hiding"
	case drainQuiet:
		return "quiet"
	case drainExpired:
		return "expired"
	case drainRemoving:
		return "removing"
	}
	return "none"
}

// answers reports whether DecapSID may answer a SID in this phase.
func (p drainPhase) answers() bool { return p == drainHeld }

// owned reports whether the owner still owns a SID in this phase, so routes
// may name it.
func (p drainPhase) owned() bool { return p == drainHeld || p == drainDraining }

// stored is the phase written to the inventory: a held SID, and one hiding
// or removing on its way out of held (a forced removal), stays held after
// a restart; every other state resumes as draining with its deadline, and
// the restart decides again from the routes.
func (d drainState) stored() drainPhase {
	if d.phase == drainHeld || ((d.phase == drainHiding || d.phase == drainRemoving) && d.back == drainHeld) {
		return drainHeld
	}
	return drainDraining
}

// drainState is a draining SID's phase and the data that phase carries.
type drainState struct {
	phase drainPhase
	// deadline: from draining on, when the routes still naming it are
	// withdrawn. A held SID's deadline is set when it leaves held.
	deadline time.Time
	// since: quiet, when it went quiet.
	since time.Time
	// back and forced: hiding, the phase a failed hook returns to, and
	// whether removal follows a successful hook (a forced removal);
	// removing, held when it was removed from held (stored).
	back   drainPhase
	forced bool
}

type drainEventKind uint8

const (
	// evSettled: the SID's name now has an installed SID, or is no longer
	// declared.
	evSettled drainEventKind = iota + 1
	// evTick: the drain loop looked at the SID (named, replayed, decap).
	evTick
	// evForce: unregistering, a narrowed scope or a changed entry at a
	// restart removes the SID whatever its phase (decap).
	evForce
	// evHookOK and evHookFailed: the change hook run while hiding returned.
	evHookOK
	evHookFailed
	// evWriteFailed: the inventory write a settle needed failed, so the
	// settle did not happen.
	evWriteFailed
)

// drainEvent is what happened to a draining SID.
type drainEvent struct {
	kind drainEventKind
	now  time.Time
	// named: a route of the owner names the SID.
	named bool
	// replayed: the owner's routes have been applied in this run and the
	// SID's entry has been confirmed, so an empty route set means no route
	// names it.
	replayed bool
	// decap: the SID has a decap VRF, so the change hook must run without
	// it before it goes (auto-advertise only ever names such a SID).
	decap bool
	// peerHeld: the SID was restored from a previous daemon run and BGP peers
	// may still hold stale routes naming it (PeerRoutesHeldUntil), so it must
	// not retire automatically yet.
	peerHeld bool
}

// drainAction is what the caller does after a transition.
type drainAction uint8

const (
	actNone drainAction = iota
	// actHook: run the change hook (the SID is hiding), then feed back
	// evHookOK or evHookFailed.
	actHook
	// actRehook: run the change hook again, ignoring its result, so what a
	// failed hook withdrew while a held SID was hidden is advertised again.
	actRehook
	// actRemove: remove the SID (it is removing).
	actRemove
	// actReresolve: re-resolve the owner's routes (it is no longer owned).
	actReresolve
)

// next is the drain lifecycle: the phase ev moves d to, and what to do.
// An event a phase does not take leaves it as it is.
func (d drainState) next(ev drainEvent) (drainState, drainAction) {
	switch ev.kind {
	case evSettled:
		if d.phase == drainHeld {
			return drainState{phase: drainDraining, deadline: ev.now.Add(drainDeadline)}, actNone
		}
	case evTick:
		return d.tick(ev)
	case evForce:
		return d.force(ev)
	case evHookOK:
		if d.phase != drainHiding {
			break
		}
		// Only a forced removal hides a held SID, so one hidden from held
		// is removed whatever forced says: it never goes quiet, which would
		// change what is stored.
		if d.forced || d.back == drainHeld {
			return drainState{phase: drainRemoving, deadline: d.deadline, back: removedFrom(d.back)}, actRemove
		}
		return drainState{phase: drainQuiet, deadline: d.deadline, since: ev.now}, actNone
	case evHookFailed:
		if d.phase != drainHiding {
			break
		}
		if d.back == drainHeld {
			return drainState{phase: drainHeld, deadline: d.deadline}, actRehook
		}
		return drainState{phase: d.back, deadline: d.deadline}, actNone
	}
	return d, actNone
}

// removedFrom is what a removing SID keeps of the phase it was removed
// from: only held, which it stays stored as.
func removedFrom(p drainPhase) drainPhase {
	if p == drainHeld {
		return drainHeld
	}
	return 0
}

func (d drainState) tick(ev drainEvent) (drainState, drainAction) {
	switch d.phase {
	case drainDraining:
		past := !ev.now.Before(d.deadline)
		if ev.named || (past && !ev.replayed) {
			// Named at the deadline, or at the deadline with the owner's
			// routes unknown: it stops being owned first, so whatever still
			// names it is re-resolved away before it can retire.
			if past {
				return drainState{phase: drainExpired, deadline: d.deadline}, actReresolve
			}
			return d, actNone
		}
		if !ev.replayed || ev.peerHeld {
			return d, actNone
		}
		return d.retire(ev)
	case drainExpired:
		if ev.named {
			return d, actReresolve
		}
		if ev.peerHeld {
			return d, actNone
		}
		return d.retire(ev)
	case drainQuiet:
		if ev.named {
			return drainState{phase: drainExpired, deadline: d.deadline}, actReresolve
		}
		if ev.now.Sub(d.since) >= drainGrace {
			return drainState{phase: drainRemoving, deadline: d.deadline}, actRemove
		}
	case drainRemoving:
		return d, actRemove
	}
	return d, actNone
}

// retire takes a SID no route names towards quiet: through hiding for a
// decap SID, at once otherwise.
func (d drainState) retire(ev drainEvent) (drainState, drainAction) {
	if ev.decap {
		return drainState{phase: drainHiding, deadline: d.deadline, back: d.phase}, actHook
	}
	return drainState{phase: drainQuiet, deadline: d.deadline, since: ev.now}, actNone
}

func (d drainState) force(ev drainEvent) (drainState, drainAction) {
	switch d.phase {
	case drainHeld, drainDraining, drainExpired:
		if ev.decap {
			return drainState{phase: drainHiding, deadline: d.deadline, back: d.phase, forced: true}, actHook
		}
		return drainState{phase: drainRemoving, deadline: d.deadline, back: removedFrom(d.phase)}, actRemove
	case drainQuiet:
		return drainState{phase: drainRemoving, deadline: d.deadline}, actRemove
	case drainRemoving:
		return d, actRemove
	}
	return d, actNone
}
