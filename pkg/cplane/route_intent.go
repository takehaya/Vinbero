package cplane

import (
	"sync/atomic"
	"time"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// One intent per owner, shared by successive registrations. The manager's
// applyMu serializes acceptance, resolution and ledger writes. Numbering
// and status also run under different generations' own locks, so they
// must not depend on any one PluginOps.mu.
type routeIntent struct {
	order      atomic.Uint64
	clearOrder atomic.Uint64
	edits      routeEdits

	pathRetry      atomic.Int64 // deadline of the last failed ECMP cleanup, or zero
	pathBackoff    time.Duration
	forwardPending atomic.Bool
	waiting        atomic.Int64
	suppressed     atomic.Int64
	// advertiseDeclHeld: a declaration decides the owner's routes. Atomic
	// so a status read outside applyMu can tell an owner-wide withdrawal
	// owed (AdvertiseSet.WithdrawalOwed): one is owed once the owner was
	// cleared (clearOrder) and has not declared since.
	advertiseDeclHeld atomic.Bool

	forward             *forwardingGoal
	composed            bool
	delays              map[string]routeDelay
	unwatch             []func()
	backoff             time.Duration
	advertiseDecl       []AdvertisedRoute
	advertiseGuard      *Guard // registration under which the declaration was last allowed
	advertiseDeclSeq    uint64
	advertiseSIDBound   map[string]struct{}
	advertiseWaitReason error
}

func (a *AdvertiseSet) intent(owner bpf.OwnerTag) *routeIntent {
	if a == nil {
		return &routeIntent{}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.intents == nil {
		a.intents = make(map[bpf.OwnerTag]*routeIntent)
	}
	if a.intents[owner] == nil {
		a.intents[owner] = &routeIntent{}
	}
	return a.intents[owner]
}

// An immediate edit wins over a retry deadline. Consume an edit only
// after taking applyMu. A new mark during a pass survives its completion.
// Negative values distinguish route edits from a full host refresh.
type routeEdits struct{ next atomic.Int64 }

func (e *routeEdits) mark(vrfs []string) {
	if len(vrfs) == 0 {
		e.next.Store(-2)
		return
	}
	e.markRoutes()
}

func (e *routeEdits) markRoutes()     { e.retry(-1) }
func (e *routeEdits) pending() bool   { return e.next.Load() < 0 }
func (e *routeEdits) scheduled() bool { return e.next.Load() != 0 }
func (e *routeEdits) retry(at int64) {
	for {
		n := e.next.Load()
		if n < 0 || e.next.CompareAndSwap(n, at) {
			return
		}
	}
}

// The manager serializes registration and removal. After a failed build
// only a new, unpublished intent can be dropped. A failed prune can leave
// earlier declarations for a later registration.
func (a *AdvertiseSet) releaseIntent(owner bpf.OwnerTag, unpublished bool) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	intent := a.intents[owner]
	if intent != nil && (!unpublished || intent.order.Load() == 0) && len(a.live[owner]) == 0 {
		delete(a.intents, owner)
	}
}
