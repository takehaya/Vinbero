package cplane

import (
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// One intent per owner, shared by successive registrations. The manager's
// applyMu serializes acceptance, resolution and ledger writes. Numbering
// and status also run under different generations' own locks, so they
// must not depend on any one PluginOps.mu.
type routeIntent struct {
	order          atomic.Uint64
	clearOrder     atomic.Uint64
	edits          routeEdits
	retryRoutes    atomic.Bool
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
	index               *routeIndex
	advertiseDecl       []AdvertisedRoute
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

// The manager records an edit while it still has the registration under
// its lock. Whichever generation next holds the owner consumes the edit.
// This lock is a leaf. No scope checks or session calls run under it.
type routeEdits struct {
	mu   sync.Mutex
	all  bool
	vrfs map[string]bool
}

func (e *routeEdits) mark(vrfs []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(vrfs) == 0 {
		e.all = true
	}
	if e.all {
		return
	}
	if e.vrfs == nil {
		e.vrfs = map[string]bool{}
	}
	for _, name := range vrfs {
		e.vrfs[name] = true
	}
}

func (e *routeEdits) pending() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.all || len(e.vrfs) > 0
}

func (e *routeEdits) take() ([]string, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	vrfs, all := e.vrfs, e.all
	e.vrfs, e.all = nil, false
	if all {
		return nil, true
	}
	return slices.Sorted(maps.Keys(vrfs)), len(vrfs) > 0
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
