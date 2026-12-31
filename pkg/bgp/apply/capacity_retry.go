package apply

import (
	"sync"
	"time"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// A refused route is absent from the tracked pass. Remember only its
// family and let the demux replay the current routes and check ownership.
type refusedFamilies uint8

const (
	refusedEVPN refusedFamilies = 1 << iota
	refusedMUPv4
	refusedMUPv6
)

type capacityRetry struct {
	// Only a release in the table that refused a key can start a retry.
	perES, perEVI        refusedFamilies // evpnMu
	isd, dsd, t1st, t2st refusedFamilies // mupMu
	mupOverflow          bool            // mupMu, set on the first MUP table refusal

	// Batch releases across tables without taking evpnMu and mupMu
	// together. Never acquire either table lock while holding mu.
	mu      sync.Mutex
	pending refusedFamilies
	timer   *time.Timer
	closed  bool
}

func (c *capacityRetry) refusedAD(k evpnRouteKey) *refusedFamilies {
	if k.perES() {
		return &c.perES
	}
	return &c.perEVI
}

func (c *capacityRetry) refuseMUP(table *refusedFamilies, fam bgp.Family) {
	switch fam {
	case bgp.FamilyMUPIPv4:
		*table |= refusedMUPv4
	case bgp.FamilyMUPIPv6:
		*table |= refusedMUPv6
	}
	c.mupOverflow = true
}

// retryAfterReleaseLocked moves the table's refused families into one
// batch. The first release sets the deadline. Even if the table fills up
// again, a path of a key admitted meanwhile can still fit. A refusal after
// this release waits for another release. Caller holds the table lock.
func (a *Applier) retryAfterReleaseLocked(table *refusedFamilies) {
	if *table == 0 {
		return
	}
	c := &a.capacity
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if c.pending == 0 {
		c.timer = time.AfterFunc(10*time.Second, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			c.timer = nil
			a.flushCapacityRetryLocked()
		})
	}
	c.pending |= *table
	*table = 0
}

func (a *Applier) flushCapacityRetry() {
	a.capacity.mu.Lock()
	defer a.capacity.mu.Unlock()
	a.flushCapacityRetryLocked()
}

// Once due, a batch waits for callback registration or the tracked pass
// after a replay, including a failed replay. The server owns retries of
// the snapshot itself. Caller holds capacity.mu.
func (a *Applier) flushCapacityRetryLocked() {
	c := &a.capacity
	if c.pending == 0 || c.timer != nil || a.replaying.Load() {
		return
	}
	f := a.onCapacityFreed.Load()
	if f == nil {
		return
	}
	families := make([]bgp.Family, 0, 3)
	if c.pending&refusedEVPN != 0 {
		families = append(families, bgp.FamilyEVPN)
	}
	if c.pending&refusedMUPv4 != 0 {
		families = append(families, bgp.FamilyMUPIPv4)
	}
	if c.pending&refusedMUPv6 != 0 {
		families = append(families, bgp.FamilyMUPIPv6)
	}
	c.pending = 0
	(*f)(families)
}

func (c *capacityRetry) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.pending = 0
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}
