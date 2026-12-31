package apply

import (
	"sync"
	"time"

	"go.uber.org/zap"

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

func capacityFamily(fam bgp.Family) refusedFamilies {
	switch fam {
	case bgp.FamilyEVPN:
		return refusedEVPN
	case bgp.FamilyMUPIPv4:
		return refusedMUPv4
	case bgp.FamilyMUPIPv6:
		return refusedMUPv6
	}
	return 0
}

type capacityTable uint8

const (
	tablePerES capacityTable = iota
	tablePerEVI
	tableISD
	tableDSD
	tableT1ST
	tableT2ST
	capacityTables
)

func adTable(k evpnRouteKey) capacityTable {
	if k.perES() {
		return tablePerES
	}
	return tablePerEVI
}

const capacityRetryMin = 10 * time.Second

type capacityBatch [capacityTables]refusedFamilies

type capacityRetry struct {
	// Each element is protected by its table's lock (evpnMu or mupMu).
	refused capacityBatch

	// Batch releases across tables without taking evpnMu and mupMu
	// together. Never acquire either table lock while holding mu.
	mu        sync.Mutex
	pending   capacityBatch // waiting for the timer
	due       capacityBatch // expired, waiting for the callback or the tracked pass
	requested capacityBatch // handed to the replayer or retried by the current delivery
	rejected  capacityBatch // refused during this scoped delivery
	renewed   capacityBatch // released after a refusal in that same delivery
	refusals  int
	scope     refusedFamilies // families in the current replay
	delay     [capacityTables]time.Duration
	timer     *time.Timer
	closed    bool
}

// refuseCapacityLocked records a refused key and reports whether to log
// it individually. A scoped replay logs one count across all six tables.
func (a *Applier) refuseCapacityLocked(table capacityTable, family bgp.Family) bool {
	c := &a.capacity
	bit := capacityFamily(family)
	c.refused[table] |= bit
	if !a.replaying.Load() {
		return true
	}
	c.mu.Lock()
	c.rejected[table] |= bit
	c.refusals++
	c.mu.Unlock()
	return false
}

// beginReplay makes the scope available to releases during delivery.
// A replay can admit one MUP family and refuse the other at the same limit.
func (c *capacityRetry) beginReplay(families []bgp.Family) refusedFamilies {
	var mask refusedFamilies
	for _, fam := range families {
		mask |= capacityFamily(fam)
	}
	c.mu.Lock()
	c.scope = mask
	c.mu.Unlock()
	return mask
}

// finishCapacityReplay runs under the demux view lock. Only a completed
// read can settle a request, even if the family's snapshot was empty.
// Only a refusal in the table that asked for the replay extends its delay.
func (a *Applier) finishCapacityReplay(delivered refusedFamilies, err error) {
	if err != nil {
		delivered = 0
	}
	c := &a.capacity
	if delivered&refusedEVPN != 0 {
		a.evpnMu.Lock()
		c.settleLocked(delivered, tablePerES, tablePerEVI)
		a.evpnMu.Unlock()
	}
	if delivered&(refusedMUPv4|refusedMUPv6) != 0 {
		a.mupMu.Lock()
		c.settleLocked(delivered, tableISD, tableT2ST)
		a.mupMu.Unlock()
	}
	c.mu.Lock()
	if err != nil {
		// An interrupted read can still prove a table is full. Count
		// that once per batch. The server still owes the snapshot.
		for i := range capacityTables {
			if c.requested[i] != 0 && c.rejected[i] != 0 {
				c.delay[i] = c.doubledDelayLocked(i)
				c.requested[i] = 0
			}
		}
	}
	c.scope = 0
	c.renewed = capacityBatch{}
	n := c.refusals
	c.refusals, c.rejected = 0, capacityBatch{}
	c.mu.Unlock()
	if n != 0 {
		a.logger.Warn("loc-rib replay dropped routes at EVPN A-D or MUP tracking limits", zap.Int("routes", n))
	}
}

// settleLocked runs with the lock for the indicated tables held.
func (c *capacityRetry) settleLocked(delivered refusedFamilies, first, last capacityTable) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := first; i <= last; i++ {
		// A clean snapshot also settles old refusals for which no
		// slot has opened yet. Keep refusals from this delivery.
		c.refused[i] &^= delivered &^ c.rejected[i]
		// An intervening snapshot also covers a batch still waiting.
		// A slot opened after a refusal needs another snapshot.
		covered := (c.pending[i] | c.due[i]) & delivered &^ c.renewed[i]
		c.pending[i] &^= covered
		c.due[i] &^= covered
		retried := c.requested[i]&delivered != 0 || covered != 0
		c.requested[i] &^= delivered
		// Both MUP families share one limit and one delay.
		if retried && c.rejected[i]&delivered != 0 {
			c.delay[i] = c.doubledDelayLocked(i)
		} else if c.refused[i]|c.pending[i]|c.due[i]|c.requested[i] == 0 {
			c.delay[i] = capacityRetryMin
		}
	}
	// A release in another table can start a new batch as soon as
	// we drop mu. Stop this batch's timer before it can be replaced.
	if c.pending == (capacityBatch{}) {
		c.stopTimerLocked()
	}
}

func (c *capacityRetry) doubledDelayLocked(table capacityTable) time.Duration {
	return min(2*max(capacityRetryMin, c.delay[table]), 5*time.Minute)
}

// retryAfterReleaseLocked moves the table's refused families into one
// batch. The first release sets the deadline. Even if the table fills up
// again, a path of a key admitted meanwhile can still fit. A refusal after
// this release waits for another release. Caller holds the table lock.
func (a *Applier) retryAfterReleaseLocked(table capacityTable) {
	c := &a.capacity
	if c.refused[table] == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	released := c.refused[table]
	c.refused[table] = 0
	renewed := released & c.rejected[table]
	if c.timer == nil && c.due != (capacityBatch{}) && renewed == 0 {
		// Join the expired batch while it waits for the callback.
		c.due[table] |= released
		return
	}
	// A batch can expire during delivery. Count the expired requests
	// this replay refused as retries. Only those families need a new
	// wait, so other expired requests can still run after the pass.
	c.requested[table] |= c.due[table] & renewed
	c.due[table] &^= renewed
	c.renewed[table] |= renewed
	c.pending[table] |= released &^ c.due[table]
	if c.timer == nil {
		delay := max(capacityRetryMin, c.delay[table])
		retried := (c.requested[table] | c.due[table]) & c.scope
		if retried != 0 && c.rejected[table] != 0 {
			// This replay has already refused a key, but settleLocked
			// will only update the stored delay when delivery ends.
			delay = c.doubledDelayLocked(table)
		}
		var timer *time.Timer
		timer = time.AfterFunc(delay, func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.timer != timer {
				return // a completed replay cancelled this batch
			}
			c.timer = nil
			for i, mask := range c.pending {
				c.due[i] |= mask
			}
			c.pending = capacityBatch{}
			a.flushCapacityRetryLocked()
		})
		c.timer = timer
	}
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
	if c.due == (capacityBatch{}) || a.replaying.Load() {
		return
	}
	f := a.onCapacityFreed.Load()
	if f == nil {
		return
	}
	var pending refusedFamilies
	for i, mask := range c.due {
		pending |= mask
		c.requested[i] |= mask
	}
	families := make([]bgp.Family, 0, 3)
	if pending&refusedEVPN != 0 {
		families = append(families, bgp.FamilyEVPN)
	}
	if pending&refusedMUPv4 != 0 {
		families = append(families, bgp.FamilyMUPIPv4)
	}
	if pending&refusedMUPv6 != 0 {
		families = append(families, bgp.FamilyMUPIPv6)
	}
	c.due = capacityBatch{}
	(*f)(families)
}

func (c *capacityRetry) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.pending = capacityBatch{}
	c.due = capacityBatch{}
	c.stopTimerLocked()
}

func (c *capacityRetry) stopTimerLocked() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
}
