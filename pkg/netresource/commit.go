package netresource

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"go.uber.org/zap"
)

// Group commit. A change to the state that keeps its record when the write
// fails (VRF objects, devices, bridges, VRF devices, members, the Drop
// records) is made in memory and numbered under mu (stageLocked). Its saver
// waits until a write of a snapshot numbered at or above its change is
// durable (waitDurable). One saver at a time writes, the latest snapshot of
// the whole state, so the changes made while a write was in flight share the
// next write and its fsyncs instead of taking one each.
//
// A snapshot holds every change numbered before it: the number is taken in
// the critical section that makes the change, and the writer reads it under
// mu while it marshals the state, so a snapshot numbered n holds the changes
// numbered up to n, and the changes a later one depends on (they were made
// before it) with them. Snapshots are written one at a time, under writeMu, in the order
// they were taken, so an older one never replaces a newer one on disk.
//
// The savers that put their previous record back when the write fails (VRF
// bindings, L2 circuits, locators, Ethernet Segments, the VRF policy) write
// under writeMu themselves, from the swap to the revert, as before; the group
// writer takes writeMu too, so it never puts a record on disk that such a
// saver is about to take back. Their successful writes count as durable
// snapshots.

// writeStateFile writes the state file; tests replace it.
var writeStateFile = writeFileAtomic

// committer is the group commit's bookkeeping, guarded by mu.
type committer struct {
	mu   sync.Mutex
	cond *sync.Cond
	// durable is the number of the latest snapshot written and synced.
	durable uint64
	// writing is set while a saver writes for the waiters.
	writing bool
	// last is the latest write: its sequence number, the number of its
	// snapshot and its error.
	last struct {
		seq uint64
		gen uint64
		err error
	}
}

// stageLocked numbers a change just made to the state. The caller holds mu
// for writing, so whoever sees the change under mu sees its number too, and
// Synced waits for it.
func (m *ResourceManager) stageLocked() uint64 { return m.staged.Add(1) }

// waitFor returns the wait for change g; its error names what the change
// was.
func (m *ResourceManager) waitFor(g uint64, what string) func() error {
	return func() error {
		if err := m.waitDurable(g); err != nil {
			return fmt.Errorf("persist state after %s: %w", what, err)
		}
		return nil
	}
}

// persist numbers the state as memory holds it and waits until it is on
// disk, for a caller with no change of its own to number (Save, the boot's
// Reconcile).
func (m *ResourceManager) persist() error { return m.waitDurable(m.staged.Add(1)) }

// Synced returns the wait for every change made so far, for a caller that
// changed nothing but must not report a state that is not on disk yet.
func (m *ResourceManager) Synced() func() error {
	g := m.staged.Load()
	return func() error { return m.waitDurable(g) }
}

// waitDurable returns nil once a snapshot numbered g or above is durable. It
// returns the error of a write that held change g and failed, if that write
// began after the call: a caller that comes after a failure has a write of
// its own tried. When nobody writes, the caller writes. A waiter that wakes
// only after a later write succeeded returns nil even though a write that
// held its change failed: the change is on disk now.
func (m *ResourceManager) waitDurable(g uint64) error {
	c := &m.commit
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cond == nil {
		c.cond = sync.NewCond(&c.mu)
	}
	seen := c.last.seq
	for {
		if c.durable >= g {
			return nil
		}
		if c.last.seq > seen && c.last.gen >= g && c.last.err != nil {
			return c.last.err
		}
		if c.writing {
			c.cond.Wait()
			continue
		}
		c.writing = true
		c.mu.Unlock()
		gen, err := m.writeSnapshot()
		c.mu.Lock()
		c.writing = false
		c.noteLocked(gen, err)
	}
}

// writeSnapshot writes the current state and returns its number.
func (m *ResourceManager) writeSnapshot() (uint64, error) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	m.mu.RLock()
	data, gen, err := m.marshalLocked()
	m.mu.RUnlock()
	if err == nil {
		err = writeStateFile(m.statePath, data)
	}
	m.fileBehind.Store(err != nil)
	return gen, err
}

const statePrettyLimitBytes = 64 * 1024

// marshalLocked encodes the state and returns the number of its snapshot.
// Small state files stay indented for operator inspection; large snapshots
// (e.g. hundreds of BGP policy statements) stay compact to avoid doubling file
// size and parse latency with indentation whitespace.
// The caller holds mu.
func (m *ResourceManager) marshalLocked() ([]byte, uint64, error) {
	gen := m.staged.Load()
	data, err := marshalState(m.withLeftMembersLocked())
	return data, gen, err
}

// marshalState encodes s as marshalLocked does.
func marshalState(s *ManagedState) ([]byte, error) {
	compact, err := json.Marshal(s)
	if err != nil || len(compact) > statePrettyLimitBytes {
		return compact, err
	}
	var buf bytes.Buffer
	buf.Grow(len(compact) * 2)
	if err := json.Indent(&buf, compact, "", "  "); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// noted records a durable snapshot written outside the group commit (a
// reverting saver's), so the changes it held are not written again.
func (m *ResourceManager) noted(gen uint64) {
	c := &m.commit
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cond == nil {
		c.cond = sync.NewCond(&c.mu)
	}
	c.noteLocked(gen, nil)
}

// noteLocked records a finished write and wakes the waiters. The caller
// holds mu.
func (c *committer) noteLocked(gen uint64, err error) {
	c.last.seq++
	c.last.gen, c.last.err = gen, err
	if err == nil && gen > c.durable {
		c.durable = gen
	}
	c.cond.Broadcast()
}

// saveSwapped is the write of the savers that put the previous record back
// when the write fails (bindings, L2 circuits, locators, Ethernet Segments,
// the VRF policy). swap sets the record in the state, under mu, and returns
// the undo and whether the record changed. writeMu is held from the swap to
// the undo, so no other write puts a refused record on disk; a successful
// write counts as a durable snapshot for the group commit. An unchanged
// record is not written again unless an earlier write failed, but the call
// still waits for the changes made so far (Synced), after letting go of
// writeMu: the record may have been changed by a keeping save (a Drop)
// whose write is still in flight.
func (m *ResourceManager) saveSwapped(swap func(*ManagedState) (undo func(), changed bool), what string) error {
	synced, err := m.writeSwapped(swap, what, false)
	if synced != nil {
		return synced()
	}
	return err
}

// writeSwapped is saveSwapped under writeMu. It returns the wait for the
// changes made so far when it had nothing to write.
func (m *ResourceManager) writeSwapped(swap func(*ManagedState) (undo func(), changed bool), what string, keepRenamed bool) (func() error, error) {
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	m.mu.Lock()
	undo, changed := swap(m.state)
	if !changed && !m.fileBehind.Load() {
		undo()
		m.mu.Unlock()
		return m.Synced(), nil
	}
	data, gen, err := m.marshalLocked()
	m.mu.Unlock()
	if err == nil {
		err = writeStateFile(m.statePath, data)
	}
	if err != nil {
		m.fileBehind.Store(true)
		if keepRenamed && errors.Is(err, errStateRenamed) {
			// Readers can already see this record. Keep memory consistent
			// and leave fileBehind set so the next save retries the sync.
			m.logger.Warn("locator state replaced but crash durability is uncertain", zap.Error(err))
			return nil, nil
		}
		m.mu.Lock()
		undo()
		m.mu.Unlock()
		return nil, fmt.Errorf("persist state after updating %s: %w", what, err)
	}
	m.fileBehind.Store(false)
	m.noted(gen)
	return nil, nil
}
