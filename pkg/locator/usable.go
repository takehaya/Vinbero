package locator

import (
	"errors"
	"fmt"
	"net/netip"
)

// maxUsableSkips bounds how many refused functions one automatic allocation
// passes over before it gives up with the last refusal.
const maxUsableSkips = 64

// FunctionRange returns the prefix of sid's block, node and function bits:
// every SID l builds for that function, arguments included, lies in it.
func (l *Locator) FunctionRange(sid netip.Addr) netip.Prefix {
	return netip.PrefixFrom(sid, int(l.BlockLen)+int(l.NodeLen)+int(l.FunctionLen)).Masked()
}

// allocation is one SID as the manager handed it out, read under its lock
// together with the layout it was cut from and the locator entry it came
// from. A check and a release of the SID use this value only: the locator's
// name may name another entry by then.
type allocation struct {
	sid     netip.Addr
	binding Binding
	layout  Locator
	entry   *managerEntry
}

func (a allocation) functionRange() netip.Prefix { return a.layout.FunctionRange(a.sid) }

func (m *Manager) allocate(name string, requested *uint32) (allocation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sid, b, err := m.allocateSIDLocked(name, requested)
	if err != nil {
		return allocation{}, err
	}
	e := m.entries[name]
	return allocation{sid: sid, binding: b, layout: *e.loc, entry: e}, nil
}

// registered reports whether a's locator entry is still the one its name
// names.
func (m *Manager) registered(a allocation) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.entries[a.binding.LocatorName] == a.entry
}

// release gives a's function back while a's locator entry is still
// registered. Once it is not, the binding went with the entry, and the
// address may already be another caller's: nothing is freed.
func (m *Manager) release(a allocation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries[a.binding.LocatorName] != a.entry {
		return
	}
	if _, reserved := m.reservedSIDs[a.sid]; reserved {
		return
	}
	m.releaseSIDLocked(a.sid)
}

// AllocateUsableSID allocates as AllocateSID does, and asks usable about the
// function range of the SID, from the layout it was cut from, before handing
// it out. A requested function that usable refuses is released and the
// refusal returned. An automatic allocation keeps a refused function out of
// the search, tries the next one, and releases every refused one when it
// returns; after maxUsableSkips refusals it returns the last. A SID whose
// locator entry is no longer registered once usable returns is refused with
// ErrLocatorNotFound. A nil usable refuses nothing.
func (m *Manager) AllocateUsableSID(name string, requested *uint32, usable func(netip.Prefix) error) (netip.Addr, Binding, error) {
	if usable == nil {
		return m.AllocateSID(name, requested)
	}
	var refused []allocation
	defer func() {
		for _, a := range refused {
			m.release(a)
		}
	}()
	var last error
	for {
		a, err := m.allocate(name, requested)
		if err != nil {
			return netip.Addr{}, Binding{}, errors.Join(err, last)
		}
		last = usable(a.functionRange())
		if last == nil && m.registered(a) {
			return a.sid, a.binding, nil
		}
		refused = append(refused, a)
		if last == nil {
			return netip.Addr{}, Binding{}, fmt.Errorf("%w: %q was removed while its SID was checked", ErrLocatorNotFound, name)
		}
		if requested != nil || len(refused) >= maxUsableSkips {
			return netip.Addr{}, Binding{}, last
		}
	}
}
