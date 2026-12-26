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
// name may name another entry by then. check is the token under which the
// manager lists the SID as being checked until it is kept or released.
type allocation struct {
	sid     netip.Addr
	binding Binding
	layout  Locator
	entry   *managerEntry
	check   uint64
}

func (a allocation) functionRange() netip.Prefix { return a.layout.FunctionRange(a.sid) }

func (m *Manager) allocate(name string, requested *uint32, prefixBits int) (allocation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	sid, b, err := m.allocateSIDLocked(name, requested, prefixBits)
	if err != nil {
		return allocation{}, err
	}
	e := m.entries[name]
	m.nextCheck++
	m.checking[sid] = m.nextCheck
	return allocation{sid: sid, binding: b, layout: *e.loc, entry: e, check: m.nextCheck}, nil
}

// endCheckLocked stops listing a's SID as being checked, unless another
// allocation has bound the address since.
func (m *Manager) endCheckLocked(a allocation) {
	if m.checking[a.sid] == a.check {
		delete(m.checking, a.sid)
	}
}

// registered reports whether a's locator entry is still the one its name
// names.
func (m *Manager) registered(a allocation) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.entries[a.binding.LocatorName] == a.entry
}

// keep hands a out: while a's locator entry is still registered, its SID is
// no longer listed as being checked. It reports whether the entry was.
func (m *Manager) keep(a allocation) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.entries[a.binding.LocatorName] != a.entry {
		return false
	}
	m.endCheckLocked(a)
	m.noteFunctionLocked(a.entry, a.binding.Function)
	return true
}

// release gives a's function back while a's locator entry is still
// registered. Once it is not, the binding went with the entry, and the
// address may already be another caller's: nothing is freed.
func (m *Manager) release(a allocation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.endCheckLocked(a)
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
	return m.AllocateUsableSIDFor(name, requested, 128, usable)
}

// AllocateUsableSIDFor is AllocateUsableSID for a SID installed at a trigger
// prefix of prefixBits (see AllocateSIDFor).
func (m *Manager) AllocateUsableSIDFor(name string, requested *uint32, prefixBits int, usable func(netip.Prefix) error) (netip.Addr, Binding, error) {
	if usable == nil {
		return m.AllocateSIDFor(name, requested, prefixBits)
	}
	var refused []allocation
	defer func() {
		for _, a := range refused {
			m.release(a)
		}
	}()
	var last error
	for {
		a, err := m.allocate(name, requested, prefixBits)
		if err != nil {
			return netip.Addr{}, Binding{}, errors.Join(err, last)
		}
		last = usable(a.functionRange())
		if last == nil && m.keep(a) {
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

// AllocateUsableReservedSID is AllocateReservedSID with the check of
// AllocateUsableSID. A key that already holds a reservation gets it back
// unchecked: that SID is the key's own. For a new key, every function
// usable refuses is passed over and freed again, and after maxUsableSkips
// refusals the last is returned. The reservation records the function handed
// out, with the layout it was cut from. A SID whose locator entry is no longer
// registered once usable returns is refused with ErrLocatorNotFound. If the
// key was reserved while usable ran, that reservation is returned and the
// checked function freed. A nil usable refuses nothing.
func (m *Manager) AllocateUsableReservedSID(key, locatorName string, usable func(netip.Prefix) error) (netip.Addr, SIDReservation, error) {
	return m.AllocateUsableReservedSIDFor(key, locatorName, 128, usable)
}

// AllocateUsableReservedSIDFor is AllocateUsableReservedSID for a SID
// installed at a trigger prefix of prefixBits (see AllocateSIDFor).
func (m *Manager) AllocateUsableReservedSIDFor(key, locatorName string, prefixBits int, usable func(netip.Prefix) error) (netip.Addr, SIDReservation, error) {
	if usable == nil {
		return m.allocateReservedSID(key, locatorName, prefixBits)
	}
	if sid, r, ok, err := m.heldReservation(key, locatorName); err != nil || ok {
		return sid, r, err
	}
	var refused []allocation
	defer func() {
		for _, a := range refused {
			m.release(a)
		}
	}()
	var last error
	for {
		a, err := m.allocate(locatorName, nil, prefixBits)
		if err != nil {
			if sid, r, ok, herr := m.existingReservation(key, locatorName); ok {
				return sid, r, herr
			}
			return netip.Addr{}, SIDReservation{}, errors.Join(err, last)
		}
		last = usable(a.functionRange())
		if last == nil {
			sid, r, reserved, current := m.reserve(key, a)
			if reserved {
				if sid != a.sid {
					refused = append(refused, a)
				}
				return sid, r, current
			}
			refused = append(refused, a)
			return netip.Addr{}, SIDReservation{}, fmt.Errorf("%w: %q was removed while its SID was checked", ErrLocatorNotFound, locatorName)
		}
		refused = append(refused, a)
		if sid, r, ok, herr := m.existingReservation(key, locatorName); ok {
			return sid, r, herr
		}
		if len(refused) >= maxUsableSkips {
			return netip.Addr{}, SIDReservation{}, last
		}
	}
}

func (m *Manager) existingReservation(key, locatorName string) (netip.Addr, SIDReservation, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.reservationLocked(key, locatorName)
}

// heldReservation returns the reservation key already holds, as
// AllocateReservedSID does before it allocates.
func (m *Manager) heldReservation(key, locatorName string) (netip.Addr, SIDReservation, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if key == "" {
		return netip.Addr{}, SIDReservation{}, false, fmt.Errorf("SID reservation: empty key")
	}
	if _, ok := m.entries[locatorName]; !ok {
		return netip.Addr{}, SIDReservation{}, false, fmt.Errorf("%w: %q", ErrLocatorNotFound, locatorName)
	}
	sid, r, ok, err := m.reservationLocked(key, locatorName)
	return sid, r, ok, err
}

func (m *Manager) reservationLocked(key, locatorName string) (netip.Addr, SIDReservation, bool, error) {
	r, ok := m.reservations[key]
	if !ok {
		return netip.Addr{}, SIDReservation{}, false, nil
	}
	if r.Locator.Name != locatorName {
		return netip.Addr{}, SIDReservation{}, true, fmt.Errorf("SID reservation %q belongs to locator %q", key, r.Locator.Name)
	}
	sid, err := r.Locator.BuildSID(r.Function)
	return sid, r, true, err
}

// reserve records a, checked, as key's reservation while a's locator entry
// is still registered. A reservation key gained meanwhile is returned instead
// (reserved true, with its own SID). reserved false: the entry is gone.
func (m *Manager) reserve(key string, a allocation) (netip.Addr, SIDReservation, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if sid, r, ok, err := m.reservationLocked(key, a.binding.LocatorName); ok {
		if sid == a.sid {
			m.endCheckLocked(a)
		}
		return sid, r, true, err
	}
	if m.entries[a.binding.LocatorName] != a.entry {
		return netip.Addr{}, SIDReservation{}, false, nil
	}
	m.endCheckLocked(a)
	r := SIDReservation{Key: key, Locator: a.layout, Function: a.binding.Function}
	m.reservations[key] = r
	m.reservedSIDs[a.sid] = key
	m.noteFunctionLocked(a.entry, a.binding.Function)
	return a.sid, r, true, nil
}
