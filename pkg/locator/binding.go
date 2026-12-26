package locator

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
)

// ErrBindingExists is returned by BindingTable.Record when the SID is
// already bound. Manager.AllocateSID treats this as a programming-side
// invariant failure and rolls back the just-allocated function, but the
// underlying allocator state stays self-consistent.
var ErrBindingExists = errors.New("locator: binding already recorded for SID")

// Binding identifies an allocation. The table keeps outstanding reservations.
// BindingOf also reports a live entry directly from the SID index.
type Binding struct {
	LocatorName string
	Function    uint32
	generation  uint64
}

// BindingTable holds outstanding reservations by address.
type BindingTable interface {
	Record(sid netip.Addr, b Binding) error
	Lookup(sid netip.Addr) (Binding, bool)
	Forget(sid netip.Addr) (Binding, bool)
	// ListByLocator returns every binding minted from locatorName. Used
	// by the LocatorDelete dependency check.
	ListByLocator(locatorName string) []netip.Addr
}

type inMemoryBindings struct {
	mu       sync.RWMutex
	bindings map[netip.Addr]Binding
	change   func(netip.Addr, func())
}

// compile-time assertion that *inMemoryBindings satisfies the interface.
var _ BindingTable = (*inMemoryBindings)(nil)

// NewBindingTable returns an in-memory BindingTable.
func NewBindingTable() BindingTable {
	return &inMemoryBindings{bindings: make(map[netip.Addr]Binding)}
}

// attach runs under Manager.mu. The order for a mutation is Manager.mu,
// sidLifecycle, then the table lock. Index lookups need only the last two.
func (b *inMemoryBindings) attach(index SIDIndex) {
	b.change = nil
	if idx, ok := index.(interface {
		SetSIDReservations(func(netip.Addr) bool, func() []netip.Addr)
		ChangeSIDReservation(netip.Addr, func())
	}); ok {
		idx.SetSIDReservations(func(addr netip.Addr) bool { _, ok := b.Lookup(addr); return ok }, b.addresses)
		b.change = idx.ChangeSIDReservation
	}
}

func (b *inMemoryBindings) addresses() []netip.Addr {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]netip.Addr, 0, len(b.bindings))
	for addr := range b.bindings {
		out = append(out, addr)
	}
	return out
}

func (b *inMemoryBindings) mutate(addr netip.Addr, write func()) {
	if b.change != nil {
		b.change(addr, write)
	} else {
		write()
	}
}

func (b *inMemoryBindings) Record(sid netip.Addr, binding Binding) error {
	var err error
	b.mutate(sid, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if existing, ok := b.bindings[sid]; ok {
			err = fmt.Errorf("%w: sid=%s, existing=%+v", ErrBindingExists, sid, existing)
			return
		}
		b.bindings[sid] = binding
	})
	return err
}

func (b *inMemoryBindings) Lookup(sid netip.Addr) (Binding, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	v, ok := b.bindings[sid]
	return v, ok
}

func (b *inMemoryBindings) Forget(sid netip.Addr) (Binding, bool) {
	var v Binding
	var ok bool
	b.mutate(sid, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		v, ok = b.bindings[sid]
		delete(b.bindings, sid)
	})
	return v, ok
}

func (b *inMemoryBindings) ListByLocator(locatorName string) []netip.Addr {
	b.mu.RLock()
	defer b.mu.RUnlock()
	var out []netip.Addr
	for sid, binding := range b.bindings {
		if binding.LocatorName == locatorName {
			out = append(out, sid)
		}
	}
	return out
}
