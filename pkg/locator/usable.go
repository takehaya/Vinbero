package locator

import (
	"errors"
	"fmt"
	"net/netip"
)

// maxUsableSkips bounds how many refused functions one automatic allocation
// passes over before it gives up with the last refusal.
const maxUsableSkips = 64

// afterAllocateForTest, when set, runs between an allocation and the
// lookup of its locator, so a test can remove the locator there.
var afterAllocateForTest func()

// FunctionRange returns the prefix of sid's block, node and function bits:
// every SID l builds for that function, arguments included, lies in it.
func (l *Locator) FunctionRange(sid netip.Addr) netip.Prefix {
	return netip.PrefixFrom(sid, int(l.BlockLen)+int(l.NodeLen)+int(l.FunctionLen)).Masked()
}

// AllocateUsableSID allocates as AllocateSID does, and asks usable about the
// function range of the SID before handing it out. A requested function that
// usable refuses is released and the refusal returned. An automatic
// allocation keeps a refused function out of the search, tries the next one,
// and releases every refused one when it returns; after maxUsableSkips
// refusals it returns the last. A locator gone by the time its range is
// asked about refuses too: the SID is given back and ErrLocatorNotFound
// returned, so no SID goes out unchecked. A nil usable refuses nothing.
func (m *Manager) AllocateUsableSID(name string, requested *uint32, usable func(netip.Prefix) error) (netip.Addr, Binding, error) {
	var refused []netip.Addr
	defer func() {
		for _, sid := range refused {
			m.ReleaseSID(sid)
		}
	}()
	var last error
	for {
		sid, b, err := m.AllocateSID(name, requested)
		if err != nil {
			return netip.Addr{}, Binding{}, errors.Join(err, last)
		}
		if usable == nil {
			return sid, b, nil
		}
		if afterAllocateForTest != nil {
			afterAllocateForTest()
		}
		loc, ok := m.Get(name)
		if !ok {
			refused = append(refused, sid)
			return netip.Addr{}, Binding{}, fmt.Errorf("%w: %q", ErrLocatorNotFound, name)
		}
		if last = usable(loc.FunctionRange(sid)); last == nil {
			return sid, b, nil
		}
		refused = append(refused, sid)
		if requested != nil || len(refused) >= maxUsableSkips {
			return netip.Addr{}, Binding{}, last
		}
	}
}
