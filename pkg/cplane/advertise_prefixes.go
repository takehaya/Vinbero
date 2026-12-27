package cplane

import (
	"fmt"
	"iter"
	"net/netip"
	"slices"

	"github.com/gaissmai/bart"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

func validateAdvertisements(grants []string) error {
	for _, raw := range grants {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() || p.Masked().String() != raw {
			return fmt.Errorf("advertise_prefixes: use a canonical IPv6 network prefix instead of %q", raw)
		}
	}
	return nil
}

// Unlike a locator, an explicit grant never covers more-specific routes.
func (s Scope) advertises(prefix string) bool {
	_, ok := slices.BinarySearch(s.AdvertisePrefixes, prefix)
	return ok
}

func (m *Manager) checkAdvertisementSpace(prefixes []string) error {
	if len(prefixes) == 0 || m.locatorInfo == nil {
		return nil
	}
	l, ok := m.locatorInfo.(interface{ List() []locator.Locator })
	if !ok {
		return fmt.Errorf("advertise_prefixes: cannot check for conflicts without a locator listing")
	}
	held := heldGrants{owner: "a registered locator"}
	for _, loc := range l.List() {
		held.prefixes = append(held.prefixes, loc.Prefix.String())
	}
	return held.conflictingPrefix(prefixes)
}

func (h heldGrants) conflictingPrefix(prefixes []string) error {
	if len(h.prefixes) == 0 || len(prefixes) == 0 {
		return nil
	}
	var held bart.Table[struct{}]
	for _, raw := range h.prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		held.Insert(p, struct{}{})
	}
	for _, raw := range prefixes {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		if held.OverlapsPrefix(p) {
			return fmt.Errorf("cplane: %w: %s overlaps a grant held by %q", ErrGrantHeld, p, h.owner)
		}
	}
	return nil
}

// WithLocator serializes an RPC locator creation with plugin registration.
// Checking only when the plugin starts would let a later locator take its space.
func (m *Manager) WithLocator(prefix netip.Prefix, add func() error) error {
	m.registerMu.Lock()
	defer m.registerMu.Unlock()
	if err := m.checkLivePrefixes("", []string{prefix.String()}); err != nil {
		return err
	}
	for _, h := range m.heldGrantsExcept("") {
		if err := h.conflictingPrefix([]string{prefix.String()}); err != nil {
			return err
		}
	}
	return add()
}

// WithLocatorRemoval keeps an overlapping registration out between
// deleting the locator and finishing ReconcileLocator. A first send may
// already be in the speaker but not yet in the live prefix index.
func (m *Manager) WithLocatorRemoval(removeAndReconcile func() error) error {
	m.registerMu.Lock()
	defer m.registerMu.Unlock()
	return removeAndReconcile()
}

func (m *Manager) checkLivePrefixes(name string, grants []string) error {
	a := m.advertise
	if a == nil || len(grants) == 0 {
		return nil
	}
	self := bpf.OwnerPluginBundle(name)
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, raw := range grants {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return err
		}
		for _, covers := range []iter.Seq2[netip.Prefix, bpf.OwnerTag]{a.prefixes.Supernets(p), a.prefixes.Subnets(p)} {
			for q, owner := range covers {
				if name == "" && m.locatorBackedLocked(owner, q) {
					continue
				}
				if name == "" || owner != self {
					return fmt.Errorf("cplane: %w: %s overlaps live %s of %q", ErrGrantHeld, p, q, owner)
				}
			}
		}
	}
	return nil
}

// A nested locator may overlap a path still covered by its original
// locator. A reused name alone does not establish coverage.
func (m *Manager) locatorBackedLocked(owner bpf.OwnerTag, prefix netip.Prefix) bool {
	key := AdvertisedRoute{Family: bgp.FamilyIPv6Unicast, Prefix: prefix.String()}.key()
	name := m.advertise.live[owner][key].locatorGrant
	if name == "" || m.locatorInfo == nil {
		return false
	}
	loc, ok := m.locatorInfo.Get(name)
	return ok && prefixWithin(loc.Prefix, prefix)
}
