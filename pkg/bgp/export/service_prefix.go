package export

import (
	"fmt"
	"net/netip"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// Keep the actual key through rollback and withdrawal, even if the locator
// has since been replaced. During an interrupted upgrade both keys can exist.
type serviceKey struct {
	binding  locator.Binding
	layout   locator.Locator // locator used to install or retain this SID
	prefix   netip.Prefix
	alsoHost bool
	shadowed bool // an indexed argument reaches another service
}

func hostKey(sid netip.Addr) netip.Prefix { return netip.PrefixFrom(sid, 128) }

func (k serviceKey) prefixes() []string {
	if k.alsoHost {
		return []string{hostKey(k.prefix.Addr()).String(), k.prefix.String()}
	}
	return []string{k.prefix.String()}
}

type serviceInstalls map[netip.Addr]serviceKey

func (m serviceInstalls) key(sid netip.Addr) serviceKey {
	if k, ok := m[sid]; ok {
		return k
	}
	return serviceKey{prefix: hostKey(sid)}
}

func (m serviceInstalls) structure(sid netip.Addr, st bgp.SIDStructure) bgp.SIDStructure {
	if k, ok := m[sid]; ok && (k.prefix.Bits() == 128 || k.alsoHost || k.shadowed) {
		st.ArgumentLen = 0
	}
	return st
}

func (m serviceInstalls) remove(ops SidOps, sid netip.Addr, logger *zap.Logger) error {
	for _, p := range m.key(sid).prefixes() {
		if err := ops.DeleteSidFunction(p, bpf.OwnerBuiltin); err != nil {
			inv, ok := ops.(interface {
				ListSidFunctions() (map[string]*bpf.SidFunctionEntry, error)
			})
			if !ok || !entryGone(inv, p) {
				return err
			}
			logger.Warn("service SID removed but cleanup failed", zap.String("prefix", p), zap.Error(err))
		}
	}
	return nil
}

type serviceInstall struct {
	ops      SidOps
	locators *locator.Manager
	records  *ServiceSIDRecords
	logger   *zap.Logger
	keys     serviceInstalls
}

func (s serviceInstall) create(p netip.Prefix, width uint8, key serviceSIDKey, entry *bpf.SidFunctionEntry, aux *bpf.SidAuxEntry, id sidhold.Identity) error {
	if ops, ok := s.ops.(interface {
		CreateReplaceServiceSID(bpf.ReplaceServiceSID, *bpf.SidFunctionEntry, *bpf.SidAuxEntry, sidhold.Identity) error
	}); ok && p.Bits() < 128 {
		service := bpf.ReplaceServiceSID{Prefix: p, Width: width, VRF: key.vrf, BdID: key.bdID}
		return ops.CreateReplaceServiceSID(service, entry, aux, id)
	}
	return s.ops.CreateSidFunctionAs(p.String(), entry, aux, bpf.OwnerBuiltin, id)
}

func (s serviceInstall) install(key serviceSIDKey, name string, id sidhold.Identity, aux *bpf.SidAuxEntry, prior *bdState) (netip.Addr, error) {
	loc, ok := s.locators.Get(name)
	if !ok {
		return netip.Addr{}, fmt.Errorf("%w: %q", locator.ErrLocatorNotFound, name)
	}
	saved, _ := s.records.lookupPreferred(key)
	usable := usableFor(s.ops, bpf.OwnerBuiltin, id)
	var legacy bool
	if saved.IsValid() && loc.Behavior == locator.BehaviorReplaceCSID && usable != nil {
		check := usable
		usable = func(fn netip.Prefix) error {
			err := check(fn)
			if err != nil && saved == fn.Addr() && check(hostKey(saved)) == nil {
				// A longer entry in the function blocks a new allocation.
				// The saved /128 can still coexist with that entry.
				s.warn(saved, err)
				legacy = true
				return nil
			}
			return err
		}
	}
	if prior != nil {
		usable = notIn(usable, prior.sid, prior.dt2mSID)
	}
	sid, binding, err := allocatePreferredOrNewUsable(s.locators, s.records, key, name, usable)
	if err != nil {
		return netip.Addr{}, err
	}
	p := hostKey(sid)
	if loc.Behavior == locator.BehaviorReplaceCSID && !legacy {
		p = loc.FunctionRange(sid)
	}
	entry := &bpf.SidFunctionEntry{Action: key.action}
	err = s.create(p, loc.NodeLen+loc.FunctionLen, key, entry, aux, id)
	if err != nil && p.Bits() < 128 && sid == saved {
		s.warn(sid, err)
		p = hostKey(sid)
		err = s.ops.CreateSidFunctionAs(p.String(), &bpf.SidFunctionEntry{Action: key.action}, aux, bpf.OwnerBuiltin, id)
	}
	k := serviceKey{prefix: p, binding: binding, layout: loc}
	// A concurrent operator advertisement can see the binding even
	// before the prefix exists. Recheck after any rollback or release.
	defer s.records.serviceChanged(k)
	if err != nil {
		s.locators.ReleaseBinding(sid, binding)
		return netip.Addr{}, err
	}
	if p.Bits() < 128 {
		// A normal stop or a non-GR sweep may have left a held /128.
		if err := s.retireHost(&k, id); err != nil {
			s.warn(sid, err)
			if err := s.restoreHost(sid, key.action, aux, id); err != nil {
				if delErr := (serviceInstalls{sid: k}).remove(s.ops, sid, s.logger); delErr == nil {
					s.locators.ReleaseBinding(sid, binding)
				}
				return netip.Addr{}, err
			}
			k.alsoHost = true
		}
	}
	s.keys[sid] = k
	return sid, nil
}

func (s serviceInstall) warn(sid netip.Addr, err error) {
	s.logger.Warn("cannot widen REPLACE service SID; keeping /128 and zero argument length", zap.String("sid", sid.String()), zap.Error(err))
}

// migrate runs after the device and record have matched and before the
// route can go out. Keep the exact aux data of the adopted entry.
func (s serviceInstall) migrate(sid netip.Addr, k *retainedSID, id sidhold.Identity) {
	loc, ok := s.locators.Get(k.locator)
	if !ok || loc.Behavior != locator.BehaviorReplaceCSID {
		return
	}
	if k.key.prefix.Bits() == 128 {
		p := loc.FunctionRange(sid)
		if ops, ok := s.ops.(interface{ CheckServiceSIDRange(netip.Prefix) error }); ok {
			if err := ops.CheckServiceSIDRange(p); err != nil {
				s.warn(sid, err)
				return
			}
		}
		aux, err := s.ops.(sidInventory).GetSidAux(uint32(k.auxIndex))
		entry := &bpf.SidFunctionEntry{Action: k.action}
		if err == nil {
			key := serviceSIDKey{vrf: k.vrf, bdID: k.bdID, action: k.action}
			err = s.create(p, loc.NodeLen+loc.FunctionLen, key, entry, aux, id)
		}
		if err != nil {
			s.warn(sid, err)
			return
		}
		k.auxIndex = entry.AuxIndex
		k.key.prefix, k.key.alsoHost = p, true
	}
	if !k.key.alsoHost {
		// A restart after creating the prefix can still find a hold.
		// A live /128 at this point belongs to someone else.
		check, ok := s.ops.(interface {
			SidHeldForInstall(string, bpf.OwnerTag, sidhold.Identity) (bool, error)
		})
		if !ok {
			return
		}
		if held, err := check.SidHeldForInstall(hostKey(sid).String(), bpf.OwnerBuiltin, id); err != nil || !held {
			return
		}
	}
	if err := s.retireHost(&k.key, id); err != nil {
		s.warn(sid, err)
		if !k.key.alsoHost {
			// A crash can leave a held host underneath a live prefix.
			aux, readErr := s.ops.(sidInventory).GetSidAux(uint32(k.auxIndex))
			if readErr == nil && s.restoreHost(sid, k.action, aux, id) == nil {
				k.key.alsoHost = true
			}
		}
	}
}

func (s serviceInstall) retireHost(k *serviceKey, id sidhold.Identity) error {
	var err error
	if ops, ok := s.ops.(interface {
		RemoveCoveredServiceSID(string, sidhold.Identity) error
	}); ok {
		for range 2 {
			err = ops.RemoveCoveredServiceSID(k.prefix.String(), id)
			if err == nil {
				break
			}
		}
	} else if k.alsoHost {
		err = s.ops.DeleteSidFunction(hostKey(k.prefix.Addr()).String(), bpf.OwnerBuiltin)
	}
	if err == nil {
		k.alsoHost = false
	}
	return err
}

// If retiring a hold failed, take it back with its own identity so
// argument zero never hits a drop marker behind a successful advertisement.
func (s serviceInstall) restoreHost(sid netip.Addr, action uint8, aux *bpf.SidAuxEntry, id sidhold.Identity) error {
	if check := usableFor(s.ops, bpf.OwnerBuiltin, id); check != nil {
		if err := check(hostKey(sid)); err != nil {
			return err
		}
	}
	return s.ops.CreateSidFunctionAs(hostKey(sid).String(), &bpf.SidFunctionEntry{Action: action}, aux, bpf.OwnerBuiltin, id)
}
