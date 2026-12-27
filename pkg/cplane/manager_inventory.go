package cplane

import (
	"fmt"

	"github.com/takehaya/vinbero/pkg/bpf"
)

// Called under registerMu. No guest is instantiated: all cleanup surfaces know
// their owner independently of executable WASM or a currently granted scope.
// ownersThatHaveNotRun is the owner tags of the plugins recorded as not
// restored that have not been started in this daemon run. The caller holds
// registerMu for as long as it relies on the answer.
func (m *Manager) ownersThatHaveNotRun() map[bpf.OwnerTag]bool {
	m.unrestoredMu.Lock()
	names := make([]string, 0, len(m.unrestored))
	for name := range m.unrestored {
		names = append(names, name)
	}
	m.unrestoredMu.Unlock()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[bpf.OwnerTag]bool, len(names))
	for _, name := range names {
		if !m.ran[name] {
			out[bpf.OwnerPluginBundle(name)] = true
		}
	}
	return out
}

// A crash can leave a group before the first headend or registration
// manifest is published. Keep that name visible for Unregister, and do
// not let Forget discard the last way to clean up its forwarding state.
func (m *Manager) forwardingOwners() (map[bpf.OwnerTag]bool, error) {
	owners, err := m.services.inventoryOwners()
	if err != nil || m.paths == nil {
		return owners, err
	}
	groups, err := m.paths.maps.ListEcmpGroupOwners()
	if err != nil {
		return nil, err
	}
	for id, owner := range groups {
		if id >= bpf.PluginGroupBase && id < bpf.PluginGroupEnd {
			owners[owner] = true
		}
	}
	return owners, nil
}

func (m *Manager) unregisterUnrestored(name string) error {
	m.unrestoredMu.Lock()
	_, held := m.unrestored[name]
	m.unrestoredMu.Unlock()
	if !held {
		return fmt.Errorf("cplane: %w: %q", ErrPluginNotRegistered, name)
	}
	m.detachedCleanup[name] = cleanupFull
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: bpf.OwnerPluginBundle(name), HeadendReconciler: m.headend,
		Advertise: m.advertise, LocalSIDs: m.localSIDs, Leases: m.leases,
		ApplyMutex: &m.applyMu, Services: m.services,
	})
	if err != nil {
		return err
	}
	ops.mapBook = &m.mapBook
	if registry := m.mapBook.registry; registry != nil {
		if ids := registry.OwnerMaps(name); len(ids) > 0 {
			m.applyMu.Lock()
			_, err = m.mapBook.adopt(name, ids, false)
			m.applyMu.Unlock()
			if err != nil {
				return err
			}
		}
	}
	ops.headendHolds = m.headendHolds
	ops.paths = m.paths
	ops.policies, ops.policyName = &m.policies, name
	// The flush removes the name's outputs, so it ends what the name
	// shows about them, as a running instance's flush does.
	m.mu.Lock()
	if r := m.refusals[name]; r != nil {
		ops.refusal = r
	}
	m.mu.Unlock()
	if err := ops.Flush(); err != nil {
		return fmt.Errorf("cplane: flush unrestored plugin %q: %w", name, err)
	}
	if err := m.releaseMaps(name); err != nil {
		return err
	}
	m.ownerFlushed(name)
	m.applyMu.Lock()
	m.policies.forget(name)
	m.applyMu.Unlock()
	if err := m.store.Remove(name); err != nil {
		return err
	}
	m.releaseReservations(name, true)
	return nil
}
