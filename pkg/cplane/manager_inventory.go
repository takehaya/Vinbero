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

func (m *Manager) unregisterUnrestored(name string) error {
	m.unrestoredMu.Lock()
	_, held := m.unrestored[name]
	m.unrestoredMu.Unlock()
	if !held {
		return fmt.Errorf("cplane: %w: %q", ErrPluginNotRegistered, name)
	}
	ops, err := NewPluginOps(PluginOpsConfig{
		Owner: bpf.OwnerPluginBundle(name), HeadendReconciler: m.headend,
		Advertise: m.advertise, LocalSIDs: m.localSIDs, Leases: m.leases,
		ApplyMutex: &m.applyMu, Services: m.services,
	})
	if err != nil {
		return err
	}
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
	m.ownerFlushed(name)
	if err := m.store.Remove(name); err != nil {
		return err
	}
	if ds, ok := m.source.(delegationSource); ok {
		ds.SetDelegation(name, nil)
		if r, ok := m.source.(BuiltinClaimRefresher); ok {
			r.RefreshBuiltinClaims()
		}
	}
	// Refresh while the plugin's behaviors are still claimed, as for running plugins.
	if m.claims != nil {
		m.claims.Release(name)
	}
	m.clearUnrestored(name)
	return nil
}
