package netresource

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/vishvananda/netlink"
	"go.uber.org/zap"
)

// PendingUnreachable records, before the add, the unreachable defaults a
// create, an adopt or the startup reconcile of a VRF is about to add to its
// table. Only an add that succeeds makes a route Vinbero's, and the VRF's
// record says so only once it is saved; if the process ends in between, the
// route would otherwise count as the operator's from then on, and a delete or
// an opt-out would leave it in the table. The next start gives the families
// still pending to the VRF's record (resolvePendingLocked).
type PendingUnreachable struct {
	VRF      string   `json:"vrf"`
	TableID  uint32   `json:"table_id"`
	Families []string `json:"families"`
}

// pendingFamiliesLocked returns the families the VRF name would add to
// table: both (IPv4 only once the host has turned out to have no IPv6),
// less those its record on the table already owns. None when
// the routes are not to be added (opt-out, open tables, a table the boot
// holds open). Callers hold m.mu.
func (m *ResourceManager) pendingFamiliesLocked(name string, table uint32, noUnreachableDefault bool) []string {
	if noUnreachableDefault || m.tablesOpen || m.tableWantedOpen(table) {
		return nil
	}
	var owned []string
	if i := slices.IndexFunc(m.state.VRFs, func(v ManagedVrf) bool { return v.Name == name && v.TableID == table }); i >= 0 {
		owned = m.state.VRFs[i].UnreachableDefaultAdded
	}
	var out []string
	for _, f := range []string{familyIPv4, familyIPv6} {
		if f == familyIPv6 && m.noIPv6Logged.Load() {
			continue // no IPv6 on the host: nothing is added
		}
		if !slices.Contains(owned, f) {
			out = append(out, f)
		}
	}
	return out
}

// tableWantedOpen reports whether the boot holds table open for an L2
// headend circuit (checkTable). It takes heldMu.
func (m *ResourceManager) tableWantedOpen(table uint32) bool {
	m.heldMu.Lock()
	defer m.heldMu.Unlock()
	_, wanted := m.wantOpen[table]
	return wanted
}

// markBootPendingLocked records as pending what the VRF pass of the start
// may add: for each VRF, the families its record does not own
// (pendingFamiliesLocked) and its table lacks (familiesTableLacks), so that
// one save before the pass covers every VRF of it and a crash in the pass
// makes no route that was already there Vinbero's. Each family of a table
// is read once, and only when a VRF on it is to add that family. It reports
// whether it recorded anything. Callers hold m.mu.
func (m *ResourceManager) markBootPendingLocked() bool {
	type tableFamily struct {
		table  uint32
		family string
	}
	lacks := map[tableFamily]bool{}
	marked := false
	for _, v := range m.state.VRFs {
		families := m.pendingFamiliesLocked(v.Name, v.TableID, v.OptedOut())
		families = slices.DeleteFunc(families, func(f string) bool {
			k := tableFamily{v.TableID, f}
			lacking, read := lacks[k]
			if !read {
				lacking = len(m.familiesTableLacks(v.TableID, []string{f})) > 0
				lacks[k] = lacking
			}
			return !lacking
		})
		if m.markPendingLocked(v.Name, v.TableID, families) {
			marked = true
		}
	}
	return marked
}

// markPendingLocked records that the VRF name may add families to table
// and reports whether it recorded anything. Callers hold m.mu and save the
// state before the add.
func (m *ResourceManager) markPendingLocked(name string, table uint32, families []string) bool {
	if len(families) == 0 {
		return false
	}
	if i := m.pendingIndexLocked(name, table); i >= 0 {
		p := &m.state.UnreachablePending[i]
		p.Families = mergeFamilies(p.Families, families)
		return true
	}
	m.state.UnreachablePending = append(m.state.UnreachablePending,
		PendingUnreachable{VRF: name, TableID: table, Families: slices.Clone(families)})
	return true
}

// dropPendingLocked removes what is pending for the VRF name on table: its
// record now lists the routes the call added, or the call removed them
// again. Callers hold m.mu.
func (m *ResourceManager) dropPendingLocked(name string, table uint32) {
	m.state.UnreachablePending = slices.DeleteFunc(m.state.UnreachablePending, func(p PendingUnreachable) bool {
		return p.VRF == name && p.TableID == table
	})
	if len(m.state.UnreachablePending) == 0 {
		m.state.UnreachablePending = nil
	}
}

// markPending records, and saves, what CreateVrf is about to add: the
// families the VRF's record does not own and the table lacks
// (familiesTableLacks). It returns what was pending for the VRF on the table before (stale: a create
// of an earlier run whose routes the start could not remove) and whether it
// recorded anything. A failed save is logged and the create goes on: the
// state is then saved with the create's record, as before the write-ahead
// record existed.
func (m *ResourceManager) markPending(name string, table uint32, noUnreachableDefault bool) (stale []string, marked bool) {
	m.mu.RLock()
	families := m.pendingFamiliesLocked(name, table, noUnreachableDefault)
	m.mu.RUnlock()
	families = m.familiesTableLacks(table, families)
	m.mu.Lock()
	if i := m.pendingIndexLocked(name, table); i >= 0 {
		stale = slices.Clone(m.state.UnreachablePending[i].Families)
	}
	marked = m.markPendingLocked(name, table, families)
	var g uint64
	if marked {
		g = m.stageLocked()
	}
	m.mu.Unlock()
	if !marked {
		return stale, false
	}
	if err := m.waitDurable(g); err != nil {
		m.logger.Warn("cannot save the unreachable defaults a VRF create is about to add; the create goes on",
			zap.String("vrf", name), zap.Uint32("table_id", table), zap.Error(err))
	}
	return stale, true
}

// settlePending leaves, and saves, only families pending for the VRF on
// table after a failed CreateVrf: those still in the table, which the call
// could not remove or an earlier run left. None drops the entry.
func (m *ResourceManager) settlePending(name string, table uint32, families []string) error {
	m.mu.Lock()
	m.dropPendingLocked(name, table)
	m.markPendingLocked(name, table, families)
	g := m.stageLocked()
	m.mu.Unlock()
	return m.waitDurable(g)
}

// keepForDeviceLocked reports whether the routes of p, pending without a
// record, stay because the VRF device p.VRF is still on the table
// (vrfDeviceOnTable). They do not when another tracked VRF uses the table
// that opts out neither by its record nor by the setting the start gives it
// (startOptOutLocked): releaseRoutesLocked gives them to that VRF, which
// keeps them. Nor when the tables are kept open. Callers hold m.mu.
func (m *ResourceManager) keepForDeviceLocked(p PendingUnreachable) bool {
	if m.tablesOpen || slices.ContainsFunc(m.state.VRFs, func(o ManagedVrf) bool {
		return o.Name != p.VRF && o.TableID == p.TableID && !o.OptedOut() && !m.startOptOutLocked(o)
	}) {
		return false
	}
	return m.vrfDeviceOnTable(p.VRF, p.TableID)
}

// vrfDeviceOnTable reports whether the VRF device name is on table. A
// lookup that fails for another reason than a missing link counts as the
// device being there, with a warning: the routes then stay.
func (m *ResourceManager) vrfDeviceOnTable(name string, table uint32) bool {
	link, err := linkByName(name)
	switch {
	case errors.As(err, &netlink.LinkNotFoundError{}):
		return false
	case err != nil:
		m.logger.Warn("cannot look up the VRF device of a create that ended before its record was saved; its unreachable defaults stay pending",
			zap.String("vrf", name), zap.Uint32("table_id", table), zap.Error(err))
		return true
	}
	vrf, ok := link.(*netlink.Vrf)
	if !ok || vrf.Table != table {
		return false
	}
	m.logger.Info("a VRF create ended before its record was saved and the device is still there; its unreachable defaults stay pending until the VRF is created again or the device goes",
		zap.String("vrf", name), zap.Uint32("table_id", table))
	return true
}

func (m *ResourceManager) pendingIndexLocked(name string, table uint32) int {
	return slices.IndexFunc(m.state.UnreachablePending, func(p PendingUnreachable) bool {
		return p.VRF == name && p.TableID == table
	})
}

// mergeFamilies returns a with the families of b it lacks.
func mergeFamilies(a, b []string) []string {
	out := slices.Clone(a)
	for _, f := range b {
		if !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// resolvePendingLocked settles, at the start, what an earlier run had
// recorded as pending and not settled before it ended. The VRF's record on
// the table, if there is one, owns the families from now on: a removal
// finds a family whose add never happened gone, and the next add puts it
// in. Without such a record the create never saved one. While the VRF's
// device is still on the table, its ports' lookups end on the routes, so
// they stay, and stay pending (keepForDeviceLocked): a create of the VRF
// takes them as its own, and a start after the device has gone removes
// them. Otherwise the routes
// go as a deleted VRF's do (releaseRoutesLocked); one whose removal fails
// stays pending for the next start. Callers hold m.mu.
func (m *ResourceManager) resolvePendingLocked() {
	var kept []PendingUnreachable
	for _, p := range m.state.UnreachablePending {
		i := slices.IndexFunc(m.state.VRFs, func(v ManagedVrf) bool { return v.Name == p.VRF && v.TableID == p.TableID })
		if i >= 0 {
			m.state.VRFs[i].addUnreachableFamilies(p.Families)
			continue
		}
		if m.keepForDeviceLocked(p) {
			kept = append(kept, p)
			continue
		}
		if left, err := m.releaseRoutesLocked(p.VRF, p.TableID, p.Families, nil); err != nil {
			m.logger.Error("cannot remove the unreachable default of a VRF create that ended before its record was saved; the next start tries again",
				zap.String("vrf", p.VRF), zap.Uint32("table_id", p.TableID), zap.Error(err))
			p.Families = left
			kept = append(kept, p)
		}
	}
	m.state.UnreachablePending = kept
}

// snapshotState encodes the state as the start found it, for
// persistRouteOwnership.
func (m *ResourceManager) snapshotState() ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	data, err := json.Marshal(m.state)
	if err != nil {
		return nil, fmt.Errorf("encode the state the start found: %w", err)
	}
	return data, nil
}

// persistRouteOwnership writes before, the state as the start found it
// (snapshotState), with only the route ownership memory holds now: each VRF
// record's no_unreachable_default and unreachable_default_added (the record
// of the same name and table) and the pending list. The start writes this
// while it has not succeeded, before it adds routes and when it fails: what
// else it changed in memory (the records' members and runtime members, the
// choices of settleSharedMembersLocked, the ifindexes) holds for a start that
// succeeds, and the next start works it out again. The file is then behind
// memory (fileBehind).
func (m *ResourceManager) persistRouteOwnership(before []byte) error {
	var s ManagedState
	if err := json.Unmarshal(before, &s); err != nil {
		return fmt.Errorf("decode the state the start found: %w", err)
	}
	m.writeMu.Lock()
	defer m.writeMu.Unlock()
	m.mu.RLock()
	withRouteOwnership(&s, m.state)
	m.mu.RUnlock()
	data, err := marshalState(&s)
	if err == nil {
		err = writeStateFile(m.statePath, data)
	}
	m.fileBehind.Store(true)
	return err
}

// withRouteOwnership puts the route ownership of now into s (see
// persistRouteOwnership).
func withRouteOwnership(s, now *ManagedState) {
	type key struct {
		name  string
		table uint32
	}
	byKey := make(map[key]*ManagedVrf, len(now.VRFs))
	for i := range now.VRFs {
		byKey[key{now.VRFs[i].Name, now.VRFs[i].TableID}] = &now.VRFs[i]
	}
	for i := range s.VRFs {
		v := &s.VRFs[i]
		n, ok := byKey[key{v.Name, v.TableID}]
		if !ok {
			continue
		}
		v.NoUnreachableDefault = nil
		if n.NoUnreachableDefault != nil {
			v.setNoUnreachableDefault(*n.NoUnreachableDefault)
		}
		v.UnreachableDefaultAdded = slices.Clone(n.UnreachableDefaultAdded)
	}
	s.UnreachablePending = nil
	for _, p := range now.UnreachablePending {
		p.Families = slices.Clone(p.Families)
		s.UnreachablePending = append(s.UnreachablePending, p)
	}
}
