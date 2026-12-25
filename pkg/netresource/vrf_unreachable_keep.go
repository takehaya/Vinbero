package netresource

import (
	"errors"
	"fmt"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

// KeepUnreachableDefaults puts back the unreachable defaults that the VRF
// records own (UnreachableDefaultAdded) and that are gone from their
// tables, as after `ip route flush table N`: without them the kernel would
// route a tenant packet that matches nothing in the table in the main table
// until the next start. Only the routes Vinbero added are put back, never on
// a VRF that opted out, on a table the boot holds open for an L2 headend
// circuit, or while the tables stay open (SetTablesClosed). A route already
// there, or another route at its metric, is left as it is. It returns the
// number of routes it put back.
//
// It runs with the state's read lock held, so a delete or an opt-out that
// gives the routes up is not undone by an add that read the record before.
// Each call makes one route add per owned family of every tracked VRF: it
// grows with the number of VRFs, not with the routes in their tables.
func (m *ResourceManager) KeepUnreachableDefaults() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.tablesOpen {
		return 0
	}
	n := 0
	for _, v := range m.state.VRFs {
		if v.OptedOut() || len(v.UnreachableDefaultAdded) == 0 || m.tableWantedOpen(v.TableID) {
			continue
		}
		for _, family := range v.UnreachableDefaultAdded {
			if m.keepUnreachableDefault(v.Name, v.TableID, family) {
				n++
			}
		}
	}
	return n
}

// keepUnreachableDefault adds one family's route back if it is gone and
// reports whether it did. A failure is logged once until an add of that
// route succeeds or finds it there.
func (m *ResourceManager) keepUnreachableDefault(name string, table uint32, family string) bool {
	r := unreachableDefault(table, family)
	err := routeAdd(r)
	key := fmt.Sprintf("%d %s", table, family)
	switch {
	case err == nil:
		m.keepFailed(key, false)
		m.logger.Warn("the unreachable default of a VRF table was gone; added it back, so the table stays closed "+
			"(set no_unreachable_default on the VRF to keep the table open)",
			zap.String("vrf", name), zap.Uint32("table_id", table), zap.String("family", family))
		return true
	case errors.Is(err, unix.EEXIST):
		m.keepFailed(key, false)
	case family == familyIPv6 && (errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EAFNOSUPPORT)):
	default:
		if m.keepFailed(key, true) {
			m.logger.Warn("cannot add back the unreachable default of a VRF table; the next check tries again",
				zap.String("vrf", name), zap.Uint32("table_id", table), zap.String("family", family), zap.Error(err))
		}
	}
	return false
}

// keepFailed records whether the last add of the route key failed and
// reports whether that is a new failure.
func (m *ResourceManager) keepFailed(key string, failed bool) bool {
	m.keepMu.Lock()
	defer m.keepMu.Unlock()
	was := m.keepFailures[key]
	if !failed {
		delete(m.keepFailures, key)
		return false
	}
	if m.keepFailures == nil {
		m.keepFailures = map[string]bool{}
	}
	m.keepFailures[key] = true
	return !was
}
