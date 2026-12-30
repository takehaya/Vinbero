package netresource

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"
	"slices"

	"go.uber.org/zap"
)

// BgpRouteRevision identifies a normalized route set in one manager.
// Only the manager can access its records. Each change publishes a new
// pointer, so a writer with an older revision must submit a full snapshot.
type BgpRouteRevision struct {
	saved *ManagedBgpRoutes
}

// SaveBgpRouteSnapshot is SaveRuntimeBgpRoutes with a revision for the
// next incremental save. The caller must discard it on error.
func (m *ResourceManager) SaveBgpRouteSnapshot(routes *ManagedBgpRoutes) (BgpRouteRevision, error) {
	next := normalizeBgpRoutes(routes)
	err := m.saveBgpSwapped(func(s *ManagedState) (func(), bool) {
		prev := s.RuntimeBgpRoutes
		s.RuntimeBgpRoutes = next
		return func() {
			s.RuntimeBgpRoutes = prev
			next = prev
		}, !reflect.DeepEqual(prev, next)
	})
	return BgpRouteRevision{next}, err
}

// SaveReinsertedBgpRoutes records routes still live after a failed
// withdrawal. Keep them even if the write fails and retry once. An error
// means that both writes failed. A later save of any record will also
// include them.
func (m *ResourceManager) SaveReinsertedBgpRoutes(routes *ManagedBgpRoutes) error {
	next := normalizeBgpRoutes(routes)
	err := m.saveSwapped(func(s *ManagedState) (func(), bool) {
		s.RuntimeBgpRoutes = next
		return func() {}, true
	}, "reinserted BGP routes")
	if err == nil {
		return nil
	}
	if retryErr := m.Save(); retryErr != nil {
		return errors.Join(err, retryErr)
	}
	m.logger.Warn("saved the reinserted BGP routes on the second attempt", zap.Error(err))
	return nil
}

// saveSwapped restores the record on error. If rename already exposed
// the rejected routes, write the restored state before the server rolls
// back BGP. Save takes a fresh snapshot under writeMu so concurrent saves
// of other records cannot be overwritten with an older file.
func (m *ResourceManager) saveBgpSwapped(swap func(*ManagedState) (func(), bool)) error {
	err := m.saveSwapped(swap, "BGP routes")
	if errors.Is(err, errStateRenamed) {
		if restoreErr := m.Save(); restoreErr != nil {
			return errors.Join(err, fmt.Errorf("restore BGP routes on disk: %w", restoreErr))
		}
	}
	return err
}

func compareBgpVpn(a, b ManagedBgpVpnRoute) int {
	return cmp.Or(cmp.Compare(a.Family, b.Family), cmp.Compare(a.RD, b.RD), cmp.Compare(a.Prefix, b.Prefix))
}

// SaveBgpVpnChange changes one key in a sorted snapshot with unique VPN
// keys. A false result without an error asks for a full snapshot. Serialize
// the edit, whole-file write and undo just like SaveBgpRouteSnapshot.
func (m *ResourceManager) SaveBgpVpnChange(base BgpRouteRevision, route ManagedBgpVpnRoute, remove bool) (BgpRouteRevision, bool, error) {
	var next BgpRouteRevision
	if base.saved == nil {
		return next, false, nil
	}
	applied := false
	err := m.saveBgpSwapped(func(s *ManagedState) (func(), bool) {
		prev := s.RuntimeBgpRoutes
		if prev != base.saved {
			return func() {}, false
		}
		updated := *prev
		undo, changed := updated.editVPN(route, remove)
		applied = true
		if updated.Empty() {
			s.RuntimeBgpRoutes = nil
		} else {
			s.RuntimeBgpRoutes = &updated
		}
		next.saved = s.RuntimeBgpRoutes
		return func() {
			undo()
			s.RuntimeBgpRoutes = prev
			next.saved = prev
		}, changed
	})
	return next, applied, err
}

// Only the slice header is private. Undo restores the shared backing
// array under the same lock. A replacement touches just the matching row.
func (r *ManagedBgpRoutes) editVPN(route ManagedBgpVpnRoute, remove bool) (func(), bool) {
	i, found := slices.BinarySearchFunc(r.VPN, route, compareBgpVpn)
	if remove {
		if !found {
			return func() {}, false
		}
		old := r.VPN[i]
		kept := slices.Delete(r.VPN, i, i+1)
		r.VPN = kept
		if len(kept) == 0 {
			r.VPN = nil
		}
		return func() { r.VPN = slices.Insert(kept, i, old) }, true
	}
	route.RouteTargets = slices.Clone(route.RouteTargets)
	if !found {
		r.VPN = slices.Insert(r.VPN, i, route)
		return func() { r.VPN = slices.Delete(r.VPN, i, i+1) }, true
	}
	old := r.VPN[i]
	r.VPN[i] = route
	return func() { r.VPN[i] = old }, !reflect.DeepEqual(old, route)
}
