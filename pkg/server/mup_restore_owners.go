package server

import (
	"errors"
	"fmt"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/netresource"
)

// settleRestoredMupOwners keeps one owner for each MUP route key that both
// MupService and BgpAdvertiseMup restored. An earlier version keyed a T1ST on
// its TEID in the check that keeps a key to one of them, so each could hold a
// T1ST of one prefix; kept by both, neither MupDelete nor BgpWithdrawMup would
// remove it, since each refuses a route the other holds. The owner kept is
// the one whose route that version left advertised after a restart: it
// restored MupService first, so a BgpAdvertiseMup route it restored replaced
// the other, and one it could not restore left the other on the wire. Run
// once after both restores, before the API serves; it visits each
// BgpAdvertiseMup record once.
func settleRestoredMupOwners(ms *MupServer, bs *BgpRouteServer) error {
	if ms == nil || bs == nil || ms.advertiser == nil || bs.mup == nil {
		return nil
	}
	ms.opMu.Lock()
	defer ms.opMu.Unlock()
	held := ms.heldKeys()
	if len(held) == 0 {
		return nil
	}
	bs.persist.mu.Lock()
	var giveUp []mupLocalKey
	for key := range bs.persist.mup {
		if _, ok := held[key]; ok {
			giveUp = append(giveUp, key)
		}
	}
	// An unrestored record gives way only to MupService, not when an earlier
	// record of its key restored here and keeps the key.
	kept := make([]netresource.ManagedMupRoute, 0, len(bs.persist.unrestored.Mup))
	for _, rec := range bs.persist.unrestored.Mup {
		if key, ok := managedMupKey(rec, bs.mup); ok {
			_, h := held[key]
			_, own := bs.persist.mup[key]
			if h && !own {
				logMupOwnerDropped(bs.layout.logger, "BgpAdvertiseMup", "MupService", rec)
				continue
			}
		}
		kept = append(kept, rec)
	}
	bsChanged := len(kept) != len(bs.persist.unrestored.Mup)
	if bsChanged {
		bs.persist.unrestored.Mup = kept
	}
	bs.persist.mu.Unlock()

	var errs []error
	if err := ms.dropRestoredLocked(giveUp); err != nil {
		errs = append(errs, err)
	}
	if bsChanged {
		if err := bs.saveRestoredLocked(); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("settle MUP route owners: %w", err)
	}
	return nil
}

// heldKeys returns the keys of the routes MupService holds, restored or not.
func (s *MupServer) heldKeys() map[mupLocalKey]struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[mupLocalKey]struct{}, len(s.routes)+len(s.unrestored))
	for key := range s.routes {
		out[key] = struct{}{}
	}
	for _, rec := range s.unrestored {
		if key, ok := managedMupKey(rec, s.advertiser); ok {
			out[key] = struct{}{}
		}
	}
	return out
}

// dropRestoredLocked drops the routes of keys from MupService without
// withdrawing them: BgpAdvertiseMup advertised a route of each key after
// them, which replaced theirs. Caller holds s.opMu.
func (s *MupServer) dropRestoredLocked(keys []mupLocalKey) error {
	if len(keys) == 0 {
		return nil
	}
	drop := make(map[mupLocalKey]struct{}, len(keys))
	s.mu.Lock()
	for _, key := range keys {
		drop[key] = struct{}{}
		if mr, ok := s.routes[key]; ok {
			logMupOwnerDropped(s.layout.logger, "MupService", "BgpAdvertiseMup", managedMupFromRoute(mr))
			s.deleteRouteLocked(key)
		}
	}
	kept := make([]netresource.ManagedMupRoute, 0, len(s.unrestored))
	for _, rec := range s.unrestored {
		if key, ok := managedMupKey(rec, s.advertiser); ok {
			if _, d := drop[key]; d {
				logMupOwnerDropped(s.layout.logger, "MupService", "BgpAdvertiseMup", rec)
				continue
			}
		}
		kept = append(kept, rec)
	}
	s.unrestored = kept
	snap := s.snapshotManagedLocked()
	s.mu.Unlock()
	if s.store == nil {
		return nil
	}
	return s.store.SaveRuntimeMupRoutes(snap)
}

// managedMupKey returns the route key of a saved record, false when it does
// not parse.
func managedMupKey(rec netresource.ManagedMupRoute, adv any) (mupLocalKey, bool) {
	mr, err := parseManagedMUPRoute(rec)
	if err != nil {
		return mupLocalKey{}, false
	}
	mr.RD = canonicalizeRD(adv, mr.RD)
	return mupKeyFor(mr), true
}

func logMupOwnerDropped(logger *zap.Logger, from, keeper string, rec netresource.ManagedMupRoute) {
	if logger == nil {
		return
	}
	logger.Warn("saved MUP route dropped: another service holds a route of the same key",
		zap.String("service", from), zap.String("kept_by", keeper),
		zap.String("type", rec.RouteType), zap.String("rd", rec.RD),
		zap.String("route", managedMupID(rec)), zap.Uint32("teid", rec.TEID))
}
