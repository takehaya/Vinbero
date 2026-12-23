package gobgp

import (
	"sync"
	"time"

	"github.com/osrg/gobgp/v4/pkg/apiutil"

	"github.com/takehaya/vinbero/pkg/bgp"
)

type acceptedPeerFamilyKey struct {
	neighbor string
	family   bgp.Family
}

type acceptedPathKey struct {
	nlri     string
	remoteID uint32
}

// postPolicyTracker maintains an exact, event-driven count of post-import-policy
// accepted paths per (neighbor, family) from GoBGP's WatchPostUpdate stream.
//
// GoBGP's ListPeer AfiSafiState.Accepted only reflects pre-policy rejections
// (AS-path loop / own-nexthop), while ListPath(TABLE_TYPE_ADJ_IN, EnableFiltered)
// re-evaluates the entire Adj-RIB-In under GoBGP's management lock and mutates
// shared *table.Path timestamps concurrently. Tracking WatchPostUpdate events
// avoids any Adj-RIB-In scan on the scrape or RPC path and stays O(1) per read.
//
// Lock order: mu is a leaf mutex; never acquire any other Session mutex while
// holding it.
type postPolicyTracker struct {
	mu     sync.Mutex
	byPeer map[acceptedPeerFamilyKey]map[acceptedPathKey]struct{}
}

func newPostPolicyTracker() postPolicyTracker {
	return postPolicyTracker{
		byPeer: make(map[acceptedPeerFamilyKey]map[acceptedPathKey]struct{}),
	}
}

func (t *postPolicyTracker) reset() {
	t.mu.Lock()
	clear(t.byPeer)
	t.mu.Unlock()
}

func (t *postPolicyTracker) count(neighbor string, fam bgp.Family) uint64 {
	t.mu.Lock()
	n := uint64(len(t.byPeer[acceptedPeerFamilyKey{neighbor: neighbor, family: fam}]))
	t.mu.Unlock()
	return n
}

func (s *Session) trackPostPolicyPaths(paths []*apiutil.Path, _ time.Time) {
	if len(paths) == 0 {
		return
	}
	s.postPolicy.mu.Lock()
	defer s.postPolicy.mu.Unlock()
	for _, p := range paths {
		if p == nil || p.Nlri == nil || !p.PeerAddress.IsValid() {
			continue
		}
		fam, ok := apiFamilyToVinbero(p.Family)
		if !ok {
			continue
		}
		pfKey := acceptedPeerFamilyKey{
			neighbor: canonicalPeerAddr(p.PeerAddress.Unmap().String()),
			family:   fam,
		}
		pathKey := acceptedPathKey{
			nlri:     nlriString(p.Nlri),
			remoteID: p.RemoteID,
		}
		if p.Withdrawal {
			if set := s.postPolicy.byPeer[pfKey]; set != nil {
				delete(set, pathKey)
				if len(set) == 0 {
					delete(s.postPolicy.byPeer, pfKey)
				}
			}
			continue
		}
		set := s.postPolicy.byPeer[pfKey]
		if set == nil {
			set = make(map[acceptedPathKey]struct{})
			s.postPolicy.byPeer[pfKey] = set
		}
		set[pathKey] = struct{}{}
	}
}

// applyPostPolicyAccepted clamps st.FamilyCounts[].Accepted to the tracked
// post-import-policy accepted count when an import policy applies to st.
// Runs in O(families) using in-memory state and never touches GoBGP.
func (s *Session) applyPostPolicyAccepted(st *bgp.PeerStatus) {
	if st.SessionState != "established" || st.Neighbor == "" {
		return
	}
	if !s.peerHasImportPolicy(st.Neighbor, st.PeerGroup) {
		return
	}
	for i := range st.FamilyCounts {
		fc := &st.FamilyCounts[i]
		if fc.Received == 0 || fc.Accepted == 0 {
			continue
		}
		postAccepted := s.postPolicy.count(st.Neighbor, fc.Family)
		if postAccepted < fc.Accepted {
			fc.Accepted = postAccepted
		}
	}
}

func (s *Session) peerHasImportPolicy(neighbor, peerGroup string) bool {
	s.policyMu.Lock()
	_, hasGlobal := s.assignments[bgp.PolicyAssignmentKey{Target: bgp.PolicyTargetGlobal, Direction: bgp.PolicyDirectionImport}]
	_, hasPeer := s.assignments[bgp.PolicyAssignmentKey{Target: neighbor, Direction: bgp.PolicyDirectionImport}]
	s.policyMu.Unlock()
	if hasGlobal || hasPeer {
		return true
	}
	if peerGroup == "" {
		return false
	}
	s.dynMu.Lock()
	pg, ok := s.peerGroups[peerGroup]
	s.dynMu.Unlock()
	return ok && pg.HasImportProtection()
}
