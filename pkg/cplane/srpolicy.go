package cplane

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"go.uber.org/zap"
)

const policyKind = v1.PluginApplyKind_PLUGIN_APPLY_KIND_SR_POLICY

// A restart must be able to load the whole snapshot, including held keys
// whose map writes are still pending.
const maxPolicySnapshotKeys = 1024

// SRPolicyWriter changes a single candidate, withdrawing it on nil segments.
type SRPolicyWriter interface {
	ApplyPluginSRPolicyLists(bgp.SRPolicyKey, uint32, []bgp.WeightedSegmentList, int) error
}

func (s Scope) hasSRPolicyScope() bool {
	return len(s.SRPolicyColors)+len(s.SRPolicyEndpoints) > 0 || s.SRPolicyMaxPreference != 0
}

func (s Scope) maxPreference() uint32 {
	if s.SRPolicyMaxPreference == 0 {
		return bgp.SRPolicyDefaultPreference
	}
	return s.SRPolicyMaxPreference
}

func colorRange(raw string) (uint32, uint32, error) {
	a, b, span := strings.Cut(raw, "-")
	if !span {
		b = a
	}
	lo, e1 := strconv.ParseUint(a, 10, 32)
	hi, e2 := strconv.ParseUint(b, 10, 32)
	if e1 != nil || e2 != nil || lo == 0 || lo > hi {
		return 0, 0, fmt.Errorf("invalid SR Policy color range %q", raw)
	}
	return uint32(lo), uint32(hi), nil
}

func (s Scope) validateSRPolicyScope() error {
	for _, r := range s.SRPolicyColors {
		if _, _, err := colorRange(r); err != nil {
			return err
		}
	}
	for _, raw := range s.SRPolicyEndpoints {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.Addr().Is6() || p.Addr().Is4In6() {
			return fmt.Errorf("invalid SR Policy endpoint prefix %q", raw)
		}
	}
	return nil
}

type srCandidate struct {
	Color      uint32
	Endpoint   netip.Addr
	Preference uint32
	Segments   []netip.Addr              // snapshots from single-list hosts
	Lists      []bgp.WeightedSegmentList `json:",omitempty"`
}

func (s Scope) allowsCandidate(c srCandidate) bool {
	return c.Preference <= s.maxPreference() && slices.ContainsFunc(s.SRPolicyColors, func(r string) bool {
		lo, hi, err := colorRange(r)
		return err == nil && lo <= c.Color && c.Color <= hi
	}) && slices.ContainsFunc(s.SRPolicyEndpoints, func(raw string) bool {
		p, err := netip.ParsePrefix(raw)
		return err == nil && p.Contains(c.Endpoint)
	})
}

func (c srCandidate) key() string { return fmt.Sprintf("sr_policy/%d/%s", c.Color, c.Endpoint) }

func (c srCandidate) equal(b srCandidate) bool {
	return c.Color == b.Color && c.Endpoint == b.Endpoint && c.Preference == b.Preference && slices.EqualFunc(c.lists(), b.lists(), func(x, y bgp.WeightedSegmentList) bool {
		return x.Weight == y.Weight && slices.Equal(x.Segments, y.Segments)
	})
}

func policyIP(a netip.Addr) bool {
	return a.Is6() && !a.Is4In6() && a.Zone() == "" && a.IsGlobalUnicast()
}

func (c srCandidate) lists() []bgp.WeightedSegmentList {
	return bgp.CandidatePath{SegmentLists: c.Lists, SegmentList: c.Segments}.Lists()
}

func (c srCandidate) valid() bool {
	if c.Color == 0 || !policyIP(c.Endpoint) || c.Preference == 0 {
		return false
	}
	usable := false
	for _, l := range c.lists() {
		if len(l.SegmentMeta) != 0 {
			return false
		}
		valid := len(l.Segments) > 0 && len(l.Segments) <= 9
		for _, sid := range l.Segments {
			if !sid.IsValid() {
				valid = false
				continue
			}
			if !policyIP(sid) {
				return false
			}
		}
		usable = usable || valid
	}
	return usable
}

type srSet map[string]srCandidate

func decodePolicies(items []*v1.PluginSrPolicyCandidate, scope *Scope) (srSet, error) {
	set := make(srSet, len(items))
	for _, item := range items {
		if len(item.GetLists()) == 0 {
			return nil, fmt.Errorf("SR Policy requires at least one segment list, got %d", len(item.GetLists()))
		}
		c := srCandidate{Color: item.Color, Preference: item.Preference}
		if c.Preference == 0 {
			c.Preference = bgp.SRPolicyDefaultPreference
		}
		c.Endpoint, _ = netip.ParseAddr(item.Endpoint)
		for _, l := range item.Lists {
			list := bgp.WeightedSegmentList{Weight: max(1, l.GetWeight())}
			for _, raw := range l.GetSegments() {
				a, _ := netip.ParseAddr(raw)
				if !policyIP(a) {
					a = netip.Addr{}
				}
				list.Segments = append(list.Segments, a)
			}
			c.Lists = append(c.Lists, list)
		}
		// Preserve the original snapshot shape for single-list guests.
		if len(c.Lists) == 1 && c.Lists[0].Weight == 1 {
			c.Segments, c.Lists = c.Lists[0].Segments, nil
		}
		if !c.valid() {
			return nil, fmt.Errorf("invalid SR Policy %d/%q: need a nonzero color, IPv6 endpoint and 1..9 IPv6 SIDs", item.Color, item.Endpoint)
		}
		if scope != nil && !scope.allowsCandidate(c) {
			return nil, fmt.Errorf("%s preference %d outside SR Policy scope", c.key(), c.Preference)
		}
		if _, ok := set[c.key()]; ok {
			return nil, fmt.Errorf("duplicate candidate %s", c.key())
		}
		set[c.key()] = c
	}
	return set, nil
}

func (p *PluginOps) checkPolicies(txn *applyTxn) error {
	if txn.declarationErr != nil {
		return txn.declarationErr
	}
	if n := p.quotas.MaxSRPolicyCandidates; n >= 0 && len(txn.policyItems) > n {
		return fmt.Errorf("SR Policy candidate quota %d exceeded", n)
	}
	var scope Scope
	if p.guard != nil {
		scope = p.guard.scope
	}
	set, err := decodePolicies(txn.policyItems, &scope)
	txn.policies, txn.policyItems = set, nil
	return err
}

type policyWaiting struct{ error }

func (*policyWaiting) Accepted() bool { return true }

// The state belongs to the registration name. All access is under applyMu.
// Only the effective set, with held candidates overlaid, goes to the applier.
type policyState struct {
	id                               uint32
	declared, installed, held, saved srSet
	issues, uncertain                issues
	backoff                          time.Duration
	next                             time.Time
	inherited                        time.Time // first registration to keep this declaration
}

// A valid restart hold overrides a newer declaration and remains durable
// even if the applier has yet to restore the candidate.
func (s *policyState) withHeld(base srSet) srSet {
	if len(s.held) == 0 {
		return base
	}
	out := make(srSet, len(s.held)+len(base))
	maps.Copy(out, base)
	maps.Copy(out, s.held)
	return out
}

func (p *PluginOps) declarePoliciesLocked(txn *applyTxn) error {
	s := p.policyState()
	if s == nil {
		return errors.New("SR Policy owner unavailable")
	}
	p.markApplied(txn)
	// Even an identical set adopts the declaration without a map write.
	s.inherited = time.Time{}
	release := txn.complete && len(s.held) > 0
	if release {
		p.endPolicyHoldLocked(s)
	}
	if release || !maps.EqualFunc(s.declared, txn.policies, srCandidate.equal) {
		s.declared = txn.policies
		s.backoff = 0
		p.reconcilePoliciesLocked(s)
	}
	if len(s.issues) > 0 {
		return &policyWaiting{fmt.Errorf("SR Policy declaration accepted with %d pending changes", len(s.issues))}
	}
	return nil
}

func (p *PluginOps) changePolicyLocked(s *policyState, c srCandidate, remove bool) error {
	key := bgp.SRPolicyKey{Color: c.Color, Endpoint: c.Endpoint, Distinguisher: s.id}
	segs := c.lists()
	if remove {
		segs = nil
	}
	if err := p.policies.writer.ApplyPluginSRPolicyLists(key, c.Preference, segs, p.policies.pool); err != nil {
		return err
	}
	if remove {
		delete(s.installed, c.key())
	} else {
		s.installed[c.key()] = c
	}
	return nil
}

// Derive the entire self view here, including failed withdrawals under the
// same key as the original candidate. No event or timer maintains a work list.
func (p *PluginOps) reconcilePoliciesLocked(s *policyState) {
	want := s.withHeld(s.declared)
	next := issues{}
	for k, c := range s.installed {
		if _, keep := want[k]; !keep && p.changePolicyLocked(s, c, true) != nil {
			next[k] = v1.PluginItemStatus_REASON_NOT_INSTALLABLE
		}
	}
	// A failed withdrawal still consumes quota. Only keys in the
	// graceful restart hold may temporarily exceed it.
	used := 0
	for k := range s.installed {
		if _, held := s.held[k]; !held {
			used++
		}
	}
	limit := maxPolicySnapshotKeys - len(s.held)
	if q := p.quotas.MaxSRPolicyCandidates; q >= 0 {
		limit = min(limit, q)
	}
	for k, c := range want {
		current, exists := s.installed[k]
		if c.equal(current) {
			continue
		}
		_, held := s.held[k]
		addition := !exists && !held
		if addition && used >= limit {
			next[k] = v1.PluginItemStatus_REASON_CAPACITY
			continue
		}
		err := p.changePolicyLocked(s, c, false)
		if err == nil && addition {
			used++
		}
		switch {
		case errors.Is(err, bgp.ErrSRPolicyCapacity):
			next[k] = v1.PluginItemStatus_REASON_CAPACITY
		case err != nil:
			next[k] = v1.PluginItemStatus_REASON_NOT_INSTALLABLE
		}
	}
	p.finishPoliciesLocked(s, next)
}

func (s *policyState) unsavedKeys(snapshot srSet) issues {
	changed := issues{}
	for k, c := range s.saved {
		if !c.equal(snapshot[k]) {
			changed[k] = v1.PluginItemStatus_REASON_APPLY
		}
	}
	for k, c := range snapshot {
		if !c.equal(s.saved[k]) {
			changed[k] = v1.PluginItemStatus_REASON_APPLY
		}
	}
	return changed
}

func (p *PluginOps) finishPoliciesLocked(s *policyState, next issues) {
	snapshot := s.withHeld(s.installed)
	if err := p.savePoliciesLocked(s, snapshot); err != nil {
		p.logger.Warn("could not save SR Policy candidates", zap.Error(err))
		maps.Copy(next, s.unsavedKeys(snapshot))
		maps.Copy(next, s.uncertain)
	}
	s.issues = next
	p.mu.Lock()
	p.policyPending = len(next) > 0
	p.mu.Unlock()
	if o := p.observations; o != nil {
		o.replace(&o.policies, next)
	}
	s.next = time.Time{}
	if len(next) > 0 {
		s.backoff = nextBackoff(s.backoff)
		s.next = time.Now().Add(s.backoff)
		if p.policySweeper != nil {
			p.policySweeper.wake()
		}
	} else {
		s.backoff = 0
	}
}

func (p *PluginOps) flushPoliciesLocked() error {
	s := p.policyState()
	if s == nil {
		return nil
	}
	p.endPolicyHoldLocked(s)
	s.inherited = time.Time{}
	s.declared = nil
	p.reconcilePoliciesLocked(s)
	if len(s.issues) > 0 {
		return fmt.Errorf("%d SR Policy removals pending", len(s.issues))
	}
	return nil
}

func (p *PluginOps) endPolicyHoldLocked(s *policyState) {
	s.held = nil
	p.mu.Lock()
	defer p.mu.Unlock()
	if w := p.policyReplay; w != nil && p.mapReplay == nil && p.headendReplay == nil {
		w.trackLive.Store(false)
	}
	p.policyReplay = nil
}

func (p *PluginOps) retryPolicies() time.Duration {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	s := p.policyState()
	if s == nil {
		return 0
	}
	p.mu.Lock()
	state, gen, clearing := p.restoredState, p.gen, p.cleanup == cleanupFull
	p.mu.Unlock()
	if clearing {
		return 0
	}
	if !gen.followsBindings() {
		switch gen {
		case genHandingOver, genTakingOver, genDiedHandingOver, genDiedTakingOver:
			return restoredRetryEvery
		}
		return 0
	}
	for {
		now := time.Now()
		due := p.policyDueLocked(s, state, now)
		if due.IsZero() {
			return 0
		}
		if wait := due.Sub(now); wait > 0 {
			return wait
		}
		p.reconcilePoliciesLocked(s)
		// The other hold can end before the next retry. Check both again.
	}
}

func (p *PluginOps) policyDueLocked(s *policyState, state restoredState, now time.Time) time.Time {
	due := s.next
	expired := func(end time.Time) bool {
		if due.IsZero() || end.Before(due) {
			due = end
		}
		return !now.Before(end)
	}
	if !s.inherited.IsZero() && expired(s.inherited.Add(p.restoredHold())) {
		s.inherited = time.Time{}
		s.declared = nil
	}
	if state.decided && len(s.held) > 0 {
		hold := restoredHoldAfterDecision
		if p.restoredHoldOverride > 0 {
			hold = p.restoredHoldOverride
		}
		if expired(state.at.Add(hold)) {
			p.endPolicyHoldLocked(s)
		}
	}
	return due
}
