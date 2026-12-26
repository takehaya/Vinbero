package cplane

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	gp "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// OpaqueAdvertiser is an optional extension of Advertiser for speakers that
// originate operator-defined opaque BGP families. *gobgp.Session and
// *gobgp.ProducerSession satisfy it.
type OpaqueAdvertiser interface {
	AdvertiseOpaque(ctx context.Context, r bgp.OpaqueRoute) error
}

// OpaqueRouteValidator is an optional extension of RouteValidator for opaque
// BGP families.
type OpaqueRouteValidator interface {
	ValidateOpaqueRoute(r bgp.OpaqueRoute) error
}

// Advertiser is the send side a plugin is granted. *gobgp.Session
// satisfies it; narrowing it keeps the plugin path testable without a BGP
// session, and keeps the rest of the session's surface out of reach.
type Advertiser interface {
	Advertise(ctx context.Context, r bgp.VPNRoute) error
	AdvertiseUnicast(ctx context.Context, r bgp.UnicastRoute) error
	Withdraw(ctx context.Context, key bgp.RouteKey) error
}

// RouteValidator is an Advertiser that can tell whether it could encode a
// route without sending it.
//
// Apply withdraws before it advertises, so a route that only fails inside
// the encoder has already cost the plugin its other routes by the time
// anyone finds out. Asking the encoder up front is what makes a bad
// declaration refuse the whole set instead of applying half of it, and
// asking the encoder rather than reimplementing its rules is what keeps
// the answer the same as the one the send path will give.
//
// It is optional: an Advertiser without it is used as before, and the
// checks in normalizeAdvertised still apply.
type RouteValidator interface {
	ValidateVPNRoute(r bgp.VPNRoute) error
	ValidateUnicastRoute(r bgp.UnicastRoute) error
	// CanonicalRD renders a route distinguisher the one way the wire has
	// it. The lease key contains the RD, so two spellings of one RD --
	// 65000:1 and 065000:0001 are the same on the wire -- would lease
	// separately and let a second plugin originate an NLRI the first
	// already holds, which AddPath then supersedes with no error anywhere.
	CanonicalRD(rd string) (string, error)
}

// maxRouteTargets bounds the route targets on one route.
//
// They travel in a single extended communities attribute, whose length
// field is 16 bits and whose members are 8 bytes each; a peer will refuse
// an update that overruns it, and refusing an update is how a session ends.
// Real VPN routes carry a handful.
const maxRouteTargets = 128

// AdvertisedRoute is one route an owner wants originated.
type AdvertisedRoute struct {
	SIDStructure bgp.SIDStructure
	Family       bgp.Family
	// VRF is the VRF a VPN route is originated into. It is what the plugin
	// declares; RD and RouteTargets are derived from that VRF's binding
	// and are not the plugin's to spell.
	VRF     string
	RD      string
	Prefix  string
	SRv6SID string
	// EndpointBehavior is the codepoint to advertise in the SID TLV. Zero
	// leaves the family's default.
	EndpointBehavior    uint16
	RouteTargets        []string
	NextHop             string
	PrefixSIDSubSubTLVs []bgp.PrefixSIDSubSubTLV
	LargeCommunities    []bgp.LargeCommunity
	OpaqueNLRI          []byte
	OpaqueRouteKey      string
}

// key identifies the route for leasing and for diffing one declaration
// against the last. It is the NLRI, not the attributes: two declarations
// of the same NLRI with different SIDs are an update, not two routes.
func (r AdvertisedRoute) key() string {
	if r.OpaqueRouteKey != "" {
		return strings.Join([]string{string(r.Family), r.RD, "opaque:" + r.OpaqueRouteKey}, "\x1f")
	}
	return strings.Join([]string{string(r.Family), r.RD, r.Prefix}, "\x1f")
}

// routeKey renders the withdrawal key for this route.
func (r AdvertisedRoute) routeKey() bgp.RouteKey {
	if r.OpaqueRouteKey != "" {
		return bgp.RouteKey{Family: r.Family, RD: r.RD, OpaqueKey: r.OpaqueRouteKey}
	}
	return bgp.RouteKey{Family: r.Family, Prefix: r.Prefix, RD: r.RD}
}

// AdvertiseSet reconciles what one owner has originated.
//
// Advertising is a desired set for the same reason the data-plane writes
// are: a plugin that has to remember which routes it previously advertised
// in order to retract them is a plugin that gets it wrong after a restart.
// Declaring the set it wants is a statement that survives having no
// memory, and what it stops declaring is withdrawn.
//
// The set is tracked here rather than read back from BGP because the rib
// holds this node's own advertisements without saying which of them came
// from which plugin. Ownership lives with the owner tag, as everywhere
// else.
type AdvertiseSet struct {
	adv    Advertiser
	leases *Leases

	mu sync.Mutex
	// live maps owner -> key -> route, the routes each owner has
	// originated and not withdrawn.
	live map[bpf.OwnerTag]map[string]AdvertisedRoute
	// owed lists the owners a withdrawal of every route failed for
	// (WithdrawOwner): what they still originate is owed withdrawing, not
	// theirs to keep or re-derive. It is the owner's, so it outlives the
	// plugin instance that failed, and holds until a withdrawal of every
	// route succeeds or a declared set replaces them all.
	owed map[bpf.OwnerTag]struct{}

	// producerMu guards the per-owner advertiser views, which are built on
	// first use and kept because the session tracks paths by the name they
	// were advertised under.
	producerMu sync.Mutex
	namer      func(producer string) Advertiser
	producers  map[bpf.OwnerTag]Advertiser
}

// NewAdvertiseSet builds the tracker. adv may be nil, in which case
// declaring any route reports that the daemon cannot advertise -- which is
// the honest answer on a daemon with BGP disabled.
func NewAdvertiseSet(adv Advertiser, leases *Leases) *AdvertiseSet {
	return &AdvertiseSet{
		adv:    adv,
		leases: leases,
		live:   make(map[bpf.OwnerTag]map[string]AdvertisedRoute),
	}
}

// partlyAdvertisedError is the failure of an Apply that had accepted the set:
// a route could not be withdrawn or advertised, and the ones after it in the
// stable order were not tried.
type partlyAdvertisedError struct {
	error
	desired map[string]AdvertisedRoute // normalized, as in the live set
}

func (e *partlyAdvertisedError) Unwrap() error { return e.error }

// Apply makes owner's advertised routes match desired exactly.
//
// Withdrawals run before advertisements, so a route moving between RDs is
// never briefly present twice, and both phases run in a stable order so a
// retry repeats the same sequence. Once both phases can begin, a failure is a
// partlyAdvertisedError.
func (a *AdvertiseSet) Apply(ctx context.Context, owner bpf.OwnerTag, desired []AdvertisedRoute, quota int) (ApplyResult, error) {
	var res ApplyResult
	if owner == "" {
		return res, bpf.ErrEmptyOwner
	}
	if len(desired) > 0 && a.adv == nil {
		return res, errors.New("advertise: this daemon has no BGP session to originate through")
	}

	adv := a.advertiserFor(owner)
	byKey, keys, err := a.prepareDesired(desired)
	if err != nil {
		return res, err
	}

	if cap, bounded := limitOf(quota); bounded && len(keys) > cap {
		return res, &QuotaError{What: "advertised routes", Declared: len(keys), Quota: cap}
	}

	// The lease is the only thing standing between two owners originating
	// the same NLRI: gobgp's AddPath silently supersedes, so the second
	// advertisement would replace the first with no error anywhere.
	if a.leases != nil {
		if _, err := a.leases.AcquireAll(LeaseAdvertise, keys, owner); err != nil {
			return res, err
		}
	}

	current, stale := a.liveSnapshot(owner, byKey)
	res.Pruned, err = a.withdrawStale(ctx, adv, owner, stale, current, keys)
	if err != nil {
		return res, &partlyAdvertisedError{err, byKey}
	}

	sort.Strings(keys)
	res.Created, res.Updated, err = a.originateDesired(ctx, adv, owner, keys, byKey, current)
	if err != nil {
		return res, &partlyAdvertisedError{err, byKey}
	}
	return res, nil
}

// prepareDesired validates and normalizes every declared route, returning
// the routes keyed by NLRI and the keys in declaration order.
//
// Every route is validated and normalized before anything is withdrawn.
// The withdraw phase runs first, so a single malformed route found later
// would take the live routes with it and leave the plugin advertising
// nothing -- a typo in one declaration is not a reason to retract the rest.
func (a *AdvertiseSet) prepareDesired(desired []AdvertisedRoute) (map[string]AdvertisedRoute, []string, error) {
	byKey := make(map[string]AdvertisedRoute, len(desired))
	keys := make([]string, 0, len(desired))
	for _, r := range desired {
		r, err := a.prepareOne(r, byKey)
		if err != nil {
			return nil, nil, err
		}
		byKey[r.key()] = r
		keys = append(keys, r.key())
	}
	return byKey, keys, nil
}

// prepareOne validates and normalizes one declared route, which must not
// share its key with one in byKey.
func (a *AdvertiseSet) prepareOne(r AdvertisedRoute, byKey map[string]AdvertisedRoute) (AdvertisedRoute, error) {
	r, err := normalizeAdvertised(r)
	if err != nil {
		return r, err
	}
	// Canonicalized and checked by the encoder before the key is built,
	// so the key is the NLRI as it goes on the wire and a route the
	// encoder would refuse is refused here, before the withdraw phase has
	// touched anything.
	if r, err = a.canonicalize(r); err != nil {
		return r, err
	}
	if _, dup := byKey[r.key()]; dup {
		return r, fmt.Errorf("advertise: %s %s declared twice", r.Family, r.Prefix)
	}
	return r, nil
}

// liveSnapshot returns the routes the owner currently originates and the
// keys among them it no longer declares, sorted so the withdraw phase runs
// in a stable order. It records an empty set for an owner that has none.
func (a *AdvertiseSet) liveSnapshot(owner bpf.OwnerTag, byKey map[string]AdvertisedRoute) (map[string]AdvertisedRoute, []string) {
	a.mu.Lock()
	current := a.live[owner]
	if current == nil {
		current = make(map[string]AdvertisedRoute)
		a.live[owner] = current
	}
	stale := make([]string, 0, len(current))
	for k := range current {
		if _, keep := byKey[k]; !keep {
			stale = append(stale, k)
		}
	}
	a.mu.Unlock()
	sort.Strings(stale)
	return current, stale
}

// withdrawStale retracts the routes the owner no longer declares and
// returns how many it retracted.
//
// A failed withdrawal stops the phase. Nothing declared was originated
// yet, so the leases on those keys describe NLRIs this owner does not
// advertise; holding them would deny another plugin a route this one never
// took, so they are released before the error goes out.
func (a *AdvertiseSet) withdrawStale(ctx context.Context, adv Advertiser, owner bpf.OwnerTag, stale []string, current map[string]AdvertisedRoute, keys []string) (int, error) {
	pruned := 0
	for _, k := range stale {
		a.mu.Lock()
		route := current[k]
		a.mu.Unlock()
		if err := adv.Withdraw(ctx, route.routeKey()); err != nil {
			a.releaseUnoriginated(keys, current, owner)
			return pruned, fmt.Errorf("advertise: withdraw %s %s: %w", route.Family, route.Prefix, err)
		}
		a.mu.Lock()
		delete(current, k)
		a.mu.Unlock()
		if a.leases != nil {
			a.leases.Release(LeaseAdvertise, k, owner)
		}
		pruned++
	}
	return pruned, nil
}

// WithdrawExcept withdraws every route owner originates whose key is not in
// keep, in a stable order, and originates nothing. A failed withdrawal stops
// it. It returns how many it withdrew.
func (a *AdvertiseSet) WithdrawExcept(ctx context.Context, owner bpf.OwnerTag, keep map[string]struct{}) (int, error) {
	if owner == "" {
		return 0, bpf.ErrEmptyOwner
	}
	a.mu.Lock()
	current := a.live[owner]
	stale := make([]string, 0, len(current))
	for k := range current {
		if _, kept := keep[k]; !kept {
			stale = append(stale, k)
		}
	}
	a.mu.Unlock()
	if len(stale) == 0 {
		return 0, nil
	}
	sort.Strings(stale)
	return a.withdrawStale(ctx, a.advertiserFor(owner), owner, stale, current, nil)
}

// applyEach is Apply for a re-derivation of routes owner already declared:
// it leases and advertises each route on its own, in sorted-key order, so a
// route that cannot go out -- another plugin took its key meanwhile, or BGP
// refuses it because another producer, such as the built-in exporter,
// originates the NLRI -- does not hold back the rest. stop is asked before
// each advertisement; an error from it ends the apply with that error, and
// what was not advertised yet is not. A route that is not valid as it
// stands -- its binding gave it more route targets than a route carries --
// is left out and fails on its own, so it does not hold back the rest
// either. Like Apply it withdraws first what owner originates and desired
// does not declare, or leaves out. It returns every failure, joined.
func (a *AdvertiseSet) applyEach(ctx context.Context, owner bpf.OwnerTag, desired []AdvertisedRoute, quota int, stop func() error) error {
	if owner == "" {
		return bpf.ErrEmptyOwner
	}
	if len(desired) > 0 && a.adv == nil {
		return errors.New("advertise: this daemon has no BGP session to originate through")
	}
	if cap, bounded := limitOf(quota); bounded && len(desired) > cap {
		return &QuotaError{What: "advertised routes", Declared: len(desired), Quota: cap}
	}
	adv := a.advertiserFor(owner)
	var errs []error
	byKey := make(map[string]AdvertisedRoute, len(desired))
	keys := make([]string, 0, len(desired))
	for _, r := range desired {
		r, err := a.prepareOne(r, byKey)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		byKey[r.key()] = r
		keys = append(keys, r.key())
	}
	current, stale := a.liveSnapshot(owner, byKey)
	if _, err := a.withdrawStale(ctx, adv, owner, stale, current, nil); err != nil {
		return errors.Join(append(errs, err)...)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := stop(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		if err := a.originateOne(ctx, adv, owner, byKey[k], current); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// originateOne leases and advertises one route of owner and records it. A
// failed advertisement releases the lease unless owner originates the key
// already. Part of applyEach.
func (a *AdvertiseSet) originateOne(ctx context.Context, adv Advertiser, owner bpf.OwnerTag, route AdvertisedRoute, current map[string]AdvertisedRoute) error {
	k := route.key()
	if a.leases != nil {
		if err := a.leases.Acquire(LeaseAdvertise, k, owner); err != nil {
			return err
		}
	}
	if err := a.originate(ctx, adv, route); err != nil {
		a.releaseUnoriginated([]string{k}, current, owner)
		return fmt.Errorf("advertise: %s %s: %w", route.Family, route.Prefix, err)
	}
	a.mu.Lock()
	current[k] = route
	a.mu.Unlock()
	return nil
}

// keyFreeFor reports whether owner may take key: no producer holds its
// lease, or owner does.
func (a *AdvertiseSet) keyFreeFor(owner bpf.OwnerTag, key string) bool {
	if a.leases == nil {
		return true
	}
	holder, held := a.leases.HolderOf(LeaseAdvertise, key)
	return !held || holder == owner
}

// originateDesired advertises the declared routes in sorted-key order and
// records each one that succeeded.
//
// A failed advertisement releases the leases of the routes from that key
// onward that were not advertised, so a key this owner does not hold
// cannot deny another one, then returns the wrapped error.
func (a *AdvertiseSet) originateDesired(ctx context.Context, adv Advertiser, owner bpf.OwnerTag, keys []string, byKey map[string]AdvertisedRoute, current map[string]AdvertisedRoute) (created, updated int, err error) {
	for _, k := range keys {
		route := byKey[k]
		if err := a.originate(ctx, adv, route); err != nil {
			a.releaseUnoriginated(keys[indexOf(keys, k):], current, owner)
			return created, updated, fmt.Errorf("advertise: %s %s: %w", route.Family, route.Prefix, err)
		}
		a.mu.Lock()
		_, existed := current[k]
		current[k] = route
		a.mu.Unlock()
		if existed {
			updated++
		} else {
			created++
		}
	}
	return created, updated, nil
}

// releaseUnoriginated frees the leases on declared keys this owner does
// not actually advertise, leaving alone the ones it already originates.
func (a *AdvertiseSet) releaseUnoriginated(keys []string, current map[string]AdvertisedRoute, owner bpf.OwnerTag) {
	if a.leases == nil {
		return
	}
	a.mu.Lock()
	live := make(map[string]struct{}, len(current))
	for k := range current {
		live[k] = struct{}{}
	}
	a.mu.Unlock()
	for _, k := range keys {
		if _, ok := live[k]; ok {
			continue
		}
		a.leases.Release(LeaseAdvertise, k, owner)
	}
}

// WithdrawOwner retracts everything an owner has originated. It is what
// unregistering runs.
func (a *AdvertiseSet) WithdrawOwner(ctx context.Context, owner bpf.OwnerTag) error {
	return a.withdrawMatching(ctx, owner, nil)
}

// withdrawMatching tries every selected route even if one fails. Only an
// owner-wide withdrawal (nil match) can start or settle an owner-wide debt.
func (a *AdvertiseSet) withdrawMatching(ctx context.Context, owner bpf.OwnerTag, match func(AdvertisedRoute) bool) error {
	a.mu.Lock()
	current := a.live[owner]
	keys := make([]string, 0, len(current))
	for k, route := range current {
		if match == nil || match(route) {
			keys = append(keys, k)
		}
	}
	a.mu.Unlock()
	sort.Strings(keys)

	var firstErr error
	for _, k := range keys {
		a.mu.Lock()
		route, ok := current[k]
		a.mu.Unlock()
		if !ok {
			continue
		}
		if adv := a.advertiserFor(owner); adv != nil {
			if err := adv.Withdraw(ctx, route.routeKey()); err != nil {
				// Still advertised, so it is still this owner's. Forgetting
				// it here would leave a route on the wire that nothing
				// tracks, with the state behind it about to be removed --
				// a blackhole -- and would free the lease for another
				// plugin to originate the same NLRI over the top of it.
				if firstErr == nil {
					firstErr = fmt.Errorf("advertise: withdraw %s %s: %w", route.Family, route.Prefix, err)
				}
				continue
			}
		}
		a.mu.Lock()
		delete(current, k)
		a.mu.Unlock()
		if a.leases != nil {
			a.leases.Release(LeaseAdvertise, k, owner)
		}
	}
	a.mu.Lock()
	if len(current) == 0 {
		delete(a.live, owner)
	}
	if match != nil {
		a.mu.Unlock()
		return firstErr
	}
	if firstErr != nil {
		if a.owed == nil {
			a.owed = make(map[bpf.OwnerTag]struct{})
		}
		a.owed[owner] = struct{}{}
	} else {
		delete(a.owed, owner)
	}
	a.mu.Unlock()
	return firstErr
}

// WithdrawalOwed reports whether a withdrawal of every route of owner failed
// and has not succeeded since (owed).
func (a *AdvertiseSet) WithdrawalOwed(owner bpf.OwnerTag) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, owed := a.owed[owner]
	return owed
}

// replacedAll records that a declared set replaced every route of owner, so a
// withdrawal still owed has nothing left to take.
func (a *AdvertiseSet) replacedAll(owner bpf.OwnerTag) {
	a.mu.Lock()
	delete(a.owed, owner)
	a.mu.Unlock()
}

// LiveRoutes is what an owner currently originates, in the form a
// declaration has. It is what lets the host re-state an owner's own set
// when its scope narrows.
func (a *AdvertiseSet) LiveRoutes(owner bpf.OwnerTag) []AdvertisedRoute {
	a.mu.Lock()
	defer a.mu.Unlock()
	current := a.live[owner]
	out := make([]AdvertisedRoute, 0, len(current))
	for _, r := range current {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].key() < out[j].key() })
	return out
}

// LiveCount is how many routes an owner currently originates.
func (a *AdvertiseSet) LiveCount(owner bpf.OwnerTag) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.live[owner])
}

// advertiserFor returns the send side this owner originates through.
//
// Each owner gets a view naming itself when the advertiser can provide
// one. The session keeps one local path per NLRI and refuses a takeover
// between different producers, so naming them apart is what stops one
// plugin's withdraw from deleting a route another plugin still wants --
// the barrier under the lease, which matters exactly when the lease has
// been given up by mistake.
func (a *AdvertiseSet) advertiserFor(owner bpf.OwnerTag) Advertiser {
	if a.namer == nil {
		return a.adv
	}
	a.producerMu.Lock()
	defer a.producerMu.Unlock()
	if named, held := a.producers[owner]; held {
		return named
	}
	if a.producers == nil {
		a.producers = make(map[bpf.OwnerTag]Advertiser)
	}
	named := a.namer(string(owner))
	if named == nil {
		named = a.adv
	}
	a.producers[owner] = named
	return named
}

// NameProducers makes each owner originate through a view of its own.
//
// The daemon supplies it because only the daemon knows what its BGP
// session can do. Without it every owner shares one identity and the
// session cannot tell their routes apart.
func (a *AdvertiseSet) NameProducers(namer func(producer string) Advertiser) {
	a.producerMu.Lock()
	defer a.producerMu.Unlock()
	a.namer = namer
	a.producers = nil
}

// canonicalize puts a route in the form the wire has it and asks the
// advertiser whether it could encode it, when it is able to answer.
func (a *AdvertiseSet) canonicalize(r AdvertisedRoute) (AdvertisedRoute, error) {
	v, ok := a.adv.(RouteValidator)
	if !ok {
		return r, nil
	}
	if r.RD != "" {
		rd, err := v.CanonicalRD(r.RD)
		if err != nil {
			return r, fmt.Errorf("advertise: %s %s route distinguisher %q: %w", r.Family, r.Prefix, r.RD, err)
		}
		r.RD = rd
	}
	var err error
	switch r.Family {
	case bgp.FamilyVPNv4, bgp.FamilyVPNv6:
		err = v.ValidateVPNRoute(bgp.VPNRoute{
			Family:              r.Family,
			RD:                  r.RD,
			Prefix:              r.Prefix,
			SRv6SID:             r.SRv6SID,
			RTs:                 r.RouteTargets,
			NextHop:             r.NextHop,
			EndpointBehavior:    r.EndpointBehavior,
			SIDStructure:        r.SIDStructure,
			PrefixSIDSubSubTLVs: r.PrefixSIDSubSubTLVs,
			LargeCommunities:    r.LargeCommunities,
		})
	case bgp.FamilyIPv6Unicast:
		err = v.ValidateUnicastRoute(bgp.UnicastRoute{
			Prefix:           r.Prefix,
			NextHop:          r.NextHop,
			LargeCommunities: r.LargeCommunities,
		})
	default:
		if ov, ok := a.adv.(OpaqueRouteValidator); ok && len(r.OpaqueNLRI) > 0 {
			err = ov.ValidateOpaqueRoute(toOpaqueRoute(r))
		}
	}
	if err != nil {
		return r, fmt.Errorf("advertise: %s %s cannot be originated: %w", r.Family, r.Prefix, err)
	}
	return r, nil
}

// originate pushes one route out, choosing the call that matches its
// family.
func (a *AdvertiseSet) originate(ctx context.Context, adv Advertiser, r AdvertisedRoute) error {
	switch r.Family {
	case bgp.FamilyVPNv4, bgp.FamilyVPNv6:
		return adv.Advertise(ctx, bgp.VPNRoute{
			Family:              r.Family,
			RD:                  r.RD,
			Prefix:              r.Prefix,
			SRv6SID:             r.SRv6SID,
			RTs:                 r.RouteTargets,
			NextHop:             r.NextHop,
			EndpointBehavior:    r.EndpointBehavior,
			SIDStructure:        r.SIDStructure,
			PrefixSIDSubSubTLVs: r.PrefixSIDSubSubTLVs,
			LargeCommunities:    r.LargeCommunities,
		})
	case bgp.FamilyIPv6Unicast:
		return adv.AdvertiseUnicast(ctx, bgp.UnicastRoute{
			Prefix:           r.Prefix,
			NextHop:          r.NextHop,
			LargeCommunities: r.LargeCommunities,
		})
	default:
		if oa, ok := adv.(OpaqueAdvertiser); ok && len(r.OpaqueNLRI) > 0 {
			return oa.AdvertiseOpaque(ctx, toOpaqueRoute(r))
		}
		return fmt.Errorf("family %s cannot be originated by a plugin", r.Family)
	}
}

func toOpaqueRoute(r AdvertisedRoute) bgp.OpaqueRoute {
	key, _ := hex.DecodeString(r.OpaqueRouteKey)
	return bgp.OpaqueRoute{
		Family:              r.Family,
		NLRI:                append([]byte(nil), r.OpaqueNLRI...),
		RouteKey:            key,
		RD:                  r.RD,
		RTs:                 r.RouteTargets,
		SRv6SID:             r.SRv6SID,
		NextHop:             r.NextHop,
		SIDStructure:        r.SIDStructure,
		EndpointBehavior:    r.EndpointBehavior,
		PrefixSIDSubSubTLVs: r.PrefixSIDSubSubTLVs,
		LargeCommunities:    r.LargeCommunities,
	}
}

func normalizeAdvertisedVPN(r *AdvertisedRoute) error {
	if r.VRF == "" {
		return fmt.Errorf("advertise: %s %s names no VRF, and a VPN route takes its route distinguisher from one",
			r.Family, r.Prefix)
	}
	if len(r.RouteTargets) > maxRouteTargets {
		return fmt.Errorf("advertise: %s %s declares %d route targets, limit %d",
			r.Family, r.Prefix, len(r.RouteTargets), maxRouteTargets)
	}
	if r.SRv6SID != "" {
		sid, err := bgp.ValidateSRv6SID(r.SRv6SID)
		if err != nil {
			return fmt.Errorf("advertise: %s %s: %w", r.Family, r.Prefix, err)
		}
		r.SRv6SID = sid.String()
	}
	if r.EndpointBehavior != 0 && r.SRv6SID == "" {
		return fmt.Errorf("advertise: %s %s declares endpoint behavior %d but no SRv6 SID to carry it",
			r.Family, r.Prefix, r.EndpointBehavior)
	}
	if len(r.PrefixSIDSubSubTLVs) > 0 && r.SRv6SID == "" {
		return fmt.Errorf("advertise: %s %s declares Prefix-SID Sub-Sub-TLVs but no SRv6 SID to carry them",
			r.Family, r.Prefix)
	}
	return validateAdvertisedMetadata(r)
}

func normalizeAdvertisedIPv6Unicast(r AdvertisedRoute) error {
	if r.SRv6SID != "" {
		return fmt.Errorf("advertise: %s %s carries no SRv6 SID; %s cannot be advertised with it",
			r.Family, r.Prefix, r.SRv6SID)
	}
	if r.EndpointBehavior != 0 {
		return fmt.Errorf("advertise: %s %s carries no SID TLV, so endpoint behavior %d cannot be advertised with it",
			r.Family, r.Prefix, r.EndpointBehavior)
	}
	if len(r.PrefixSIDSubSubTLVs) > 0 {
		return fmt.Errorf("advertise: %s %s carries no SID TLV, so Prefix-SID Sub-Sub-TLVs cannot be advertised with it",
			r.Family, r.Prefix)
	}
	if r.RD != "" {
		return fmt.Errorf("advertise: %s %s is not a VPN route, so it cannot carry route distinguisher %q",
			r.Family, r.Prefix, r.RD)
	}
	if r.VRF != "" {
		return fmt.Errorf("advertise: %s %s is not a VPN route, so it belongs to no VRF and cannot name %q",
			r.Family, r.Prefix, r.VRF)
	}
	if len(r.RouteTargets) > 0 {
		return fmt.Errorf("advertise: %s %s is not a VPN route, so it cannot carry route targets",
			r.Family, r.Prefix)
	}
	return validateAdvertisedMetadata(&r)
}

func validateAdvertisedMetadata(r *AdvertisedRoute) error {
	if len(r.PrefixSIDSubSubTLVs) > bgp.MaxPrefixSIDSubSubTLVs {
		return fmt.Errorf("advertise: %s %s declares %d Prefix-SID Sub-Sub-TLVs, limit %d",
			r.Family, r.Prefix, len(r.PrefixSIDSubSubTLVs), bgp.MaxPrefixSIDSubSubTLVs)
	}
	seenSub := make(map[uint8]struct{}, len(r.PrefixSIDSubSubTLVs))
	for _, sub := range r.PrefixSIDSubSubTLVs {
		if err := bgp.ValidatePrefixSIDSubSubTLV(sub); err != nil {
			return fmt.Errorf("advertise: %s %s: %w", r.Family, r.Prefix, err)
		}
		if _, dup := seenSub[sub.Type]; dup {
			return fmt.Errorf("advertise: %s %s declares duplicate Prefix-SID Sub-Sub-TLV type %d",
				r.Family, r.Prefix, sub.Type)
		}
		seenSub[sub.Type] = struct{}{}
	}
	if len(r.LargeCommunities) > bgp.MaxLargeCommunities {
		return fmt.Errorf("advertise: %s %s declares %d large communities, limit %d",
			r.Family, r.Prefix, len(r.LargeCommunities), bgp.MaxLargeCommunities)
	}
	seenLC := make(map[bgp.LargeCommunity]struct{}, len(r.LargeCommunities))
	for _, lc := range r.LargeCommunities {
		if _, dup := seenLC[lc]; dup {
			return fmt.Errorf("advertise: %s %s declares duplicate large community %s",
				r.Family, r.Prefix, lc)
		}
		seenLC[lc] = struct{}{}
	}
	return nil
}

// normalizeAdvertised rejects a declaration the advertiser could not send,
// and returns it in the canonical form the lease and the diff use.
//
// Everything the encoder will parse is parsed here instead, because the
// encoder runs after the withdraw phase: a value that only fails there
// turns one bad route into a partial apply.
func normalizeAdvertisedOpaque(r AdvertisedRoute, spec bgp.OpaqueFamilySpec) (AdvertisedRoute, error) {
	if r.Prefix != "" {
		return r, fmt.Errorf("advertise: opaque family %s cannot set prefix %q; use opaque_nlri", r.Family, r.Prefix)
	}
	if len(r.OpaqueNLRI) == 0 {
		return r, fmt.Errorf("advertise: opaque family %s requires non-empty opaque_nlri", r.Family)
	}
	key, err := bgp.FrameOpaqueBytes(spec, r.OpaqueNLRI)
	if err != nil {
		return r, fmt.Errorf("advertise: %s: %w", r.Family, err)
	}
	r.OpaqueRouteKey = hex.EncodeToString(key)
	if spec.HasRD && r.VRF == "" {
		return r, fmt.Errorf("advertise: %s names no VRF, and an RD-bearing opaque family takes its RD from one", r.Family)
	}
	if !spec.HasRD && r.VRF != "" {
		return r, fmt.Errorf("advertise: %s does not carry an RD and cannot name VRF %q", r.Family, r.VRF)
	}
	if len(r.RouteTargets) > maxRouteTargets {
		return r, fmt.Errorf("advertise: %s declares %d route targets, limit %d", r.Family, len(r.RouteTargets), maxRouteTargets)
	}
	if err := normalizeAdvertisedOpaqueSID(&r); err != nil {
		return r, err
	}
	if err := validateAdvertisedMetadata(&r); err != nil {
		return r, err
	}
	if r.NextHop == "" {
		return r, fmt.Errorf("advertise: %s has no next hop", r.Family)
	}
	nh, err := netip.ParseAddr(r.NextHop)
	if err != nil {
		return r, fmt.Errorf("advertise: %s next hop %q: %w", r.Family, r.NextHop, err)
	}
	r.NextHop = nh.String()
	return r, nil
}

func normalizeAdvertisedOpaqueSID(r *AdvertisedRoute) error {
	if r.SRv6SID != "" {
		sid, err := bgp.ValidateSRv6SID(r.SRv6SID)
		if err != nil {
			return fmt.Errorf("advertise: %s: %w", r.Family, err)
		}
		r.SRv6SID = sid.String()
	}
	if r.EndpointBehavior != 0 && r.SRv6SID == "" {
		return fmt.Errorf("advertise: %s declares endpoint behavior %d but no SRv6 SID to carry it", r.Family, r.EndpointBehavior)
	}
	if len(r.PrefixSIDSubSubTLVs) > 0 && r.SRv6SID == "" {
		return fmt.Errorf("advertise: %s declares Prefix-SID Sub-Sub-TLVs but no SRv6 SID to carry them", r.Family)
	}
	return nil
}

func normalizeAdvertised(r AdvertisedRoute) (AdvertisedRoute, error) {
	if !r.Family.Valid() {
		return r, fmt.Errorf("advertise: unknown family %q", r.Family)
	}
	if spec, ok := bgp.LookupOpaqueFamily(r.Family); ok {
		return normalizeAdvertisedOpaque(r, spec)
	}
	if len(r.OpaqueNLRI) > 0 {
		return r, fmt.Errorf("advertise: built-in family %s cannot carry opaque_nlri", r.Family)
	}
	if r.Prefix == "" {
		return r, fmt.Errorf("advertise: %s route has no prefix", r.Family)
	}
	pfx, err := netip.ParsePrefix(r.Prefix)
	if err != nil {
		return r, fmt.Errorf("advertise: %s prefix %q: %w", r.Family, r.Prefix, err)
	}
	r.Prefix = pfx.Masked().String()
	switch r.Family {
	case bgp.FamilyVPNv4:
		if !pfx.Addr().Is4() {
			return r, fmt.Errorf("advertise: %s prefix %s is not IPv4", r.Family, pfx)
		}
		if err := normalizeAdvertisedVPN(&r); err != nil {
			return r, err
		}
	case bgp.FamilyVPNv6:
		if pfx.Addr().Is4() || pfx.Addr().Is4In6() {
			return r, fmt.Errorf("advertise: %s prefix %s is not IPv6", r.Family, pfx)
		}
		if err := normalizeAdvertisedVPN(&r); err != nil {
			return r, err
		}
	case bgp.FamilyIPv6Unicast:
		if pfx.Addr().Is4() || pfx.Addr().Is4In6() {
			return r, fmt.Errorf("advertise: %s prefix %s is not IPv6", r.Family, pfx)
		}
		if err := normalizeAdvertisedIPv6Unicast(r); err != nil {
			return r, err
		}
	default:
		return r, fmt.Errorf("advertise: family %s cannot be originated by a plugin", r.Family)
	}
	if r.NextHop == "" {
		return r, fmt.Errorf("advertise: %s %s has no next hop", r.Family, r.Prefix)
	}
	nh, err := bgp.ValidateNextHop(r.NextHop)
	if err != nil {
		return r, fmt.Errorf("advertise: %s %s next hop %w", r.Family, r.Prefix, err)
	}
	r.NextHop = nh.String()
	return r, nil
}

// familyDefaultBehavior is the codepoint the encoder puts in the SID TLV
// when a VPN route names none: End.DT4 for VPNv4 and End.DT6 for VPNv6,
// which is what vinbero's own advertisements carry. Zero for a family with
// no SID TLV.
func familyDefaultBehavior(f bgp.Family) uint16 {
	switch f {
	case bgp.FamilyVPNv4:
		return uint16(gp.END_DT4)
	case bgp.FamilyVPNv6:
		return uint16(gp.END_DT6)
	default:
		return 0
	}
}

// CheckAdvertisedBehavior refuses an advertisement whose endpoint behavior
// is neither the family default nor one the registration claimed.
//
// Remote nodes decide by the codepoint who acts on a route, so a plugin
// advertising another plugin's codepoint takes that plugin's routes on
// every receiver, and one advertising a behavior it never claimed tells
// them the SID does something it does not. The family default, 0 or the
// same codepoint spelled out, is what vinbero itself advertises for a VPN
// route.
//
// It is exported because the conformance harness runs it too.
func CheckAdvertisedBehavior(r AdvertisedRoute, claimed []uint16) error {
	b := r.EndpointBehavior
	if b == 0 || b == familyDefaultBehavior(r.Family) || slices.Contains(claimed, b) {
		return nil
	}
	claims := "it claims none"
	if len(claimed) > 0 {
		held := make([]string, 0, len(claimed))
		for _, cp := range claimed {
			held = append(held, fmt.Sprintf("0x%04X", cp))
		}
		claims = "it claims " + strings.Join(held, ", ")
	}
	return fmt.Errorf("advertise: %s %s carries endpoint behavior 0x%04X, which this plugin's registration does not claim (%s); "+
		"a plugin may advertise only a behavior it claimed, or 0 for the family default",
		r.Family, r.Prefix, b, claims)
}

// CheckNextSIDBehavior checks advertisements of NEXT local SIDs in the
// daemon and harness. The family default cannot stand in for a claim.
func CheckNextSIDBehavior(r AdvertisedRoute, claimed []uint16) error {
	if !slices.Contains(claimed, r.EndpointBehavior) || isStandardCSIDBehavior(r.EndpointBehavior) {
		return fmt.Errorf("advertise: NEXT local SID %s requires the plugin's own claimed behavior, got 0x%04X", r.SRv6SID, r.EndpointBehavior)
	}
	return nil
}

// indexOf finds a key's position in a sorted slice.
func indexOf(keys []string, want string) int {
	for i, k := range keys {
		if k == want {
			return i
		}
	}
	return len(keys)
}

// DecodeAdvertisedRoute converts a plugin's declaration into the internal
// form.
func DecodeAdvertisedRoute(in *v1.PluginAdvertisedRoute) (AdvertisedRoute, error) {
	if in == nil {
		return AdvertisedRoute{}, errors.New("advertise: nil route")
	}
	fam, err := bgp.ParseFamily(in.GetFamily())
	if err != nil {
		return AdvertisedRoute{}, fmt.Errorf("advertise: %w", err)
	}
	if in.GetEndpointBehavior() > 0xFFFF {
		return AdvertisedRoute{}, fmt.Errorf("advertise: endpoint behavior %d does not fit 16 bits",
			in.GetEndpointBehavior())
	}
	// The route distinguisher and the route targets are the host's to
	// derive from the VRF binding, not the plugin's to spell. Refusing a
	// declaration that sets them tells a plugin built against the older
	// shape what changed; ignoring them would send a route the plugin
	// believes it targeted somewhere else entirely.
	if in.GetRd() != "" {
		return AdvertisedRoute{}, fmt.Errorf(
			"advertise: route distinguisher %q was declared, but it is derived from the VRF; name the VRF instead",
			in.GetRd())
	}
	if len(in.GetRouteTargets()) > 0 {
		return AdvertisedRoute{}, errors.New(
			"advertise: route targets were declared, but they are derived from the VRF; name the VRF instead")
	}
	out := AdvertisedRoute{
		Family:           fam,
		VRF:              in.GetVrf(),
		Prefix:           in.GetPrefix(),
		SRv6SID:          in.GetSrv6Sid(),
		EndpointBehavior: uint16(in.GetEndpointBehavior()),
		NextHop:          in.GetNextHop(),
		OpaqueNLRI:       append([]byte(nil), in.GetOpaqueNlri()...),
	}
	for _, rawSub := range in.GetPrefixSidSubSubTlvs() {
		if rawSub.GetType() > 0xFF {
			return AdvertisedRoute{}, fmt.Errorf("advertise: Prefix-SID Sub-Sub-TLV type %d does not fit 8 bits", rawSub.GetType())
		}
		out.PrefixSIDSubSubTLVs = append(out.PrefixSIDSubSubTLVs, bgp.PrefixSIDSubSubTLV{
			Type:  uint8(rawSub.GetType()),
			Value: append([]byte(nil), rawSub.GetValue()...),
		})
	}
	for _, rawLC := range in.GetLargeCommunities() {
		out.LargeCommunities = append(out.LargeCommunities, bgp.LargeCommunity{
			GlobalAdmin: rawLC.GetGlobalAdmin(),
			LocalData1:  rawLC.GetLocalData1(),
			LocalData2:  rawLC.GetLocalData2(),
		})
	}
	return normalizeAdvertised(out)
}
