package gobgp

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	gobgpapi "github.com/osrg/gobgp/v4/api"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	gobgpsrv "github.com/osrg/gobgp/v4/pkg/server"
	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/vpnid"
)

// GoBGP sends AddPath through global import too. Accept locally originated
// paths before any import conditions, attribute changes or default action.
// A slash cannot occur in an operator's policy name. Keep the policy inside
// GoBGP, including when SetPolicies rebuilds its definitions.
const acceptLocal = "vinbero/accept-local"

func acceptLocalPolicy() *gobgpapi.Policy {
	return &gobgpapi.Policy{
		Name: acceptLocal,
		Statements: []*gobgpapi.Statement{{
			Name:       gobgpStatementName(acceptLocal, "local"),
			Conditions: &gobgpapi.Conditions{RouteType: gobgpapi.Conditions_ROUTE_TYPE_LOCAL},
			Actions:    &gobgpapi.Actions{RouteAction: gobgpapi.RouteAction_ROUTE_ACTION_ACCEPT},
		}},
	}
}

func gobgpStatementName(policyName, stmtName string) string {
	return policyName + "/" + stmtName
}

func stripGobgpStatementName(policyName, raw string) string {
	return strings.TrimPrefix(raw, policyName+"/")
}

func (s *Session) PutDefinedSet(ctx context.Context, set bgp.DefinedSet) error {
	norm, err := set.Normalize()
	if err != nil {
		return err
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	key := bgp.DefinedSetKey{Type: norm.Type, Name: norm.Name}
	if s.definedSetReferencedByLocked(key) != "" {
		// GoBGP's AddDefinedSet(replace=true) swaps the map entry without
		// updating cached Condition.set pointers inside existing policies.
		// SetPolicies atomically rebuilds conditions and preserves assignments
		// without dropping sessions.
		nextSets := maps.Clone(s.definedSets)
		nextSets[key] = norm.Clone()
		if err := s.syncAllPoliciesLocked(ctx, srv, nextSets, s.policies); err != nil {
			return fmt.Errorf("replace defined set %s/%s: %w", norm.Type, norm.Name, err)
		}
	} else {
		if err := srv.AddDefinedSet(ctx, &gobgpapi.AddDefinedSetRequest{
			DefinedSet: definedSetToAPI(norm),
			Replace:    true,
		}); err != nil {
			return fmt.Errorf("put defined set %s/%s: %w", norm.Type, norm.Name, err)
		}
	}
	s.definedSets[key] = norm.Clone()
	return nil
}

func (s *Session) DeleteDefinedSet(ctx context.Context, typ bgp.DefinedSetType, name string) error {
	normType, err := bgp.ParseDefinedSetType(string(typ))
	if err != nil {
		return err
	}
	if err := bgp.ValidatePolicyIdentifier("defined set", name); err != nil {
		return err
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	key := bgp.DefinedSetKey{Type: normType, Name: name}
	if _, ok := s.definedSets[key]; !ok {
		return fmt.Errorf("%w: %s/%s", bgp.ErrDefinedSetNotFound, normType, name)
	}
	if refPol := s.definedSetReferencedByLocked(key); refPol != "" {
		return fmt.Errorf("%w: %s/%s referenced by policy %q", bgp.ErrDefinedSetInUse, normType, name, refPol)
	}
	if s.definedSetNameReferencedLocked(name) {
		// GoBGP's RoutingPolicy.inUse compares set names without type, so
		// DeleteDefinedSet(all=true) refuses deleting an unused set when a
		// policy references a different-type set with the same name.
		// SetPolicies rebuilds the typed maps atomically without dropping sessions.
		nextSets := maps.Clone(s.definedSets)
		delete(nextSets, key)
		if err := s.syncAllPoliciesLocked(ctx, srv, nextSets, s.policies); err != nil {
			return fmt.Errorf("delete defined set %s/%s: %w", normType, name, err)
		}
	} else {
		if err := srv.DeleteDefinedSet(ctx, &gobgpapi.DeleteDefinedSetRequest{
			DefinedSet: &gobgpapi.DefinedSet{
				DefinedType: definedSetTypeToAPI(normType),
				Name:        name,
			},
			All: true,
		}); err != nil {
			return fmt.Errorf("delete defined set %s/%s: %w", normType, name, err)
		}
	}
	delete(s.definedSets, key)
	return nil
}

func (s *Session) ListDefinedSets(_ context.Context, typ bgp.DefinedSetType) ([]bgp.DefinedSet, error) {
	var filterType bgp.DefinedSetType
	if typ != "" {
		var err error
		filterType, err = bgp.ParseDefinedSetType(string(typ))
		if err != nil {
			return nil, err
		}
	}
	if s.bgpServer() == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	out := make([]bgp.DefinedSet, 0, len(s.definedSets))
	for _, ds := range s.definedSets {
		if filterType != "" && ds.Type != filterType {
			continue
		}
		out = append(out, ds.Clone())
	}
	slices.SortFunc(out, func(a, b bgp.DefinedSet) int {
		if c := cmp.Compare(a.Type, b.Type); c != 0 {
			return c
		}
		return cmp.Compare(a.Name, b.Name)
	})
	return out, nil
}

func (s *Session) PutPolicy(ctx context.Context, policy bgp.RoutePolicy) error {
	norm, err := policy.Normalize()
	if err != nil {
		return err
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	for _, ref := range norm.ReferencedDefinedSets() {
		if _, ok := s.definedSets[ref]; !ok {
			return fmt.Errorf("%w: %s/%s", bgp.ErrDefinedSetNotFound, ref.Type, ref.Name)
		}
	}
	if _, exists := s.policies[norm.Name]; exists {
		nextPolicies := maps.Clone(s.policies)
		nextPolicies[norm.Name] = norm.Clone()
		if err := s.syncAllPoliciesLocked(ctx, srv, s.definedSets, nextPolicies); err != nil {
			return fmt.Errorf("replace policy %q: %w", norm.Name, err)
		}
	} else {
		apiPol, err := policyToAPI(norm)
		if err != nil {
			return fmt.Errorf("encode policy %q: %w", norm.Name, err)
		}
		if err := srv.AddPolicy(ctx, &gobgpapi.AddPolicyRequest{Policy: apiPol}); err != nil {
			return fmt.Errorf("add policy %q: %w", norm.Name, err)
		}
	}
	s.policies[norm.Name] = norm.Clone()
	return nil
}

func (s *Session) DeletePolicy(ctx context.Context, name string) error {
	if err := bgp.ValidatePolicyIdentifier("policy", name); err != nil {
		return err
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	if _, ok := s.policies[name]; !ok {
		return fmt.Errorf("%w: %s", bgp.ErrPolicyNotFound, name)
	}
	if target, dir, used := s.policyReferencedByLocked(name); used {
		return fmt.Errorf("%w: %q referenced by %s/%s", bgp.ErrPolicyInUse, name, target, dir)
	}
	if pg := s.policyReferencedByPeerGroup(name); pg != "" {
		return fmt.Errorf("%w: %q referenced by peer group %q", bgp.ErrPolicyInUse, name, pg)
	}
	if err := srv.DeletePolicy(ctx, &gobgpapi.DeletePolicyRequest{
		Policy:             &gobgpapi.Policy{Name: name},
		All:                true,
		PreserveStatements: false,
	}); err != nil {
		return fmt.Errorf("delete policy %q: %w", name, err)
	}
	delete(s.policies, name)
	return nil
}

func (s *Session) ListPolicies(_ context.Context) ([]bgp.RoutePolicy, error) {
	if s.bgpServer() == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	out := make([]bgp.RoutePolicy, 0, len(s.policies))
	for _, p := range s.policies {
		out = append(out, p.Clone())
	}
	slices.SortFunc(out, func(a, b bgp.RoutePolicy) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return out, nil
}

func (s *Session) SetPolicyAssignment(ctx context.Context, assignment bgp.PolicyAssignment, softReset bool) error {
	norm, err := assignment.Normalize()
	if err != nil {
		return err
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	for _, pname := range norm.Policies {
		if _, ok := s.policies[pname]; !ok {
			return fmt.Errorf("%w: %s", bgp.ErrPolicyNotFound, pname)
		}
	}
	key := norm.Key()
	prev, hadPrev := s.assignments[key]
	// Publish the assignment and non-global count BEFORE probing GoBGP so any
	// dynamic neighbor admitted concurrently either is found by lookupAPIPeer
	// below or observes peerAssignmentCount > 0 in evaluateDynamicPeerEvent.
	s.assignments[key] = norm.Clone()
	s.syncPeerAssignmentCountLocked()
	livePeer, err := s.applyAssignmentToGoBGPLocked(ctx, srv, norm)
	if err != nil {
		if hadPrev {
			s.assignments[key] = prev
		} else {
			delete(s.assignments, key)
		}
		s.syncPeerAssignmentCountLocked()
		return err
	}
	if !softReset {
		return nil
	}
	if norm.Target == bgp.PolicyTargetGlobal {
		return s.softResetPolicyDirection(ctx, srv, "", norm.Direction)
	}
	if livePeer {
		return s.softResetPolicyDirection(ctx, srv, norm.Target, norm.Direction)
	}
	return nil
}

func (s *Session) DeletePolicyAssignment(ctx context.Context, target string, dir bgp.PolicyDirection, softReset bool) error {
	normTarget, err := bgp.NormalizePolicyTarget(target)
	if err != nil {
		return err
	}
	normDir, err := bgp.ParsePolicyDirection(string(dir))
	if err != nil {
		return err
	}
	s.adminMu.Lock()
	defer s.adminMu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	srv := s.bgpServer()
	if srv == nil {
		return bgp.ErrSessionNotStarted
	}
	key := bgp.PolicyAssignmentKey{Target: normTarget, Direction: normDir}
	if _, ok := s.assignments[key]; !ok {
		return fmt.Errorf("%w: %s/%s", bgp.ErrPolicyAssignmentNotFound, normTarget, normDir)
	}
	livePeer, err := s.clearAssignmentInGoBGPLocked(ctx, srv, normTarget, normDir)
	if err != nil {
		return err
	}
	delete(s.assignments, key)
	s.syncPeerAssignmentCountLocked()
	if !softReset {
		return nil
	}
	if normTarget == bgp.PolicyTargetGlobal {
		return s.softResetPolicyDirection(ctx, srv, "", normDir)
	}
	if livePeer {
		return s.softResetPolicyDirection(ctx, srv, normTarget, normDir)
	}
	return nil
}

func (s *Session) ListPolicyAssignments(_ context.Context) ([]bgp.PolicyAssignment, error) {
	if s.bgpServer() == nil {
		return nil, bgp.ErrSessionNotStarted
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()

	out := make([]bgp.PolicyAssignment, 0, len(s.assignments))
	for _, a := range s.assignments {
		out = append(out, a.Clone())
	}
	slices.SortFunc(out, func(a, b bgp.PolicyAssignment) int {
		if c := cmp.Compare(a.Target, b.Target); c != 0 {
			return c
		}
		return cmp.Compare(a.Direction, b.Direction)
	})
	return out, nil
}

func (s *Session) applyAssignmentToGoBGPLocked(ctx context.Context, srv *gobgpsrv.BgpServer, a bgp.PolicyAssignment) (bool, error) {
	if a.Target == bgp.PolicyTargetGlobal {
		if err := srv.SetPolicyAssignment(ctx, &gobgpapi.SetPolicyAssignmentRequest{
			Assignment: assignmentToAPI(a),
		}); err != nil {
			return false, fmt.Errorf("set global %s policy assignment: %w", a.Direction, err)
		}
		return false, nil
	}
	existing, err := s.lookupAPIPeer(ctx, srv, a.Target)
	if err != nil {
		return false, fmt.Errorf("lookup peer %s: %w", a.Target, err)
	}
	if existing == nil {
		// Pre-staged before AddPeer or dynamic neighbor connection:
		// AddPeer injects ApplyPolicy on static peer creation, and the
		// dynamic peer watcher re-applies s.assignments on dynamic admission.
		return false, nil
	}
	if err := srv.SetPolicyAssignment(ctx, &gobgpapi.SetPolicyAssignmentRequest{
		Assignment: assignmentToAPI(a),
	}); err != nil {
		return false, fmt.Errorf("set peer %s %s policy assignment: %w", a.Target, a.Direction, err)
	}
	return true, nil
}

func (s *Session) clearAssignmentInGoBGPLocked(ctx context.Context, srv *gobgpsrv.BgpServer, target string, dir bgp.PolicyDirection) (bool, error) {
	if target == bgp.PolicyTargetGlobal {
		// GoBGP's DeletePolicyAssignment(all=true) sets global default to
		// ROUTE_TYPE_NONE, which drops all routes. Restore accept-all default.
		if err := srv.SetPolicyAssignment(ctx, &gobgpapi.SetPolicyAssignmentRequest{
			Assignment: &gobgpapi.PolicyAssignment{
				Name:          "",
				Direction:     policyDirectionToAPI(dir),
				DefaultAction: gobgpapi.RouteAction_ROUTE_ACTION_ACCEPT,
			},
		}); err != nil {
			return false, fmt.Errorf("reset global %s policy assignment: %w", dir, err)
		}
		return false, nil
	}
	existing, resolved, err := s.resolveLivePeer(ctx, srv, target, false)
	if err != nil {
		return false, fmt.Errorf("lookup peer %s: %w", target, err)
	}
	if existing == nil {
		return false, nil
	}
	if resolved == "" {
		resolved = target
	}
	if pgAssignment := s.peerGroupFallbackAssignmentLocked(existing, dir, resolved); pgAssignment != nil {
		if err := srv.SetPolicyAssignment(ctx, &gobgpapi.SetPolicyAssignmentRequest{
			Assignment: pgAssignment,
		}); err != nil {
			return false, fmt.Errorf("restore peer group %s policy for peer %s: %w", dir, resolved, err)
		}
		return true, nil
	}
	if err := srv.DeletePolicyAssignment(ctx, &gobgpapi.DeletePolicyAssignmentRequest{
		Assignment: &gobgpapi.PolicyAssignment{
			Name:      resolved,
			Direction: policyDirectionToAPI(dir),
		},
		All: true,
	}); err != nil {
		return false, fmt.Errorf("delete peer %s %s policy assignment: %w", resolved, dir, err)
	}
	return true, nil
}

func (s *Session) peerGroupFallbackAssignmentLocked(existing *gobgpapi.Peer, dir bgp.PolicyDirection, peerAddr string) *gobgpapi.PolicyAssignment {
	pgName := peerGroupNameOfAPI(existing)
	if pgName == "" {
		return nil
	}
	s.dynMu.Lock()
	pg, ok := s.peerGroups[pgName]
	s.dynMu.Unlock()
	if !ok {
		return nil
	}
	names, def := pg.ImportPolicies, pg.DefaultImportAction
	if dir == bgp.PolicyDirectionExport {
		names, def = pg.ExportPolicies, pg.DefaultExportAction
	}
	if len(names) == 0 && def == "" {
		return nil
	}
	pa := peerGroupPolicyAssignment(dir, names, def)
	pa.Name = peerAddr
	return pa
}

func (s *Session) softResetPolicyDirection(ctx context.Context, srv *gobgpsrv.BgpServer, addr string, dir bgp.PolicyDirection) error {
	req := &gobgpapi.ResetPeerRequest{
		Address: addr,
		Soft:    true,
	}
	if dir == bgp.PolicyDirectionImport {
		req.Direction = gobgpapi.ResetPeerRequest_DIRECTION_IN
	} else {
		req.Direction = gobgpapi.ResetPeerRequest_DIRECTION_OUT
	}
	if err := srv.ResetPeer(ctx, req); err != nil {
		return fmt.Errorf("%w: soft-reset %s (%s): %w", bgp.ErrPolicySoftResetFailed, dir, addr, err)
	}
	s.logger.Info("BGP policy soft-reset applied",
		zap.String("target", addr),
		zap.String("direction", string(dir)),
	)
	return nil
}

func (s *Session) syncPeerAssignmentCountLocked() {
	var n int32
	for k := range s.assignments {
		if k.Target != bgp.PolicyTargetGlobal {
			n++
		}
	}
	s.peerAssignmentCount.Store(n)
}

func (s *Session) buildPeerApplyPolicy(canonNeighbor string) *gobgpapi.ApplyPolicy {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	return s.buildPeerApplyPolicyLocked(canonNeighbor)
}

func (s *Session) buildPeerApplyPolicyLocked(canonNeighbor string) *gobgpapi.ApplyPolicy {
	imp, hasImp := s.assignments[bgp.PolicyAssignmentKey{Target: canonNeighbor, Direction: bgp.PolicyDirectionImport}]
	exp, hasExp := s.assignments[bgp.PolicyAssignmentKey{Target: canonNeighbor, Direction: bgp.PolicyDirectionExport}]
	if !hasImp && !hasExp {
		return nil
	}
	ap := &gobgpapi.ApplyPolicy{}
	if hasImp {
		ap.ImportPolicy = assignmentToAPI(imp)
	}
	if hasExp {
		ap.ExportPolicy = assignmentToAPI(exp)
	}
	return ap
}

func (s *Session) syncAllPoliciesLocked(
	ctx context.Context,
	srv *gobgpsrv.BgpServer,
	sets map[bgp.DefinedSetKey]bgp.DefinedSet,
	policies map[string]bgp.RoutePolicy,
) error {
	apiSets := make([]*gobgpapi.DefinedSet, 0, len(sets))
	for _, ds := range sets {
		apiSets = append(apiSets, definedSetToAPI(ds))
	}
	slices.SortFunc(apiSets, func(a, b *gobgpapi.DefinedSet) int {
		if c := cmp.Compare(a.GetDefinedType(), b.GetDefinedType()); c != 0 {
			return c
		}
		return cmp.Compare(a.GetName(), b.GetName())
	})

	policyNames := make([]string, 0, len(policies))
	for name := range policies {
		policyNames = append(policyNames, name)
	}
	slices.Sort(policyNames)
	apiPolicies := []*gobgpapi.Policy{acceptLocalPolicy()}
	for _, name := range policyNames {
		p, err := policyToAPI(policies[name])
		if err != nil {
			return err
		}
		apiPolicies = append(apiPolicies, p)
	}
	return srv.SetPolicies(ctx, &gobgpapi.SetPoliciesRequest{
		DefinedSets: apiSets,
		Policies:    apiPolicies,
	})
}

func (s *Session) definedSetReferencedByLocked(key bgp.DefinedSetKey) string {
	for name, p := range s.policies {
		if slices.Contains(p.ReferencedDefinedSets(), key) {
			return name
		}
	}
	return ""
}

func (s *Session) definedSetNameReferencedLocked(name string) bool {
	for _, p := range s.policies {
		for _, ref := range p.ReferencedDefinedSets() {
			if ref.Name == name {
				return true
			}
		}
	}
	return false
}

func (s *Session) policyReferencedByLocked(name string) (string, bgp.PolicyDirection, bool) {
	for _, a := range s.assignments {
		if slices.Contains(a.Policies, name) {
			return a.Target, a.Direction, true
		}
	}
	return "", "", false
}

func definedSetTypeToAPI(t bgp.DefinedSetType) gobgpapi.DefinedType {
	switch t {
	case bgp.DefinedSetPrefix:
		return gobgpapi.DefinedType_DEFINED_TYPE_PREFIX
	case bgp.DefinedSetNeighbor:
		return gobgpapi.DefinedType_DEFINED_TYPE_NEIGHBOR
	case bgp.DefinedSetAsPath:
		return gobgpapi.DefinedType_DEFINED_TYPE_AS_PATH
	case bgp.DefinedSetCommunity:
		return gobgpapi.DefinedType_DEFINED_TYPE_COMMUNITY
	case bgp.DefinedSetExtCommunity:
		return gobgpapi.DefinedType_DEFINED_TYPE_EXT_COMMUNITY
	case bgp.DefinedSetLargeCommunity:
		return gobgpapi.DefinedType_DEFINED_TYPE_LARGE_COMMUNITY
	default:
		return gobgpapi.DefinedType_DEFINED_TYPE_PREFIX
	}
}

func definedSetToAPI(d bgp.DefinedSet) *gobgpapi.DefinedSet {
	out := &gobgpapi.DefinedSet{
		DefinedType: definedSetTypeToAPI(d.Type),
		Name:        d.Name,
	}
	if d.Type == bgp.DefinedSetPrefix {
		out.Prefixes = make([]*gobgpapi.Prefix, 0, len(d.Prefixes))
		for _, p := range d.Prefixes {
			out.Prefixes = append(out.Prefixes, &gobgpapi.Prefix{
				IpPrefix:      p.CIDR,
				MaskLengthMin: uint32(p.MaskLengthMin),
				MaskLengthMax: uint32(p.MaskLengthMax),
			})
		}
		return out
	}
	out.List = slices.Clone(d.List)
	switch d.Type {
	case bgp.DefinedSetCommunity:
		for i, e := range d.List {
			out.List[i] = bgp.CommunityPattern(e)
		}
	case bgp.DefinedSetExtCommunity:
		for i, e := range d.List {
			out.List[i] = extCommunityPatternToAPI(e)
		}
	}
	return out
}

// extCommunityPatternToAPI translates set entries and removal patterns.
// Only a single valid RT or SoO is a literal. Newer GoBGP versions also
// parse other numeric-looking patterns as values, which can reject saved
// policies or turn leading zeros into a match.
func extCommunityPatternToAPI(p string) string {
	if sub, text, ok := gobgpExtCommunityText(bgp.ExactExtCommunityValue(p)); ok {
		return sub + ":^" + regexp.QuoteMeta(text) + "$"
	}
	sub, body, _ := strings.Cut(p, ":")
	if pattern := bgp.CommunityPattern(body); pattern != body {
		return sub + ":" + pattern
	}
	// IPv6 patterns were unanchored. Group a literal-looking address
	// to keep it a regexp without normalizing the address or its suffix.
	if i := strings.LastIndexByte(body, ':'); i > 0 && i+1 < len(body) && strings.Trim(body[i+1:], "0123456789") == "" {
		if addr, err := netip.ParseAddr(body[:i]); err == nil && addr.Is6() && addr.Zone() == "" {
			return sub + ":(?:" + body + ")"
		}
	}
	return p
}

// extCommunityValueToAPI is the value GoBGP gets for an ext_community add or
// replace. GoBGP parses 70000:100 as a 2-octet AS cut to 16 bits, so a
// 4-octet AS goes in the dotted form it parses as one.
func extCommunityValueToAPI(v string) string {
	sub, text, ok := gobgpExtCommunityText(bgp.ExtCommunityActionValue(v))
	if !ok {
		return v
	}
	return sub + ":" + text
}

// gobgpExtCommunityText returns the text GoBGP prints a parsed rt: or soo:
// value in, and false when there is no value.
func gobgpExtCommunityText(sub string, id vpnid.ID, exact bool) (subtype, text string, ok bool) {
	if !exact {
		return "", "", false
	}
	b := id.RouteTarget()
	ec, err := gobgppkt.ParseExtended(b[:])
	if err != nil {
		return "", "", false
	}
	return sub, ec.String(), true
}

func policyToAPI(p bgp.RoutePolicy) (*gobgpapi.Policy, error) {
	stmts := make([]*gobgpapi.Statement, 0, len(p.Statements))
	for _, st := range p.Statements {
		apiStmt, err := statementToAPI(p.Name, st)
		if err != nil {
			return nil, err
		}
		stmts = append(stmts, apiStmt)
	}
	return &gobgpapi.Policy{
		Name:       p.Name,
		Statements: stmts,
	}, nil
}

func statementToAPI(policyName string, st bgp.PolicyStatement) (*gobgpapi.Statement, error) {
	conds, err := conditionsToAPI(st.Conditions)
	if err != nil {
		return nil, err
	}
	return &gobgpapi.Statement{
		Name:       gobgpStatementName(policyName, st.Name),
		Conditions: conds,
		Actions:    actionsToAPI(st.Actions),
	}, nil
}

func conditionsToAPI(c bgp.PolicyConditions) (*gobgpapi.Conditions, error) {
	out := &gobgpapi.Conditions{
		PrefixSet:         matchSetRefToAPI(c.PrefixSet),
		NeighborSet:       matchSetRefToAPI(c.NeighborSet),
		AsPathSet:         matchSetRefToAPI(c.AsPathSet),
		CommunitySet:      matchSetRefToAPI(c.CommunitySet),
		ExtCommunitySet:   matchSetRefToAPI(c.ExtCommunitySet),
		LargeCommunitySet: matchSetRefToAPI(c.LargeCommunitySet),
	}
	if c.AsPathLength != nil {
		out.AsPathLength = &gobgpapi.AsPathLength{
			Type:   asPathLengthOpToAPI(c.AsPathLength.Op),
			Length: c.AsPathLength.Value,
		}
	}
	if len(c.Families) > 0 {
		fams := make([]*gobgpapi.Family, 0, len(c.Families))
		for _, f := range c.Families {
			af, err := familyToAPI(f)
			if err != nil {
				return nil, err
			}
			fams = append(fams, af)
		}
		out.AfiSafiIn = fams
	}
	return out, nil
}

func matchSetRefToAPI(r *bgp.MatchSetRef) *gobgpapi.MatchSet {
	if r == nil {
		return nil
	}
	var typ gobgpapi.MatchSet_Type
	switch r.Option.Normalized() {
	case bgp.MatchSetAll:
		typ = gobgpapi.MatchSet_TYPE_ALL
	case bgp.MatchSetInvert:
		typ = gobgpapi.MatchSet_TYPE_INVERT
	default:
		typ = gobgpapi.MatchSet_TYPE_ANY
	}
	return &gobgpapi.MatchSet{Type: typ, Name: r.Name}
}

func asPathLengthOpToAPI(op bgp.AsPathLengthOp) gobgpapi.Comparison {
	switch op {
	case bgp.AsPathLengthGe:
		return gobgpapi.Comparison_COMPARISON_GE
	case bgp.AsPathLengthLe:
		return gobgpapi.Comparison_COMPARISON_LE
	default:
		return gobgpapi.Comparison_COMPARISON_EQ
	}
}

func actionsToAPI(a bgp.PolicyActions) *gobgpapi.Actions {
	out := &gobgpapi.Actions{
		RouteAction:    routeDispositionToAPI(a.Disposition),
		Community:      communityModToAPI(a.Community, bgp.CommunityPattern),
		ExtCommunity:   extCommunityModToAPI(a.ExtCommunity),
		LargeCommunity: communityModToAPI(a.LargeCommunity, nil),
	}
	if a.LocalPref != nil {
		out.LocalPref = &gobgpapi.LocalPrefAction{Value: *a.LocalPref}
	}
	if a.Med != nil {
		medType := gobgpapi.MedAction_TYPE_REPLACE
		if a.Med.Op == bgp.MedModAdd {
			medType = gobgpapi.MedAction_TYPE_MOD
		}
		out.Med = &gobgpapi.MedAction{Type: medType, Value: a.Med.Value}
	}
	if a.AsPrepend != nil {
		out.AsPrepend = &gobgpapi.AsPrependAction{
			Asn:         a.AsPrepend.ASN,
			Repeat:      uint32(a.AsPrepend.Repeat),
			UseLeftMost: a.AsPrepend.ASN == 0,
		}
	}
	if a.NextHop != "" {
		if a.NextHop == "self" {
			out.Nexthop = &gobgpapi.NexthopAction{Self: true}
		} else {
			out.Nexthop = &gobgpapi.NexthopAction{Address: a.NextHop}
		}
	}
	return out
}

func routeDispositionToAPI(d bgp.RouteDisposition) gobgpapi.RouteAction {
	switch d {
	case bgp.RouteDispositionAccept:
		return gobgpapi.RouteAction_ROUTE_ACTION_ACCEPT
	case bgp.RouteDispositionReject:
		return gobgpapi.RouteAction_ROUTE_ACTION_REJECT
	default:
		return gobgpapi.RouteAction_ROUTE_ACTION_UNSPECIFIED
	}
}

func communityModToAPI(c *bgp.CommunityModAction, removalPattern func(string) string) *gobgpapi.CommunityAction {
	if c == nil {
		return nil
	}
	var typ gobgpapi.CommunityAction_Type
	switch c.Op {
	case bgp.CommunityModAdd:
		typ = gobgpapi.CommunityAction_TYPE_ADD
	case bgp.CommunityModRemove:
		typ = gobgpapi.CommunityAction_TYPE_REMOVE
	case bgp.CommunityModReplace:
		typ = gobgpapi.CommunityAction_TYPE_REPLACE
	}
	values := slices.Clone(c.Values)
	if c.Op == bgp.CommunityModRemove && removalPattern != nil {
		for i, v := range values {
			values[i] = removalPattern(v)
		}
	}
	return &gobgpapi.CommunityAction{Type: typ, Communities: values}
}

func extCommunityModToAPI(c *bgp.CommunityModAction) *gobgpapi.CommunityAction {
	out := communityModToAPI(c, extCommunityPatternToAPI)
	if out == nil || c.Op == bgp.CommunityModRemove {
		return out
	}
	for i, v := range out.Communities {
		out.Communities[i] = extCommunityValueToAPI(v)
	}
	return out
}

func policyDirectionToAPI(dir bgp.PolicyDirection) gobgpapi.PolicyDirection {
	if dir == bgp.PolicyDirectionExport {
		return gobgpapi.PolicyDirection_POLICY_DIRECTION_EXPORT
	}
	return gobgpapi.PolicyDirection_POLICY_DIRECTION_IMPORT
}

func assignmentToAPI(a bgp.PolicyAssignment) *gobgpapi.PolicyAssignment {
	name := a.Target
	if name == bgp.PolicyTargetGlobal {
		name = ""
	}
	pols := make([]*gobgpapi.Policy, 0, len(a.Policies)+1)
	if a.Target == bgp.PolicyTargetGlobal && a.Direction == bgp.PolicyDirectionImport {
		pols = append(pols, &gobgpapi.Policy{Name: acceptLocal})
	}
	for _, pname := range a.Policies {
		pols = append(pols, &gobgpapi.Policy{Name: pname})
	}
	return &gobgpapi.PolicyAssignment{
		Name:          name,
		Direction:     policyDirectionToAPI(a.Direction),
		Policies:      pols,
		DefaultAction: routeDispositionToAPI(a.DefaultAction),
	}
}
